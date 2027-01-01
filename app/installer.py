"""Installer workflow. The window calls these operations on one worker thread."""

from __future__ import annotations

import plistlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from threading import RLock
from typing import Any, Final
from xml.parsers.expat import ExpatError
from zipfile import BadZipFile, ZipFile

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.integrations import apple_driver, devices, usb, usbmux_service
from app.integrations.apple import Session
from app.packages.ipa import Metadata, read_ipa
from app.packages.limits import check_ipa_size, check_usb_entries
from app.packages.preflight import check
from app.packages.signing import sign
from app.packages.verify import cms_data
from app.progress import report
from app.storage import history, vault
from app.storage.catalog import Catalog

_CODE_RESOURCES_RE: Final[re.Pattern[str]] = re.compile(
    r"^Payload/[^/\\]+\.app/_CodeSignature/CodeResources$"
)


def prepare(
    catalog: Catalog | None,
    source: Path,
    udid: str,
    expected: str | None = None,
) -> tuple[int, Metadata, Path, tuple[int, int, int, str] | None]:
    if catalog is None:
        raise RuntimeError("Каталог приложения не открыт.")
    bid, path, meta = history.archive(catalog, source, expected)
    with catalog.engine.connect() as conn:
        assets = conn.execute(
            text("SELECT * FROM signing_assets ORDER BY expires DESC")
        ).all()
    certs_by_fingerprint = {
        cert.fingerprint: cert
        for cert in assets
        if cert.kind == "cert" and cert.fingerprint
    }
    for profile in assets:
        if profile.kind != "profile":
            continue
        try:
            data = plistlib.loads(cms_data(profile.payload))
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            ExpatError,
            plistlib.InvalidFileException,
        ):
            continue
        if not isinstance(data, dict):
            continue
        provisioned = data.get("ProvisionedDevices")
        if not data.get("ProvisionsAllDevices") and (
            not isinstance(provisioned, (list, tuple, set)) or udid not in provisioned
        ):
            continue
        dev_certs = data.get("DeveloperCertificates")
        if not isinstance(dev_certs, (list, tuple)):
            continue
        for der in dev_certs:
            if not isinstance(der, (bytes, bytearray)):
                continue
            der_bytes = bytes(der)
            cert = certs_by_fingerprint.get(sha256(der_bytes).hexdigest())
            if cert is None:
                continue
            try:
                check(meta.bundle_id, der_bytes, profile.payload)
            except ValueError:
                continue
            return bid, meta, path, (bid, cert.id, profile.id, cert.fingerprint)
    try:
        with ZipFile(path) as archive:
            has_signature = any(
                _CODE_RESOURCES_RE.fullmatch(n) for n in archive.namelist()
            )
    except (OSError, BadZipFile) as exc:
        raise ValueError("Не удалось проверить подпись IPA-архива.") from exc
    if not has_signature:
        raise ValueError(
            "Для этой сборки нужна подпись. Войдите в Apple ID или добавьте сертификат и профиль в настройках."
        )
    return bid, meta, path, None


@dataclass(frozen=True)
class LoginStep:
    kind: str
    account: str = ""
    team: str = ""
    teams: tuple[tuple[str, str], ...] = ()
    sms: bool = False
    message: str = ""


@dataclass(frozen=True)
class InstallPlan:
    build_id: int
    meta: Metadata
    path: Path
    udid: str
    team: str | None = None
    local_pair: tuple[int, int, int, str] | None = None
    transport: str | None = None
    transport_generation: int | None = None
    mux_device_id: int | None = None

    @property
    def needs_password(self) -> bool:
        return self.local_pair is not None


@dataclass(frozen=True)
class InstallResult:
    meta: Metadata
    warning: str = ""


class Installer:
    def __init__(self, folder: Path) -> None:
        self.folder: Path = folder
        self.auth_file: Path = folder / "session.bin"
        self.catalog: Catalog | None = None
        self._lock: RLock = RLock()
        self._device_probe: usb.DeviceProbe = usb.DeviceProbe()
        self.probe: usb.DeviceProbe = self._device_probe
        self.session: Any = None
        self.account: str = ""
        self.passwords: dict[str, str] = {}
        self._remember: bool = False
        self._login_email: str = ""
        self._previous_team: str | None = None
        self._owns_usbmux: bool = False
        self._login_in_flight: bool = False
        self._login_gen: int = 0

    def _ensure_lock(self) -> RLock:
        lock = self.__dict__.get("_lock")
        if lock is None:
            lock = RLock()
            self.__dict__["_lock"] = lock
        return lock

    def _require_catalog(self) -> Catalog:
        with self._ensure_lock():
            catalog = self.catalog
        if catalog is None:
            raise RuntimeError("Каталог приложения не открыт.")
        return catalog

    @property
    def wifi_enabled(self) -> bool:
        return self._device_probe.wifi_enabled

    def set_wifi_enabled(self, enabled: bool) -> None:
        self._device_probe.set_wifi_enabled(enabled)

    def _close_catalog(self) -> None:
        with self._ensure_lock():
            catalog, self.catalog = self.catalog, None
        if catalog is None:
            return
        close_fn = getattr(catalog, "close", None)
        if callable(close_fn):
            close_fn()
        else:
            catalog.engine.dispose()

    def open(self) -> Sequence[Any]:
        self._close_catalog()
        catalog = Catalog(self.folder)
        with self._ensure_lock():
            self.catalog = catalog
        return self.entries()

    def entries(self) -> Sequence[Any]:
        return history.entries(self._require_catalog())

    @property
    def team(self) -> str | None:
        with self._ensure_lock():
            session = self.session
        return session.team if session is not None else None

    def resume_login(self) -> LoginStep:
        try:
            request = vault.load(self.auth_file)
        except ValueError as exc:
            return LoginStep("failed", message=str(exc))
        except OSError:
            return LoginStep(
                "failed",
                message="Не удалось прочитать сохранённый сеанс Windows.",
            )
        if not request:
            return LoginStep("idle")
        return self.start_login(request, remember=True)

    def start_login(self, request: dict[str, Any], *, remember: bool) -> LoginStep:
        with self._ensure_lock():
            if self.session is not None or self.__dict__.get("_login_in_flight"):
                request.clear()
                raise ValueError("Аккаунт уже подключён.")
            try:
                email = str(request["email"])
            except Exception:
                request.clear()
                raise
            prev = request.get("team")
            self._login_email = email
            self._remember = remember
            self._previous_team = prev if isinstance(prev, str) else None
            self.__dict__["_login_in_flight"] = True
            gen = self.__dict__.get("_login_gen", 0) + 1
            self.__dict__["_login_gen"] = gen
        try:
            try:
                session = Session()
            except Exception as exc:
                with self._ensure_lock():
                    if self.__dict__.get("_login_gen", 0) == gen:
                        self.__dict__["_login_in_flight"] = False
                        self._login_email = ""
                        self._remember = False
                        self._previous_team = None
                if isinstance(exc, OSError):
                    return LoginStep(
                        "failed", message="Не удалось запустить компонент входа."
                    )
                raise
            with self._ensure_lock():
                self.__dict__["_login_in_flight"] = False
                if self.session is not None or self.__dict__.get("_login_gen", 0) != gen:
                    stale = True
                else:
                    self.session = session
                    stale = False
            if stale:
                session.close()
                if self.session is not None:
                    raise ValueError("Аккаунт уже подключён.")
                return LoginStep("failed", message="Сеанс прерван. Войдите снова.")
            return self.login_step(request)
        except Exception:
            with self._ensure_lock():
                same_gen = self.__dict__.get("_login_gen", 0) == gen
            if same_gen and self.session is not None:
                self.logout(clear_passwords=False)
            raise
        finally:
            request.clear()

    def login_step(self, request: dict[str, Any]) -> LoginStep:
        with self._ensure_lock():
            session = self.session
            gen = self.__dict__.get("_login_gen", 0)
        if session is None:
            request.clear()
            return LoginStep("failed", message="Сеанс прерван. Войдите снова.")
        try:
            try:
                event = session.exchange(request)
            finally:
                request.clear()
            with self._ensure_lock():
                if self.session is not session or self.__dict__.get("_login_gen", 0) != gen:
                    stale = True
                    current_team = None
                    account = ""
                    remember = False
                else:
                    stale = False
                    current_team = self.team
                    if (
                        event["event"] == "ready"
                        and event.get("team")
                        and current_team
                    ):
                        self.account = self._login_email
                        account = self.account
                        remember = self._remember
                        self._remember = False
                        self._login_email = ""
                        self._previous_team = None
                    else:
                        account = ""
                        remember = False
            if stale:
                session.close()
                return LoginStep("failed", message="Сеанс прерван. Войдите снова.")
            if event["event"] == "ready" and event.get("team") and current_team:
                warning = ""
                try:
                    with self._ensure_lock():
                        still_valid = self.session is session and self.__dict__.get("_login_gen", 0) == gen
                    if not still_valid:
                        return LoginStep("failed", message="Сеанс прерван. Войдите снова.")
                    if remember and event.get("resume"):
                        vault.save(
                            self.auth_file, account, event["resume"], current_team
                        )
                    else:
                        self.auth_file.unlink(missing_ok=True)
                except (OSError, ValueError, KeyError, TypeError):
                    warning = "Вход выполнен. Не удалось сохранить сеанс Windows."
                return LoginStep(
                    "ready", account=account, team=current_team, message=warning
                )
            if event["event"] == "code":
                return LoginStep("code", sms=bool(event.get("sms")))
            if event["event"] == "teams":
                teams = tuple(
                    (item["id"], item.get("name") or item["id"])
                    for item in event["items"]
                    if item.get("id")
                )
                with self._ensure_lock():
                    previous, self._previous_team = self._previous_team, None
                if previous and any(key == previous for key, _ in teams):
                    return self.login_step({"team": previous})
                if teams:
                    return LoginStep("teams", teams=teams)
            return self.cancel_login("Apple не подтвердила вход. Попробуйте снова.")
        except (ValueError, OSError) as exc:
            return self.cancel_login(str(exc))
        except (AttributeError, KeyError, TypeError):
            return self.cancel_login(
                "Компонент входа вернул неверный ответ. Попробуйте снова."
            )

    def cancel_login(self, message: str = "Вход отменён.") -> LoginStep:
        # Timeout, malformed protocol and generic Apple errors do not prove
        # the saved token is invalid. Only an explicit sign-out forgets it here.
        self.logout(clear_passwords=False)
        return LoginStep("failed", message=message)

    def logout(self, *, forget: bool = False, clear_passwords: bool = True) -> None:
        with self._ensure_lock():
            session, self.session = self.session, None
            self.__dict__["_login_in_flight"] = False
            self.__dict__["_login_gen"] = self.__dict__.get("_login_gen", 0) + 1
            self.account = self._login_email = ""
            self._remember = False
            self._previous_team = None
            if clear_passwords:
                self.passwords.clear()
        try:
            if session is not None:
                session.close()
        finally:
            if forget:
                try:
                    self.auth_file.unlink(missing_ok=True)
                except OSError as exc:
                    raise OSError(
                        "Не удалось удалить сохранённый сеанс Windows."
                    ) from exc

    def certificates(
        self, action: str = "list", value: Any = None
    ) -> dict[str, Any]:
        with self._ensure_lock():
            session = self.session
            team = session.team if session is not None else None
        if not team or session is None:
            raise ValueError("Сначала войдите в Apple ID.")
        try:
            if action == "list":
                return session.certificates()
            if action == "revoke":
                return session.revoke_certificate(value)
            if action == "clear":
                return session.clear_pending(value)
            raise ValueError("Неизвестное действие с сертификатом.")
        finally:
            if not self.team:
                self.logout()

    @staticmethod
    def inspect(path: Path) -> Metadata:
        if path.suffix.casefold() != ".ipa" or not path.is_file():
            raise ValueError("Выберите один существующий файл IPA.")
        check_ipa_size(path)
        return read_ipa(path)

    def resign_reason(
        self, row: Any, phone: Mapping[str, Any] | None
    ) -> str:
        if not phone or history.fingerprint(phone["Udid"]) != row.device:
            return "Подключите iPhone, на который ставили эту сборку."
        if row.team and row.team != self.team:
            return "Войдите в команду Apple, которая подписала эту сборку."
        return ""

    def plan(
        self,
        source: Path | None,
        phone: Mapping[str, Any] | None,
        prior: Any = None,
    ) -> InstallPlan:
        if not phone:
            hint = (
                usb.WIFI_HINT
                if self.wifi_enabled
                else "Сначала подключите iPhone по USB."
            )
            raise ValueError(hint)
        udid = str(phone["Udid"])
        route = phone.get("ConnectionType", "USB")
        if not isinstance(route, str) or route not in usb.ROUTES:
            raise ValueError("Не удалось подтвердить способ подключения iPhone.")
        transport, generation = self._device_probe.pin_plan(udid, route)
        device_id = phone.get("MuxDeviceID")
        if device_id is not None and not usb.valid_mux_id(device_id):
            raise ValueError("Подключение iPhone изменилось.")
        expected: str | None = None
        if prior is not None:
            reason = self.resign_reason(prior, phone)
            if reason:
                raise ValueError(reason)
            file_name = prior.file_name
            if (
                not isinstance(file_name, str)
                or not file_name
                or "\x00" in file_name
                or "/" in file_name
                or "\\" in file_name
                or ":" in file_name
                or file_name in (".", "..")
            ):
                raise ValueError("Недопустимый путь к сохранённой сборке.")
            source = self.folder / file_name
            if source.is_symlink() or source.resolve().parent != self.folder.resolve():
                raise ValueError("Недопустимый путь к сохранённой сборке.")
            if not source.is_file():
                raise ValueError(
                    "Сохранённый оригинал недоступен. Выберите IPA заново."
                )
            expected = prior.sha256
        elif source is None:
            raise ValueError("Сначала выберите файл IPA.")
        elif source.is_symlink():
            raise ValueError("Символические ссылки не поддерживаются.")
        assert source is not None
        with self._ensure_lock():
            catalog = self.catalog
            team = self.team
        if team and (prior is None or prior.team):
            bid, path, meta = history.archive(catalog, source, expected)
            return InstallPlan(
                bid,
                meta,
                path,
                udid,
                team,
                transport=transport,
                transport_generation=generation,
                mux_device_id=device_id,
            )
        bid, meta, path, pair = prepare(catalog, source, udid, expected)
        if prior is not None and not pair:
            raise ValueError(
                "Для переподписи добавьте подходящий сертификат и профиль."
            )
        return InstallPlan(
            bid,
            meta,
            path,
            udid,
            local_pair=pair,
            transport=transport,
            transport_generation=generation,
            mux_device_id=device_id,
        )

    def cached_password(self, plan: InstallPlan) -> str | None:
        if not plan.local_pair:
            return None
        with self._ensure_lock():
            return self.passwords.get(plan.local_pair[3])

    def execute(
        self, plan: InstallPlan, password: str | None = None
    ) -> InstallResult:
        self._device_probe.validate_plan(
            plan.udid,
            plan.transport_generation,
            transport=plan.transport,
        )
        target: dict[str, Any] = {}
        if plan.transport is not None:
            target["transport"] = plan.transport
        if plan.mux_device_id is not None:
            target["device_id"] = plan.mux_device_id
        with self._ensure_lock():
            session = self.session
            catalog = self.catalog
            team = session.team if session is not None else None
        if plan.team:
            if plan.team != team or session is None:
                raise ValueError("Сеанс Apple изменился. Войдите снова.")
            try:
                # Session.install checks the same UDID and verifies bundle ID, version,
                # and build on the phone after the Rust helper completes.
                meta, expires = session.install(plan.path, plan.udid, **target)
            finally:
                if not self.team:
                    self.logout()
        else:
            meta = plan.meta
            if plan.local_pair:
                if not password:
                    raise ValueError("Для подписи нужен пароль сертификата.")
                if catalog is None:
                    raise ValueError("Каталог приложения не открыт.")
                with ZipFile(plan.path) as ipa:
                    check_usb_entries(ipa)
                report("sign")
                try:
                    output = sign(
                        catalog.engine,
                        self.folder,
                        *plan.local_pair[:3],
                        password.encode(),
                    )
                except Exception:
                    with self._ensure_lock():
                        self.passwords.pop(plan.local_pair[3], None)
                    raise
                with self._ensure_lock():
                    self.passwords[plan.local_pair[3]] = password
                with ZipFile(output) as ipa:
                    check_usb_entries(ipa)
            else:
                with ZipFile(plan.path) as ipa:
                    check_usb_entries(ipa)
                output = plan.path
            # Both bridges require the same device, bundle ID, version and build.
            report("local")
            usb.install(plan.udid, output, meta, **target)
            try:
                expires = history.expiration(output)
            except (OSError, ValueError, BadZipFile):
                expires = None
        try:
            history.record(catalog, plan.build_id, plan.udid, plan.team, expires)
        except (OSError, SQLAlchemyError):
            return InstallResult(
                meta, "Версия подтверждена, но запись в историю не сохранилась."
            )
        return InstallResult(meta)

    def ensure_usbmux(self) -> str | None:
        addr = usbmux_service.ensure_running()
        if addr is not None:
            with self._ensure_lock():
                self._owns_usbmux = True
        return addr

    def driver_status(self) -> apple_driver.DriverStatus:
        return apple_driver.inspect()

    def start_apple_service(self) -> apple_driver.DriverStatus:
        status = apple_driver.inspect()
        if status.driver_kind == "appleusb_winusb" or status.service_status == "missing":
            self.ensure_usbmux()
            return apple_driver.inspect()
        return apple_driver.start_apple_service()

    def install_apple_driver(self) -> apple_driver.DriverStatus:
        return apple_driver.install_apple_driver()

    def devices_overview(self, *, usb_only: bool = False) -> tuple[devices.DeviceInfo, ...]:
        return devices.devices_overview(usb_only=usb_only)

    def pair_device(self, udid: str) -> devices.PairOutcome:
        return devices.pair_device(udid)

    def unpair_device(self, udid: str) -> None:
        devices.unpair_device(udid)

    def set_device_wifi_sync(self, udid: str, enabled: bool) -> devices.WifiSyncOutcome:
        return devices.set_wifi_sync(udid, enabled)

    def reveal_developer_mode(
        self, udid: str, transport: str = "USB"
    ) -> devices.DeveloperModeOutcome:
        return devices.reveal_developer_mode(udid, transport)

    def list_device_apps(
        self, udid: str, transport: str = "USB"
    ) -> tuple[devices.InstalledApp, ...]:
        return devices.list_apps(udid, transport)

    def uninstall_device_app(
        self, udid: str, transport: str, bundle_id: str
    ) -> None:
        devices.uninstall_app(udid, transport, bundle_id)

    def device_power(
        self, udid: str, transport: str, command: devices.PowerCommand
    ) -> None:
        devices.device_power(udid, transport, command)

    def export_device_pairing(
        self, udid: str, dest: Path
    ) -> devices.PairingExportOutcome:
        return devices.export_pairing(udid, dest)

    def provision_companion_pairing(
        self,
        udid: str,
        bundle_id: str = devices.DEFAULT_COMPANION_BUNDLE_ID,
        *,
        mux_device_id: int | None = None,
    ) -> devices.CompanionProvisionOutcome:
        return devices.provision_companion(
            udid, bundle_id, mux_device_id=mux_device_id
        )

    def sync_ipa_to_companion(
        self,
        udid: str,
        ipa_path: Path | None,
        *,
        transport: str = "USB",
        mux_device_id: int | None = None,
        remote_name: str | None = None,
        provision_pairing: bool = False,
    ) -> devices.CompanionSyncOutcome:
        return devices.sync_companion_ipa(
            udid,
            ipa_path,
            transport=transport,
            mux_device_id=mux_device_id,
            remote_name=remote_name,
            provision_pairing=provision_pairing,
        )

    def close(self) -> None:
        with self._ensure_lock():
            owns_mux = bool(self.__dict__.get("_owns_usbmux", False))
            self.__dict__["_owns_usbmux"] = False
        try:
            self.logout()
        finally:
            try:
                if owns_mux:
                    usbmux_service.stop()
            finally:
                self._close_catalog()
