"""Installer workflow. The window calls these operations on one worker thread."""

import plistlib
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.storage import history, vault
from app.progress import report
from app.integrations import usb
from app.integrations.apple import Session
from app.storage.catalog import Catalog
from app.packages.ipa import Metadata, read_ipa
from app.packages.limits import check_ipa_size, check_usb_entries
from app.packages.preflight import check
from app.packages.signing import sign
from app.packages.verify import cms_data


def prepare(catalog, source, udid, expected=None):
    bid, path, meta = history.archive(catalog, source, expected)
    with catalog.engine.connect() as conn:
        assets = conn.execute(
            text("SELECT * FROM signing_assets ORDER BY expires DESC")
        ).all()
    for profile in assets:
        if profile.kind != "profile":
            continue
        data = plistlib.loads(cms_data(profile.payload))
        if not data.get("ProvisionsAllDevices") and udid not in data.get(
            "ProvisionedDevices", []
        ):
            continue
        for der in data["DeveloperCertificates"]:
            for cert in assets:
                if cert.kind == "cert" and cert.fingerprint == sha256(der).hexdigest():
                    try:
                        check(meta.bundle_id, der, profile.payload)
                    except ValueError:
                        continue
                    return bid, meta, path, (bid, cert.id, profile.id, cert.fingerprint)
    with ZipFile(path) as archive:
        if not any(
            n.endswith(".app/_CodeSignature/CodeResources") for n in archive.namelist()
        ):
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
    def needs_password(self):
        return self.local_pair is not None


@dataclass(frozen=True)
class InstallResult:
    meta: Metadata
    warning: str = ""


class Installer:
    def __init__(self, folder: Path):
        self.folder = folder
        self.auth_file = folder / "session.bin"
        self.catalog: Catalog | None = None
        self._device_probe = usb.DeviceProbe()
        self.probe = self._device_probe
        self.session = None
        self.account = ""
        self.passwords: dict[str, str] = {}
        self._remember = False
        self._login_email = ""
        self._previous_team = None

    @property
    def wifi_enabled(self):
        return self._device_probe.wifi_enabled

    def set_wifi_enabled(self, enabled):
        self._device_probe.set_wifi_enabled(enabled)

    def open(self):
        self.catalog = Catalog(self.folder)
        return self.entries()

    def entries(self):
        return history.entries(self.catalog)

    @property
    def team(self):
        return self.session.team if self.session else None

    def resume_login(self):
        try:
            request = vault.load(self.auth_file)
        except (ValueError, OSError) as exc:
            return LoginStep("failed", message=str(exc))
        if not request:
            return LoginStep("idle")
        return self.start_login(request, remember=True)

    def start_login(self, request, *, remember):
        if self.session:
            request.clear()
            raise ValueError("Аккаунт уже подключён.")
        self._login_email = request["email"]
        self._remember = remember
        self._previous_team = request.get("team")
        try:
            self.session = Session()
        except OSError:
            request.clear()
            self._login_email = ""
            self._remember = False
            self._previous_team = None
            return LoginStep("failed", message="Не удалось запустить компонент входа.")
        return self.login_step(request)

    def login_step(self, request):
        if not self.session:
            request.clear()
            return LoginStep("failed", message="Сеанс прерван. Войдите снова.")
        try:
            try:
                event = self.session.exchange(request)
            finally:
                request.clear()
            if event["event"] == "ready" and event.get("team") and self.team:
                self.account = self._login_email
                warning = ""
                try:
                    if self._remember and event.get("resume"):
                        vault.save(self.auth_file, self.account, event["resume"], self.team)
                    else:
                        self.auth_file.unlink(missing_ok=True)
                except (OSError, ValueError, KeyError):
                    warning = "Вход выполнен. Не удалось сохранить сеанс Windows."
                self._remember = False
                self._login_email = ""
                self._previous_team = None
                return LoginStep("ready", account=self.account, team=self.team, message=warning)
            if event["event"] == "code":
                return LoginStep("code", sms=bool(event.get("sms")))
            if event["event"] == "teams":
                teams = tuple(
                    (item["id"], item.get("name") or item["id"])
                    for item in event["items"] if item.get("id")
                )
                previous, self._previous_team = self._previous_team, None
                if previous and any(key == previous for key, _ in teams):
                    return self.login_step({"team": previous})
                if teams:
                    return LoginStep("teams", teams=teams)
            return self.cancel_login("Apple не подтвердила вход. Попробуйте снова.")
        except (ValueError, OSError) as exc:
            return self.cancel_login(str(exc))
        except (AttributeError, KeyError, TypeError):
            return self.cancel_login("Компонент входа вернул неверный ответ. Попробуйте снова.")

    def cancel_login(self, message="Вход отменён."):
        # Timeout, malformed protocol and generic Apple errors do not prove
        # the saved token is invalid. Only an explicit sign-out forgets it here.
        self.logout()
        return LoginStep("failed", message=message)

    def logout(self, *, forget=False):
        session, self.session = self.session, None
        self.account = self._login_email = ""
        self._remember = False
        self._previous_team = None
        self.passwords.clear()
        if session:
            session.close()
        if forget:
            try:
                self.auth_file.unlink(missing_ok=True)
            except OSError as exc:
                raise OSError("Не удалось удалить сохранённый сеанс Windows.") from exc

    def certificates(self, action="list", value=None):
        if not self.team:
            raise ValueError("Сначала войдите в Apple ID.")
        try:
            if action == "list":
                return self.session.certificates()
            if action == "revoke":
                return self.session.revoke_certificate(value)
            if action == "clear":
                return self.session.clear_pending(value)
            raise ValueError("Неизвестное действие с сертификатом.")
        finally:
            if not self.team:
                self.logout()

    @staticmethod
    def inspect(path: Path):
        if path.suffix.casefold() != ".ipa" or not path.is_file():
            raise ValueError("Выберите один существующий файл IPA.")
        check_ipa_size(path)
        return read_ipa(path)

    def resign_reason(self, row, phone):
        if not phone or history.fingerprint(phone["Udid"]) != row.device:
            return "Подключите iPhone, на который ставили эту сборку."
        if row.team and row.team != self.team:
            return "Войдите в команду Apple, которая подписала эту сборку."
        return ""

    def plan(self, source, phone, prior=None):
        if not phone:
            hint = usb.WIFI_HINT if self.wifi_enabled else "Сначала подключите iPhone по USB."
            raise ValueError(hint)
        udid = phone["Udid"]
        route = phone.get("ConnectionType", "USB")
        if not isinstance(route, str) or route not in usb.ROUTES:
            raise ValueError("Не удалось подтвердить способ подключения iPhone.")
        transport, generation = self._device_probe.pin_plan(udid, route)
        device_id = phone.get("MuxDeviceID")
        if device_id is not None and not usb.valid_mux_id(device_id):
            raise ValueError("Подключение iPhone изменилось.")
        expected = None
        if prior is not None:
            reason = self.resign_reason(prior, phone)
            if reason:
                raise ValueError(reason)
            source = self.folder / prior.file_name
            if source.resolve().parent != self.folder.resolve():
                raise ValueError("Недопустимый путь к сохранённой сборке.")
            if not source.is_file():
                raise ValueError("Сохранённый оригинал недоступен. Выберите IPA заново.")
            expected = prior.sha256
        elif source is None:
            raise ValueError("Сначала выберите файл IPA.")
        if self.team and (prior is None or prior.team):
            bid, path, meta = history.archive(self.catalog, source, expected)
            return InstallPlan(bid, meta, path, udid, self.team,
                               transport=transport, transport_generation=generation, mux_device_id=device_id)
        bid, meta, path, pair = prepare(self.catalog, source, udid, expected)
        if prior is not None and not pair:
            raise ValueError("Для переподписи добавьте подходящий сертификат и профиль.")
        return InstallPlan(bid, meta, path, udid, local_pair=pair,
                           transport=transport, transport_generation=generation, mux_device_id=device_id)

    def cached_password(self, plan):
        return self.passwords.get(plan.local_pair[3]) if plan.local_pair else None

    def execute(self, plan: InstallPlan, password=None):
        if plan.transport is not None:
            self._device_probe.validate_plan(plan.udid, plan.transport_generation)
        target = {}
        if plan.transport is not None:
            target["transport"] = plan.transport
        if plan.mux_device_id is not None:
            target["device_id"] = plan.mux_device_id
        if plan.team:
            if plan.team != self.team:
                raise ValueError("Сеанс Apple изменился. Войдите снова.")
            try:
                # Session.install checks the same UDID and verifies bundle ID, version,
                # and build on the phone after the Rust helper completes.
                meta, expires = self.session.install(plan.path, plan.udid, **target)
            finally:
                if not self.team:
                    self.logout()
        else:
            meta = plan.meta
            if plan.local_pair and not password:
                raise ValueError("Для подписи нужен пароль сертификата.")
            try:
                if plan.local_pair:
                    report("sign")
                output = (
                    sign(self.catalog.engine, self.folder, *plan.local_pair[:3], password.encode())
                    if plan.local_pair else plan.path
                )
                with ZipFile(output) as ipa:
                    check_usb_entries(ipa)
                # Both bridges require the same device, bundle ID, version and build.
                report("local")
                usb.install(plan.udid, output, meta, **target)
                expires = history.expiration(output)
            except Exception:
                if plan.local_pair:
                    self.passwords.pop(plan.local_pair[3], None)
                raise
            if plan.local_pair:
                self.passwords[plan.local_pair[3]] = password
        try:
            history.record(self.catalog, plan.build_id, plan.udid, plan.team, expires)
        except (OSError, SQLAlchemyError):
            return InstallResult(meta, "Версия подтверждена, но запись в историю не сохранилась.")
        return InstallResult(meta)

    def close(self):
        try:
            self.logout()
        finally:
            if self.catalog is not None:
                self.catalog.engine.dispose()
