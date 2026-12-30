"""Device discovery, Wi-Fi continuity pinning, and local helper bridge."""

from __future__ import annotations

import ctypes
import json
import logging
import os
import subprocess
import sys
from collections.abc import Mapping
from ctypes import wintypes
from functools import cache
from hashlib import file_digest
from pathlib import Path
from threading import Lock
from typing import Any, Final, Protocol

_LOGGER: Final[logging.Logger] = logging.getLogger(__name__)

if os.name == "nt":
    _kernel32: ctypes.WinDLL | None = ctypes.WinDLL("kernel32", use_last_error=True)
    _get_packages_by_family: Any = _kernel32.GetPackagesByPackageFamily
    _get_packages_by_family.argtypes = (
        wintypes.LPCWSTR,
        ctypes.POINTER(wintypes.UINT),
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.UINT),
        ctypes.c_void_p,
    )
    _get_packages_by_family.restype = wintypes.LONG
else:
    _kernel32 = None
    _get_packages_by_family = None


class BundleMetadata(Protocol):
    bundle_id: str
    version: str
    build: str


class DeviceProbeError(ValueError):
    """Sanitized failure with a reason safe to expose in the desktop UI."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason: str = reason


class BridgeUnavailable(DeviceProbeError):
    """Windows cannot reach the local Apple device service."""


def installed(family: str) -> bool:
    if _get_packages_by_family is None or not family:
        return False
    count = wintypes.UINT()
    size = wintypes.UINT()
    try:
        status = int(
            _get_packages_by_family(
                family, ctypes.byref(count), None, ctypes.byref(size), None
            )
        )
    except OSError:
        return False
    return status in (0, 122) and count.value > 0


def launch_apple() -> str | None:
    for family, app_id, name in (
        ("AppleInc.AppleDevices_nzyj5cx40ttqa", "App", "Устройства Apple"),
        ("AppleInc.iTunes_nzyj5cx40ttqa", "iTunes", "iTunes"),
    ):
        if installed(family):
            try:
                os.startfile(f"shell:AppsFolder\\{family}!{app_id}")
            except OSError:
                _LOGGER.warning("Failed to launch Microsoft Store package %s", family)
                continue
            return name
    for key in ("ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(key)
        if base:
            path = Path(base) / "iTunes" / "iTunes.exe"
            if path.is_file():
                try:
                    os.startfile(path)
                except OSError:
                    _LOGGER.warning("Failed to launch %s", path)
                    continue
                return "iTunes"
    return None


class DeviceProbe:
    def __init__(self) -> None:
        self._lock: Lock = Lock()
        self._wifi_enabled: bool = False
        self._generation: int = 0
        self._recent_usb: str | None = None
        self._wifi_pin: str | None = None

    @property
    def wifi_enabled(self) -> bool:
        with self._lock:
            return self._wifi_enabled

    def set_wifi_enabled(self, enabled: bool) -> None:
        if type(enabled) is not bool:
            raise TypeError("Wi-Fi requires an explicit on/off choice.")
        with self._lock:
            if enabled != self._wifi_enabled:
                self._wifi_enabled = enabled
                self._generation += 1
                self._wifi_pin = self._recent_usb if enabled else None

    def pin_plan(self, udid: str, route: str) -> tuple[str | None, int]:
        with self._lock:
            if not self._wifi_enabled:
                if route == "Network":
                    raise ValueError("Сначала разрешите подключение по Wi-Fi.")
                return None, self._generation
            if self._wifi_pin and self._wifi_pin != udid:
                raise ValueError("Выбран другой iPhone. Установка не началась.")
            return route, self._generation

    def validate_plan(
        self,
        udid: str,
        generation: int | None,
        *,
        transport: str | None = "Network",
    ) -> None:
        with self._lock:
            if transport is None:
                if self._wifi_enabled or (
                    generation is not None and generation != self._generation
                ):
                    raise ValueError("Подключение изменилось. Снова выберите iPhone.")
                return
            if (
                not self._wifi_enabled
                or generation != self._generation
                or (self._wifi_pin and self._wifi_pin != udid)
            ):
                raise ValueError("Подключение изменилось. Снова выберите iPhone.")

    def __call__(self) -> dict[str, Any] | None:
        with self._lock:
            enabled, generation, pinned = (
                self._wifi_enabled,
                self._generation,
                self._wifi_pin,
            )
        try:
            phone = routed_phone(pinned) if enabled else device()
        except ValueError:
            with self._lock:
                if generation != self._generation:
                    return None
            raise
        with self._lock:
            if generation != self._generation:
                return None
            if phone is None:
                if not enabled:
                    self._recent_usb = None
                return None
            if phone.get("ConnectionType", "USB") == "USB":
                self._recent_usb = phone["Udid"]
            if enabled:
                if self._wifi_pin and phone["Udid"] != self._wifi_pin:
                    return None
                self._wifi_pin = phone["Udid"]
            return phone


WIFI_HINT: Final[str] = (
    "В разделе «Устройства» включите показ доверенного iPhone по Wi-Fi. "
    "Компьютер и iPhone должны быть в одной сети."
)
ROUTES: Final[frozenset[str]] = frozenset({"USB", "Network"})
TRANSFER_ERRORS: Final[dict[str, str]] = {
    "rejected": "iPhone отклонил установку приложения.",
    "identity_mismatch": "iOS отклонила обновление. Проверьте, что приложение подписано той же командой Apple.",
    "verification_failed": "iPhone не смог проверить пакет приложения. Проверьте подпись и профиль приложения.",
    "storage_full": "Для установки недостаточно места на iPhone.",
    "ios_version": "Для приложения нужна более новая версия iOS.",
    "stalled": "iPhone не ответил за минуту при передаче файлов. Проверьте соединение.",
    "bridge": "Встроенная служба подключения Signflow недоступна. Откройте раздел «Устройства».",
    "helper": "Не удалось запустить компонент Signflow для подключения к iPhone. Проверьте файлы Signflow.",
    "probe_timeout": "Проверка подключения iPhone не завершилась вовремя. Откройте раздел «Устройства».",
    "untrusted": "Не удалось подтвердить доверие к iPhone по Wi-Fi. Подключите его по USB, разблокируйте и проверьте настройки синхронизации.",
    "usb_untrusted": "Разблокируйте iPhone, подключите его по USB и нажмите «Доверять» в разделе «Устройства».",
    "not_encrypted": "iPhone не предложил защищённую передачу по Wi-Fi. Для установки подключите его по USB.",
    "unconfirmed": "iPhone не подтвердил версию приложения. Проверьте подключение и приложение на устройстве.",
    "disconnected": "Выбранный iPhone отключился или способ подключения изменился. Установка не подтверждена.",
    "multiple": "Доступно несколько устройств. Оставьте выбранный iPhone подключённым.",
    "device": "Не удалось выполнить операцию с выбранным iPhone. Проверьте подключение и разрешения.",
    "password_protected": "Разблокируйте iPhone код-паролем на экране устройства и повторите попытку.",
    "user_denied": "На iPhone было выбрано «Не доверять». Нажмите «Доверять» при повторном подключении.",
    "pair_timeout": "Время ожидания подтверждения «Доверять этому компьютеру» на iPhone истекло.",
    "not_paired": "iPhone не связан доверием с этим ПК. Нажмите «Доверять» в разделе «Устройства».",
    "usb_required": "Эта операция доступна только при подключении iPhone по USB-кабелю.",
    "invalid_bundle_id": "Недопустимый идентификатор приложения.",
    "system_app_forbidden": "Удаление системных приложений Apple запрещено.",
    "unsupported_command": "Неподдерживаемая команда управления питанием iPhone.",
    "service_unavailable": "Служба iPhone сейчас недоступна. Разблокируйте телефон и повторите попытку.",
    "invalid_host_id": "Запись доверия повреждена. Нажмите «Доверять» для повторной привязки.",
}


def _valid_udid(value: object) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= 64
        and value.isascii()
        and all(c.isalnum() or c == "-" for c in value)
    )


INSTALL_NOT_DISPATCHED: Final[str] = "Команда установки на iPhone не отправлена."


def rejection_message(event: Mapping[str, Any]) -> str:
    reason = event.get("reason")
    if reason not in (
        "identity_mismatch",
        "verification_failed",
        "storage_full",
        "ios_version",
    ):
        reason = "rejected"
    return TRANSFER_ERRORS[str(reason)]


class InstallOutcomeUnknown(ValueError):
    def __init__(self) -> None:
        super().__init__(
            "iPhone не подтвердил установку. Приложение уже может быть на iPhone. "
            "Проверьте его на устройстве, прежде чем повторять."
        )


def _routed_bridge(
    request: Mapping[str, Any], *, timeout: float = 14
) -> dict[str, Any]:
    # Lazy import keeps the existing Apple account wrapper independent of USB discovery at import.
    from app.integrations import usbmux_service
    from app.integrations.apple import executable

    installing = request.get("action") == "install_ipa"
    env = usbmux_service.subprocess_env()
    run_kwargs: dict[str, Any] = {
        "input": json.dumps(request).encode("utf-8") + b"\n",
        "capture_output": True,
        "timeout": timeout,
        "check": False,
        "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0),
    }
    if env is not None:
        run_kwargs["env"] = env
    try:
        proc = subprocess.run(
            [str(executable()), "--iphone-bridge"],
            **run_kwargs,
        )
    except OSError as exc:
        raise DeviceProbeError("helper", TRANSFER_ERRORS["helper"]) from exc
    except subprocess.TimeoutExpired as exc:
        if installing:
            raise InstallOutcomeUnknown() from exc
        reason = (
            "probe_timeout"
            if request.get("action") in ("list", "describe")
            else "unconfirmed"
        )
        raise DeviceProbeError(reason, TRANSFER_ERRORS[reason]) from exc
    try:
        result = json.loads(proc.stdout)
    except (ValueError, UnicodeError) as exc:
        if installing:
            raise InstallOutcomeUnknown() from exc
        raise ValueError("Служба iPhone вернула неполный ответ.") from exc
    if not isinstance(result, dict):
        if installing:
            raise InstallOutcomeUnknown()
        raise ValueError("Служба iPhone вернула неполный ответ.")
    if proc.returncode or result.get("event") == "device_error":
        if (
            installing
            and result.get("event") == "device_error"
            and result.get("install_state") == "rejected"
        ):
            raise ValueError(rejection_message(result))
        if installing and (
            result.get("event") != "device_error"
            or result.get("install_state") != "not_dispatched"
        ):
            raise InstallOutcomeUnknown()
        cause = result.get("reason")
        reason = (
            cause
            if isinstance(cause, str) and cause in TRANSFER_ERRORS
            else "device"
        )
        kind = BridgeUnavailable if reason == "bridge" else DeviceProbeError
        message = TRANSFER_ERRORS[reason]
        if installing:
            message += " " + INSTALL_NOT_DISPATCHED
        raise kind(reason, message)
    return result


def valid_mux_id(value: object) -> bool:
    return type(value) is int and 0 < value <= 0xFFFFFFFF


def routed_phone(
    udid: str | None = None,
    transport: str | None = None,
    *,
    allow_network: bool = True,
    device_id: int | None = None,
) -> dict[str, Any] | None:
    if transport is None:
        query: dict[str, Any] = {"action": "list"}
        if not allow_network:
            query["usb_only"] = True
        observed = _routed_bridge(query)
        found = observed.get("devices")
        if observed.get("event") != "device_list" or not isinstance(found, list):
            raise ValueError("Не удалось получить список устройств Apple.")
        by_udid: dict[str, tuple[str, int | None]] = {}
        for record in found:
            if not isinstance(record, dict):
                continue
            key, route = record.get("Udid"), record.get("ConnectionType")
            mux_id = record.get("MuxDeviceID")
            if (
                not _valid_udid(key)
                or not isinstance(route, str)
                or route not in ROUTES
            ):
                continue
            if (not allow_network and route != "USB") or (
                mux_id is not None and not valid_mux_id(mux_id)
            ):
                continue
            assert isinstance(key, str)
            if key not in by_udid or route == "USB":
                by_udid[key] = (route, mux_id)
        if udid is None:
            if len(by_udid) > 1:
                raise ValueError(TRANSFER_ERRORS["multiple"])
            if not by_udid:
                return None
            udid = next(iter(by_udid))
        if udid not in by_udid:
            return None
        transport, observed_id = by_udid[udid]
        if device_id is not None and observed_id != device_id:
            raise ValueError(TRANSFER_ERRORS["disconnected"])
        device_id = observed_id
    if (
        not _valid_udid(udid)
        or not isinstance(transport, str)
        or transport not in ROUTES
    ):
        raise ValueError("Не удалось подтвердить выбранный iPhone.")
    if not allow_network and transport != "USB":
        raise ValueError("Сначала разрешите подключение по Wi-Fi.")
    describe_query: dict[str, Any] = {
        "action": "describe",
        "udid": udid,
        "transport": transport,
    }
    if device_id is not None:
        if not valid_mux_id(device_id):
            raise ValueError(TRANSFER_ERRORS["disconnected"])
        describe_query["mux_device_id"] = device_id
    result = _routed_bridge(describe_query)
    phone = result.get("phone")
    if result.get("event") != "device":
        raise ValueError("Не удалось подтвердить выбранный iPhone.")
    if phone is None:
        return None
    if (
        not isinstance(phone, dict)
        or phone.get("Udid") != udid
        or phone.get("ConnectionType") != transport
        or not (
            isinstance(phone.get("ProductType"), str)
            and phone["ProductType"].startswith("iPhone")
            and isinstance(phone.get("ProductVersion"), str)
            and phone["ProductVersion"]
        )
        or (device_id is not None and phone.get("MuxDeviceID") != device_id)
    ):
        raise ValueError("Ответ не соответствует выбранному iPhone и способу подключения.")
    if "MuxDeviceID" in phone and not valid_mux_id(phone["MuxDeviceID"]):
        raise ValueError(TRANSFER_ERRORS["disconnected"])
    return phone


def _valid_meta_field(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip()) and len(value) <= 255


def transport_request(
    udid: str,
    transport: str,
    meta: BundleMetadata,
    device_id: int | None = None,
) -> dict[str, Any]:
    if (
        not _valid_udid(udid)
        or not isinstance(transport, str)
        or transport not in ROUTES
    ):
        raise ValueError("Не удалось подтвердить выбранный iPhone.")
    bundle_id = getattr(meta, "bundle_id", None)
    version = getattr(meta, "version", None)
    build = getattr(meta, "build", None)
    if not (
        _valid_meta_field(bundle_id)
        and _valid_meta_field(version)
        and _valid_meta_field(build)
    ):
        raise ValueError("Не удалось подтвердить метаданные приложения.")
    result: dict[str, Any] = {
        "udid": udid,
        "transport": transport,
        "bundle_id": bundle_id,
        "version": version,
        "build": build,
    }
    if device_id is not None:
        if not valid_mux_id(device_id):
            raise ValueError("Не удалось подтвердить подключение к выбранному iPhone.")
        result["mux_device_id"] = device_id
    return result


def require_confirmed(
    result: object,
    udid: str,
    transport: str,
    device_id: int | None = None,
    *,
    installing: bool = False,
) -> None:
    if (
        not isinstance(result, dict)
        or result.get("event") != "installed"
        or result.get("confirmed") is not True
        or result.get("Udid") != udid
        or result.get("ConnectionType") != transport
        or (
            device_id is not None
            and (
                not valid_mux_id(result.get("MuxDeviceID"))
                or result.get("MuxDeviceID") != device_id
            )
        )
    ):
        if installing:
            raise InstallOutcomeUnknown()
        raise ValueError(TRANSFER_ERRORS["unconfirmed"])


_TOOL_SHA256: Final[str] = (
    "c99b04f1d615fa716637efae457d5c554f32259f9d249375de0086e3cc1a1df5"
)


@cache
def tool() -> Path:
    base = getattr(sys, "_MEIPASS", None)
    root = Path(base) if base else Path(sys.executable).parent
    path = root / "ios.exe"
    with path.open("rb") as f:
        if file_digest(f, "sha256").hexdigest() != _TOOL_SHA256:
            raise ValueError("Повреждён компонент подключения iPhone.")
    return path


def command(*args: str, timeout: float = 12) -> list[dict[str, Any]]:
    """Read-only legacy utility. It cannot bind an application transfer to a mux route."""
    if not args or args[0] not in {"list", "version", "--version"}:
        raise ValueError(
            "Для установки и проверки используйте выбранное подключение Signflow."
        )
    try:
        proc = subprocess.run(
            [str(tool()), *args],
            capture_output=True,
            timeout=timeout,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except OSError as exc:
        raise DeviceProbeError("helper", TRANSFER_ERRORS["helper"]) from exc
    except subprocess.TimeoutExpired as exc:
        raise ValueError("iPhone не ответил вовремя. Проверьте подключение.") from exc
    logs = (proc.stdout + b"\n" + proc.stderr).decode("utf8", "replace")
    records: list[dict[str, Any]] = []
    for line in logs.splitlines():
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            records.append(parsed)
    errors = [r for r in records if r.get("level") in {"ERROR", "FATAL"}]
    if proc.returncode or errors:
        if "127.0.0.1:27015" in logs:
            raise BridgeUnavailable("bridge", TRANSFER_ERRORS["bridge"])
        raise ValueError("Разблокируйте iPhone и подтвердите доверие компьютеру.")
    return records


def device() -> dict[str, Any] | None:
    """Ordinary wired discovery: the local mux lists USB only, without contacting any LAN phone."""
    return routed_phone(allow_network=False)


def install(
    udid: str,
    path: Path,
    meta: BundleMetadata,
    *,
    transport: str | None = None,
    device_id: int | None = None,
) -> None:
    route = "USB" if transport is None else transport
    request: dict[str, Any] = {
        "action": "install_ipa",
        "path": str(path),
        **transport_request(udid, route, meta, device_id),
    }
    require_confirmed(
        _routed_bridge(request, timeout=1800),
        udid,
        route,
        device_id,
        installing=True,
    )


def confirm(
    udid: str,
    meta: BundleMetadata,
    *,
    transport: str | None = None,
    device_id: int | None = None,
) -> None:
    route = "USB" if transport is None else transport
    request: dict[str, Any] = {
        "action": "confirm",
        **transport_request(udid, route, meta, device_id),
    }
    require_confirmed(
        _routed_bridge(request, timeout=60), udid, route, device_id
    )
