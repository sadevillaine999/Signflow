import ctypes
import json
import os
import subprocess
import sys
from functools import cache
from hashlib import file_digest
from pathlib import Path
from threading import Lock


class DeviceProbeError(ValueError):
    """Sanitized failure with a reason safe to expose in the desktop UI."""

    def __init__(self, reason, message):
        super().__init__(message)
        self.reason = reason


class BridgeUnavailable(DeviceProbeError):
    """Windows cannot reach the local Apple device service."""


def installed(family):
    count = ctypes.c_uint()
    size = ctypes.c_uint()
    status = ctypes.windll.kernel32.GetPackagesByPackageFamily(
        family, ctypes.byref(count), None, ctypes.byref(size), None
    )
    return status in (0, 122) and count.value > 0


def launch_apple():
    for family, app_id, name in (
        ("AppleInc.AppleDevices_nzyj5cx40ttqa", "App", "Устройства Apple"),
        ("AppleInc.iTunes_nzyj5cx40ttqa", "iTunes", "iTunes"),
    ):
        if installed(family):
            os.startfile(f"shell:AppsFolder\\{family}!{app_id}")
            return name
    for key in ("ProgramFiles", "ProgramFiles(x86)"):
        if key in os.environ:
            path = Path(os.environ[key]) / "iTunes" / "iTunes.exe"
            if path.is_file():
                os.startfile(path)
                return "iTunes"
    return None


class DeviceProbe:
    def __init__(self):
        self._lock = Lock()
        self._wifi_enabled = False
        self._generation = 0
        self._recent_usb = None
        self._wifi_pin = None

    @property
    def wifi_enabled(self):
        with self._lock:
            return self._wifi_enabled

    def set_wifi_enabled(self, enabled):
        if type(enabled) is not bool:
            raise TypeError("Wi-Fi requires an explicit on/off choice.")
        with self._lock:
            if enabled != self._wifi_enabled:
                self._wifi_enabled = enabled
                self._generation += 1
                self._wifi_pin = self._recent_usb if enabled else None

    def pin_plan(self, udid, route):
        with self._lock:
            if not self._wifi_enabled:
                if route == "Network":
                    raise ValueError("Сначала разрешите подключение по Wi-Fi.")
                return None, None
            if self._wifi_pin and self._wifi_pin != udid:
                raise ValueError("Выбран другой iPhone. Установка не началась.")
            return route, self._generation

    def validate_plan(self, udid, generation):
        with self._lock:
            if not self._wifi_enabled or generation != self._generation or (
                self._wifi_pin and self._wifi_pin != udid
            ):
                raise ValueError("Подключение изменилось. Снова выберите iPhone.")

    def __call__(self):
        with self._lock:
            enabled, generation, pinned = self._wifi_enabled, self._generation, self._wifi_pin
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
            if phone:
                if phone.get("ConnectionType", "USB") == "USB":
                    self._recent_usb = phone["Udid"]
                if enabled:
                    if self._wifi_pin and phone["Udid"] != self._wifi_pin:
                        return None
                    self._wifi_pin = phone["Udid"]
            return phone


WIFI_HINT = (
    "В «Устройствах Apple» включите показ доверенного iPhone по Wi-Fi. "
    "Компьютер и iPhone должны быть в одной сети."
)
ROUTES = {"USB", "Network"}
TRANSFER_ERRORS = {
    "rejected": "iPhone отклонил установку приложения.",
    "identity_mismatch": "iOS отклонила обновление. Проверьте, что приложение подписано той же командой Apple.",
    "verification_failed": "iPhone не смог проверить пакет приложения. Проверьте подпись и профиль приложения.",
    "storage_full": "Для установки недостаточно места на iPhone.",
    "ios_version": "Для приложения нужна более новая версия iOS.",
    "stalled": "iPhone не ответил за минуту при передаче файлов. Проверьте соединение.",
    "bridge": "Служба подключения Apple не отвечает. Откройте «Устройства Apple» и проверьте, виден ли там iPhone.",
    "helper": "Не удалось запустить компонент Signflow для подключения к iPhone. Проверьте файлы Signflow.",
    "probe_timeout": "Проверка подключения iPhone не завершилась вовремя. Проверьте, виден ли iPhone в «Устройствах Apple».",
    "untrusted": "Не удалось подтвердить доверие к iPhone по Wi-Fi. Подключите его по USB, разблокируйте и проверьте настройки синхронизации.",
    "usb_untrusted": "Разблокируйте iPhone, подключите его по USB и подтвердите доверие в «Устройствах Apple».",
    "not_encrypted": "iPhone не предложил защищённую передачу по Wi-Fi. Для установки подключите его по USB.",
    "unconfirmed": "iPhone не подтвердил версию приложения. Проверьте подключение и приложение на устройстве.",
    "disconnected": "Выбранный iPhone отключился или способ подключения изменился. Установка не подтверждена.",
    "multiple": "Доступно несколько устройств. Оставьте выбранный iPhone подключённым.",
    "device": "Не удалось выполнить операцию с выбранным iPhone. Проверьте подключение и разрешения.",
}


def _valid_udid(value):
    return isinstance(value, str) and 0 < len(value) <= 64 and value.isascii() and all(
        c.isalnum() or c == "-" for c in value
    )


INSTALL_NOT_DISPATCHED = "Команда установки на iPhone не отправлена."


def rejection_message(event):
    reason = event.get("reason")
    if reason not in ("identity_mismatch", "verification_failed", "storage_full", "ios_version"):
        reason = "rejected"
    return TRANSFER_ERRORS[reason]


class InstallOutcomeUnknown(ValueError):
    def __init__(self):
        super().__init__(
            "iPhone не подтвердил установку. Приложение уже может быть на iPhone. "
            "Проверьте его на устройстве, прежде чем повторять."
        )


def _routed_bridge(request, *, timeout=14):
    # Lazy import keeps the existing Apple account wrapper independent of USB discovery at import.
    from app.integrations.apple import executable

    installing = request.get("action") == "install_ipa"
    try:
        proc = subprocess.run(
            [str(executable()), "--iphone-bridge"],
            input=json.dumps(request).encode("utf-8") + b"\n",
            capture_output=True,
            timeout=timeout,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except OSError as exc:
        if installing and not isinstance(exc, (FileNotFoundError, PermissionError)):
            raise InstallOutcomeUnknown() from exc
        raise DeviceProbeError("helper", TRANSFER_ERRORS["helper"]) from exc
    except subprocess.TimeoutExpired as exc:
        if installing:
            raise InstallOutcomeUnknown() from exc
        reason = "probe_timeout" if request.get("action") in ("list", "describe") else "unconfirmed"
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
        if installing and result.get("event") == "device_error" and result.get("install_state") == "rejected":
            raise ValueError(rejection_message(result))
        if installing and (result.get("event") != "device_error"
                           or result.get("install_state") != "not_dispatched"):
            raise InstallOutcomeUnknown()
        cause = result.get("reason")
        reason = cause if isinstance(cause, str) and cause in TRANSFER_ERRORS else "device"
        kind = BridgeUnavailable if reason == "bridge" else DeviceProbeError
        message = TRANSFER_ERRORS[reason]
        if installing:
            message += " " + INSTALL_NOT_DISPATCHED
        raise kind(reason, message)
    return result


def valid_mux_id(value):
    return type(value) is int and 0 < value <= 0xFFFFFFFF


def routed_phone(udid=None, transport=None, *, allow_network=True, device_id=None):
    if transport is None:
        query = {"action": "list"}
        if not allow_network:
            query["usb_only"] = True
        observed = _routed_bridge(query)
        found = observed.get("devices")
        if observed.get("event") != "device_list" or not isinstance(found, list):
            raise ValueError("Не удалось получить список устройств Apple.")
        by_udid = {}
        for record in found:
            if not isinstance(record, dict):
                continue
            key, route = record.get("Udid"), record.get("ConnectionType")
            mux_id = record.get("MuxDeviceID")
            if not _valid_udid(key) or not isinstance(route, str) or route not in ROUTES:
                continue
            if (not allow_network and route != "USB") or (mux_id is not None and not valid_mux_id(mux_id)):
                continue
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
    if not _valid_udid(udid) or not isinstance(transport, str) or transport not in ROUTES:
        raise ValueError("Не удалось подтвердить выбранный iPhone.")
    if not allow_network and transport != "USB":
        raise ValueError("Сначала разрешите подключение по Wi-Fi.")
    query = {"action": "describe", "udid": udid, "transport": transport}
    if device_id is not None:
        if not valid_mux_id(device_id):
            raise ValueError(TRANSFER_ERRORS["disconnected"])
        query["mux_device_id"] = device_id
    result = _routed_bridge(query)
    phone = result.get("phone")
    if result.get("event") != "device":
        raise ValueError("Не удалось подтвердить выбранный iPhone.")
    if phone is None:
        return None
    if not isinstance(phone, dict) or phone.get("Udid") != udid or phone.get("ConnectionType") != transport or not (
        isinstance(phone.get("ProductType"), str) and phone["ProductType"].startswith("iPhone")
        and isinstance(phone.get("ProductVersion"), str) and phone["ProductVersion"]
    ) or (device_id is not None and phone.get("MuxDeviceID") != device_id):
        raise ValueError("Ответ не соответствует выбранному iPhone и способу подключения.")
    if "MuxDeviceID" in phone and not valid_mux_id(phone["MuxDeviceID"]):
        raise ValueError(TRANSFER_ERRORS["disconnected"])
    return phone


def transport_request(udid, transport, meta, device_id=None):
    if not _valid_udid(udid) or not isinstance(transport, str) or transport not in ROUTES:
        raise ValueError("Не удалось подтвердить выбранный iPhone.")
    result = {"udid": udid, "transport": transport, "bundle_id": meta.bundle_id,
              "version": meta.version, "build": meta.build}
    if device_id is not None:
        if not valid_mux_id(device_id):
            raise ValueError("Не удалось подтвердить подключение к выбранному iPhone.")
        result["mux_device_id"] = device_id
    return result


def require_confirmed(result, udid, transport, device_id=None, *, installing=False):
    if not isinstance(result, dict) or result.get("event") != "installed" or result.get("confirmed") is not True or (
        result.get("Udid") != udid or result.get("ConnectionType") != transport
        or (device_id is not None and (not valid_mux_id(result.get("MuxDeviceID"))
                                       or result.get("MuxDeviceID") != device_id))
    ):
        if installing:
            raise InstallOutcomeUnknown()
        raise ValueError(TRANSFER_ERRORS["unconfirmed"])


@cache
def tool():
    path = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent)) / "ios.exe"
    with path.open("rb") as f:
        if (
            file_digest(f, "sha256").hexdigest()
            != "c99b04f1d615fa716637efae457d5c554f32259f9d249375de0086e3cc1a1df5"
        ):
            raise ValueError("Повреждён компонент подключения iPhone.")
    return path


def command(*args, timeout=12):
    """Read-only legacy utility. It cannot bind an application transfer to a mux route."""
    if not args or args[0] not in {"list", "version", "--version"}:
        raise ValueError("Для установки и проверки используйте выбранное подключение Signflow.")
    try:
        proc = subprocess.run(
            [str(tool()), *args],
            capture_output=True,
            timeout=timeout,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired as exc:
        raise ValueError("iPhone не ответил вовремя. Проверьте подключение.") from exc
    logs = (proc.stdout + b"\n" + proc.stderr).decode("utf8", "replace")
    records = []
    for line in logs.splitlines():
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    errors = [
        r
        for r in records
        if isinstance(r, dict) and r.get("level") in {"ERROR", "FATAL"}
    ]
    if proc.returncode or errors:
        if "127.0.0.1:27015" in logs:
            raise BridgeUnavailable("bridge", TRANSFER_ERRORS["bridge"])
        raise ValueError("Разблокируйте iPhone и подтвердите доверие компьютеру.")
    return records


def device():
    """Ordinary wired discovery: the local mux lists USB only, without contacting any LAN phone."""
    return routed_phone(allow_network=False)


def install(udid, path, meta, *, transport=None, device_id=None):
    route = "USB" if transport is None else transport
    request = {"action": "install_ipa", "path": str(path), **transport_request(udid, route, meta, device_id)}
    require_confirmed(_routed_bridge(request, timeout=1800), udid, route, device_id, installing=True)


def confirm(udid, meta, *, transport=None, device_id=None):
    route = "USB" if transport is None else transport
    request = {"action": "confirm", **transport_request(udid, route, meta, device_id)}
    require_confirmed(_routed_bridge(request, timeout=60), udid, route, device_id)
