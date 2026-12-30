"""Windows Apple USB driver/service diagnostics and signed driver provisioning."""

from __future__ import annotations

import ctypes
import json
import logging
import os
import re
import socket
import subprocess
import time
import urllib.parse
import urllib.request
from collections.abc import Callable
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory
from typing import Any, Final, Literal

from app.packages.archive import is_reparse_point, reject_reparse_ancestors

_LOGGER: Final[logging.Logger] = logging.getLogger(__name__)

DriverMode = Literal["normal", "recovery", "dfu", "unknown"]
ServiceState = Literal["running", "stopped", "missing"]
MuxMode = Literal["embedded", "external", "none"]
RecommendedAction = Literal[
    "ready", "start_service", "install_driver", "restart_or_check"
]

APPLE_SERVICE_NAME: Final[str] = "Apple Mobile Device Service"
BONJOUR_SERVICE_NAME: Final[str] = "Bonjour Service"
ITUNES64_DOWNLOAD_URL: Final[str] = "https://www.apple.com/itunes/download/win64"
DRIVER_MSI_NAME: Final[str] = "AppleMobileDeviceSupport64.msi"
_MAX_ITUNES_BYTES: Final[int] = 350 * 1024 * 1024
_STREAM_CHUNK_BYTES: Final[int] = 1024 * 1024
_USB_ID_RE: Final[re.Pattern[str]] = re.compile(
    r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})"
)

_SC_MANAGER_CONNECT: Final[int] = 0x0001
_SERVICE_QUERY_STATUS: Final[int] = 0x0004
_SC_STATUS_PROCESS_INFO: Final[int] = 0
_SERVICE_RUNNING: Final[int] = 4
_ERROR_SERVICE_DOES_NOT_EXIST: Final[int] = 1060
_ERROR_INSUFFICIENT_BUFFER: Final[int] = 122
_CR_BUFFER_SMALL: Final[int] = 26
_APPLE_ALLOWED_HOSTS: Final[tuple[str, ...]] = (
    "apple.com",
    "cdn-apple.com",
    "mzstatic.com",
)
_CM_GETIDLIST_FILTER_PRESENT: Final[int] = 0x00000100
_SEE_MASK_NOCLOSEPROCESS: Final[int] = 0x00000040
_ERROR_CANCELLED: Final[int] = 1223
_INFINITE: Final[int] = 0xFFFFFFFF


class _SERVICE_STATUS_PROCESS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwCurrentState", wintypes.DWORD),
        ("dwControlsAccepted", wintypes.DWORD),
        ("dwWin32ExitCode", wintypes.DWORD),
        ("dwServiceSpecificExitCode", wintypes.DWORD),
        ("dwCheckPoint", wintypes.DWORD),
        ("dwWaitHint", wintypes.DWORD),
        ("dwProcessId", wintypes.DWORD),
        ("dwServiceFlags", wintypes.DWORD),
    ]


class _SHELLEXECUTEINFOW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("fMask", wintypes.ULONG),
        ("hwnd", wintypes.HWND),
        ("lpVerb", wintypes.LPCWSTR),
        ("lpFile", wintypes.LPCWSTR),
        ("lpParameters", wintypes.LPCWSTR),
        ("lpDirectory", wintypes.LPCWSTR),
        ("nShow", ctypes.c_int),
        ("hInstApp", wintypes.HINSTANCE),
        ("lpIDList", ctypes.c_void_p),
        ("lpClass", wintypes.LPCWSTR),
        ("hkeyClass", wintypes.HKEY),
        ("dwHotKey", wintypes.DWORD),
        ("hIconOrMonitor", wintypes.HANDLE),
        ("hProcess", wintypes.HANDLE),
    ]


if os.name == "nt":
    _advapi32: ctypes.WinDLL | None = ctypes.WinDLL("advapi32", use_last_error=True)
    _open_sc_manager: Any = _advapi32.OpenSCManagerW
    _open_sc_manager.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD)
    _open_sc_manager.restype = wintypes.HANDLE
    _open_service: Any = _advapi32.OpenServiceW
    _open_service.argtypes = (wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD)
    _open_service.restype = wintypes.HANDLE
    _query_service_status_ex: Any = _advapi32.QueryServiceStatusEx
    _query_service_status_ex.argtypes = (
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    )
    _query_service_status_ex.restype = wintypes.BOOL
    _close_service_handle: Any = _advapi32.CloseServiceHandle
    _close_service_handle.argtypes = (wintypes.HANDLE,)
    _close_service_handle.restype = wintypes.BOOL

    _cfgmgr32: ctypes.WinDLL | None = ctypes.WinDLL("cfgmgr32", use_last_error=True)
    _cm_get_list_size: Any = _cfgmgr32.CM_Get_Device_ID_List_SizeW
    _cm_get_list_size.argtypes = (
        ctypes.POINTER(wintypes.ULONG),
        wintypes.LPCWSTR,
        wintypes.ULONG,
    )
    _cm_get_list_size.restype = wintypes.ULONG
    _cm_get_list: Any = _cfgmgr32.CM_Get_Device_ID_ListW
    _cm_get_list.argtypes = (
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        wintypes.ULONG,
        wintypes.ULONG,
    )
    _cm_get_list.restype = wintypes.ULONG

    _shell32: ctypes.WinDLL | None = ctypes.WinDLL("shell32", use_last_error=True)
    _shell_execute_ex: Any = _shell32.ShellExecuteExW
    _shell_execute_ex.argtypes = (ctypes.POINTER(_SHELLEXECUTEINFOW),)
    _shell_execute_ex.restype = wintypes.BOOL

    _kernel32: ctypes.WinDLL | None = ctypes.WinDLL("kernel32", use_last_error=True)
    _wait_for_single_object: Any = _kernel32.WaitForSingleObject
    _wait_for_single_object.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    _wait_for_single_object.restype = wintypes.DWORD
    _get_exit_code_process: Any = _kernel32.GetExitCodeProcess
    _get_exit_code_process.argtypes = (
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.DWORD),
    )
    _get_exit_code_process.restype = wintypes.BOOL
    _close_handle: Any = _kernel32.CloseHandle
    _close_handle.argtypes = (wintypes.HANDLE,)
    _close_handle.restype = wintypes.BOOL
else:
    _advapi32 = None
    _open_sc_manager = None
    _open_service = None
    _query_service_status_ex = None
    _close_service_handle = None
    _cfgmgr32 = None
    _cm_get_list_size = None
    _cm_get_list = None
    _shell32 = None
    _shell_execute_ex = None
    _kernel32 = None
    _wait_for_single_object = None
    _get_exit_code_process = None
    _close_handle = None


@dataclass(frozen=True, slots=True)
class UsbHardwareDevice:
    instance_id: str
    vid: str
    pid: str
    mode: DriverMode


@dataclass(frozen=True, slots=True)
class DriverStatus:
    usbmuxd_ready: bool
    service_status: ServiceState
    bonjour_status: ServiceState
    driver_installed: bool
    driver_kind: str
    apple_store_installed: bool
    itunes_installed: bool
    usb_devices: tuple[UsbHardwareDevice, ...]
    recommended_action: RecommendedAction
    summary: str
    mux_mode: MuxMode = "external"
    mux_address: str = ""


def _system_root() -> Path:
    raw = os.environ.get("SystemRoot") or os.environ.get("WINDIR")
    return Path(raw) if raw else Path(r"C:\Windows")


def classify_usb_instance_id(instance_id: str) -> UsbHardwareDevice | None:
    match = _USB_ID_RE.search(instance_id)
    if match is None:
        return None
    vid = match.group(1).upper()
    pid = match.group(2).upper()
    if vid != "05AC":
        return None
    pid_val = int(pid, 16)
    mode: DriverMode
    if 0x1290 <= pid_val <= 0x12BF:
        mode = "normal"
    elif 0x1280 <= pid_val <= 0x1283:
        mode = "recovery"
    elif 0x1220 <= pid_val <= 0x1250 or pid_val in (0x1700, 0x1701, 0xF014):
        mode = "dfu"
    else:
        mode = "unknown"
    return UsbHardwareDevice(
        instance_id=instance_id,
        vid=vid,
        pid=pid,
        mode=mode,
    )


def _probe_usbmuxd_port(
    host: str = "127.0.0.1", port: int = 27015, timeout: float = 0.25
) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _query_service_status(service_name: str) -> ServiceState:
    if (
        _open_sc_manager is None
        or _open_service is None
        or _query_service_status_ex is None
        or _close_service_handle is None
    ):
        return "missing"
    scm = _open_sc_manager(None, None, _SC_MANAGER_CONNECT)
    if not scm:
        return "missing"
    svc = None
    try:
        svc = _open_service(scm, service_name, _SERVICE_QUERY_STATUS)
        if not svc:
            err = ctypes.get_last_error()
            return "missing" if err == _ERROR_SERVICE_DOES_NOT_EXIST else "stopped"
        status = _SERVICE_STATUS_PROCESS()
        needed = wintypes.DWORD()
        ok = _query_service_status_ex(
            svc,
            _SC_STATUS_PROCESS_INFO,
            ctypes.byref(status),
            ctypes.sizeof(status),
            ctypes.byref(needed),
        )
        if not ok:
            return "stopped"
        return "running" if status.dwCurrentState == _SERVICE_RUNNING else "stopped"
    finally:
        if svc:
            _close_service_handle(svc)
        _close_service_handle(scm)


def _detect_apple_usb_hardware() -> tuple[UsbHardwareDevice, ...]:
    if _cm_get_list_size is None or _cm_get_list is None:
        return ()
    for _ in range(3):
        size = wintypes.ULONG(0)
        rc = int(_cm_get_list_size(ctypes.byref(size), None, _CM_GETIDLIST_FILTER_PRESENT))
        if rc != 0 or size.value <= 1:
            return ()
        buf = ctypes.create_unicode_buffer(size.value)
        rc = int(_cm_get_list(None, buf, size.value, _CM_GETIDLIST_FILTER_PRESENT))
        if rc in (_ERROR_INSUFFICIENT_BUFFER, _CR_BUFFER_SMALL):
            continue
        if rc != 0:
            return ()
        raw = ctypes.wstring_at(buf, size.value)
        seen: set[str] = set()
        devices: list[UsbHardwareDevice] = []
        for item in raw.split("\0"):
            if not item or item in seen:
                continue
            # Ignore child interface/filter entries already counted via parent VID/PID if identical instance.
            parsed = classify_usb_instance_id(item)
            if parsed is not None:
                seen.add(item)
                devices.append(parsed)
        return tuple(devices)
    return ()


def _detect_apple_driver() -> tuple[bool, str]:
    sys_root = _system_root()
    repo = sys_root / "System32" / "DriverStore" / "FileRepository"
    if repo.is_dir():
        try:
            for folder in repo.iterdir():
                if folder.is_dir() and folder.name.lower().startswith("appleusb.inf"):
                    return True, "appleusb_winusb"
        except OSError:
            pass
    drivers_dir = sys_root / "System32" / "drivers"
    if (drivers_dir / "AppleKmdfFilter.sys").is_file() or (
        drivers_dir / "AppleLowerFilter.sys"
    ).is_file():
        return True, "appleusb_winusb"
    if (drivers_dir / "usbaapl64.sys").is_file() or (
        drivers_dir / "usbaapl.sys"
    ).is_file():
        return True, "usbaapl64"
    return False, "none"


def _check_store_package(family: str) -> bool:
    from app.integrations.usb import installed

    return installed(family)


def _check_itunes_binary() -> bool:
    for key in ("ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(key)
        if base and (Path(base) / "iTunes" / "iTunes.exe").is_file():
            return True
    return False


def _detect_embedded_usbmux() -> tuple[bool, str | None]:
    from app.integrations import usbmux_service

    return (
        usbmux_service.is_embedded_running(),
        usbmux_service.active_address(),
    )


def inspect(
    *,
    probe_port: Callable[[], bool] = _probe_usbmuxd_port,
    query_service: Callable[[str], ServiceState] = _query_service_status,
    detect_usb: Callable[[], tuple[UsbHardwareDevice, ...]] = _detect_apple_usb_hardware,
    detect_driver: Callable[[], tuple[bool, str]] = _detect_apple_driver,
    check_package: Callable[[str], bool] = _check_store_package,
    check_itunes_file: Callable[[], bool] = _check_itunes_binary,
    embedded_status: Callable[[], tuple[bool, str | None]] = _detect_embedded_usbmux,
) -> DriverStatus:
    embedded_active, embedded_addr = embedded_status()
    external_ready = bool(probe_port())
    usbmuxd_ready = embedded_active or external_ready
    service_status = query_service(APPLE_SERVICE_NAME)
    bonjour_status = query_service(BONJOUR_SERVICE_NAME)
    driver_installed, driver_kind = detect_driver()
    apple_store_installed = bool(check_package("AppleInc.AppleDevices_nzyj5cx40ttqa"))
    itunes_installed = bool(
        check_package("AppleInc.iTunes_nzyj5cx40ttqa") or check_itunes_file()
    )
    usb_devices = tuple(detect_usb())

    mux_mode: MuxMode
    mux_address: str
    if embedded_active:
        mux_mode = "embedded"
        mux_address = embedded_addr or "127.0.0.1:27015"
    elif external_ready:
        mux_mode = "external"
        mux_address = "127.0.0.1:27015"
    else:
        mux_mode = "none"
        mux_address = ""

    recommended_action: RecommendedAction
    if usbmuxd_ready:
        recommended_action = "ready"
        if mux_mode == "embedded":
            summary = (
                "Встроенная служба подключения Signflow активна. "
                "Внешние приложения Apple не требуются."
            )
        else:
            summary = "Подсистема подключения iPhone работает (порт 27015 доступен)."
    elif not driver_installed:
        recommended_action = "install_driver"
        if usb_devices:
            summary = "iPhone обнаружен на USB, но базовый драйвер Apple USB ещё не установлен."
        else:
            summary = "Базовый драйвер Apple USB не установлен в Windows."
    elif driver_kind == "appleusb_winusb":
        recommended_action = "start_service"
        summary = (
            "Базовый USB-драйвер Windows (WinUSB) уже установлен. "
            "Запустите встроенную службу подключения Signflow."
        )
    elif service_status == "stopped":
        recommended_action = "start_service"
        summary = (
            "Служба Apple Mobile Device Service остановлена. Запустите её для работы с iPhone."
        )
    else:
        recommended_action = "restart_or_check"
        summary = (
            "Проверьте USB-подключение iPhone и перезапустите встроенную службу Signflow."
        )

    return DriverStatus(
        usbmuxd_ready=usbmuxd_ready,
        service_status=service_status,
        bonjour_status=bonjour_status,
        driver_installed=driver_installed,
        driver_kind=driver_kind,
        apple_store_installed=apple_store_installed,
        itunes_installed=itunes_installed,
        usb_devices=usb_devices,
        recommended_action=recommended_action,
        summary=summary,
        mux_mode=mux_mode,
        mux_address=mux_address,
    )


def _run_elevated(executable: str, parameters: str, *, hide: bool = False) -> None:
    if (
        _shell_execute_ex is None
        or _wait_for_single_object is None
        or _get_exit_code_process is None
        or _close_handle is None
    ):
        raise OSError("Запуск с правами администратора доступен только в Windows.")
    info = _SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(_SHELLEXECUTEINFOW)
    info.fMask = _SEE_MASK_NOCLOSEPROCESS
    info.hwnd = None
    info.lpVerb = "runas"
    info.lpFile = executable
    info.lpParameters = parameters
    info.lpDirectory = None
    info.nShow = 0 if hide else 1
    if not _shell_execute_ex(ctypes.byref(info)):
        err = ctypes.get_last_error()
        if err == _ERROR_CANCELLED:
            raise PermissionError("Запрос прав администратора отменён пользователем.")
        raise OSError(f"Не удалось запустить установщик драйвера (код Windows {err}).")
    proc_handle = info.hProcess
    if not proc_handle:
        return
    try:
        _wait_for_single_object(proc_handle, _INFINITE)
        exit_code = wintypes.DWORD(0)
        if _get_exit_code_process(proc_handle, ctypes.byref(exit_code)) and exit_code.value != 0:
            raise RuntimeError(
                f"Операция завершилась с кодом {exit_code.value}."
            )
    finally:
        _close_handle(proc_handle)


def start_apple_service(
    *,
    elevator: Callable[[str, str], None] | None = None,
    inspector: Callable[[], DriverStatus] = inspect,
) -> DriverStatus:
    elev = elevator or (lambda exe, args: _run_elevated(exe, args, hide=True))
    sc_exe = str(_system_root() / "System32" / "sc.exe")
    try:
        elev(sc_exe, f'start "{APPLE_SERVICE_NAME}"')
    except RuntimeError as exc:
        # 1056 = already running; re-inspect instead of failing blindly.
        if "1056" not in str(exc):
            raise
    for _ in range(10):
        status = inspector()
        if status.usbmuxd_ready:
            return status
        time.sleep(0.3)
    return inspector()


_TAR_MODE_RE: Final[re.Pattern[str]] = re.compile(r"^([\-dlcbps])[-rwxsStT]{9}\s")
_TAR_GLOB_CHARS: Final[frozenset[str]] = frozenset("*?[]")


def _require_allowed_apple_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise ValueError("Загрузка компонентов Apple разрешена только по HTTPS.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Учётные данные в URL загрузки компонентов Apple запрещены.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Некорректный порт в URL загрузки компонентов Apple.") from exc
    if port not in (None, 443):
        raise ValueError("Загрузка компонентов Apple разрешена только через стандартный порт HTTPS.")
    raw_host = parsed.hostname or ""
    if raw_host.endswith("..") or ".." in raw_host:
        raise ValueError("Некорректное доменное имя в URL загрузки компонентов Apple.")
    host = raw_host.rstrip(".").lower()
    if not host or not any(
        host == domain or host.endswith("." + domain)
        for domain in _APPLE_ALLOWED_HOSTS
    ):
        raise ValueError("Недоверенный домен при загрузке компонентов Apple.")


class _AppleHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        try:
            _require_allowed_apple_url(newurl)
        except Exception:
            if fp is not None:
                try:
                    fp.close()
                except OSError:
                    pass
            raise
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download_bounded_https(
    url: str,
    dest: Path,
    *,
    timeout: int = 120,
    max_bytes: int = _MAX_ITUNES_BYTES,
    opener: Callable[[str, int], Any] | None = None,
) -> Path:
    _require_allowed_apple_url(url)
    reject_reparse_ancestors(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    reject_reparse_ancestors(dest)
    default_opener = urllib.request.build_opener(_AppleHttpsRedirectHandler())
    open_fn = opener or (lambda target, t: default_opener.open(target, timeout=t))
    written = 0
    temp: Path | None = None
    try:
        with open_fn(url, timeout) as response:
            final_url = response.geturl()
            _require_allowed_apple_url(final_url)
            with NamedTemporaryFile(
                dir=dest.parent,
                prefix=f".{dest.name}-",
                suffix=".tmp",
                delete=False,
            ) as out:
                temp = Path(out.name)
                while True:
                    chunk = response.read(_STREAM_CHUNK_BYTES)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_bytes:
                        raise ValueError("Превышен допустимый размер загружаемого пакета драйвера.")
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
        if written == 0:
            raise ValueError("Получен пустой файл при загрузке драйвера Apple.")
        assert temp is not None
        if is_reparse_point(dest):
            raise ValueError("Символические ссылки в пути сохранения драйвера запрещены.")
        temp.replace(dest)
        temp = None
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)
    return dest


def _safe_tar_member(raw_name: str) -> str:
    clean = raw_name.strip()
    if (
        not clean
        or clean.startswith("-")
        or "\x00" in clean
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in clean)
        or any(ch in _TAR_GLOB_CHARS for ch in clean)
    ):
        raise ValueError("Небезопасный путь элемента архива.")
    if clean.startswith(("/", "\\")) or ":" in clean:
        raise ValueError("Абсолютные пути в архиве запрещены.")
    normalized = clean.replace("\\", "/")
    parts = [part for part in normalized.split("/") if part]
    if (
        not parts
        or any(part in (".", "..") or part.startswith("-") or Path(part).is_reserved() for part in parts)
    ):
        raise ValueError("Обнаружен path traversal при разборе архива.")
    return normalized


def _parse_x500_rdns(subject: str) -> dict[str, list[str]]:
    """Split an X.500 Subject string into uppercase key -> RDN values cleanly."""
    parts: list[str] = []
    buf: list[str] = []
    in_quotes = False
    escaped = False
    just_closed_quote = False
    i = 0
    n = len(subject)
    while i < n:
        ch = subject[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if in_quotes:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                if i + 1 < n and subject[i + 1] == '"':
                    buf.append('"')
                    i += 2
                    continue
                in_quotes = False
                just_closed_quote = True
            else:
                buf.append(ch)
            i += 1
            continue

        if just_closed_quote:
            if ch in (" ", "\t"):
                i += 1
                continue
            if ch == ",":
                parts.append("".join(buf))
                buf.clear()
                just_closed_quote = False
                i += 1
                continue
            raise ValueError("Некорректный формат Distinguished Name после кавычек.")

        if ch == "\\":
            escaped = True
        elif ch == '"':
            if "".join(buf).strip() and not "".join(buf).endswith("="):
                raise ValueError("Неожиданное начало кавычек в Distinguished Name.")
            in_quotes = True
        elif ch == "+":
            raise ValueError("Составные RDN (+) не поддерживаются при проверке подписи.")
        elif ch == ",":
            parts.append("".join(buf))
            buf.clear()
        else:
            buf.append(ch)
        i += 1

    if escaped or in_quotes:
        raise ValueError("Незакрытое экранирование или кавычки в Distinguished Name.")
    parts.append("".join(buf))

    rdns: dict[str, list[str]] = {}
    for item in parts:
        key, sep, val = item.partition("=")
        if not sep:
            continue
        k = key.strip().upper()
        v = val.strip()
        if k:
            rdns.setdefault(k, []).append(v)
    return rdns


def extract_msi_from_archive(
    archive_path: Path,
    dest_dir: Path,
    *,
    member_name: str = DRIVER_MSI_NAME,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> Path:
    if (
        not member_name
        or any(ch in _TAR_GLOB_CHARS for ch in member_name)
        or "/" in member_name
        or "\\" in member_name
        or ":" in member_name
    ):
        raise ValueError("Недопустимое имя целевого файла MSI.")
    tar_path = _system_root() / "System32" / "tar.exe"
    if not tar_path.is_file() or is_reparse_point(tar_path):
        raise ValueError("Системная утилита tar.exe не найдена или повреждена.")
    tar_cmd = str(tar_path)
    run_fn = runner or subprocess.run
    reject_reparse_ancestors(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    reject_reparse_ancestors(dest_dir)

    listing = run_fn(
        [tar_cmd, "-v", "-tf", str(archive_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if listing.returncode != 0:
        raise ValueError("Не удалось прочитать оглавление пакета Apple.")

    matches: list[str] = []
    for raw_line in listing.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m_mode = _TAR_MODE_RE.match(line)
        if m_mode is not None:
            ftype = m_mode.group(1)
            cols = line.split(None, 8)
            if len(cols) < 9:
                raise ValueError("Некорректный формат записи архива Apple.")
            member_raw = cols[8]
            if ftype == "l" or " -> " in member_raw or " link to " in member_raw:
                raise ValueError("Символические и жёсткие ссылки в пакете Apple запрещены.")
            if ftype == "d":
                _safe_tar_member(member_raw)
                continue
            if ftype != "-":
                raise ValueError("Недопустимый тип записи в пакете Apple.")
            try:
                size_val = int(cols[4])
            except ValueError as exc:
                raise ValueError("Некорректный размер элемента в пакете Apple.") from exc
            if size_val < 0 or size_val > _MAX_ITUNES_BYTES:
                raise ValueError("Размер элемента в пакете Apple превышает лимит.")
            safe_member = _safe_tar_member(member_raw)
        else:
            safe_member = _safe_tar_member(line)
        if Path(safe_member).name.lower() == member_name.lower():
            matches.append(safe_member)

    if len(matches) != 1:
        raise ValueError(f"В пакете Apple не найден однозначный компонент {member_name}.")
    target_entry = matches[0]

    cur = dest_dir
    for part in Path(target_entry).parts:
        cur = cur / part
        if is_reparse_point(cur):
            raise ValueError("Обнаружена символическая ссылка в пути извлечения драйвера.")

    extracted_proc = run_fn(
        [tar_cmd, "-xf", str(archive_path), "-C", str(dest_dir), "--", target_entry],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
        check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if extracted_proc.returncode != 0:
        raise ValueError(f"Не удалось извлечь {member_name} из пакета Apple.")

    raw_candidate = dest_dir / Path(target_entry)
    if is_reparse_point(raw_candidate):
        raise ValueError("Извлечённый MSI драйвера является ссылкой.")
    candidate = raw_candidate.resolve()
    root_resolved = dest_dir.resolve()
    if not candidate.is_relative_to(root_resolved) or is_reparse_point(candidate) or not candidate.is_file():
        raise ValueError("Извлечённый MSI драйвера не прошёл проверку целостности пути.")
    return candidate


def verify_apple_authenticode(
    msi_path: Path,
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> None:
    if not msi_path.is_file() or is_reparse_point(msi_path):
        raise ValueError("Файл установщика драйвера Apple не найден.")
    run_fn = runner or subprocess.run
    ps_script = (
        "$sig = Get-AuthenticodeSignature -LiteralPath $env:SIGNFLOW_MSI_PATH; "
        "[PSCustomObject]@{ Status = [string]$sig.Status; Subject = [string]$sig.SignerCertificate.Subject } "
        "| ConvertTo-Json -Compress"
    )
    env = dict(os.environ)
    env["SIGNFLOW_MSI_PATH"] = str(msi_path)
    ps_exe = str(
        _system_root() / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    )
    proc = run_fn(
        [ps_exe, "-NoProfile", "-NonInteractive", "-Command", ps_script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        env=env,
        check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if proc.returncode != 0:
        raise ValueError("Не удалось проверить цифровую подпись Apple MSI.")
    try:
        parsed = json.loads(proc.stdout.strip())
    except ValueError as exc:
        raise ValueError("Получен некорректный ответ проверки подписи MSI.") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Получен некорректный ответ проверки подписи MSI.")
    status = str(parsed.get("Status", ""))
    subject = str(parsed.get("Subject", ""))
    rdns = _parse_x500_rdns(subject)
    if (
        status != "Valid"
        or rdns.get("CN") != ["Apple Inc."]
        or rdns.get("O") != ["Apple Inc."]
    ):
        raise ValueError("Цифровая подпись установщика Apple не подтверждена.")


def _fetch_official_msi(stage_dir: Path) -> Path:
    installer_exe = download_bounded_https(
        ITUNES64_DOWNLOAD_URL,
        stage_dir / "iTunes64Setup.exe",
    )
    return extract_msi_from_archive(installer_exe, stage_dir / "extracted")


def install_apple_driver(
    *,
    msi_fetcher: Callable[[Path], Path] | None = None,
    verifier: Callable[[Path], None] = verify_apple_authenticode,
    elevator: Callable[[str, str], None] | None = None,
    inspector: Callable[[], DriverStatus] = inspect,
) -> DriverStatus:
    elev = elevator or (lambda exe, args: _run_elevated(exe, args, hide=False))
    fetcher = msi_fetcher or _fetch_official_msi
    with TemporaryDirectory(
        prefix="SignflowAppleDriver-", ignore_cleanup_errors=True
    ) as tmp:
        stage_dir = Path(tmp)
        msi_path = fetcher(stage_dir)
        verifier(msi_path)
        msiexec = str(_system_root() / "System32" / "msiexec.exe")
        elev(msiexec, f'/i "{msi_path}" /qb! /norestart')

    for _ in range(15):
        status = inspector()
        if status.usbmuxd_ready:
            return status
        time.sleep(0.35)
    return inspector()
