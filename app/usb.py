import ctypes
import json
import os
import subprocess
import sys
from functools import cache
from hashlib import file_digest
from pathlib import Path


class BridgeUnavailable(ValueError):
    """Windows cannot reach the local Apple USB service."""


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
        self.message = None

    def __call__(self):
        try:
            phone = device()
        except BridgeUnavailable as exc:
            if not self.message:
                try:
                    name = launch_apple()
                    self.message = (
                        f"Откройте «{name}» и завершите настройку подключения по USB."
                        if name
                        else "Установите «Устройства Apple» из Microsoft Store и откройте приложение."
                    )
                except OSError:
                    self.message = "Не удалось запустить программу Apple. Откройте «Устройства Apple» или iTunes вручную."
            raise BridgeUnavailable(self.message) from exc
        self.message = None
        return phone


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
            raise BridgeUnavailable(
                "Откройте «Устройства Apple» в Windows и подключите iPhone по USB."
            )
        if args[0] == "install":
            raise ValueError(
                "Установка не подтверждена. Проверьте подпись и разрешения на iPhone. "
                + str(errors[-1].get("err", "") if errors else "")[:220]
            )
        raise ValueError("Разблокируйте iPhone и подтвердите доверие компьютеру.")
    return records


def device():
    records = command("list", "--details")
    devices = next(
        (x["deviceList"] for x in records if isinstance(x, dict) and "deviceList" in x),
        None,
    )
    if not isinstance(devices, list):
        raise TypeError("Не удалось прочитать список устройств.")
    phones = {
        d["Udid"]: d
        for d in devices
        if d.get("Udid")
        and d.get("ConnectionType", "").upper() == "USB"
        and d.get("ProductType", "").startswith("iPhone")
    }
    if len(phones) > 1:
        raise ValueError("Оставьте подключённым один iPhone.")
    return next(iter(phones.values()), None)


def install(udid, path, meta):
    current = device()
    if not current or current["Udid"] != udid:
        raise ValueError("Устройство отключено или заменено.")
    target = f"--udid={udid}"
    events = command("install", target, f"--path={path}", timeout=1800)
    if not any(
        isinstance(e, dict) and e.get("msg") == "installation successful"
        for e in events
    ):
        raise ValueError("Нет подтверждения установки от iPhone.")
    confirm(udid, meta)


def confirm(udid, meta):
    apps = command("apps", f"--udid={udid}", timeout=60)
    if not any(
        a.get("CFBundleIdentifier") == meta.bundle_id
        and a.get("CFBundleShortVersionString") == meta.version
        and str(a.get("CFBundleVersion")) == meta.build
        for group in apps
        if isinstance(group, list)
        for a in group
        if isinstance(a, dict)
    ):
        raise ValueError("Не удалось подтвердить версию приложения на iPhone.")
