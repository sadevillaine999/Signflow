"""Built-in Apple device management bridge over ipa-account --iphone-bridge."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal

from app.integrations import usb
from app.packages import archive

DEFAULT_COMPANION_BUNDLE_ID: Final[str] = "app.signflow.refresh"
PowerCommand = Literal["restart", "shutdown"]
PairState = Literal["unpaired", "untrusted", "trusted"]


@dataclass(frozen=True, slots=True)
class DeviceInfo:
    udid: str
    connection_type: str
    mux_device_id: int | None
    device_name: str
    product_type: str
    model_name: str
    product_version: str
    build_version: str
    paired: bool
    trusted: bool
    pair_status: PairState
    wifi_sync_enabled: bool | None
    battery_level: int | None
    battery_charging: bool | None
    disk_total_bytes: int | None
    disk_free_bytes: int | None
    developer_mode_enabled: bool | None


@dataclass(frozen=True, slots=True)
class InstalledApp:
    bundle_id: str
    name: str
    version: str
    build: str


@dataclass(frozen=True, slots=True)
class PairOutcome:
    udid: str
    host_id: str
    trusted: bool


@dataclass(frozen=True, slots=True)
class WifiSyncOutcome:
    udid: str
    enabled: bool


@dataclass(frozen=True, slots=True)
class DeveloperModeOutcome:
    udid: str
    revealed: bool
    enabled: bool


@dataclass(frozen=True, slots=True)
class PairingExportOutcome:
    udid: str
    host_id: str
    path: Path


@dataclass(frozen=True, slots=True)
class CompanionProvisionOutcome:
    udid: str
    bundle_id: str
    remote_path: str
    bytes_written: int


@dataclass(frozen=True, slots=True)
class CompanionSyncOutcome:
    udid: str
    synced: bool
    bundle_id: str
    ipa_remote_path: str | None
    ipa_bytes: int | None
    pairing_provisioned: bool
    reason: str = ""


def _require_udid(udid: str) -> str:
    if not usb._valid_udid(udid):
        raise ValueError("Недопустимый идентификатор устройства (UDID).")
    return udid


def _require_route(transport: str) -> str:
    if transport not in usb.ROUTES:
        raise ValueError("Недопустимый способ подключения iPhone.")
    return transport


def _require_user_bundle_id(bundle_id: str) -> str:
    if (
        not isinstance(bundle_id, str)
        or not bundle_id
        or len(bundle_id) > 255
        or bundle_id.startswith(".")
        or bundle_id.endswith(".")
        or ".." in bundle_id
        or "." not in bundle_id
        or not all(ch.isascii() and (ch.isalnum() or ch in ".-_") for ch in bundle_id)
    ):
        raise ValueError("Недопустимый идентификатор приложения.")
    low = bundle_id.lower()
    if low == "com.apple" or low.startswith("com.apple."):
        raise ValueError("Удаление системных приложений Apple запрещено.")
    return bundle_id


def _opt_int(val: object) -> int | None:
    return val if type(val) is int else None


def _opt_bool(val: object) -> bool | None:
    return val if type(val) is bool else None


def _parse_device_info(row: Mapping[str, Any]) -> DeviceInfo | None:
    udid = row.get("Udid")
    route = row.get("ConnectionType")
    if not usb._valid_udid(udid) or not isinstance(route, str) or route not in usb.ROUTES:
        return None
    assert isinstance(udid, str)
    mux_id = row.get("MuxDeviceID")
    mux_val = mux_id if usb.valid_mux_id(mux_id) else None
    raw_status = row.get("PairStatus")
    pair_status: PairState = (
        raw_status if raw_status in ("unpaired", "untrusted", "trusted") else "unpaired"
    )
    return DeviceInfo(
        udid=udid,
        connection_type=route,
        mux_device_id=mux_val,
        device_name=str(row.get("DeviceName") or "iPhone"),
        product_type=str(row.get("ProductType") or "iPhone"),
        model_name=str(row.get("ModelName") or row.get("ProductType") or "iPhone"),
        product_version=str(row.get("ProductVersion") or ""),
        build_version=str(row.get("BuildVersion") or ""),
        paired=bool(row.get("Paired")),
        trusted=bool(row.get("Trusted")),
        pair_status=pair_status,
        wifi_sync_enabled=_opt_bool(row.get("WifiSyncEnabled")),
        battery_level=_opt_int(row.get("BatteryLevel")),
        battery_charging=_opt_bool(row.get("BatteryCharging")),
        disk_total_bytes=_opt_int(row.get("DiskTotalBytes")),
        disk_free_bytes=_opt_int(row.get("DiskFreeBytes")),
        developer_mode_enabled=_opt_bool(row.get("DeveloperModeEnabled")),
    )


def devices_overview(*, usb_only: bool = False) -> tuple[DeviceInfo, ...]:
    res = usb._routed_bridge(
        {"action": "devices_overview", "usb_only": bool(usb_only)},
        timeout=20,
    )
    rows = res.get("devices")
    if res.get("event") != "devices_overview" or not isinstance(rows, list):
        raise ValueError("Не удалось получить состояние подключённых iPhone.")
    out: list[DeviceInfo] = []
    for item in rows:
        if isinstance(item, Mapping):
            parsed = _parse_device_info(item)
            if parsed is not None:
                out.append(parsed)
    return tuple(out)


def pair_device(
    udid: str, *, mux_device_id: int | None = None, timeout_secs: int = 60
) -> PairOutcome:
    clean_udid = _require_udid(udid)
    bounded_timeout = max(5, min(int(timeout_secs), 90))
    req: dict[str, Any] = {
        "action": "pair_device",
        "udid": clean_udid,
        "timeout_secs": bounded_timeout,
    }
    if mux_device_id is not None:
        if not usb.valid_mux_id(mux_device_id):
            raise ValueError("Недопустимый идентификатор подключения USB.")
        req["mux_device_id"] = mux_device_id
    res = usb._routed_bridge(req, timeout=max(20, bounded_timeout + 10))
    if res.get("event") != "paired" or res.get("trusted") is not True:
        raise ValueError("Не удалось завершить создание пары с iPhone.")
    return PairOutcome(
        udid=clean_udid,
        host_id=str(res.get("host_id") or ""),
        trusted=True,
    )


def unpair_device(udid: str) -> None:
    clean_udid = _require_udid(udid)
    res = usb._routed_bridge({"action": "unpair_device", "udid": clean_udid}, timeout=20)
    if res.get("event") != "unpaired":
        raise ValueError("Не удалось сбросить доверие для iPhone.")


def set_wifi_sync(udid: str, enabled: bool) -> WifiSyncOutcome:
    clean_udid = _require_udid(udid)
    res = usb._routed_bridge(
        {
            "action": "set_wifi_sync",
            "udid": clean_udid,
            "enabled": bool(enabled),
        },
        timeout=20,
    )
    if res.get("event") != "wifi_sync":
        raise ValueError("Не удалось изменить параметр Wi‑Fi синхронизации на iPhone.")
    return WifiSyncOutcome(udid=clean_udid, enabled=bool(res.get("enabled")))


def reveal_developer_mode(
    udid: str, transport: str = "USB"
) -> DeveloperModeOutcome:
    clean_udid = _require_udid(udid)
    clean_route = _require_route(transport)
    res = usb._routed_bridge(
        {
            "action": "reveal_developer_mode",
            "udid": clean_udid,
            "transport": clean_route,
        },
        timeout=20,
    )
    if res.get("event") != "developer_mode":
        raise ValueError("Не удалось открыть «Режим разработчика» в настройках iPhone.")
    return DeveloperModeOutcome(
        udid=clean_udid,
        revealed=bool(res.get("revealed")),
        enabled=bool(res.get("enabled")),
    )


def list_apps(udid: str, transport: str = "USB") -> tuple[InstalledApp, ...]:
    clean_udid = _require_udid(udid)
    clean_route = _require_route(transport)
    res = usb._routed_bridge(
        {"action": "list_apps", "udid": clean_udid, "transport": clean_route},
        timeout=30,
    )
    rows = res.get("apps")
    if res.get("event") != "apps" or not isinstance(rows, list):
        raise ValueError("Не удалось получить список приложений с iPhone.")
    apps: list[InstalledApp] = []
    for item in rows:
        if not isinstance(item, Mapping):
            continue
        bundle_id = str(item.get("bundle_id") or "").strip()
        if not bundle_id:
            continue
        apps.append(
            InstalledApp(
                bundle_id=bundle_id,
                name=str(item.get("name") or bundle_id),
                version=str(item.get("version") or ""),
                build=str(item.get("build") or ""),
            )
        )
    return tuple(apps)


def uninstall_app(udid: str, transport: str, bundle_id: str) -> None:
    clean_udid = _require_udid(udid)
    clean_route = _require_route(transport)
    clean_bundle = _require_user_bundle_id(bundle_id)
    res = usb._routed_bridge(
        {
            "action": "uninstall_app",
            "udid": clean_udid,
            "transport": clean_route,
            "bundle_id": clean_bundle,
        },
        timeout=60,
    )
    if res.get("event") != "uninstalled":
        raise ValueError("Не удалось удалить приложение с iPhone.")


def device_power(udid: str, transport: str, command: PowerCommand) -> None:
    clean_udid = _require_udid(udid)
    clean_route = _require_route(transport)
    if command not in ("restart", "shutdown"):
        raise ValueError("Неподдерживаемая команда питания iPhone.")
    res = usb._routed_bridge(
        {
            "action": "device_power",
            "udid": clean_udid,
            "transport": clean_route,
            "command": command,
        },
        timeout=20,
    )
    if res.get("event") != "power" or res.get("sent") is not True:
        raise ValueError("Не удалось отправить команду питания на iPhone.")


def export_pairing(udid: str, dest: Path) -> PairingExportOutcome:
    clean_udid = _require_udid(udid)
    if (
        not isinstance(dest, Path)
        or not dest.name
        or dest.suffix.casefold() != ".mobiledevicepairing"
    ):
        raise ValueError("Файл pairing должен иметь расширение .mobiledevicepairing.")
    archive.reject_reparse_ancestors(dest)
    if dest.is_symlink() or archive.is_reparse_point(dest):
        raise ValueError("Символические ссылки в пути сохранения не допускаются.")
    if dest.exists() and not dest.is_file():
        raise ValueError("Указанный путь для pairing не является файлом.")
    parent = dest.parent
    if not parent.is_dir() or parent.is_symlink() or archive.is_reparse_point(parent):
        raise ValueError("Папка для сохранения pairing недоступна.")
    res = usb._routed_bridge(
        {"action": "export_pairing", "udid": clean_udid, "path": str(dest)},
        timeout=25,
    )
    if res.get("event") != "pairing_exported":
        raise ValueError("Не удалось экспортировать pairing для iPhone.")
    return PairingExportOutcome(
        udid=clean_udid,
        host_id=str(res.get("host_id") or ""),
        path=dest,
    )


def _matches_companion_bundle(returned_bundle: str, requested_bundle: str) -> bool:
    if returned_bundle == requested_bundle:
        return True
    if not returned_bundle.startswith(f"{requested_bundle}."):
        return False
    if returned_bundle.casefold().endswith(".tunnel"):
        return False
    if requested_bundle == "app.signflow.refresh" and (
        returned_bundle == "app.signflow.refresh.full"
        or returned_bundle.startswith("app.signflow.refresh.full.")
    ):
        return False
    return True


def _sanitize_companion_remote_name(raw_name: str) -> str:
    trimmed = raw_name.strip()
    if (
        not trimmed
        or trimmed in (".", "..")
        or len(trimmed.encode("utf-8")) > 180
        or any(ch in trimmed for ch in ("/", "\\", ":", "\x00"))
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in trimmed)
        or not trimmed.casefold().endswith(".ipa")
    ):
        raise ValueError("Некорректное имя файла IPA для отправки в Signflow на iPhone.")
    return trimmed


def provision_companion(
    udid: str,
    bundle_id: str = DEFAULT_COMPANION_BUNDLE_ID,
    *,
    mux_device_id: int | None = None,
) -> CompanionProvisionOutcome:
    clean_udid = _require_udid(udid)
    clean_bundle = _require_user_bundle_id(bundle_id)
    req: dict[str, Any] = {
        "action": "provision_companion",
        "udid": clean_udid,
        "bundle_id": clean_bundle,
    }
    if mux_device_id is not None:
        if not usb.valid_mux_id(mux_device_id):
            raise ValueError("Недопустимый идентификатор подключения USB.")
        req["mux_device_id"] = mux_device_id
    res = usb._routed_bridge(req, timeout=30)
    returned_bundle = str(res.get("bundle_id") or "")
    if res.get("event") != "companion_provisioned" or not _matches_companion_bundle(
        returned_bundle, clean_bundle
    ):
        raise ValueError("Не удалось передать pairing в контейнер приложения на iPhone.")
    raw_bytes = res.get("bytes")
    if type(raw_bytes) is not int or raw_bytes <= 0:
        raise ValueError("Некорректный размер переданного pairing.")
    return CompanionProvisionOutcome(
        udid=clean_udid,
        bundle_id=returned_bundle,
        remote_path=str(res.get("remote_path") or "/Documents/pairing.mobiledevicepairing"),
        bytes_written=raw_bytes,
    )


def sync_companion_ipa(
    udid: str,
    ipa_path: Path | None,
    *,
    transport: str = "USB",
    mux_device_id: int | None = None,
    remote_name: str | None = None,
    provision_pairing: bool = False,
) -> CompanionSyncOutcome:
    clean_udid = _require_udid(udid)
    clean_route = _require_route(transport)
    req: dict[str, Any] = {
        "action": "sync_companion",
        "udid": clean_udid,
        "transport": clean_route,
        "provision_pairing": bool(provision_pairing and clean_route == "USB"),
    }
    if mux_device_id is not None:
        if not usb.valid_mux_id(mux_device_id):
            raise ValueError("Недопустимый идентификатор подключения USB.")
        req["mux_device_id"] = mux_device_id
    if ipa_path is not None:
        if (
            not isinstance(ipa_path, Path)
            or not ipa_path.name
            or ipa_path.suffix.casefold() != ".ipa"
        ):
            raise ValueError("Для синхронизации требуется файл .ipa.")
        archive.reject_reparse_ancestors(ipa_path)
        if ipa_path.is_symlink() or archive.is_reparse_point(ipa_path):
            raise ValueError("Символические ссылки в пути к IPA не допускаются.")
        if not ipa_path.is_file():
            raise ValueError("Файл IPA для синхронизации не найден.")
        chosen = remote_name if remote_name is not None else ipa_path.name
        clean_remote = _sanitize_companion_remote_name(chosen)
        req["ipa_path"] = str(ipa_path)
        req["remote_name"] = clean_remote
    elif not req["provision_pairing"]:
        raise ValueError("Не указан IPA или задача передачи pairing.")

    res = usb._routed_bridge(req, timeout=180)
    ev = res.get("event")
    if ev == "companion_sync_skipped":
        return CompanionSyncOutcome(
            udid=clean_udid,
            synced=False,
            bundle_id="",
            ipa_remote_path=None,
            ipa_bytes=None,
            pairing_provisioned=False,
            reason=str(res.get("reason") or "skipped"),
        )
    if ev != "companion_synced":
        raise ValueError("Не удалось синхронизировать IPA с приложением Signflow на iPhone.")
    returned_bundle = str(res.get("bundle_id") or "")
    if not returned_bundle:
        raise ValueError("Мост не вернул bundle ID приложения Signflow на iPhone.")
    raw_path = res.get("ipa_remote_path")
    raw_bytes = res.get("ipa_bytes")
    return CompanionSyncOutcome(
        udid=clean_udid,
        synced=True,
        bundle_id=returned_bundle,
        ipa_remote_path=str(raw_path) if isinstance(raw_path, str) and raw_path else None,
        ipa_bytes=raw_bytes if type(raw_bytes) is int else None,
        pairing_provisioned=bool(res.get("pairing_provisioned")),
        reason="",
    )
