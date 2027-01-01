"""Independent verification suite for autonomous Signflow iOS self-refresh & PC companion IPA auto-sync."""

from __future__ import annotations

import plistlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.installer import Installer
from app.integrations import devices, usb
from app.integrations.devices import CompanionSyncOutcome

ROOT: Path = Path(__file__).resolve().parent.parent


def _make_junction(link: Path, target: Path) -> bool:
    try:
        import _winapi  # type: ignore[import-not-found]
    except ImportError:
        return False
    link.parent.mkdir(parents=True, exist_ok=True)
    target.mkdir(parents=True, exist_ok=True)
    try:
        _winapi.CreateJunction(str(target), str(link))
    except OSError:
        return False
    return True


def test_sync_companion_ipa_validation_and_roundtrip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, Any]] = []

    def fake_bridge(req: dict[str, Any], *, timeout: int = 20) -> dict[str, Any]:
        calls.append({"req": req, "timeout": timeout})
        action = req["action"]
        if action == "provision_companion":
            return {
                "event": "companion_provisioned",
                "udid": req["udid"],
                "bundle_id": f"{req['bundle_id']}.TEAM9Z",
                "remote_path": "/Documents/pairing.mobiledevicepairing",
                "bytes": 2048,
            }
        if action == "sync_companion":
            if req.get("udid") == "00008130-NOTINST":
                return {
                    "event": "companion_sync_skipped",
                    "udid": req["udid"],
                    "reason": "not_installed",
                }
            return {
                "event": "companion_synced",
                "udid": req["udid"],
                "bundle_id": "app.signflow.refresh.TEAM9Z",
                "ipa_remote_path": (
                    f"/Documents/{req['remote_name']}"
                    if req.get("remote_name")
                    else None
                ),
                "ipa_bytes": 12345 if req.get("ipa_path") else None,
                "pairing_provisioned": bool(req.get("provision_pairing")),
            }
        raise AssertionError(f"Unexpected action: {req}")

    monkeypatch.setattr(usb, "_routed_bridge", fake_bridge)

    ipa_file = tmp_path / "Sample.ipa"
    ipa_file.write_bytes(b"PK\x03\x04fake-ipa-payload")
    txt_file = tmp_path / "Sample.txt"
    txt_file.write_bytes(b"not-an-ipa")

    # Fail closed before bridge on invalid inputs:
    with pytest.raises(ValueError):
        devices.sync_companion_ipa("../bad", ipa_file)
    with pytest.raises(ValueError):
        devices.sync_companion_ipa("PH-VALID-1", ipa_file, transport="Bluetooth")
    with pytest.raises(ValueError):
        devices.sync_companion_ipa("PH-VALID-1", txt_file)
    with pytest.raises(ValueError):
        devices.sync_companion_ipa("PH-VALID-1", tmp_path / "missing.ipa")
    with pytest.raises(ValueError):
        devices.sync_companion_ipa("PH-VALID-1", ipa_file, remote_name="../evil.ipa")
    with pytest.raises(ValueError):
        devices.sync_companion_ipa("PH-VALID-1", ipa_file, remote_name="evil.txt")
    with pytest.raises(ValueError):
        devices.sync_companion_ipa("PH-VALID-1", None, provision_pairing=False)

    real_dir = tmp_path / "real"
    junc_dir = tmp_path / "junc"
    if _make_junction(junc_dir, real_dir):
        nested = real_dir / "App.ipa"
        nested.write_bytes(b"PK\x03\x04nested")
        with pytest.raises(ValueError):
            devices.sync_companion_ipa("PH-VALID-1", junc_dir / "App.ipa")

    assert calls == []

    # Team-suffixed companion bundle_id accepted on provision_companion:
    prov = devices.provision_companion("PH-VALID-1", "app.signflow.refresh")
    assert prov.bundle_id == "app.signflow.refresh.TEAM9Z"

    # Full IPA + pairing sync over USB via Installer facade:
    inst = Installer(tmp_path / "catalog")
    synced = inst.sync_ipa_to_companion(
        "PH-VALID-1",
        ipa_file,
        transport="USB",
        mux_device_id=15,
        remote_name="MyApp.ipa",
        provision_pairing=True,
    )
    assert isinstance(synced, CompanionSyncOutcome)
    assert synced.synced is True
    assert synced.bundle_id == "app.signflow.refresh.TEAM9Z"
    assert synced.ipa_remote_path == "/Documents/MyApp.ipa"
    assert synced.ipa_bytes == 12345
    assert synced.pairing_provisioned is True

    # Pairing-only skip when Signflow iOS isn't installed on device:
    skipped = inst.sync_ipa_to_companion(
        "00008130-NOTINST",
        None,
        transport="USB",
        provision_pairing=True,
    )
    assert skipped.synced is False
    assert skipped.reason == "not_installed"

    # Unrelated tampered bundle_id still fails closed:
    monkeypatch.setattr(
        usb,
        "_routed_bridge",
        lambda req, timeout=30: {
            "event": "companion_provisioned",
            "udid": req["udid"],
            "bundle_id": "app.signflow.refresh.full",
            "bytes": 100,
        },
    )
    with pytest.raises(ValueError):
        devices.provision_companion("PH-VALID-1", "app.signflow.refresh")


def test_ios_self_refresh_scheduler_notifications_and_core_parity() -> None:
    ios_dir = ROOT / "ios" / "SignflowRefresh"
    info = plistlib.loads((ios_dir / "Info.plist").read_bytes())
    bg_ids = info.get("BGTaskSchedulerPermittedIdentifiers", [])
    assert "$(PRODUCT_BUNDLE_IDENTIFIER).auto" in bg_ids
    assert "$(PRODUCT_BUNDLE_IDENTIFIER).processing" in bg_ids
    assert "fetch" in info.get("UIBackgroundModes", [])
    assert "processing" in info.get("UIBackgroundModes", [])

    bg_swift = (ios_dir / "BackgroundScheduler.swift").read_text(encoding="utf-8")
    assert "BGTaskSchedulerPermittedIdentifiers" in bg_swift
    assert "BGAppRefreshTaskRequest" in bg_swift
    assert "BGProcessingTaskRequest" in bg_swift
    assert "NSLock" in bg_swift

    prov_swift = (ios_dir / "ProvisioningReader.swift").read_text(encoding="utf-8")
    assert "embedded" in prov_swift
    assert "mobileprovision" in prov_swift
    assert "ExpirationDate" in prov_swift

    notif_swift = (ios_dir / "NotificationScheduler.swift").read_text(encoding="utf-8")
    assert "UNUserNotificationCenter" in notif_swift
    assert "UNTimeIntervalNotificationTrigger" in notif_swift

    tunnel_swift = (ios_dir / "TunnelController.swift").read_text(encoding="utf-8")
    assert "Bundle.main.bundleIdentifier" in tunnel_swift

    project_yml = (ROOT / "ios" / "project.yml").read_text(encoding="utf-8")
    assert '"UserNotifications"' in project_yml
    assert '"-framework"\n          - "Compression"' not in project_yml

    refresh_rs = (ROOT / "apple" / "signflow-ios-core" / "src" / "refresh.rs").read_text(
        encoding="utf-8"
    )
    swift_bridge = (ios_dir / "CoreBridge.swift").read_text(encoding="utf-8")
    assert "self_app_bundle_path" in refresh_rs
    assert "self_app_bundle_path" in swift_bridge
    lockdown_rs = (ROOT / "apple" / "signflow-ios-core" / "src" / "lockdown.rs").read_text(
        encoding="utf-8"
    )
    assert "signer_identity" in lockdown_rs
    assert "signer_identity" in swift_bridge
