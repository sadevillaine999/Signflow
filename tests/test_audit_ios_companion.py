"""Independent strictly-typed verification suite for Signflow iOS companion & FFI bridge (Suite Q)."""

from __future__ import annotations

import plistlib
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from app.installer import Installer
from app.integrations import apple_driver, devices, usb
from app.integrations.devices import (
    DEFAULT_COMPANION_BUNDLE_ID,
    CompanionProvisionOutcome,
    DeviceInfo,
    PairingExportOutcome,
)
from app.ui.pages.devices import DevicePage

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


def _device(
    *,
    udid: str = "00008130-COMPANION01",
    route: str = "USB",
    mux_id: int | None = 11,
    trusted: bool = True,
    paired: bool = True,
) -> DeviceInfo:
    return DeviceInfo(
        udid=udid,
        connection_type=route,
        mux_device_id=mux_id,
        device_name="iPhone Companion",
        product_type="iPhone16,1",
        model_name="iPhone 15 Pro",
        product_version="18.2",
        build_version="22C150",
        paired=paired,
        trusted=trusted,
        pair_status="trusted" if trusted else ("untrusted" if paired else "unpaired"),
        wifi_sync_enabled=True,
        battery_level=90,
        battery_charging=False,
        disk_total_bytes=128_000_000_000,
        disk_free_bytes=64_000_000_000,
        developer_mode_enabled=True,
    )


def test_q01_devices_export_and_provision_validation_and_roundtrip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, Any]] = []

    def fake_bridge(req: dict[str, Any], *, timeout: int = 20) -> dict[str, Any]:
        calls.append({"req": req, "timeout": timeout})
        action = req["action"]
        if action == "export_pairing":
            return {
                "event": "pairing_exported",
                "udid": req["udid"],
                "host_id": "HOST-Q01",
                "path": req["path"],
            }
        if action == "provision_companion":
            return {
                "event": "companion_provisioned",
                "udid": req["udid"],
                "bundle_id": req["bundle_id"],
                "remote_path": "/Documents/pairing.mobiledevicepairing",
                "bytes": 4096,
            }
        raise AssertionError(f"Unexpected bridge call: {req}")

    monkeypatch.setattr(usb, "_routed_bridge", fake_bridge)

    # Validation failures before touching bridge:
    with pytest.raises(ValueError):
        devices.export_pairing("../bad", tmp_path / "ok.mobiledevicepairing")
    with pytest.raises(ValueError):
        devices.export_pairing("PH-VALID-1", tmp_path / "wrong.plist")
    with pytest.raises(ValueError):
        devices.export_pairing("PH-VALID-1", tmp_path / "missing_dir" / "ok.mobiledevicepairing")
    dir_target = tmp_path / "dir.mobiledevicepairing"
    dir_target.mkdir()
    with pytest.raises(ValueError):
        devices.export_pairing("PH-VALID-1", dir_target)

    # Junction / symlink ancestor must be blocked before bridge call.
    real_dir = tmp_path / "real_target"
    junc_dir = tmp_path / "junc_dir"
    if _make_junction(junc_dir, real_dir):
        with pytest.raises(ValueError):
            devices.export_pairing("PH-VALID-1", junc_dir / "out.mobiledevicepairing")

    for bad_bid in ("", "com.apple.mobilesafari", "COM.APPLE", "bad/id", "no_dots", ".lead"):
        with pytest.raises(ValueError):
            devices.provision_companion("PH-VALID-1", bad_bid)
    with pytest.raises(ValueError):
        devices.provision_companion("PH-VALID-1", DEFAULT_COMPANION_BUNDLE_ID, mux_device_id=0)
    assert calls == []

    # Happy roundtrip via devices & Installer facade:
    dest = tmp_path / "phone.mobiledevicepairing"
    inst = Installer(tmp_path / "catalog_root")
    exp = inst.export_device_pairing("PH-VALID-1", dest)
    assert isinstance(exp, PairingExportOutcome)
    assert exp.udid == "PH-VALID-1"
    assert exp.host_id == "HOST-Q01"
    assert exp.path == dest

    prov = inst.provision_companion_pairing(
        "PH-VALID-1", "app.signflow.refresh.full", mux_device_id=7
    )
    assert isinstance(prov, CompanionProvisionOutcome)
    assert prov.bundle_id == "app.signflow.refresh.full"
    assert prov.remote_path == "/Documents/pairing.mobiledevicepairing"
    assert prov.bytes_written == 4096
    assert len(calls) == 2

    # Tampered bridge replies fail closed:
    monkeypatch.setattr(
        usb,
        "_routed_bridge",
        lambda req, timeout=30: {
            "event": "companion_provisioned",
            "udid": req["udid"],
            "bundle_id": "evil.other.app",
            "bytes": 4096,
        },
    )
    with pytest.raises(ValueError):
        devices.provision_companion("PH-VALID-1", DEFAULT_COMPANION_BUNDLE_ID)

    monkeypatch.setattr(
        usb,
        "_routed_bridge",
        lambda req, timeout=30: {
            "event": "companion_provisioned",
            "udid": req["udid"],
            "bundle_id": DEFAULT_COMPANION_BUNDLE_ID,
            "bytes": 0,
        },
    )
    with pytest.raises(ValueError):
        devices.provision_companion("PH-VALID-1", DEFAULT_COMPANION_BUNDLE_ID)


def test_q02_device_page_companion_controls_gate_on_usb_trusted_and_sanitize(
    qapp: QApplication,
) -> None:
    page = DevicePage()
    page.resize(568, 560)
    page.show()
    qapp.processEvents()

    page.set_driver_status(
        apple_driver.DriverStatus(
            usbmuxd_ready=True,
            service_status="running",
            bonjour_status="running",
            driver_installed=True,
            driver_kind="appleusb_winusb",
            apple_store_installed=False,
            itunes_installed=False,
            usb_devices=(),
            recommended_action="ready",
            summary="OK",
            mux_mode="embedded",
        )
    )

    # No devices -> disabled.
    page.set_devices(())
    assert not page.companion_bundle_edit.isEnabled()
    assert not page.provision_companion_btn.isEnabled()
    assert not page.export_pairing_btn.isEnabled()

    # Untrusted USB -> disabled.
    page.set_devices((_device(route="USB", trusted=False, paired=True),))
    assert not page.provision_companion_btn.isEnabled()
    assert not page.export_pairing_btn.isEnabled()

    # Trusted Network (Wi-Fi) -> still disabled (USB mandatory for pairing export / HouseArrest).
    page.set_devices((_device(route="Network", trusted=True, paired=True),))
    assert not page.companion_bundle_edit.isEnabled()
    assert not page.provision_companion_btn.isEnabled()
    assert not page.export_pairing_btn.isEnabled()

    # Trusted USB -> enabled; busy -> disabled.
    usb_dev = _device(udid="00008130-Q02USB", route="USB", trusted=True, paired=True)
    page.set_devices((usb_dev,))
    qapp.processEvents()
    assert page.companion_bundle_edit.isEnabled()
    assert page.provision_companion_btn.isEnabled()
    assert page.export_pairing_btn.isEnabled()

    # Verify zero horizontal overflow at narrow 568x560 layout:
    assert page.scroll.horizontalScrollBarPolicy() == Qt.ScrollBarPolicy.ScrollBarAlwaysOff
    assert page.scroll.horizontalScrollBar().maximum() == 0

    emitted_prov: list[tuple[str, str]] = []
    emitted_exp: list[str] = []
    page.provision_companion_requested.connect(lambda u, b: emitted_prov.append((u, b)))
    page.export_pairing_requested.connect(lambda u: emitted_exp.append(u))

    page.companion_bundle_edit.setText("  app.signflow.refresh.full  ")
    page.provision_companion_btn.click()
    page.export_pairing_btn.click()
    assert emitted_prov == [("00008130-Q02USB", "app.signflow.refresh.full")]
    assert emitted_exp == ["00008130-Q02USB"]

    page.set_busy(True, "Busy…")
    assert not page.companion_bundle_edit.isEnabled()
    assert not page.provision_companion_btn.isEnabled()
    assert not page.export_pairing_btn.isEnabled()
    page.close()


def _production_rust_lines(path: Path) -> Iterator[str]:
    in_tests = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if re.match(r"^\s*#\[cfg\(test\)\]", line):
            in_tests = True
        if not in_tests:
            yield line


def test_q03_ios_c_header_and_rust_ffi_and_swift_bridge_parity() -> None:
    core_dir = ROOT / "apple" / "signflow-ios-core"
    header = (core_dir / "include" / "signflow_ios_core.h").read_text(encoding="utf-8")
    ffi_rs = (core_dir / "src" / "ffi.rs").read_text(encoding="utf-8")
    bridging = (ROOT / "ios" / "SignflowRefresh" / "SignflowRefresh-Bridging-Header.h").read_text(
        encoding="utf-8"
    )
    swift_bridge = (ROOT / "ios" / "SignflowRefresh" / "CoreBridge.swift").read_text(
        encoding="utf-8"
    )
    core_cargo = (core_dir / "Cargo.toml").read_text(encoding="utf-8")

    expected_symbols: tuple[str, ...] = (
        "signflow_validate_pairing_json",
        "signflow_vault_seal",
        "signflow_vault_open",
        "signflow_probe_loopback",
        "signflow_refresh_apps",
        "signflow_free_result",
    )
    assert "typedef struct SignflowFfiResult" in header
    assert "signflow_ios_core.h" in bridging
    assert 'crate-type = ["staticlib", "rlib"]' in core_cargo

    for sym in expected_symbols:
        assert sym in header, f"Missing {sym} in C header"
        assert re.search(rf"pub\s+(unsafe\s+)?extern\s+\"C\"\s+fn\s+{sym}\b", ffi_rs), (
            f"Missing extern C {sym} in ffi.rs"
        )
        assert sym in swift_bridge, f"Missing {sym} call in CoreBridge.swift"

    assert "defer { signflow_free_result(res) }" in swift_bridge
    assert swift_bridge.count("signflow_free_result(") >= 1

    # Strict audit: zero .unwrap() or .expect( in production code of signflow-ios-core.
    for rs_path in sorted((core_dir / "src").glob("*.rs")):
        prod_src = "\n".join(_production_rust_lines(rs_path))
        assert ".unwrap(" not in prod_src, f"Production .unwrap() found in {rs_path.name}"
        assert ".expect(" not in prod_src, f"Production .expect() found in {rs_path.name}"


def test_q04_ios_entitlements_free_vs_paid_and_info_plist_security() -> None:
    ios_dir = ROOT / "ios"
    free_ent = plistlib.loads(
        (ios_dir / "SignflowRefresh" / "SignflowRefresh.entitlements").read_bytes()
    )
    assert free_ent == {}, "Free 7-day Personal Team entitlements must be strictly empty"

    full_ent = plistlib.loads(
        (ios_dir / "SignflowRefresh" / "SignflowRefresh-Full.entitlements").read_bytes()
    )
    tunnel_ent = plistlib.loads(
        (ios_dir / "SignflowTunnel" / "SignflowTunnel.entitlements").read_bytes()
    )
    for ent in (full_ent, tunnel_ent):
        assert ent["com.apple.developer.networking.networkextension"] == [
            "packet-tunnel-provider"
        ]
        assert ent["com.apple.security.application-groups"] == ["group.app.signflow.refresh"]

    info = plistlib.loads((ios_dir / "SignflowRefresh" / "Info.plist").read_bytes())
    assert info["UIFileSharingEnabled"] is True
    assert info["LSSupportsOpeningDocumentsInPlace"] is True
    assert info["ITSAppUsesNonExemptEncryption"] is False
    url_types = info["CFBundleURLTypes"]
    assert isinstance(url_types, list)
    schemes = [s for item in url_types for s in item.get("CFBundleURLSchemes", [])]
    assert "signflow-refresh" in schemes

    tunnel_swift = (ios_dir / "SignflowTunnel" / "PacketTunnelProvider.swift").read_text(
        encoding="utf-8"
    )
    assert "10.7.0.1" in tunnel_swift
    assert "255.255.255.255" in tunnel_swift
    assert "0.0.0.0" not in tunnel_swift


def test_q05_ios_xcodegen_and_ci_workflow_integrity() -> None:
    project_yml = (ROOT / "ios" / "project.yml").read_text(encoding="utf-8")
    workflow_yml = (ROOT / ".github" / "workflows" / "build-ios-ipa.yml").read_text(
        encoding="utf-8"
    )

    for target in ("SignflowRefresh:", "SignflowRefreshFull:", "SignflowTunnel:"):
        assert target in project_yml
    assert "-lsignflow_ios_core" in project_yml
    assert "SIGNFLOW_EMBEDDED_TUNNEL" in project_yml
    assert "SignflowRefresh/SignflowRefresh.entitlements" in project_yml
    assert "SignflowRefresh/SignflowRefresh-Full.entitlements" in project_yml

    assert "runs-on: macos-latest" in workflow_yml
    assert "aarch64-apple-ios" in workflow_yml
    assert "--offline" in workflow_yml
    assert "--locked" in workflow_yml
    assert "xcodegen generate --spec ios/project.yml" in workflow_yml
    assert "CODE_SIGNING_ALLOWED=NO" in workflow_yml
    assert "SignflowRefresh-unsigned.ipa" in workflow_yml
    assert "SignflowRefreshFull-unsigned.ipa" in workflow_yml
