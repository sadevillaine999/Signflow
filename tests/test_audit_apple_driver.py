from __future__ import annotations

import json
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from app.integrations import usb


def test_dm_p01_driver_inspect_classifies_usb_hardware_drivers_and_actions() -> None:
    from app.integrations import apple_driver

    usb_normal = apple_driver.UsbHardwareDevice(
        instance_id=r"USB\VID_05AC&PID_12A8\0000813000123456",
        vid="05AC",
        pid="12A8",
        mode="normal",
    )
    usb_recovery = apple_driver.UsbHardwareDevice(
        instance_id=r"USB\VID_05AC&PID_1281\ECID1234",
        vid="05AC",
        pid="1281",
        mode="recovery",
    )
    usb_dfu = apple_driver.UsbHardwareDevice(
        instance_id=r"USB\VID_05AC&PID_1227\DFU1234",
        vid="05AC",
        pid="1227",
        mode="dfu",
    )

    ready = apple_driver.inspect(
        probe_port=lambda: True,
        query_service=lambda name: "running" if name == "Bonjour Service" else "stopped",
        detect_usb=lambda: (usb_normal,),
        detect_driver=lambda: (True, "appleusb_winusb"),
        check_package=lambda _family: True,
        check_itunes_file=lambda: False,
    )
    assert ready.usbmuxd_ready is True
    assert ready.driver_installed is True
    assert ready.driver_kind == "appleusb_winusb"
    assert ready.apple_store_installed is True
    assert ready.recommended_action == "ready"

    stopped = apple_driver.inspect(
        probe_port=lambda: False,
        query_service=lambda name: "stopped" if name == "Apple Mobile Device Service" else "running",
        detect_usb=lambda: (usb_normal,),
        detect_driver=lambda: (True, "usbaapl64"),
        check_package=lambda _family: False,
        check_itunes_file=lambda: False,
    )
    assert stopped.recommended_action == "start_service"
    assert stopped.service_status == "stopped"

    missing = apple_driver.inspect(
        probe_port=lambda: False,
        query_service=lambda _name: "missing",
        detect_usb=lambda: (usb_normal, usb_recovery, usb_dfu),
        detect_driver=lambda: (False, "none"),
        check_package=lambda _family: False,
        check_itunes_file=lambda: False,
    )
    assert missing.recommended_action == "install_driver"
    assert [d.mode for d in missing.usb_devices] == ["normal", "recovery", "dfu"]

    assert apple_driver.classify_usb_instance_id(r"USB\VID_05AC&PID_12A8\ABC") is not None
    assert apple_driver.classify_usb_instance_id(r"USB\VID_05AC&PID_1281\ABC").mode == "recovery"  # type: ignore[union-attr]
    assert apple_driver.classify_usb_instance_id(r"USB\VID_05AC&PID_1227\ABC").mode == "dfu"  # type: ignore[union-attr]
    assert apple_driver.classify_usb_instance_id(r"USB\VID_046D&PID_C52B\MOUSE") is None


def test_dm_p02_driver_installer_security_https_tar_traversal_and_authenticode(
    tmp_path: Path,
) -> None:
    from app.integrations import apple_driver

    with pytest.raises(ValueError, match="HTTPS"):
        apple_driver.download_bounded_https(
            "http://www.apple.com/itunes/download/win64",
            tmp_path / "setup.exe",
        )

    class _FakeResponse:
        def __init__(self, url: str, chunks: list[bytes]) -> None:
            self._url = url
            self._chunks = list(chunks)

        def __enter__(self) -> _FakeResponse:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def geturl(self) -> str:
            return self._url

        def read(self, _n: int = -1) -> bytes:
            if not self._chunks:
                return b""
            return self._chunks.pop(0)

    with pytest.raises(ValueError):
        apple_driver.download_bounded_https(
            "https://www.apple.com/itunes/download/win64",
            tmp_path / "redirected.exe",
            opener=lambda _url, _timeout: _FakeResponse("http://insecure.example/x.exe", [b"abc"]),
        )

    with pytest.raises(ValueError):
        apple_driver.download_bounded_https(
            "https://www.apple.com/itunes/download/win64",
            tmp_path / "huge.exe",
            max_bytes=10,
            opener=lambda _url, _timeout: _FakeResponse(
                "https://secure-appldnld.apple.com/setup.exe",
                [b"0123456", b"7890123"],
            ),
        )

    fake_archive = tmp_path / "iTunes64Setup.exe"
    fake_archive.write_bytes(b"MZ")

    def _tar_traversal(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout="../evil/AppleMobileDeviceSupport64.msi\n",
            stderr="",
        )

    with pytest.raises(ValueError):
        apple_driver.extract_msi_from_archive(
            fake_archive,
            tmp_path / "out_traversal",
            runner=_tar_traversal,
        )

    def _tar_missing_msi(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 0, stdout="iTunes64.msi\n", stderr="")

    with pytest.raises(ValueError):
        apple_driver.extract_msi_from_archive(
            fake_archive,
            tmp_path / "out_missing",
            runner=_tar_missing_msi,
        )

    msi_path = tmp_path / "AppleMobileDeviceSupport64.msi"
    msi_path.write_bytes(b"fake-msi")

    def _bad_signer(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps({"Status": "Valid", "Subject": "CN=Untrusted Vendor"}),
            stderr="",
        )

    with pytest.raises(ValueError):
        apple_driver.verify_apple_authenticode(msi_path, runner=_bad_signer)

    def _invalid_status(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps({"Status": "HashMismatch", "Subject": "CN=Apple Inc."}),
            stderr="",
        )

    with pytest.raises(ValueError):
        apple_driver.verify_apple_authenticode(msi_path, runner=_invalid_status)

    def _valid_apple_signer(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps(
                {
                    "Status": "Valid",
                    "Subject": "CN=Apple Inc., O=Apple Inc., L=Cupertino, S=California, C=US",
                }
            ),
            stderr="",
        )

    apple_driver.verify_apple_authenticode(msi_path, runner=_valid_apple_signer)

    elevated_calls: list[tuple[str, str]] = []
    stage_dirs: list[Path] = []

    def _fake_downloader(dest_dir: Path) -> Path:
        stage_dirs.append(dest_dir)
        extracted = dest_dir / "AppleMobileDeviceSupport64.msi"
        extracted.write_bytes(b"valid-msi-payload")
        return extracted

    def _fake_elevator(exe: str, params: str) -> None:
        assert Path(params.split('"')[1]).exists()
        elevated_calls.append((exe, params))

    result = apple_driver.install_apple_driver(
        msi_fetcher=_fake_downloader,
        verifier=lambda p: apple_driver.verify_apple_authenticode(p, runner=_valid_apple_signer),
        elevator=_fake_elevator,
        inspector=lambda: apple_driver.inspect(
            probe_port=lambda: True,
            query_service=lambda _n: "running",
            detect_usb=lambda: (),
            detect_driver=lambda: (True, "usbaapl64"),
            check_package=lambda _f: False,
            check_itunes_file=lambda: False,
        ),
    )
    assert len(elevated_calls) == 1
    assert "msiexec" in elevated_calls[0][0].lower()
    assert "/i" in elevated_calls[0][1]
    assert "/norestart" in elevated_calls[0][1]
    assert result.usbmuxd_ready is True
    assert stage_dirs and not stage_dirs[0].exists()


def test_dm_p03_devices_bridge_validation_and_localized_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.integrations import devices

    bridge_calls: list[Mapping[str, Any]] = []

    def _spy_bridge(req: Mapping[str, Any], **_kwargs: Any) -> dict[str, Any]:
        bridge_calls.append(dict(req))
        if req["action"] == "devices_overview":
            return {
                "event": "devices_overview",
                "devices": [
                    {
                        "Udid": "00008130-0011223344556677",
                        "ConnectionType": "USB",
                        "MuxDeviceID": 3,
                        "DeviceName": "Мишин iPhone",
                        "ProductType": "iPhone16,2",
                        "ModelName": "iPhone 15 Pro Max",
                        "ProductVersion": "18.3",
                        "BuildVersion": "22D60",
                        "Paired": True,
                        "Trusted": True,
                        "PairStatus": "trusted",
                        "WifiSyncEnabled": True,
                        "BatteryLevel": 84,
                        "BatteryCharging": True,
                        "DiskTotalBytes": 256_000_000_000,
                        "DiskFreeBytes": 48_000_000_000,
                        "DeveloperModeEnabled": True,
                    },
                    {
                        "Udid": "00008110-AAAABBBBCCCCDDDD",
                        "ConnectionType": "USB",
                        "MuxDeviceID": 4,
                        "DeviceName": "iPhone",
                        "ProductType": "iPhone14,5",
                        "ModelName": "iPhone 13",
                        "ProductVersion": "17.7",
                        "BuildVersion": "21H16",
                        "Paired": False,
                        "Trusted": False,
                        "PairStatus": "unpaired",
                    },
                ],
            }
        raise AssertionError(f"Unexpected action: {req}")

    with monkeypatch.context() as m:
        m.setattr(usb, "_routed_bridge", _spy_bridge)
        overview = devices.devices_overview()
        assert len(overview) == 2
        trusted, unpaired = overview
        assert trusted.udid == "00008130-0011223344556677"
        assert trusted.model_name == "iPhone 15 Pro Max"
        assert trusted.wifi_sync_enabled is True
        assert trusted.battery_level == 84
        assert trusted.developer_mode_enabled is True
        assert unpaired.pair_status == "unpaired"
        assert unpaired.trusted is False

        # Pre-IPC validation blocks malformed UDIDs, Apple system apps, and invalid power commands.
        before_calls = len(bridge_calls)
        with pytest.raises(ValueError):
            devices.pair_device("../bad/udid")
        with pytest.raises(ValueError):
            devices.uninstall_app("00008130-0011223344556677", "USB", "com.apple.mobilesafari")
        with pytest.raises(ValueError):
            devices.device_power("00008130-0011223344556677", "USB", "erase")  # type: ignore[arg-type]
        assert len(bridge_calls) == before_calls

    for reason_code in (
        "password_protected",
        "user_denied",
        "pair_timeout",
        "not_paired",
        "system_app_forbidden",
    ):
        monkeypatch.setattr(
            usb.subprocess,
            "run",
            Mock(
                return_value=subprocess.CompletedProcess(
                    ["ipa-account.exe", "--iphone-bridge"],
                    1,
                    stdout=json.dumps({"event": "device_error", "reason": reason_code}),
                    stderr=r"C:\Users\SecretUser\private.log panic",
                )
            ),
        )
        with pytest.raises(usb.DeviceProbeError) as exc_info:
            devices.pair_device("00008130-0011223344556677")
        msg = str(exc_info.value)
        assert exc_info.value.reason == reason_code
        assert "SecretUser" not in msg and "panic" not in msg
        assert msg
