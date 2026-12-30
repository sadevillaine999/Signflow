"""Independent strictly-typed adversarial tests for Signflow's embedded usbmuxd (Campaign 3B)."""

from __future__ import annotations

import plistlib
import socket
import struct
import threading
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest

from app.integrations import apple, apple_driver, devices, usb
from app.integrations.apple_driver import DriverStatus, UsbHardwareDevice
from app.installer import Installer


def _encode_usbmux_plist_packet(payload: dict[str, Any], tag: int = 1) -> bytes:
    body = plistlib.dumps(payload, fmt=plistlib.FMT_XML)
    header = struct.pack("<IIII", 16 + len(body), 1, 8, tag)
    return header + body


def _send_and_recv_usbmux_plist(
    host: str, port: int, payload: dict[str, Any], tag: int = 1, timeout: float = 3.0
) -> dict[str, Any]:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(_encode_usbmux_plist_packet(payload, tag))
        hdr = bytearray()
        while len(hdr) < 16:
            chunk = sock.recv(16 - len(hdr))
            if not chunk:
                raise ConnectionError("EOF reading usbmuxd reply header")
            hdr.extend(chunk)
        total_len, _ver, _msg_type, _reply_tag = struct.unpack("<IIII", hdr)
        assert 16 <= total_len <= 1_048_576
        body_len = total_len - 16
        body = bytearray()
        while len(body) < body_len:
            chunk = sock.recv(body_len - len(body))
            if not chunk:
                raise ConnectionError("EOF reading usbmuxd reply body")
            body.extend(chunk)
        parsed = plistlib.loads(bytes(body))
        assert isinstance(parsed, dict)
        return parsed


def test_embedded_usbmux_i1_winusb_classification_never_requires_external_apple_app() -> None:
    usb_normal = UsbHardwareDevice(
        instance_id=r"USB\VID_05AC&PID_12A8\000080300018091636D8802E",
        vid="05AC",
        pid="12A8",
        mode="normal",
    )

    # Embedded daemon active + WinUSB driver present + external Apple Mobile Device Service missing
    # -> MUST be ready with zero demand to install external Apple software.
    embedded_ready = apple_driver.inspect(
        probe_port=lambda: True,
        query_service=lambda name: "running" if name == "Bonjour Service" else "missing",
        detect_usb=lambda: (usb_normal,),
        detect_driver=lambda: (True, "appleusb_winusb"),
        check_package=lambda _family: False,
        check_itunes_file=lambda: False,
        embedded_status=lambda: (True, "127.0.0.1:27015"),
    )
    assert embedded_ready.usbmuxd_ready is True
    assert embedded_ready.mux_mode == "embedded"
    assert embedded_ready.mux_address == "127.0.0.1:27015"
    assert embedded_ready.recommended_action == "ready"
    assert "Signflow" in embedded_ready.summary

    # WinUSB already present on Windows, no external Apple service, embedded daemon not started yet
    # -> MUST recommend starting built-in service ("start_service"), NEVER "install_driver".
    winusb_idle = apple_driver.inspect(
        probe_port=lambda: False,
        query_service=lambda _name: "missing",
        detect_usb=lambda: (),
        detect_driver=lambda: (True, "appleusb_winusb"),
        check_package=lambda _family: False,
        check_itunes_file=lambda: False,
        embedded_status=lambda: (False, None),
    )
    assert winusb_idle.usbmuxd_ready is False
    assert winusb_idle.mux_mode == "none"
    assert winusb_idle.recommended_action == "start_service"

    # External Apple usbmuxd active -> classified as external ready.
    external_ready = apple_driver.inspect(
        probe_port=lambda: True,
        query_service=lambda _name: "running",
        detect_usb=lambda: (),
        detect_driver=lambda: (True, "usbaapl64"),
        check_package=lambda _family: False,
        check_itunes_file=lambda: True,
        embedded_status=lambda: (False, None),
    )
    assert external_ready.usbmuxd_ready is True
    assert external_ready.mux_mode == "external"
    assert external_ready.recommended_action == "ready"

    # Genuine missing USB driver -> install_driver remains available as last resort.
    missing = apple_driver.inspect(
        probe_port=lambda: False,
        query_service=lambda _name: "missing",
        detect_usb=lambda: (),
        detect_driver=lambda: (False, "none"),
        check_package=lambda _family: False,
        check_itunes_file=lambda: False,
        embedded_status=lambda: (False, None),
    )
    assert missing.recommended_action == "install_driver"


def test_embedded_usbmux_i2_live_daemon_buid_list_bridge_and_clean_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.integrations import usbmux_service

    exe = apple.executable()
    assert exe.is_file(), f"Missing ipa-account.exe at {exe}"

    lockdown_dir = tmp_path / "lockdown"
    manager = usbmux_service.EmbeddedUsbmux(
        executable_fn=lambda: exe,
        bind_addr="127.0.0.1:0",
        lockdown_dir=lockdown_dir,
        no_usb=True,
        check_external=False,
    )
    try:
        addr = manager.ensure_running()
        assert addr is not None and addr.startswith("127.0.0.1:")
        assert manager.is_embedded_running() is True
        host, port_s = addr.rsplit(":", 1)
        port = int(port_s)
        assert 0 < port <= 65535

        # Genuine usbmuxd XML plist handshake over TCP: ReadBUID & ListDevices.
        buid_reply = _send_and_recv_usbmux_plist(
            host, port, {"MessageType": "ReadBUID"}, tag=10
        )
        buid = buid_reply.get("BUID")
        assert isinstance(buid, str) and len(buid) >= 16
        assert (lockdown_dir / "SystemConfiguration.plist").is_file()

        list_reply = _send_and_recv_usbmux_plist(
            host,
            port,
            {
                "MessageType": "ListDevices",
                "ClientVersionString": "signflow-audit",
                "kLibUSBMuxVersion": 3,
            },
            tag=11,
        )
        assert list_reply.get("DeviceList") == []

        # Full round-trip through Signflow's Python -> --iphone-bridge -> SIGNFLOW_USBMUX_ADDR!
        monkeypatch.setattr(
            usbmux_service, "subprocess_env", manager.subprocess_env
        )
        overview = devices.devices_overview()
        assert overview == ()
    finally:
        proc = manager.process
        manager.stop()

    assert manager.is_embedded_running() is False
    assert manager.active_address() is None
    if proc is not None:
        assert proc.poll() is not None


def test_embedded_usbmux_i3_probe_validation_external_reuse_and_installer_lifecycle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.integrations import usbmux_service

    # 1. Non-usbmux TCP responder must NOT fool probe_usbmux_server().
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        bad_port = int(srv.getsockname()[1])

        def _serve_http() -> None:
            conn, _ = srv.accept()
            with conn:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")

        t = threading.Thread(target=_serve_http, daemon=True)
        t.start()
        assert usbmux_service.probe_usbmux_server("127.0.0.1", bad_port, timeout=1.0) is False
        t.join(timeout=2.0)

    # 2. Genuine ReadBUID plist responder passes probe_usbmux_server().
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as mux_srv:
        mux_srv.bind(("127.0.0.1", 0))
        mux_srv.listen(2)
        good_port = int(mux_srv.getsockname()[1])

        def _serve_buid() -> None:
            conn, _ = mux_srv.accept()
            with conn:
                _hdr = conn.recv(16)
                size = struct.unpack("<I", _hdr[:4])[0]
                _ = conn.recv(max(0, size - 16))
                conn.sendall(_encode_usbmux_plist_packet({"BUID": "EXT-BUID-001"}, tag=1))

        t2 = threading.Thread(target=_serve_buid, daemon=True)
        t2.start()
        assert usbmux_service.probe_usbmux_server("127.0.0.1", good_port, timeout=1.0) is True
        t2.join(timeout=2.0)

    # 3. External usbmuxd present -> EmbeddedUsbmux reuses it without spawning ipa-account.
    spawn_mock = Mock(side_effect=AssertionError("Must not spawn duplicate daemon"))
    ext_mgr = usbmux_service.EmbeddedUsbmux(
        probe_fn=lambda _h, _p: True,
        check_external=True,
    )
    monkeypatch.setattr(usbmux_service.subprocess, "Popen", spawn_mock)
    assert ext_mgr.ensure_running() == "127.0.0.1:27015"
    assert ext_mgr.is_embedded_running() is False
    assert ext_mgr.subprocess_env() is None
    spawn_mock.assert_not_called()

    # 4. Non-default loopback port sets SIGNFLOW_USBMUX_ADDR only in child env.
    mgr = usbmux_service.EmbeddedUsbmux()
    mgr._addr = "127.0.0.1:51234"
    mgr._mode = "embedded"
    child_env = mgr.subprocess_env()
    assert child_env is not None and child_env["SIGNFLOW_USBMUX_ADDR"] == "127.0.0.1:51234"

    # 5. Installer.start_apple_service() uses built-in ensure_usbmux() for appleusb_winusb without UAC.
    uac_spy = Mock(side_effect=AssertionError("Must not invoke UAC for appleusb_winusb"))
    monkeypatch.setattr(apple_driver, "start_apple_service", uac_spy)
    monkeypatch.setattr(
        apple_driver,
        "inspect",
        lambda: DriverStatus(
            usbmuxd_ready=False,
            service_status="missing",
            bonjour_status="running",
            driver_installed=True,
            driver_kind="appleusb_winusb",
            apple_store_installed=False,
            itunes_installed=False,
            usb_devices=(),
            recommended_action="start_service",
            summary="WinUSB ready",
        ),
    )
    started_addrs: list[str] = []
    monkeypatch.setattr(usbmux_service, "ensure_running", lambda: started_addrs.append("127.0.0.1:27015") or "127.0.0.1:27015")
    stop_spy = Mock()
    monkeypatch.setattr(usbmux_service, "stop", stop_spy)

    inst = Installer(tmp_path / "inst")
    inst.open()
    try:
        inst.start_apple_service()
        assert started_addrs == ["127.0.0.1:27015"]
        uac_spy.assert_not_called()
    finally:
        inst.close()
    stop_spy.assert_called_once()


def test_embedded_usbmux_i4_devices_ui_hides_driver_installer_when_embedded_ready(
    native: Callable[..., Any],
    pump: Callable[..., None],
    tmp_path: Path,
) -> None:
    from app.ui.main_window import WIFI_HINT

    assert "Устройства Apple" not in WIFI_HINT
    assert len(WIFI_HINT.splitlines()) == 3

    class _EmbeddedUiController:
        def __init__(self, path: Path) -> None:
            self.local: Installer = Installer(path)
            self.wifi_enabled: bool = False
            self.probe: Mock = Mock(return_value=None)
            self.driver: DriverStatus = DriverStatus(
                usbmuxd_ready=True,
                service_status="missing",
                bonjour_status="running",
                driver_installed=True,
                driver_kind="appleusb_winusb",
                apple_store_installed=False,
                itunes_installed=False,
                usb_devices=(),
                recommended_action="ready",
                summary="Встроенная служба подключения Signflow активна. Внешние приложения Apple не требуются.",
                mux_mode="embedded",
                mux_address="127.0.0.1:27015",
            )

        def driver_status(self) -> DriverStatus:
            return self.driver

        def devices_overview(self, *, usb_only: bool = False) -> tuple[Any, ...]:
            return ()

        def __getattr__(self, name: str) -> Any:
            return getattr(self.local, name)

    controller = _EmbeddedUiController(tmp_path / "c3b-ui")
    window = native(installer=controller, monitor_device=False)
    QTest.mouseClick(window.devices_button, Qt.MouseButton.LeftButton)
    pump(
        lambda: window.device_page is not None
        and window.pages.currentWidget() is window.device_page
        and not window.device_page.busy
    )
    page = window.device_page
    assert page is not None

    assert not page.install_driver_btn.isVisible()
    assert not page.start_service_btn.isVisible()
    assert "Signflow" in page.driver_summary.text()
    assert "Apple Mobile Device: missing" not in page.driver_details.text()
    assert "appleusb_winusb" in page.driver_details.text()
