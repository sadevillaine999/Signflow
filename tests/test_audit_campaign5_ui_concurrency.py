"""Campaign 5 independent strictly-typed UI, IPC & concurrency audit tests (Suite N: Holes 12-19)."""

from __future__ import annotations

import json
import os
import plistlib
import socket
import threading
import time
from concurrent.futures import Future
from pathlib import Path
from typing import Any

import pytest
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import QApplication

import desktop
from app.installer import Installer, LoginStep
from app.integrations import apple, usbmux_service
from app.integrations.devices import DeviceInfo
from app.ui import jobs
from app.ui.main_window import MainWindow
from app.ui.pages import devices as devices_page_mod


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


def test_n05_installer_session_usbmux_lifecycle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Holes 12-14: Installer login re-entry & catalog=None, Session non-deadlocking close, usbmux probe bounds."""
    # Hole 12a: start_login re-entry while active signed-in session must NOT log out active session.
    inst = Installer(tmp_path / "inst")

    class _FakeSession:
        def __init__(self) -> None:
            self.team: str | None = "TEAM1"
            self.closed = False

        def exchange(self, _req: dict[str, Any], timeout: int = 120) -> dict[str, Any]:
            raise RuntimeError("boom")

        def close(self) -> None:
            self.closed = True

    active_sess = _FakeSession()
    inst.session = active_sess
    inst.account = "signed@example.com"
    with pytest.raises((ValueError, RuntimeError)):
        inst.start_login({"email": "new@example.com", "password": "secret"}, remember=False)
    assert inst.session is active_sess
    assert not active_sess.closed

    # Hole 12b: entries() when catalog is None must raise RuntimeError/ValueError, NOT AttributeError.
    with pytest.raises((RuntimeError, ValueError)):
        inst.entries()

    # Hole 13: Session.close() must not deadlock while exchange() holds _exchange_lock inside stdin.write.
    write_started = threading.Event()
    release_write = threading.Event()

    class _BlockingStdin:
        def write(self, _data: bytes) -> int:
            write_started.set()
            release_write.wait(timeout=3.0)
            return len(_data)

        def flush(self) -> None:
            pass

        def close(self) -> None:
            pass

    class _BlockingStdout:
        def readline(self, _n: int = -1) -> bytes:
            release_write.wait(timeout=3.0)
            return b""

        def close(self) -> None:
            pass

    class _FakeProc:
        def __init__(self) -> None:
            self.stdin = _BlockingStdin()
            self.stdout = _BlockingStdout()
            self.killed = False
            self.terminated = False

        def poll(self) -> int | None:
            return 0 if (self.killed or self.terminated or release_write.is_set()) else None

        def terminate(self) -> None:
            self.terminated = True
            release_write.set()

        def kill(self) -> None:
            self.killed = True
            release_write.set()

        def wait(self, timeout: float | None = None) -> int:
            return 0

    monkeypatch.setattr(apple.subprocess, "Popen", lambda *_a, **_kw: _FakeProc())
    sess = apple.Session()
    exc_box: list[BaseException] = []

    def _run_exchange() -> None:
        try:
            sess.exchange({"cmd": "login"}, timeout=2)
        except BaseException as exc:
            exc_box.append(exc)

    th = threading.Thread(target=_run_exchange, daemon=True)
    th.start()
    assert write_started.wait(timeout=2.0)

    t0 = time.monotonic()
    sess.close()
    elapsed = time.monotonic() - t0
    release_write.set()
    th.join(timeout=2.0)
    assert elapsed < 0.6, f"Session.close() blocked for {elapsed:.2f}s waiting on exchange lock"

    # Hole 14a: probe_usbmux_server must safely reject deeply nested JSON and huge ints without raising.
    for payload_body in (
        b"[" * 2500 + b"1" + b"]" * 2500,
        b'{"MessageType":"ReadBUID","BUID":""}',
        b'{"MessageType":"ReadBUID","BUID":' + b"9" * 5000 + b"}",
    ):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]

            def _serve(sock: socket.socket = srv, body: bytes = payload_body) -> None:
                try:
                    conn, _ = sock.accept()
                except OSError:
                    return
                with conn:
                    conn.settimeout(2.0)
                    _ = conn.recv(4096)
                    pkt = (len(body) + 16).to_bytes(4, "little") + (1).to_bytes(4, "little") + (8).to_bytes(4, "little") + (1).to_bytes(4, "little") + body
                    conn.sendall(pkt)

            srv_th = threading.Thread(target=_serve, daemon=True)
            srv_th.start()
            assert usbmux_service.probe_usbmux_server("127.0.0.1", port, timeout=0.5) is False
            srv_th.join(timeout=1.0)

    # Hole 14b: _valid_loopback_addr must reject superscript digits without ValueError.
    assert usbmux_service._valid_loopback_addr("127.0.0.1:\u00b2") is None


def test_n06_jobs_mainwindow_devices_desktop_hardening(
    tmp_path: Path,
    qapp: QApplication,
    pump: Any,
    native: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Holes 15-19: error_message scrubbing, closeEvent unblocking, jobs.run rollback, devices clean text & desktop JSON."""
    # Hole 15: error_message must not leak raw plistlib/JSONDecodeError details.
    assert (
        jobs.error_message(plistlib.InvalidFileException("C:\\secret\\Info.plist"), "safe")
        == "safe"
    )
    assert (
        jobs.error_message(json.JSONDecodeError("bad secret", "{bad", 1), "safe")
        == "safe"
    )

    # Hole 16 & 17: closeEvent accepts when jobs.is_closed() even if operation is stuck, and jobs.run RuntimeError rolls back.
    window: MainWindow = native(
        monitor_device=False,
        restore_saved=False,
    )
    pump(lambda: window.catalog_loaded)

    # Simulate closed pool while window still active -> select() / _submit_login() must roll back cleanly.
    window.jobs.close()
    fake_ipa = tmp_path / "dummy.ipa"
    fake_ipa.write_bytes(b"PK\x03\x04")
    window.select(fake_ipa)
    assert not window.busy, "MainWindow remained busy after jobs.run RuntimeError in select()"

    window._open_login()
    assert window.login_page is not None
    req: dict[str, Any] = {"email": "a@b.com", "password": "secret-password"}
    window._submit_login("credentials", req, False)
    assert req == {}, "Sensitive login request dict was not cleared on jobs.run RuntimeError"
    assert not window.busy, "MainWindow remained busy after jobs.run RuntimeError in _submit_login()"

    # Hole 16: closeEvent must NOT remain wedged unclosable when jobs is already closed.
    window.operation = "install"
    ev = QCloseEvent()
    window.closeEvent(ev)
    assert ev.isAccepted()
    assert window._exit_ready

    # Hole 18: _clean_display_text preserves whitespace separators and DevicePage clears confirm_bar on set_apps.
    assert devices_page_mod._clean_display_text("Foo\nBar\tBaz\r\u202e") == "Foo Bar Baz"
    page = devices_page_mod.DevicePage()
    try:
        page.set_devices(
            (
                DeviceInfo(
                    udid="UDID1",
                    connection_type="USB",
                    mux_device_id=1,
                    device_name="Phone\nTest\u202e",
                    product_type="iPhone15,2",
                    model_name="iPhone 14 Pro",
                    product_version="18.0",
                    build_version="22A",
                    paired=True,
                    trusted=True,
                    pair_status="trusted",
                    wifi_sync_enabled=False,
                    battery_level=90,
                    battery_charging=False,
                    disk_total_bytes=128_000_000_000,
                    disk_free_bytes=64_000_000_000,
                    developer_mode_enabled=True,
                ),
            )
        )
        page._ask_uninstall("com.example.bad\n\u202eapp", "Bad\n\u202eApp")
        assert "\n" not in page.confirm_label.text()
        assert "\u202e" not in page.confirm_label.text()
        assert page._pending_confirm is not None
        page.set_apps(())
        assert page._pending_confirm is None
        assert not page.confirm_bar.isVisible()
    finally:
        page.deleteLater()
        qapp.processEvents()

    # Hole 19: desktop._write_exclusive_json removes temp file on error and rejects junctions/symlinks.
    rep_dir = tmp_path / "rep_clean"
    bad_out = rep_dir / "report.json"
    with pytest.raises(TypeError):
        desktop._write_exclusive_json(bad_out, {"bad": object()})
    assert [p.name for p in rep_dir.iterdir()] == []

    outside_dir = tmp_path / "outside_rep"
    junc_dir = tmp_path / "junc_rep" / "sub"
    if _make_junction(tmp_path / "junc_rep", outside_dir):
        with pytest.raises(ValueError):
            desktop._write_exclusive_json(junc_dir / "out.json", {"ok": True})
