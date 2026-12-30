from __future__ import annotations

import math
import plistlib
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from threading import Event
from time import monotonic, sleep
from types import SimpleNamespace
from typing import Any, Final
from zipfile import ZipFile

import pytest
from PySide6.QtCore import QEventLoop, QPoint, QRect, Qt, QTimer, qInstallMessageHandler
from PySide6.QtGui import QPaintEvent, QPainter, QPixmap
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QScrollArea, QStyleOptionViewItem, QTableWidgetItem

from app import progress
from app.installer import Installer
from app.integrations import apple, usb
from app.storage import history
from app.ui.components import phone as phone_mod
from app.ui.components.phone import Horizon, PhoneView
from app.ui.device_status import WifiContinuity
from app.ui.jobs import Jobs
from app.ui.main_window import MainWindow
from app.ui.pages.certificates import CertificatePage


PHONE_FIXTURE: Final[dict[str, object]] = {
    "Udid": "SYNTHETIC-AUDIT-UDID",
    "ProductType": "iPhone15,2",
    "ProductVersion": "19.2",
    "ConnectionType": "USB",
    "MuxDeviceID": 77,
}


class _SimulatedController:
    def __init__(self, path: Path) -> None:
        self.local = Installer(path)
        self.wifi_enabled = False
        self.session: Any = SimpleNamespace(team="SYNTHETIC")
        self.cert_payload: dict[str, object] = {
            "event": "certificates",
            "items": [],
            "key": True,
            "matched": False,
            "pending": "",
        }
        self.probe_result: dict[str, object] | None = dict(PHONE_FIXTURE)
        self.mock_rows: list[SimpleNamespace] = []

    @property
    def team(self) -> str | None:
        return self.session.team if self.session is not None else None

    @property
    def account(self) -> str:
        return "audit@example.invalid" if self.team else ""

    def open(self) -> list[SimpleNamespace]:
        self.local.open()
        return list(self.mock_rows)

    def entries(self) -> list[SimpleNamespace]:
        return list(self.mock_rows)

    def probe(self) -> dict[str, object] | None:
        return self.probe_result

    def set_wifi_enabled(self, enabled: bool) -> None:
        self.wifi_enabled = enabled

    def certificates(self, action: str = "list", value: object = None) -> dict[str, object]:
        if not self.team:
            raise ValueError("Сначала войдите в Apple ID.")
        return dict(self.cert_payload)

    def resign_reason(self, row: Any, phone: dict[str, object] | None) -> str:
        return ""

    def plan(
        self, source: Path | None, phone: dict[str, object] | None, prior: Any = None
    ) -> SimpleNamespace:
        return SimpleNamespace(needs_password=False)

    def cached_password(self, plan: Any) -> str | None:
        return None

    def execute(self, plan: Any, password: str | None = None) -> SimpleNamespace:
        return SimpleNamespace(
            warning="",
            meta=SimpleNamespace(name="Demo", version="1.0", build="1"),
        )

    def close(self) -> None:
        self.local.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self.local, name)


def _make_ipa(path: Path) -> Path:
    with ZipFile(path, "w") as archive:
        archive.writestr(
            "Payload/Demo.app/Info.plist",
            plistlib.dumps(
                {
                    "CFBundleName": "Demo",
                    "CFBundleIdentifier": "org.invalid.demo",
                    "CFBundleShortVersionString": "1.0",
                    "CFBundleVersion": "1",
                }
            ),
        )
        archive.writestr("Payload/Demo.app/Demo", b"fixture")
        archive.writestr("Payload/Demo.app/_CodeSignature/CodeResources", b"fixture")
    return path


def _spawn_python_session(
    monkeypatch: pytest.MonkeyPatch, script: str
) -> apple.Session:
    real_popen = subprocess.Popen

    def fake_popen(_argv: list[str], **kwargs: Any) -> subprocess.Popen[bytes]:
        return real_popen([sys.executable, "-u", "-c", script], **kwargs)

    monkeypatch.setattr(apple.subprocess, "Popen", fake_popen)
    return apple.Session()


def _wait_until(
    qapp: QApplication, predicate: Callable[[], bool], timeout: float = 5.0
) -> bool:
    deadline = monotonic() + timeout
    while not predicate() and monotonic() < deadline:
        qapp.processEvents()
        sleep(0.01)
    qapp.processEvents()
    return predicate()


def _cleanup_window(qapp: QApplication, window: MainWindow) -> None:
    if not window._exit_ready:
        if window.login_open:
            window.navigate_home()
            _wait_until(qapp, lambda: not window.busy, timeout=3.0)
        window.close()
        _wait_until(qapp, lambda: window._exit_ready, timeout=3.0)
    window.deleteLater()
    qapp.processEvents()


def test_u01_progress_report_isolates_failures_and_validates_inputs() -> None:
    def raising_observer(_stage: str, _percent: int | None) -> None:
        raise RuntimeError("dead widget")

    token = progress.observer.set(raising_observer)
    try:
        progress.report("upload", 50)
    finally:
        progress.observer.reset(token)

    observed: list[tuple[str, int | None]] = []

    def recording_observer(stage: str, percent: int | None) -> None:
        observed.append((stage, percent))

    token2 = progress.observer.set(recording_observer)
    try:
        progress.report("unknown", 50)
        progress.report("upload", 150)
        progress.report("upload", -5)
        progress.report("upload", True)  # type: ignore[arg-type]
        assert observed == []

        progress.report("upload", 42)
        progress.report("pack", None)
        assert observed == [("upload", 42), ("pack", None)]
    finally:
        progress.observer.reset(token2)


def test_u02_apple_session_close_unblocks_reader_and_guards_closed_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    thread_errors: list[threading.ExceptHookArgs] = []
    orig_excepthook = threading.excepthook
    threading.excepthook = thread_errors.append

    # First verify team=None rejects clear_pending / revoke_certificate BEFORE touching stdin.
    echo_session = _spawn_python_session(
        monkeypatch,
        (
            "import sys\n"
            "for _line in sys.stdin:\n"
            "    sys.stdout.write('{\"event\": \"cleared\"}\\n')\n"
            "    sys.stdout.flush()\n"
        ),
    )
    try:
        stdin_writes: list[bytes] = []
        orig_write = echo_session.process.stdin.write  # type: ignore[union-attr]

        def spy_write(data: bytes) -> int:
            stdin_writes.append(data)
            return orig_write(data)

        monkeypatch.setattr(echo_session.process.stdin, "write", spy_write)

        with pytest.raises(ValueError):
            echo_session.clear_pending("pending-token")
        assert stdin_writes == []

        with pytest.raises(ValueError):
            echo_session.revoke_certificate("SYNTHETIC-SERIAL")
        assert stdin_writes == []
    finally:
        echo_session.close()

    # Now verify close() unblocks a blocked stdout reader cleanly without thread exceptions.
    session = _spawn_python_session(
        monkeypatch, "import sys; sys.stdin.read()"
    )
    try:
        started = monotonic()
        session.close()
        elapsed = monotonic() - started

        assert elapsed < 2.0
        assert thread_errors == []
        # Drain any prior event until closed arrives.
        events: list[dict[str, Any]] = []
        while not session.events.empty():
            events.append(session.events.get_nowait())
        assert events == [{"event": "closed"}]

        with pytest.raises(ValueError) as exc_info:
            session.exchange({"action": "certificates"})
        message = str(exc_info.value).casefold()
        assert "closed file" not in message
        assert "i/o operation" not in message
    finally:
        threading.excepthook = orig_excepthook
        if session.process.poll() is None:
            session.close()


def test_u03_apple_session_reader_handles_stray_lines_and_large_junk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session1 = _spawn_python_session(
        monkeypatch,
        (
            "import sys\n"
            "sys.stdout.write('debug line\\n')\n"
            "sys.stdout.write('{\"event\": \"certificates\", \"items\": []}\\n')\n"
            "sys.stdout.flush()\n"
            "sys.stdin.read()\n"
        ),
    )
    try:
        session1.team = "TEAM1"
        reply = session1.exchange({"action": "certificates"}, timeout=5)
        assert reply == {"event": "certificates", "items": []}
    finally:
        session1.close()

    session2 = _spawn_python_session(
        monkeypatch,
        (
            "import sys\n"
            "junk = ('non-json diagnostic line ' + 'x' * 60 + '\\n') * 1600\n"
            "assert len(junk) > 100 * 1024\n"
            "sys.stdout.write(junk)\n"
            "sys.stdout.write('{\"event\": \"ready\", \"team\": \"TEAM1\"}\\n')\n"
            "sys.stdout.flush()\n"
        ),
    )
    try:
        reply2 = session2.exchange({"action": "login"}, timeout=5)
        assert reply2 == {"event": "ready", "team": "TEAM1"}
        assert session2.process.wait(timeout=2) == 0
    finally:
        session2.close()


def test_u04_usb_helper_oserror_and_probe_clears_recent_usb_on_miss(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(apple, "executable", lambda: Path("synthetic-ipa-account.exe"))

    def bad_exe(*_args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        raise OSError(193, "bad exe")

    monkeypatch.setattr(usb.subprocess, "run", bad_exe)
    with pytest.raises(usb.DeviceProbeError) as exc_info:
        usb._routed_bridge(
            {
                "action": "install_ipa",
                "path": "app.ipa",
                "udid": "SYNTHETIC-A",
                "transport": "USB",
                "bundle_id": "org.invalid.app",
                "version": "1.0",
                "build": "1",
            }
        )
    assert exc_info.value.reason == "helper"
    assert not isinstance(exc_info.value, usb.InstallOutcomeUnknown)

    phone_a_route = {"Udid": "SYNTHETIC-A", "ConnectionType": "USB", "MuxDeviceID": 11}
    phone_a_full = {**phone_a_route, "ProductType": "iPhone15,2", "ProductVersion": "19.2"}
    phone_b_route = {"Udid": "SYNTHETIC-B", "ConnectionType": "Network", "MuxDeviceID": 22}
    phone_b_full = {**phone_b_route, "ProductType": "iPhone15,2", "ProductVersion": "19.2"}

    scripted_replies: Iterator[dict[str, object]] = iter(
        [
            {"event": "device_list", "devices": [phone_a_route]},
            {"event": "device", "phone": phone_a_full},
            {"event": "device_list", "devices": []},
            {"event": "device_list", "devices": [phone_b_route]},
            {"event": "device", "phone": phone_b_full},
        ]
    )

    def fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        payload = next(scripted_replies)
        return subprocess.CompletedProcess(
            argv, 0, __import__("json").dumps(payload).encode(), b""
        )

    monkeypatch.setattr(usb.subprocess, "run", fake_run)

    probe = usb.DeviceProbe()
    assert probe() == phone_a_full
    assert probe() is None
    probe.set_wifi_enabled(True)
    assert probe() == phone_b_full


def test_u05_jobs_exception_safety_shutdown_gate_and_reentrancy(
    qapp: QApplication,
) -> None:
    captured_errors: list[tuple[type[BaseException], BaseException]] = []
    orig_excepthook = sys.excepthook

    def capture_excepthook(
        exc_type: type[BaseException], exc_val: BaseException, exc_tb: Any
    ) -> None:
        captured_errors.append((exc_type, exc_val))

    sys.excepthook = capture_excepthook
    jobs = Jobs(None)
    try:
        done_flag = Event()

        def failing_done(_future: Any) -> None:
            done_flag.set()
            raise RuntimeError("boom")

        jobs.run(lambda: 1, failing_done)
        assert _wait_until(qapp, done_flag.is_set, timeout=3.0)

        # Immediately after the failing callback finishes, no polling timer may remain active.
        timer = getattr(jobs, "timer", None)
        if timer is not None:
            assert not timer.isActive()
        assert not getattr(jobs, "pending", {})

        # Clear the expected RuntimeError from the first check before testing reentrancy.
        captured_errors.clear()

        gate = Event()
        all_workers_finished = Event()
        completed: list[str] = []
        jobs.run(lambda: gate.wait(timeout=2.0), lambda _f: None)

        def _reentrant_done(tag: str) -> None:
            completed.append(tag)
            loop = QEventLoop()
            QTimer.singleShot(30, loop.quit)
            loop.exec()

        jobs.run(lambda: "A", lambda _f: _reentrant_done("A"))
        jobs.run(
            lambda: (all_workers_finished.set(), "B")[1],
            lambda _f: completed.append("B"),
        )

        gate.set()
        assert all_workers_finished.wait(timeout=2.0)
        sleep(0.01)

        assert _wait_until(qapp, lambda: len(completed) == 2, timeout=3.0)
        assert completed == ["A", "B"]
        assert captured_errors == []

        jobs.close()
        ran_after_close = False

        def after_close_work() -> None:
            nonlocal ran_after_close
            ran_after_close = True

        with pytest.raises((RuntimeError, ValueError)):
            jobs.run(after_close_work, lambda _f: None)
        assert not ran_after_close
        timer_after = getattr(jobs, "timer", None)
        if timer_after is not None:
            assert not timer_after.isActive()
    finally:
        sys.excepthook = orig_excepthook
        jobs.close()


def test_u06_certificate_page_no_loading_wedge_on_missing_session_and_null_delegate(
    qapp: QApplication, tmp_path: Path
) -> None:
    controller = _SimulatedController(tmp_path / "profile")
    window = MainWindow(
        tmp_path / "profile",
        installer=controller,
        monitor_device=False,
        restore_saved=False,
    )
    try:
        window.show()
        assert _wait_until(qapp, lambda: window.catalog_loaded and not window.busy)

        QTest.mouseClick(window.cert, Qt.MouseButton.LeftButton)
        assert window.certificate_page is not None
        page = window.certificate_page
        assert _wait_until(qapp, lambda: page._phase == "ready" and not window.busy)

        # Simulate session logout / disappearance behind the scenes, then click Refresh.
        controller.session = None
        QTest.mouseClick(page.refresh, Qt.MouseButton.LeftButton)
        assert _wait_until(
            qapp,
            lambda: page._phase != "loading" and page.refresh.isEnabled(),
            timeout=2.0,
        )
    finally:
        _cleanup_window(qapp, window)

    standalone = CertificatePage()
    try:
        table = standalone.rows
        table.resize(360, 200)
        table.setRowCount(1)
        table.setItem(0, 0, QTableWidgetItem("Synthetic Machine"))
        # Columns 1 and 4 are intentionally left as None while hidden at narrow width.
        canvas = QPixmap(360, 200)
        painter = QPainter(canvas)
        try:
            option = QStyleOptionViewItem()
            option.rect = QRect(0, 0, 360, 50)
            table.itemDelegate().paint(painter, option, table.model().index(0, 0))
        finally:
            painter.end()
    finally:
        standalone.close()
        standalone.deleteLater()
        qapp.processEvents()


def test_u07_settings_dotted_save_present_error_clear_none_render_a11y_and_prompt(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    window = MainWindow(tmp_path / "profile", monitor_device=False, restore_saved=False)
    try:
        window.show()
        assert _wait_until(qapp, lambda: window.catalog_loaded and not window.busy)

        catalog = window.service.catalog
        assert catalog is not None
        build_id = catalog.add(_make_ipa(tmp_path / "source.ipa"))
        signed_bytes = b"synthetic-signed-ipa-bytes"
        (catalog.folder / "signed.ipa").write_bytes(signed_bytes)
        from hashlib import sha256
        from sqlalchemy import text

        with catalog.engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO signed_builds(build_id, certificate, profile, file_name, sha256) "
                    "VALUES (:bid, 'c', 'p', 'signed.ipa', :sha)"
                ),
                {"bid": build_id, "sha": sha256(signed_bytes).hexdigest()},
            )

        QTest.mouseClick(window.settings_button, Qt.MouseButton.LeftButton)
        page = window.settings
        assert page is not None
        assert _wait_until(qapp, lambda: not page.busy)

        # A11y & input hints checks.
        assert page.tree.tabKeyNavigation() is False
        assert bool(
            page.password_field.inputMethodHints()
            & Qt.InputMethodHint.ImhSensitiveData
        )

        # _render() with None expires/fingerprint must not crash or leave signals blocked.
        page._render(
            [],
            [
                SimpleNamespace(
                    id=101,
                    kind="cert",
                    label="NullFieldCert",
                    expires=None,
                    fingerprint=None,
                )
            ],
        )
        assert not page.tree.signalsBlocked()
        assert page.boxes["cert"].count() == 1

        # Re-render real catalog rows so export is enabled.
        page.present()
        assert _wait_until(qapp, lambda: not page.busy)

        # Dotted filename save ("WhatsApp 2.24" -> "WhatsApp 2.24.ipa").
        chosen_base = str(tmp_path / "WhatsApp 2.24")
        monkeypatch.setattr(
            "app.ui.pages.settings.QFileDialog.getSaveFileName",
            lambda *_args: (chosen_base, ""),
        )
        QTest.mouseClick(page.export_button, Qt.MouseButton.LeftButton)
        assert _wait_until(qapp, lambda: not page.busy)
        assert (tmp_path / "WhatsApp 2.24.ipa").is_file()
        assert not (tmp_path / "WhatsApp 2.ipa").exists()

        # Reopening present() clears prior stale error.
        bad_p12 = tmp_path / "bad.p12"
        bad_p12.write_bytes(b"corrupt-p12")
        monkeypatch.setattr(
            "app.ui.pages.settings.QFileDialog.getOpenFileName",
            lambda *_args: (str(bad_p12), ""),
        )
        QTest.mouseClick(page.add_buttons["cert"], Qt.MouseButton.LeftButton)
        QTest.keyClicks(page.password_field, "pw")
        QTest.mouseClick(page.proceed, Qt.MouseButton.LeftButton)
        assert _wait_until(qapp, lambda: not page.busy)
        assert page.status.objectName() == "settingsError" and page.status.isVisible()

        QTest.mouseClick(page.close_btn, Qt.MouseButton.LeftButton)
        QTest.mouseClick(window.settings_button, Qt.MouseButton.LeftButton)
        assert _wait_until(qapp, lambda: not page.busy)
        assert not page.status.isVisible() and page.status.text() == ""

        # Calling present() while prompt is open must NOT drop or cancel the prompt action.
        with catalog.engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO signing_assets(id, kind, label, expires, fingerprint, payload) "
                    "VALUES (55, 'cert', 'PromptTarget', '2031-01-01T00:00:00+00:00', 'abcd', X'00')"
                )
            )
        page.present()
        assert _wait_until(qapp, lambda: not page.busy)
        assert page.boxes["cert"].findData(55) >= 0

        QTest.mouseClick(page.delete_buttons["cert"], Qt.MouseButton.LeftButton)
        assert page.prompt.isVisible()
        page.present()
        assert page.prompt.isVisible()
        QTest.mouseClick(page.proceed, Qt.MouseButton.LeftButton)
        assert _wait_until(qapp, lambda: not page.busy)
        with catalog.engine.connect() as conn:
            remaining = conn.execute(
                text("SELECT id FROM signing_assets WHERE id=55")
            ).scalar_one_or_none()
        assert remaining is None
    finally:
        _cleanup_window(qapp, window)


def test_u08_wifi_continuity_recovers_to_checking_after_fault_and_offline() -> None:
    wifi_fault = WifiContinuity()
    wifi_fault.fail()
    assert wifi_fault.state == "fault"
    assert wifi_fault.wireless("SYNTHETIC-UDID", 23, 100.0) is False
    assert wifi_fault.state == "checking"

    wifi_offline = WifiContinuity()
    assert wifi_offline.wireless("SYNTHETIC-UDID", 23, 10.0) is True
    assert wifi_offline.missing(11.0) == "checking"
    assert wifi_offline.missing(12.0) == "offline"
    assert wifi_offline.state == "offline"
    assert wifi_offline.wireless("SYNTHETIC-UDID", 23, 13.0) is False
    assert wifi_offline.state == "checking"


def test_u09a_mainwindow_idle_close_with_login_page_open_closes_cleanly(
    qapp: QApplication, tmp_path: Path
) -> None:
    window = MainWindow(tmp_path / "profile", monitor_device=False, restore_saved=False)
    try:
        window.show()
        assert _wait_until(qapp, lambda: window.catalog_loaded and not window.busy)

        QTest.mouseClick(window.account, Qt.MouseButton.LeftButton)
        assert window.login_open and not window.busy

        window.close()
        closed_cleanly = _wait_until(qapp, lambda: window._exit_ready, timeout=1.5)
        assert closed_cleanly and window._closing
    finally:
        _cleanup_window(qapp, window)


def test_u09b_history_reinstall_does_not_set_home_confirmed(
    qapp: QApplication, tmp_path: Path
) -> None:
    controller = _SimulatedController(tmp_path / "profile")
    ipa_path = _make_ipa(tmp_path / "home.ipa")
    controller.mock_rows = [
        SimpleNamespace(
            id=1,
            build_id=1,
            name="HistoryApp",
            source_name="HistoryApp.ipa",
            bundle_id="org.invalid.history",
            version="1.0",
            build="1",
            file_name="missing.ipa",
            sha256="0" * 64,
            expires=None,
            size=1024,
            device=history.fingerprint(str(PHONE_FIXTURE["Udid"])),
            team=None,
            created_at="2029-01-01 00:00:00",
        )
    ]
    window = MainWindow(
        tmp_path / "profile",
        installer=controller,
        monitor_device=True,
        restore_saved=False,
    )
    try:
        window.show()
        assert _wait_until(
            qapp, lambda: window.catalog_loaded and window.phone is not None and not window.busy
        )
        assert window.select(ipa_path)
        assert _wait_until(qapp, lambda: window.path == ipa_path and not window.busy)
        assert not window.confirmed

        window.start_install(controller.mock_rows[0])
        assert _wait_until(qapp, lambda: not window.busy)
        assert window.confirmed is False
    finally:
        _cleanup_window(qapp, window)


def test_u09c_login_page_at_568x560_keeps_buttons_visible_and_scrollable(
    qapp: QApplication, tmp_path: Path
) -> None:
    window = MainWindow(tmp_path / "profile", monitor_device=False, restore_saved=False)
    try:
        window.resize(568, 560)
        window.show()
        assert _wait_until(qapp, lambda: window.catalog_loaded and not window.busy)

        QTest.mouseClick(window.account, Qt.MouseButton.LeftButton)
        page = window.login_page
        assert page is not None
        page.help_toggle.setChecked(True)
        page.show_credentials(
            "Не удалось выполнить вход в Apple ID. " * 12
        )
        qapp.processEvents()

        assert page.submit.height() > 0
        assert page.cancel.height() > 0
        scroll = page.findChild(QScrollArea)
        assert scroll is not None
        assert page.help_panel.height() >= page.help_panel.sizeHint().height()

        scroll.ensureWidgetVisible(page.submit)
        qapp.processEvents()
        viewport_rect = scroll.viewport().rect()
        submit_rect = QRect(
            page.submit.mapTo(scroll.viewport(), QPoint(0, 0)), page.submit.size()
        )
        cancel_rect = QRect(
            page.cancel.mapTo(scroll.viewport(), QPoint(0, 0)), page.cancel.size()
        )
        assert viewport_rect.contains(submit_rect)
        assert viewport_rect.contains(cancel_rect)
    finally:
        _cleanup_window(qapp, window)


def test_u09d_horizon_zero_size_and_cached_mountain_geometry(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    qt_logs: list[str] = []

    def handler(_msg_type: Any, _ctx: Any, message: str) -> None:
        qt_logs.append(message)

    prev_handler = qInstallMessageHandler(handler)
    sky = Horizon()
    try:
        sky.resize(0, 0)
        sky.paintEvent(QPaintEvent(QRect(0, 0, 0, 0)))
        qapp.processEvents()
        paint_errors = [
            msg for msg in qt_logs if "type: 2" in msg or "Painter not active" in msg
        ]
        assert paint_errors == []

        qt_logs.clear()
        sky.resize(800, 600)
        sky._sun_height(0.0)
        sky.grab()
        qapp.processEvents()
        assert qt_logs == []

        orig_sin = math.sin
        sin_calls = 0

        def counted_sin(x: float) -> float:
            nonlocal sin_calls
            sin_calls += 1
            return orig_sin(x)

        monkeypatch.setattr(phone_mod.math, "sin", counted_sin)
        for step in range(1, 11):
            sky._sun_height(step / 10.0)
            sky.grab()
            qapp.processEvents()

        assert sin_calls == 0
    finally:
        qInstallMessageHandler(prev_handler)
        sky.close()
        sky.deleteLater()
        qapp.processEvents()


def test_u09e_phone_view_hide_stops_clock_timer(qapp: QApplication) -> None:
    phone = PhoneView()
    try:
        phone.show()
        qapp.processEvents()
        assert phone._tick.isActive()

        phone.hide()
        qapp.processEvents()
        assert not phone._tick.isActive()

        phone.show()
        qapp.processEvents()
        assert phone._tick.isActive()
    finally:
        phone.close()
        phone.deleteLater()
        qapp.processEvents()
