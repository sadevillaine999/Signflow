from io import BytesIO
from queue import Queue
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

import pytest

from app.integrations import apple, usb
from app.progress import observer, report
from test_wifi_continuity import connected, click


def session_with(*events):
    session = apple.Session.__new__(apple.Session)
    session.process = SimpleNamespace(stdin=BytesIO())
    session.events = Queue()
    session.close = Mock()
    session.team = "test"
    for event in events:
        session.events.put(event)
    return session


def test_progress_does_not_replace_final_result():
    session = session_with({"event": "progress", "stage": "upload", "percent": 100},
                           {"event": "install_failed", "install_state": "unknown"})
    callback = Mock()
    token = observer.set(callback)
    try:
        with pytest.raises(usb.InstallOutcomeUnknown):
            session.exchange({"action": "install"}, 1)
    finally:
        observer.reset(token)
    callback.assert_called_once_with("upload", 100)


@pytest.mark.parametrize("invalid", [True, -1, 101, None, "20"])
def test_bad_percentage_fails_closed(invalid):
    session = session_with({"event": "progress", "stage": "upload", "percent": invalid})
    with pytest.raises(usb.InstallOutcomeUnknown):
        session.exchange({"action": "install"}, 1)
    session.close.assert_called_once()


def test_bar_follows_worker_and_hides_on_failure(native, pump, tmp_path):
    from threading import Event
    window, controller, _ = connected(native, pump, tmp_path)
    release = Event()

    def install(plan, password):
        report("upload", 37)
        release.wait(10)
        raise ValueError("Ошибка передачи")

    controller.execute.side_effect = install
    click(window.primary)
    try:
        pump(lambda: window.progress.percent == 37)
        assert window.progress.isVisible()
        assert window.status.text() == "Передано 37%"
        assert window.progress.width() == window.device_row.width()
        assert window.progress.geometry().center().x() == window.device_row.geometry().center().x()
        assert not window.progress.timer.isActive()
        ticket = window._install_ticket
    finally:
        release.set()
    pump(lambda: not window.busy)
    window._show_progress(ticket, "upload", 99)
    assert not window.progress.isVisible()
    assert "Ошибка передачи" in window.status.text()
    assert not window.confirmed


def test_explicit_rejection_is_not_a_lost_reply():
    session = session_with({"event": "install_failed", "install_state": "rejected",
                            "reason": "identity_mismatch"})
    with pytest.raises(ValueError, match="той же командой Apple"):
        session.exchange({"action": "install"}, 1)


@pytest.mark.parametrize("size", [(568, 560), (820, 610), (1100, 765)])
def test_resign_error_keeps_entire_button_visible(native, pump, tmp_path, size):
    from test_wifi_ui import SimulatedController
    from PySide6.QtWidgets import QApplication
    window = native(installer=SimulatedController(tmp_path / "profile"), monitor_device=False)
    pump(lambda: not window.busy)
    window.resize(*size)
    QApplication.processEvents()
    window._finish(str(usb.InstallOutcomeUnknown()), "error")
    QApplication.processEvents()
    button = window.primary
    assert button.isVisible() and button.text() == "Выбрать IPA"
    for parent in (window.controls, window.home_page, window.pages, window):
        assert parent.rect().contains(button.rect().translated(button.mapTo(parent, button.rect().topLeft())))
    assert window.status.geometry().bottom() < button.geometry().top()


def test_sun_stays_up_during_wifi_install_even_when_proof_expires(native, pump, tmp_path):
    from app.ui.device_status import WINDOW_SECONDS
    from threading import Event

    window, controller, clock = connected(native, pump, tmp_path)
    release = Event()

    def install(plan, password):
        report("pack")
        release.wait(10)
        raise ValueError("Нет связи")

    controller.execute.side_effect = install
    with patch.object(window.sky, "connected", wraps=window.sky.connected) as sky:
        click(window.primary)
        try:
            pump(lambda: window.status.text() == "Собираем подписанный IPA")
            clock.now += WINDOW_SECONDS + 1
            window._expire_wifi()
            assert window.phone is None
            assert not window.primary.isEnabled()
            assert call(False) not in sky.call_args_list
            controller.probe.return_value = None
        finally:
            release.set()
        pump(lambda: not window.busy and call(False) in sky.call_args_list)

