from threading import Event
from unittest.mock import Mock

import pytest
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QLabel

from app import installer as installer_module
from app.storage import vault


def click(widget):
    QTest.mouseClick(widget, Qt.MouseButton.LeftButton)


def one_window(window, page, qapp):
    assert window.pages.currentWidget() is page and page.window() is window
    assert not page.isWindow() and qapp.activeModalWidget() is None
    assert {widget for widget in qapp.topLevelWidgets() if widget.isVisible()} == {window}


@pytest.mark.parametrize("remember", [True, False])
def test_inline_apple_credentials_code_and_team_keep_real_installer_contract(native, qapp, pump, monkeypatch, remember):
    session = Mock(team=None)
    requests = []
    resume = {"token": "synthetic-token", "adsid": "test", "duration": 1, "expiry": 1}

    def exchange(request):
        requests.append(dict(request))
        match len(requests):
            case 1:
                return {"event": "code", "sms": True}
            case 2:
                return {"event": "teams", "items": [
                    {"id": "test-team-a", "name": "Команда А"},
                    {"id": "test-team-b", "name": "Команда Б"},
                ]}
            case 3:
                session.team = "test-team-b"
                return {"event": "ready", "team": session.team, "resume": resume}
        raise AssertionError("Unexpected submission")

    session.exchange.side_effect = exchange
    store = Mock()
    monkeypatch.setattr(installer_module, "Session", lambda: session)
    monkeypatch.setattr(vault, "save", store)
    window = native()
    click(window.history_button)
    history = window.library
    history.search.setText("Сохранённый запрос")
    click(window.account)
    page = window.login_page
    one_window(window, page, qapp)
    assert not page.lead.isVisible() and not page.help_panel.isVisible()
    assert page.stage == "credentials" and page.remember.isChecked()
    page.remember.setFocus()
    QTest.keyClick(page.remember, Qt.Key.Key_Tab)
    assert page.help_toggle.hasFocus()
    QTest.keyClick(page.help_toggle, Qt.Key.Key_Space)
    assert page.help_panel.isVisible()
    disclosure = " ".join(field.text() for field in page.help_panel.findChildren(QLabel) if field.isVisible())
    assert "Anisette (ani.iloader.app)" in disclosure and "Windows защищает токен" in disclosure
    QTest.keyClick(page.help_toggle, Qt.Key.Key_Space)
    assert not page.help_panel.isVisible()
    page.remember.setChecked(remember)
    page.email.setText("test@example.invalid")
    page.secret.setText("synthetic-secret")
    QTest.keyClick(page.secret, Qt.Key.Key_Return)
    assert not page.secret.text() and not page.secret.isUndoAvailable()
    pump(lambda: page.stage == "code" and not window.busy)
    one_window(window, page, qapp)
    assert page.code.hasFocus() and "SMS" in page.lead.text()

    page.code.setText("123")
    assert not page.submit.isEnabled()
    QTest.keyClick(page.code, Qt.Key.Key_Return)
    assert len(requests) == 1
    page.code.setText("123456")
    QTest.keyClick(page.code, Qt.Key.Key_Return)
    assert not page.code.text() and not page.code.isUndoAvailable()
    pump(lambda: page.stage == "teams" and not window.busy)
    one_window(window, page, qapp)
    page.teams.setCurrentRow(1)
    click(page.submit)
    pump(lambda: not window.busy and window.service.team == "test-team-b")
    assert window.pages.currentWidget() is history and history.search.text() == "Сохранённый запрос"
    assert not window.status.text() and window.account.text() == "Выйти"
    assert window.home_page.findChild(QLabel, "accountBadge") is None
    assert not page.secret.text() and not page.code.text() and not page.email.text()
    assert page.teams.count() == 0
    assert requests == [
        {"email": "test@example.invalid", "password": "synthetic-secret"},
        {"code": "123456"}, {"team": "test-team-b"},
    ]
    if remember:
        store.assert_called_once_with(window.service.auth_file, "test@example.invalid", resume, "test-team-b")
    else:
        store.assert_not_called()


def test_inline_failure_preserves_disclosure_and_does_not_save_or_reveal_secret(native, qapp, pump, monkeypatch):
    session = Mock(team=None)
    session.exchange.side_effect = ValueError("Apple не подтвердила вход.")
    monkeypatch.setattr(installer_module, "Session", lambda: session)
    store = Mock()
    monkeypatch.setattr(vault, "save", store)
    window = native()
    click(window.account)
    page = window.login_page
    page.email.setText("test@example.invalid")
    page.secret.setText("temporary-dummy")
    click(page.submit)
    pump(lambda: not window.busy and page.status.isVisible())
    one_window(window, page, qapp)
    assert page.stage == "credentials"
    assert page.status.text() == "Apple не подтвердила вход."
    assert page.secret.hasFocus() and not page.secret.text() and not page.secret.isUndoAvailable()
    assert page.email.text() == "test@example.invalid"
    store.assert_not_called()
    session.close.assert_called_once_with()
    QTest.keyClick(page.secret, Qt.Key.Key_Escape)
    assert window.pages.currentWidget() is window.home_page and window.account.hasFocus()
    assert not page.email.text() and not page.secret.text()


@pytest.mark.parametrize("motion", [True, False])
def test_busy_sign_in_cannot_submit_twice_close_or_escape_then_code_can_cancel(native, qapp, pump, monkeypatch, motion):
    monkeypatch.setattr("app.ui.pages.login.animated", lambda: motion)
    started, release = Event(), Event()
    session = Mock(team=None)

    def delayed(request):
        started.set()
        assert release.wait(5)
        return {"event": "code"}

    session.exchange.side_effect = delayed
    monkeypatch.setattr(installer_module, "Session", lambda: session)
    window = native()
    click(window.account)
    page = window.login_page
    page.email.setText("test@example.invalid")
    page.secret.setText("temporary-dummy")
    click(page.submit)
    try:
        pump(started.is_set)
        assert page.working and not page.submit.isEnabled() and not page.cancel.isEnabled()
        assert page.submit.text() == "Подождите" and page.status.text() == "Входим в Apple ID…"
        assert page.status.isVisible() and page.progress.isVisible() is motion
        assert page.static_progress.isVisible() is not motion
        assert (page.progress.minimum(), page.progress.maximum()) == (0, 0)
        assert page.secret.placeholderText() == "Пароль введён"
        assert not page.secret.text() and not page.secret.isUndoAvailable()
        click(page.submit)
        QTest.keyClick(page, Qt.Key.Key_Escape)
        window.close()
        one_window(window, page, qapp)
        assert not window._closing and not page.secret.text()
        assert session.exchange.call_count == 1
    finally:
        release.set()
    pump(lambda: page.stage == "code" and not window.busy)
    assert not page.progress.isVisible() and not page.static_progress.isVisible()
    assert not page.status.isVisible() and not page.secret.placeholderText()
    page.code.setText("123")
    click(page.close_btn)
    pump(lambda: window.pages.currentWidget() is window.home_page and not window.busy)
    assert not page.code.text() and not page.email.text()
    session.close.assert_called_once_with()
    assert not window.service.auth_file.exists()
