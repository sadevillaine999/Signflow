from unittest.mock import Mock

import pytest
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QLineEdit


def click(button):
    QTest.mouseClick(button, Qt.MouseButton.LeftButton)


def synthetic_login(window):
    session = Mock(team="synthetic-team")
    window.service.session = session
    window.service.account = "person@example.invalid"
    token_file = window.service.auth_file
    token_file.write_bytes(b"synthetic-dummy-session-not-a-credential")
    window._render()
    return session, token_file


@pytest.mark.parametrize("width, exit_with", [(1280, "escape"), (568, "close"), (568, "enter"), (1280, "cancel")])
def test_logout_embedded_safe_default_and_cancel_restore_history(native, qapp, width, exit_with):
    window = native()
    window.resize(width, 620)
    session, token_file = synthetic_login(window)
    click(window.history_button)
    history = window.pages.currentWidget()
    click(window.account)
    page = window.logout_page
    assert page is window.pages.currentWidget()
    assert page.window() is window and not page.isWindow()
    assert qapp.activeModalWidget() is None
    assert {widget for widget in qapp.topLevelWidgets() if widget.isVisible()} == {window}
    assert not page.findChildren(QLineEdit)
    assert page.sheet.width() <= 566
    assert page.cancel.hasFocus() and page.cancel.isDefault()
    assert token_file.is_file()
    session.close.assert_not_called()

    if exit_with == "escape":
        QTest.keyClick(page.cancel, Qt.Key.Key_Escape)
    elif exit_with == "enter":
        QTest.keyClick(page.cancel, Qt.Key.Key_Return)
    else:
        click(page.close_btn if exit_with == "close" else page.cancel)

    assert window.pages.currentWidget() is history
    assert window.account.hasFocus()
    assert token_file.read_bytes() == b"synthetic-dummy-session-not-a-credential"
    assert window.service.session is session
    session.close.assert_not_called()


def test_explicit_logout_removes_only_the_local_session_once(native, qapp, pump):
    window = native()
    session, token_file = synthetic_login(window)
    keep = window.service.folder / "keep-this-catalog-fixture.txt"
    keep.write_text("unchanged", encoding="utf-8")
    click(window.account)
    page = window.logout_page
    click(page.confirm)
    # A click signal from an obsolete/clipped page cannot repeat the operation.
    page.confirm.click()
    pump(lambda: not window.busy)
    assert not token_file.exists()
    assert keep.read_text(encoding="utf-8") == "unchanged"
    assert window.pages.currentWidget() is window.home_page
    assert window.service.team is None and not window.service.account
    assert not window.cert.isVisible()
    assert window.status.text() == "Сеанс завершён."
    assert qapp.activeModalWidget() is None
    session.close.assert_called_once_with()
