import sys
from pathlib import Path
from types import SimpleNamespace
from time import monotonic, sleep

import pytest
from PySide6.QtCore import QPoint, Qt
from PySide6.QtGui import QQuaternion
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QLabel

from app.ui.components import carousel
from app.ui.pages.library import Library


def records(count):
    return [
        SimpleNamespace(
            build_id=i, id=i+1, name=f"Проект {i + 1}", source_name=f"Сборка номер {i + 1}: Очень длинное кириллическое название.ipa",
            bundle_id=f"org.invalid.project{i}", sha256=f"{i:064x}", version="1.2", build="42", file_name=f"{i:032x}.ipa",
            expires=None, size=48 * 1024 * 1024, device="synthetic", team=None, created_at="2029-01-02 12:00:00",
        )
        for i in range(count)
    ]


def mouse(button):
    QTest.mouseClick(button, Qt.MouseButton.LeftButton)


def test_native_entry_empty_library_search_grouping_and_back_position(native, qapp, pump):
    window = native()
    assert window.connection.text() == "USB не проверяется"
    assert window.selection.isHidden() and window.status.isHidden()
    assert window.windowTitle() == "Signflow"
    assert not any(mod in sys.modules for mod in ("tkinter", "tkinterdnd2", "PySide6.QtWebEngineWidgets"))
    mouse(window.history_button)
    history = window.library
    assert history.stack.currentWidget() is history.empty
    assert not history.search.isEnabled()
    history.set_rows(records(28))
    pump(lambda: bool(history.grid_scroll.verticalScrollBar().maximum()))
    history.search.setText("нет такой сборки")
    assert history.stack.currentWidget() is history.empty
    assert history.empty_title.text() == "Файлы не найдены"
    history.search.setText("кирилЛИЧЕСКОЕ")
    assert len(history.files) == 28
    history.search.clear()
    rows = records(28)
    rows.insert(0, SimpleNamespace(**{**vars(rows[3]), "id": 129, "created_at": "2029-01-03 12:00:00"}))
    history.set_rows(rows)
    qapp.processEvents()
    assert len(history.files) == 28 and len(history.files[3]) == 2
    scrollbar = history.grid_scroll.verticalScrollBar()
    scrollbar.setValue(350)
    expected = scrollbar.value()
    history.open_file(12)
    assert history.stack.currentWidget() is history.detail and history.key == 12
    QTest.keyClick(history.carousel.back_button, Qt.Key.Key_Escape)
    pump(lambda: history.key is None and scrollbar.value() == expected)
    assert history.stack.currentWidget() is history.grid_scroll
    window.navigate_home()


@pytest.mark.parametrize("width", [850, 588, 453])
def test_carousel_cards_arrows_align_and_drag_commits_selection(qapp, pump, monkeypatch, width):
    monkeypatch.setattr(carousel, "animated", lambda: True)
    dialog = Library(None, lambda _: "")
    rows = records(27)
    dialog.set_rows(rows)
    dialog.resize(width, 565)
    dialog.show()
    dialog.open_file(11)
    rail = dialog.carousel
    qapp.processEvents()
    pump(lambda: rail.track.maximum() > 0)

    geom = [button.mapTo(dialog, button.rect().center()).y() for button in (rail.previous, rail.next, *rail.buttons)]
    assert len(set(geom)) == 1
    assert {button.width() for button in rail.buttons} == {min(carousel.CARD_WIDTH, rail.clip.width())}
    assert rail.previous.size() == rail.next.size()
    assert rail.animation.duration() == 360
    assert rail.track.isVisible()
    assert rail.track.value() == rail.target(rail.current)

    mouse(rail.next)
    qapp.processEvents()
    assert rail.current == 12 and dialog.key == 12
    still_traveling = rail.animation.state() == rail.animation.State.Running
    assert still_traveling
    pump(lambda: rail.track.value() != rail.animation.startValue())
    live_position = rail.track.value()
    mouse(rail.previous)
    assert rail.animation.startValue() == live_position, "rapid reversal starts at the real position"
    pump(lambda: rail.track.value() == rail.target(11))

    # Capture during a second animation; scrubbing must stop the tween immediately,
    # and release must commit exactly one nearest file selection.
    observed = []
    rail.selected.connect(observed.append)
    mouse(rail.next)
    first, thumb = rail.track.geometry_for()
    press = QPoint(round(first + thumb / 2), rail.track.height() // 2)
    QTest.mousePress(rail.track, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier, press)
    assert rail.animation.state() == rail.animation.State.Stopped
    drag = QPoint(round(rail.track.width() * .76), press.y())
    QTest.mouseMove(rail.track, drag, 18)
    assert dialog.key == 12
    x, w = rail.track.geometry_for()
    assert abs(x - rail.track.value() / rail.track.maximum() * (rail.track.width() - w)) < 1e-8
    QTest.mouseRelease(rail.track, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier, drag)
    new = rail.current
    assert new > 12 and dialog.key == rail.keys[new]
    assert observed == [12, rail.keys[new]]
    pump(lambda: rail.track.value() == rail.target(new))
    QTest.keyClick(rail.back_button, Qt.Key.Key_Right)
    assert rail.current == new + 1 and dialog.key == rail.keys[new + 1]
    pump(lambda: rail.track.value() == rail.target(new + 1))
    dialog.close()


def test_single_file_has_no_track_or_arrows_reduced_motion_is_instant(qapp, monkeypatch):
    monkeypatch.setattr(carousel, "animated", lambda: False)
    dialog = Library(None, lambda _: "")
    dialog.show()
    dialog.set_rows(records(1))
    dialog.open_file(0)
    qapp.processEvents()
    rail = dialog.carousel
    assert rail.track.isHidden() and rail.previous.isHidden() and rail.next.isHidden()
    dialog.set_rows(records(20))
    dialog.open_file(0)
    rail.select(9)
    assert rail.animation.state() == rail.animation.State.Stopped
    assert rail.track.value() == rail.target(9) and dialog.key == 9
    dialog.close()


def test_phone_projections_keep_back_lenses_and_bottom_port(native, qapp):
    window = native()
    phone = window.phone_view
    assert len(phone._clock) == 5
    phone.go_to(QQuaternion.fromEulerAngles(0, 90, 0), smooth=False)
    qapp.processEvents()
    assert phone.face_visible((-1, 0, 0), (-50, 0, 0))
    assert abs(phone.point(0, -72, -10.68).x() - phone.point(0, -72, -4.15).x()) > 4
    phone.go_to(QQuaternion.fromEulerAngles(90, 0, 0), smooth=False)
    assert phone.face_visible((0, 1, 0), (0, 103, 0))
    assert abs(phone.point(0, 103, -2.8).y() - phone.point(0, 103, 2.8).y()) > 4
    QTest.keyClick(phone, Qt.Key.Key_Right, Qt.KeyboardModifier.ShiftModifier)
    assert not phone.pose.isIdentity()
    for _ in range(2):
        QTest.mouseDClick(phone, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier, phone.rect().center())
        qapp.processEvents()
    assert phone.grab().width() > 0


def test_seven_distinct_window_icons_are_embedded(native, qapp):
    native()
    assert {size.width() for size in qapp.windowIcon().availableSizes()} == {16, 24, 32, 48, 64, 128, 256}

@pytest.mark.parametrize("dimensions", [(1280, 720), (568, 560)])
def test_device_chip_is_passive_and_no_hero_copy_remains(native, pump, monkeypatch, dimensions):
    from app.integrations import usb
    from app.ui.main_window import CONNECT_HINT

    phone = {"Udid": "visual-test-only", "ProductVersion": "19.2", "ConnectionType": "USB"}
    result = [None]

    def probe():
        if isinstance(result[0], Exception):
            raise result[0]
        return result[0]

    monkeypatch.setattr(usb, "device", probe)
    window = native(monitor_device=True)
    window.resize(*dimensions)
    pump(lambda: window.connection.text() == "iPhone не подключён")
    assert window.windowTitle() == "Signflow"
    assert window.connection.isVisible() and window.device_chip.height() == 34
    assert window.device_chip.focusPolicy() == Qt.FocusPolicy.NoFocus
    assert not window.device_icon.pixmap().isNull()
    assert window.device_chip.toolTip() == CONNECT_HINT
    assert window.device_chip.property("ready") is False
    assert window.primary.isVisible() and window.primary.isEnabled()
    assert window.primary.text() == "Выбрать IPA"
    assert window.selection.isHidden() and window.status.isHidden()
    visible_copy = " ".join(label.text() for label in window.findChildren(QLabel) if label.isVisible())
    for leftover in ("Горизонт", "До 4 ГиБ", "Доверять", "Вращайте мышью"):
        assert leftover not in visible_copy
    chip = window.device_chip
    assert window.connection.width() >= window.connection.fontMetrics().horizontalAdvance(window.connection.text())
    chip_pos = chip.mapTo(window, QPoint(0, 0))
    action_pos = window.primary.mapTo(window, QPoint(0, 0))
    assert (window.primary.width(), window.primary.height()) == (264, 48)
    assert abs(action_pos.x() + window.primary.width() / 2 - window.width() / 2) <= 2
    assert chip_pos.y() + chip.height() < action_pos.y()
    assert action_pos.y() + window.primary.height() < window.height()
    row = window.device_row
    row_pos = row.mapTo(window, QPoint(0, 0))
    assert abs(row_pos.x() + row.width() / 2 - window.width() / 2) <= 2
    assert row.width() == window.primary.width() == 264
    assert row_pos.x() == action_pos.x()
    assert window.device_chip.width() + 8 + window.wifi_toggle.width() == 264
    assert window.wifi_toggle.height() == chip.height()
    assert window.wifi_toggle.mapTo(window, QPoint(0, 0)).y() == chip_pos.y()
    assert not window.wifi_toggle.isChecked()
    assert "Доверять" in window.wifi_toggle.toolTip()

    result[0] = phone
    window.poll_timer.start(0)
    pump(lambda: window.connection.text() == "iPhone по USB")
    assert window.device_chip.property("ready") is True
    assert window.device_chip.toolTip() == "По USB · iOS 19.2"
    assert window.selection.isHidden() and window.status.isHidden()

    result[0] = ValueError("Разблокируйте iPhone, затем подтвердите доверие.")
    window.poll_timer.start(0)
    pump(lambda: window.connection.text() == "Нет связи")
    assert window.device_chip.property("ready") is False
    assert window.device_chip.toolTip() == str(result[0])
    assert window.status.isHidden()

def test_history_stays_in_main_shell_and_escape_restores_navigation(native, qapp, pump):
    window = native()
    window.resize(568, 560)
    before = {widget for widget in qapp.topLevelWidgets() if widget.isVisible()}
    window.rows = records(30)
    mouse(window.history_button)
    history = window.library
    assert window.pages.currentWidget() is history
    assert history.window() is window and not history.isWindow()
    assert history.sheet.window() is window and not history.sheet.isWindow()
    assert history.sheet.width() <= 850
    assert history.summary.text() == "Файлов: 30 · Подтверждённых установок: 30"
    assert history.close_btn.accessibleName() == "Закрыть историю"
    assert window.windowTitle() == "Signflow"
    assert at_home_width(history) and history.summary.sizeHint().width() <= history.summary.width()
    assert history.search.hasFocus()
    pump(lambda: history.grid_scroll.verticalScrollBar().maximum() > 0)
    scrollbar = history.grid_scroll.verticalScrollBar()
    scrollbar.setValue(350)
    y = scrollbar.value()
    history.open_file(12)
    assert history.carousel.back_button.hasFocus()
    title = history.file_list()[12][1]
    assert "кириллическое" in title and len(title) > 40
    QTest.keyClick(history.carousel.back_button, Qt.Key.Key_Escape)
    pump(lambda: history.key is None and scrollbar.value() == y)
    card, link = history.cards[12]
    assert link.hasFocus() and card.keyboard_focus
    QTest.keyClick(link, Qt.Key.Key_Return)
    assert history.key == 12
    mouse(history.carousel.back_button)
    pump(lambda: history.key is None and scrollbar.value() == y)
    assert link.hasFocus() and not card.keyboard_focus
    QTest.keyClick(link, Qt.Key.Key_Escape)
    assert window.pages.currentWidget() is window.home_page
    assert window.history_button.hasFocus()
    assert {widget for widget in qapp.topLevelWidgets() if widget.isVisible()} == before
    assert qapp.activeModalWidget() is None


def at_home_width(history):
    return history.width() <= history.window().width() and not history.grid_scroll.horizontalScrollBar().isVisible()


def test_phone_does_not_show_keyboard_markers_after_pointer_focus(native, qapp):
    window = native()
    phone = window.phone_view
    assert not phone._keyboard_focus
    window.history_button.setFocus(Qt.FocusReason.OtherFocusReason)
    phone.setFocus(Qt.FocusReason.TabFocusReason)
    qapp.processEvents()
    assert phone.hasFocus() and phone._keyboard_focus
    QTest.mouseClick(phone, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier, phone.rect().center())
    qapp.processEvents()
    assert phone.hasFocus() and not phone._keyboard_focus


@pytest.mark.parametrize("panel", ["history", "settings", "certificate", "account"])
def test_modal_navigation_restores_only_genuine_keyboard_cue(native, pump, monkeypatch, panel):
    from unittest.mock import Mock

    monkeypatch.setattr("app.ui.components.widgets.animated", lambda: False)
    window = native()
    if panel == "history":
        invoker, page_attr, close_attr = window.history_button, "library", "close_btn"
    elif panel == "settings":
        invoker, page_attr, close_attr = window.settings_button, "settings", "close_btn"
    elif panel == "certificate":
        window.service.session = Mock(team="synthetic-team")
        window.service.certificates = Mock(return_value={"event": "certificates", "items": []})
        window._render()
        invoker, page_attr, close_attr = window.cert, "certificate_page", "back"
    else:
        invoker, page_attr, close_attr = window.account, "login_page", "close_btn"

    def opened():
        page = getattr(window, page_attr)
        return page is not None and window.pages.currentWidget() is page and not window.busy and not getattr(page, "busy", False)

    invoker.restore_focus(Qt.FocusReason.TabFocusReason)
    assert invoker.keyboard_focus_visible
    QTest.keyClick(invoker, Qt.Key.Key_Space)
    pump(opened)
    page = getattr(window, page_attr)
    close_btn = getattr(page, close_attr)
    close_btn.restore_focus(Qt.FocusReason.TabFocusReason)
    mouse(close_btn)
    pump(lambda: window.pages.currentWidget() is window.home_page)
    assert invoker.hasFocus() and not invoker.keyboard_focus_visible
    neutral = invoker.grab().toImage()

    mouse(invoker)
    pump(opened)
    QTest.keyClick(window.focusWidget(), Qt.Key.Key_Escape)
    pump(lambda: window.pages.currentWidget() is window.home_page)
    assert invoker.hasFocus() and invoker.keyboard_focus_visible
    assert invoker.grab().toImage() != neutral

    mouse(invoker)
    pump(opened)
    close_btn.setFocus(Qt.FocusReason.TabFocusReason)
    QTest.keyClick(close_btn, Qt.Key.Key_Space)
    pump(lambda: window.pages.currentWidget() is window.home_page)
    assert invoker.hasFocus() and invoker.keyboard_focus_visible
