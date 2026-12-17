import sys
from pathlib import Path
from types import SimpleNamespace
from time import monotonic, sleep

import pytest
from PySide6.QtCore import QPoint, Qt
from PySide6.QtGui import QQuaternion
from PySide6.QtTest import QTest

from app.ui import carousel
from app.ui.library import Library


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
    assert window.title.text() == "Горизонт"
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
    history.reject()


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
    dialog.reject()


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
    dialog.reject()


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
