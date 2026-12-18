"""Offscreen certificate presenter tests. No installer, Apple service, USB, or user profile."""

from datetime import datetime, timedelta, timezone
from os import environ
from pathlib import Path
from unittest.mock import Mock

import pytest
from PySide6.QtCore import QItemSelectionModel, QPoint, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel, QStackedWidget, QWidget

from app.ui.pages.certificates import CertificatePage, date


NOW = datetime.now(timezone.utc).replace(second=0, microsecond=0)
ACTIVE = "SyntheticSerial-ONE-1190B7C4"
EXPIRED = "SyntheticSerial-TWO-26A31D02"
FUTURE = "SyntheticSerial-THREE-4EFD502B"
PENDING = "unissued-synthetic-key-marker"


def payload(*, ready=True, pending="", rows=None):
    if rows is None:
        rows = [
            record("Студия North", ACTIVE, -40, 290),
            record("Рабочая станция", EXPIRED, -510, -110),
            record("Ноутбук QA", FUTURE, 10, 367),
        ]
    return {"event": "certificates", "items": list(rows), "key": ready, "matched": ready, "pending": pending}


def record(designator, serial, before=-30, after=90):
    return {"machine": designator, "serial": serial,
            "issued": int((NOW + timedelta(days=before)).timestamp()),
            "expires": int((NOW + timedelta(days=after)).timestamp())}


@pytest.fixture
def embedded(qapp):
    shell = QStackedWidget()
    home = QWidget()
    page = CertificatePage(shell)
    shell.addWidget(home)
    shell.addWidget(page)
    shell.setCurrentWidget(page)
    shell.resize(900, 630)
    shell.show()
    page.back_requested.connect(lambda: shell.setCurrentWidget(home))
    qapp.processEvents()
    yield shell, page
    shell.close()
    shell.deleteLater()
    qapp.processEvents()


def click(button):
    QTest.mouseClick(button, Qt.MouseButton.LeftButton)
    QApplication.processEvents()


def test_embedded_inventory_and_input(embedded, qapp):
    shell, page = embedded
    page.set_data(payload(pending=PENDING))
    qapp.processEvents()
    assert shell.currentWidget() is page and page.window() is shell and not page.isWindow()
    assert QApplication.activeModalWidget() is None
    assert page.summary_title.text() == "Есть подходящий сертификат"
    assert page.count.text() == "3" and page.rows.rowCount() == 3
    assert not page.clear.isVisible()
    assert [page.rows.item(i, 1).text() for i in range(3)] == ["Действует", "Истёк", "Ещё не действует"]
    assert page.rows.item(0, 4).text() == "…1190B7C4"
    assert page.rows.item(0, 2).toolTip().endswith("(UTC)")
    visible_copy = " ".join(x.text() for x in page.findChildren(QLabel) if x.isVisible())
    assert "готовность к подписи" not in visible_copy
    assert "Для отзыва выберите" not in visible_copy
    assert page.action_strip.isHidden() and not page.revoke.isVisible()
    assert page.scroll.y() - page.back.geometry().bottom() <= 15
    header = page.rows.horizontalHeader().viewport().grab().toImage()
    assert header.pixelColor(2, 8).name() == "#eaf0f6"
    assert not page.revoke.isEnabled()
    page.rows.setFocus()
    QTest.keyClick(page.rows, Qt.Key.Key_Down)
    if not page.rows.selectedIndexes():
        QTest.keyClick(page.rows, Qt.Key.Key_Space)
    qapp.processEvents()
    assert page.rows.currentRow() in (0, 1) and page.revoke.isEnabled()
    assert page.action_strip.isVisible() and page.action_strip.parentWidget() is page.ledger
    assert page.action_strip.geometry().top() == page.rows.geometry().bottom() + 1
    assert page.rows.item(page.rows.currentRow(), 0).text() in page.explanation.text()
    QTest.keyClick(page.rows, Qt.Key.Key_Tab)
    assert page.revoke.hasFocus()
    QTest.keyClick(page.revoke, Qt.Key.Key_Space)
    assert page.confirmation.isVisible() and page.cancel.hasFocus()
    assert QApplication.activeModalWidget() is None
    click(page.back)
    assert shell.currentWidget() is not page and not page.escape()


def test_revoke_is_a_second_action_and_exact_selection(embedded):
    _, page = embedded
    observed = []
    page.action_requested.connect(lambda *args: observed.append(args))
    page.set_data(payload())
    page.rows.selectRow(0)
    assert page.revoke.isVisible()
    page.rows.clearSelection()
    assert not page.revoke.isVisible()
    page.rows.selectRow(0)
    click(page.revoke)
    assert page.confirmation.isVisible() and observed == []
    assert ACTIVE not in page.confirm_detail.text()
    assert "…1190B7C4" in page.confirm_detail.text()
    assert page.escape() and not page.escape()
    assert not page.perform.isEnabled() and observed == []

    click(page.revoke)
    page.rows.setCurrentCell(1, 0, QItemSelectionModel.SelectionFlag.NoUpdate)
    assert not page.confirmation.isVisible() and not page.revoke.isEnabled()
    page.rows.selectRow(1)
    assert not page.confirmation.isVisible()
    page.perform.click()
    assert observed == []

    click(page.revoke)
    assert "…26A31D02" in page.confirm_detail.text()
    click(page.perform)
    page.perform.click()
    assert observed == [("revoke", EXPIRED)]
    assert not page.revoke.isEnabled() and not page.confirmation.isVisible()
    assert not page.refresh.isEnabled()
    page.set_error("Apple не подтвердила операцию. Обновите список перед повтором.")
    assert page.summary_title.text() == "Не удалось подтвердить отзыв"
    page.set_error("Сертификат отозван. Не удалось обновить список.", operation="list")
    assert page.summary_title.text() == "Не удалось получить сертификаты"
    assert "Сертификат отозван." in page.summary_detail.text()
    click(page.refresh)
    assert observed == [("revoke", EXPIRED), ("list", None)]


def test_stale_ambiguous_and_unknown_rows_cannot_revoke(embedded):
    shell, page = embedded
    observed = []
    page.action_requested.connect(lambda *args: observed.append(args))
    duplicate_suffix = "SyntheticSerial-secondary-1190B7C4"
    page.set_data(payload(rows=[
        record("Одинаковое имя", ACTIVE),
        record("Одинаковое имя", duplicate_suffix),
        record("<b>Это не HTML</b>\u202e", None),
        record("Короткий номер", "ABC"),
    ]))
    for row in (0, 1, 2):
        page.rows.selectRow(row)
        assert not page.revoke.isEnabled()
    assert page.rows.item(2, 0).text() == "<b>Это не HTML</b>"
    assert page.rows.item(3, 4).text() != "ABC"
    assert "ABC" not in page.rows.item(3, 0).data(Qt.ItemDataRole.AccessibleTextRole)
    page.rows.selectRow(3)
    click(page.revoke)
    assert page.confirmation.isVisible()
    page.set_data(payload(rows=[record("Новая команда", EXPIRED)]))
    assert not page.confirmation.isVisible() and not page.perform.isEnabled()
    page.perform.click()
    assert observed == []
    page.rows.selectRow(0)
    click(page.revoke)
    shell.setCurrentIndex(0)
    shell.setCurrentIndex(1)
    assert not page.confirmation.isVisible()
    page.perform.click()
    assert observed == []


def test_pending_release_uses_current_opaque_marker_and_does_not_revoke(embedded):
    _, page = embedded
    observed = []
    page.action_requested.connect(lambda *args: observed.append(args))
    page.set_data(payload(ready=False, pending=PENDING, rows=[]))
    assert page.clear.isVisible() and "не подтверждён" in page.summary_title.text()
    assert page.empty.isVisible() and not page.rows.isVisible()
    click(page.clear)
    assert observed == [] and PENDING not in page.confirm_detail.text()
    assert page.escape()
    click(page.clear)
    page.set_data(payload(ready=False, pending="another-synthetic-marker", rows=[]))
    assert not page.perform.isEnabled()
    page.perform.click()
    assert observed == []
    click(page.clear)
    click(page.perform)
    assert observed == [("clear", "another-synthetic-marker")]
    assert "Сбрасываем" in page.summary_title.text()


@pytest.mark.parametrize("width", [960, 568, 342])
def test_scroll_geometry_and_loading_empty_error_no_false_success(embedded, qapp, width):
    shell, page = embedded
    shell.resize(width, 535)
    page.set_loading("Проверяем доступность Apple…")
    qapp.processEvents()
    assert not page.refresh.isEnabled() and page.ledger.isHidden()
    page.set_error("Проверьте интернет и нажмите «Повторить».")
    assert page.refresh.text() == "Повторить" and page.refresh.isEnabled()
    assert page.rows.rowCount() == 0 and page.ledger.isHidden()
    page.set_data({"invalid": True})
    assert "неполный" in page.summary_detail.text()
    page.set_data(payload(ready=False, rows=[]))
    qapp.processEvents()
    assert page.ledger.isVisible() and page.empty.isVisible() and "локального ключа" in page.summary_title.text()
    assert not page.revoke.isVisible()
    page.set_data(payload(rows=[record(f"Станция проверки {i}", f"synth-id-{i:06x}") for i in range(12)]))
    qapp.processEvents()
    assert page.rows.verticalScrollBar().maximum() > 0
    assert page.rows.horizontalScrollBar().maximum() == 0
    assert page.rows.isColumnHidden(4) == (width < 700)
    assert page.rows.rowHeight(0) == 50
    assert page.content.width() == page.scroll.viewport().width() < page.sheet.width() <= shell.width()
    assert page.sheet.width() == min(850, shell.width())
    for control in (page.back, page.refresh, page.rows):
        assert control.mapTo(page, control.rect().bottomRight()).x() < page.width()
    page.rows.selectRow(0)
    click(page.revoke)
    assert page.confirmation.isVisible() and page.cancel.hasFocus()
    qapp.processEvents()
    assert page.perform.mapTo(page, page.perform.rect().bottomRight()).x() < width
    viewport = page.scroll.viewport()
    assert page.perform.mapTo(viewport, page.perform.rect().bottomRight()).y() < viewport.height()


def test_synthetic_offscreen_captures(embedded, qapp):
    output = environ.get("SIGNFLOW_CERTIFICATE_PREVIEWS")
    if not output:
        pytest.skip("Set SIGNFLOW_CERTIFICATE_PREVIEWS to save synthetic PNG states")
    destination = Path(output)
    assert destination.is_dir()
    shell, page = embedded

    def capture(name):
        qapp.processEvents()
        assert shell.grab().save(str(destination / f"{name}.png"))

    page.set_data(payload())
    capture("signflow-certificates-desktop")
    page.rows.selectRow(1)
    click(page.revoke)
    capture("signflow-certificates-confirm")
    shell.resize(568, 620)
    page.set_data(payload(ready=False, pending=PENDING))
    capture("signflow-certificates-compact")
    page.set_loading()
    capture("signflow-certificates-loading")
    page.set_error("Не удалось связаться с Apple. Проверьте подключение и повторите.")
    capture("signflow-certificates-error")
    page.set_data(payload(ready=False, rows=[]))
    capture("signflow-certificates-empty")
    assert date(-1) == date(10**20) == "—"


def test_main_window_jobs_keep_one_page_and_do_not_confuse_refresh_with_revoke(native, qapp, pump):
    window = native()  # isolated temporary catalogue; USB monitoring and saved-session restoration off
    window.resize(1280, 720)

    def capture(file):
        output = environ.get("SIGNFLOW_CERTIFICATE_PREVIEWS")
        if output:
            qapp.processEvents()
            assert window.grab().save(str(Path(output) / file))
    session = Mock(team="synthetic-certificate-team")
    session.certificates.side_effect = [
        payload(),
        RuntimeError("injected fake refresh failure after confirmed revocation"),
        payload(rows=[record("Вторая демо-запись", EXPIRED)]),
    ]
    window.service.session = session
    window._render()
    top_before = {widget for widget in qapp.topLevelWidgets() if widget.isVisible()}
    backdrop = window.grab()
    click(window.cert)
    pump(lambda: window.certificate_page is not None and not window.busy)
    page = window.certificate_page
    assert window.pages.currentWidget() is page and page.window() is window
    assert page.sheet.width() == 850
    assert page.sheet.layout().contentsMargins().left() == 25
    aligned_sheet = page.sheet.geometry()
    rendered = window.grab()
    scale = rendered.devicePixelRatio()
    before, after = backdrop.toImage(), rendered.toImage()
    edge = page.sheet.mapTo(window, QPoint())
    w, h = page.sheet.width(), page.sheet.height()
    for dx, dy in ((1, 1), (w - 2, 1), (1, h - 2), (w - 2, h - 2)):
        x, y = round((edge.x() + dx) * scale), round((edge.y() + dy) * scale)
        assert after.pixelColor(x, y) == before.pixelColor(x, y)
        assert after.pixelColor(x, y).name() != "#f6f7fa"
    for dx, dy in ((23, 3), (w - 24, 3), (23, h - 4), (w - 24, h - 4)):
        x, y = round((edge.x() + dx) * scale), round((edge.y() + dy) * scale)
        assert after.pixelColor(x, y).name() == "#f6f7fa"
    capture("signflow-main-certificate-light.png")
    assert {widget for widget in qapp.topLevelWidgets() if widget.isVisible()} == top_before
    page.rows.selectRow(0)
    capture("signflow-main-certificate-light-selected-row.png")
    click(page.revoke)
    session.revoke_certificate.assert_not_called()
    capture("signflow-main-certificate-light-confirm.png")
    QTest.keyClick(page.cancel, Qt.Key.Key_Escape)
    pump(lambda: not page.confirmation.isVisible())
    assert window.pages.currentWidget() is page
    session.revoke_certificate.assert_not_called()
    click(page.revoke)
    click(page.perform)
    pump(lambda: not window.busy)
    session.revoke_certificate.assert_called_once_with(ACTIVE)
    assert page.summary_title.text() == "Не удалось получить сертификаты"
    assert "Сертификат отозван." in page.summary_detail.text()
    assert page.rows.rowCount() == 0
    click(page.refresh)
    pump(lambda: not window.busy)
    assert page.rows.rowCount() == 1
    assert page.rows.item(0, 0).text() == "Вторая демо-запись"
    QTest.keyClick(page.refresh, Qt.Key.Key_Escape)
    pump(lambda: window.pages.currentWidget() is window.home_page)
    click(window.history_button)
    pump(lambda: window.library is not None and window.pages.currentWidget() is window.library)
    assert window.library.sheet.geometry() == aligned_sheet
    capture("signflow-main-history-untouched.png")
    window.navigate_home()
    window.resize(568, 620)
    session.certificates.side_effect = None
    session.certificates.return_value = payload()
    click(window.cert)
    pump(lambda: not window.busy and page.rows.rowCount() == 3)
    capture("signflow-main-certificate-light-compact.png")
