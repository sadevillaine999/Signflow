"""Settings and Home integration checks against a temporary Signflow catalog."""

import plistlib
from unittest.mock import Mock
from zipfile import ZipFile

import pytest
from PySide6.QtCore import QMimeData, QPoint, QPointF, QUrl, Qt
from PySide6.QtGui import QDragEnterEvent, QDropEvent
from PySide6.QtTest import QTest
from sqlalchemy import text

from app.integrations import usb
from app.packages.signing import inventory


def click(button):
    QTest.mouseClick(button, Qt.MouseButton.LeftButton)


def fixture_ipa(path, name="Тестовая сборка"):
    with ZipFile(path, "w") as archive:
        archive.writestr("Payload/Test.app/Info.plist", plistlib.dumps({
            "CFBundleIdentifier": "org.invalid.settings-qa", "CFBundleShortVersionString": "1.1",
            "CFBundleVersion": "113", "CFBundleName": name,
        }))
        archive.writestr("Payload/Test.app/Test", b"fixture, never installed")
    return path


def test_settings_is_an_embedded_light_page_and_can_close_with_escape(native, qapp, pump):
    window = native()
    window.resize(568, 560)
    before = {widget for widget in qapp.topLevelWidgets() if widget.isVisible()}
    click(window.settings_button)
    page = window.settings
    pump(lambda: not page.busy)
    assert window.pages.currentWidget() is page
    assert page.window() is window and not page.isWindow() and not page.sheet.isWindow()
    assert window.windowTitle() == "Signflow"
    assert page.sheet.width() <= 850 and page.close_btn.hasFocus()
    assert page.tree.isHidden() and page.empty.isVisible()
    assert qapp.activeModalWidget() is None
    assert {widget for widget in qapp.topLevelWidgets() if widget.isVisible()} == before
    assert page.scroll.horizontalScrollBar().maximum() == 0
    QTest.keyClick(page.close_btn, Qt.Key.Key_Escape)
    assert window.pages.currentWidget() is window.home_page and window.settings_button.hasFocus()
    assert (window.primary.width(), window.primary.height()) == (264, 48)
    assert window.replace.height() == 44 and window.settings_button.height() == 38
    assert window.primary.roundness == window.history_button.roundness == window.replace.roundness


def add_mock_inventory(engine, identifier, kind, label):
    with engine.begin() as conn:
        conn.execute(text("""
            INSERT INTO signing_assets(id,kind,label,expires,fingerprint,payload)
            VALUES (:id,:kind,:label,'2031-07-14T00:00:00+00:00',:fingerprint,:payload)
        """), {"id": identifier, "kind": kind, "label": label,
                "fingerprint": f"{identifier:064x}", "payload": b"synthetic-not-an-identity"})


def test_settings_native_picker_inline_password_escape_invalid_certificate_and_removal(native, pump, tmp_path, monkeypatch, qapp):
    window = native()
    add_mock_inventory(window.service.catalog.engine, 11, "cert", "Synthetic certificate A")
    add_mock_inventory(window.service.catalog.engine, 12, "cert", "Synthetic certificate B")
    invalid = tmp_path / "not-a-certificate.p12"
    invalid.write_bytes(b"synthetic malformed file")
    choose = Mock(side_effect=[("", ""), (str(invalid), ""), (str(invalid), "")])
    monkeypatch.setattr("app.ui.pages.settings.QFileDialog.getOpenFileName", choose)
    click(window.settings_button)
    page = window.settings
    pump(lambda: not page.busy)
    assert page.boxes["cert"].count() == 2
    assert page.boxes["cert"].currentData() == 11

    click(page.add_buttons["cert"])  # native chooser Cancel
    assert page.prompt.isHidden() and not page.busy
    assert choose.call_count == 1
    assert "p12" in choose.call_args.args[-1]

    click(page.add_buttons["cert"])
    assert page.prompt.isVisible() and page.password_field.hasFocus()
    assert qapp.activeModalWidget() is None
    assert not page.proceed.isEnabled()
    QTest.keyClicks(page.password_field, "test-only-cancel")
    assert page.proceed.isEnabled()
    QTest.keyClick(page.password_field, Qt.Key.Key_Escape)
    assert page.prompt.isHidden() and not page.password_field.text()
    assert page.add_buttons["cert"].hasFocus()
    assert window.pages.currentWidget() is page
    assert {row.id for row in inventory(window.service.catalog.engine)} == {11, 12}

    click(page.add_buttons["cert"])
    QTest.keyClicks(page.password_field, "synthetic-bad-password")
    QTest.keyClick(page.password_field, Qt.Key.Key_Return)
    pump(lambda: not page.busy)
    assert page.prompt.isHidden() and not page.password_field.text()
    assert page.status.objectName() == "settingsError" and page.status.text()
    assert {row.id for row in inventory(window.service.catalog.engine)} == {11, 12}

    page.boxes["cert"].setCurrentIndex(page.boxes["cert"].findData(12))
    click(page.delete_buttons["cert"])
    assert page.prompt.isVisible() and page.cancel.hasFocus()
    assert page.password_field.isHidden() and qapp.activeModalWidget() is None
    assert not page.boxes["cert"].isEnabled()
    assert {row.id for row in inventory(window.service.catalog.engine)} == {11, 12}
    click(page.cancel)
    assert page.prompt.isHidden()
    assert {row.id for row in inventory(window.service.catalog.engine)} == {11, 12}
    click(page.delete_buttons["cert"])
    click(page.proceed)
    pump(lambda: not page.busy)
    assert {row.id for row in inventory(window.service.catalog.engine)} == {11}
    assert page.status.text() == "Запись удалена."


def test_settings_preserves_selected_build_assets_and_sign_dispatch(native, pump, tmp_path, monkeypatch):
    window = native()
    catalog = window.service.catalog
    build_a = catalog.add(fixture_ipa(tmp_path / "a.ipa", "Сборка A"))
    build_b = catalog.add(fixture_ipa(tmp_path / "b.ipa", "Сборка B"))
    add_mock_inventory(catalog.engine, 11, "cert", "Synthetic dev A")
    add_mock_inventory(catalog.engine, 12, "cert", "Synthetic dev B")
    add_mock_inventory(catalog.engine, 21, "profile", "org.invalid.mock-profile A")
    add_mock_inventory(catalog.engine, 22, "profile", "org.invalid.mock-profile B")
    sign = Mock(return_value=tmp_path / "verified-output.ipa")
    monkeypatch.setattr("app.ui.pages.settings.sign", sign)
    click(window.settings_button)
    page = window.settings
    pump(lambda: not page.busy)
    assert page.selected()[0] in (build_a, build_b)
    for i in range(page.tree.rowCount()):
        if page.tree.item(i, 0).data(Qt.ItemDataRole.UserRole)[0] == build_a:
            page.tree.selectRow(i)
            break
    page.boxes["cert"].setCurrentIndex(page.boxes["cert"].findData(12))
    page.boxes["profile"].setCurrentIndex(page.boxes["profile"].findData(22))
    assert page.sign_button.isEnabled() and not page.export_button.isEnabled()
    click(page.close_btn)
    click(window.settings_button)
    pump(lambda: not page.busy)
    assert page is window.settings and page.selected()[0] == build_a
    assert page.boxes["cert"].currentData() == 12 and page.boxes["profile"].currentData() == 22

    click(page.sign_button)
    assert page.password_field.hasFocus() and sign.call_count == 0
    QTest.keyClicks(page.password_field, "synthetic-manual-password")
    click(window.history_button)
    assert page.prompt.isHidden() and not page.password_field.text() and sign.call_count == 0
    click(window.settings_button)
    pump(lambda: not page.busy)
    click(page.sign_button)
    QTest.keyClicks(page.password_field, "synthetic-manual-password")
    click(page.proceed)
    pump(lambda: not page.busy)
    sign.assert_called_once_with(catalog.engine, catalog.folder, build_a, 12, 22, b"synthetic-manual-password")
    assert "Подпись проверена" in page.status.text()


@pytest.mark.parametrize("route", ["picker", "drop"])
def test_explicit_bad_ipa_replacement_disarms_old_install_but_picker_cancel_keeps_it(native, pump, tmp_path, monkeypatch, route):
    phone = {"Udid": "only-a-test-device", "ProductVersion": "19.2", "ProductType": "iPhone15,2", "ConnectionType": "USB"}
    monkeypatch.setattr(usb, "device", lambda: phone)
    first = fixture_ipa(tmp_path / "a.ipa")
    invalid = tmp_path / "сломанный.ipa"
    invalid.write_bytes(b"intentionally broken synthetic IPA")
    chooser = Mock(side_effect=[(str(first), ""), ("", ""), (str(invalid), "")])
    monkeypatch.setattr("app.ui.main_window.QFileDialog.getOpenFileName", chooser)
    window = native(monitor_device=True)
    forbidden_install = Mock(side_effect=AssertionError("automatic install should not start"))
    monkeypatch.setattr(window.service, "plan", forbidden_install)
    pump(lambda: window.phone is not None)
    click(window.primary)
    pump(lambda: window.path == first and not window.busy)
    assert window.primary.text() == "Установить на iPhone" and window.primary.isEnabled()
    click(window.replace)
    assert window.path == first and window.metadata and not window.busy

    if route == "picker":
        click(window.replace)
    else:
        mime = QMimeData()
        mime.setUrls([QUrl.fromLocalFile(str(invalid))])
        point = QPoint(50, 50)
        enter = QDragEnterEvent(point, Qt.DropAction.CopyAction, mime, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
        window.dragEnterEvent(enter)
        assert enter.isAccepted()
        drop = QDropEvent(QPointF(point), Qt.DropAction.CopyAction, mime, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
        window.dropEvent(drop)
        assert drop.isAccepted()

    pump(lambda: not window.busy)
    assert window.path is None and window.metadata is None and not window.confirmed
    assert window.selection.isHidden()
    assert window.primary.text() == "Выбрать IPA" and window.primary.isEnabled() and window.replace.isHidden()
    assert window.message_kind == "error" and "IPA" in window.status.text() and "a.ipa" not in window.status.text()
    forbidden_install.assert_not_called()


def test_settings_native_save_cancel_and_extension_overwrite_confirmation(native, pump, tmp_path, monkeypatch, qapp):
    from hashlib import sha256

    window = native()
    catalog = window.service.catalog
    build = catalog.add(fixture_ipa(tmp_path / "source.ipa"))
    produced = b"synthetic exported payload, used only inside this test"
    (catalog.folder / "verified-output.ipa").write_bytes(produced)
    with catalog.engine.begin() as conn:
        conn.execute(text("""
            INSERT INTO signed_builds(build_id, certificate, profile, file_name, sha256)
            VALUES (:bid, 'synthetic identity', 'synthetic profile', 'verified-output.ipa', :sha)
        """), {"bid": build, "sha": sha256(produced).hexdigest()})
    target = tmp_path / "Сохранённая.ipa"
    target.write_bytes(b"earlier user fixture")
    choice = str(target.with_suffix(""))
    chooser = Mock(side_effect=[("", ""), (choice, ""), (choice, "")])
    monkeypatch.setattr("app.ui.pages.settings.QFileDialog.getSaveFileName", chooser)
    click(window.settings_button)
    page = window.settings
    pump(lambda: not page.busy)
    assert page.export_button.isEnabled() and page.selected() == (build, True)
    click(page.export_button)
    assert target.read_bytes() == b"earlier user fixture" and page.prompt.isHidden()
    click(page.export_button)
    assert page.prompt.isVisible() and page.cancel.hasFocus()
    assert qapp.activeModalWidget() is None
    QTest.keyClick(page.cancel, Qt.Key.Key_Escape)
    assert page.prompt.isHidden() and target.read_bytes() == b"earlier user fixture"
    click(page.export_button)
    click(page.proceed)
    pump(lambda: not page.busy)
    assert page.status.text() == "Подписанный IPA сохранён."
    assert target.read_bytes() == produced
