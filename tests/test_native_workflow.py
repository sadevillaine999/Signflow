import plistlib
from pathlib import Path
from unittest.mock import Mock
from zipfile import ZipFile

import pytest
from alembic import command
from alembic.config import Config
from PySide6.QtCore import QMimeData, QPoint, QPointF, QUrl, Qt
from PySide6.QtGui import QDragEnterEvent, QDropEvent
from PySide6.QtTest import QTest
from sqlalchemy import URL, create_engine, text

from app import history, quick, usb, vault
from app.catalog import Catalog


PHONE = {"Udid": "fake-native-usb-test", "ProductType": "iPhone15,2", "ProductVersion": "19.2", "ConnectionType": "USB"}
APP = {"CFBundleIdentifier": "org.invalid.signflow", "CFBundleShortVersionString": "1.2", "CFBundleVersion": "42"}


def ipa(path):
    with ZipFile(path, "w") as archive:
        archive.writestr("Payload/Test.app/Info.plist", plistlib.dumps({
            "CFBundleIdentifier": APP["CFBundleIdentifier"],
            "CFBundleShortVersionString": APP["CFBundleShortVersionString"],
            "CFBundleVersion": APP["CFBundleVersion"],
            "CFBundleName": "Синтетическая сборка",
        }))
        # Nothing gets signed or sent to real hardware: the bridge protocol is mocked.
        archive.writestr("Payload/Test.app/_CodeSignature/CodeResources", b"fixture")
        archive.writestr("Payload/Test.app/Test", b"fixture")
    return path


def mouse(button):
    QTest.mouseClick(button, Qt.MouseButton.LeftButton)


@pytest.mark.parametrize("confirm_version", ["42", "41"])
def test_real_window_ipa_drop_usb_verify_and_history(native, pump, tmp_path, monkeypatch, confirm_version):
    test_file = ipa(tmp_path / "Проект с длинным именем.ipa")
    calls = []

    def bridge(*args, **kwargs):
        calls.append(args)
        match args[0]:
            case "list":
                return [{"deviceList": [PHONE]}]
            case "install":
                return [{"msg": "installation successful"}]
            case "apps":
                return [[{**APP, "CFBundleVersion": confirm_version}]]
        raise AssertionError(args)

    monkeypatch.setattr(usb, "command", bridge)
    window = native(monitor_device=True)
    pump(lambda: bool(window.phone))
    assert not window.confirmed and window.phone == PHONE

    def mime_for(paths):
        mime = QMimeData()
        mime.setUrls([QUrl.fromLocalFile(str(path)) for path in paths])
        return mime

    position = QPoint(50, 50)
    rejected = mime_for([test_file, test_file])
    bad = QDragEnterEvent(position, Qt.DropAction.CopyAction, rejected, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
    window.dragEnterEvent(bad)
    assert not bad.isAccepted() and window.path is None

    mime = mime_for([test_file])
    entering = QDragEnterEvent(position, Qt.DropAction.CopyAction, mime, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
    window.dragEnterEvent(entering)
    assert entering.isAccepted()
    drop = QDropEvent(QPointF(position), Qt.DropAction.CopyAction, mime, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
    window.dropEvent(drop)
    pump(lambda: not window.busy and window.path is not None)
    assert drop.isAccepted() and window.path == test_file
    assert window.primary.isEnabled()
    mouse(window.primary)
    pump(lambda: not window.busy)
    install = next(args for args in calls if args[0] == "install")
    assert install[1] == "--udid=" + PHONE["Udid"]
    assert install[2].startswith("--path=" + str(window.service.folder))
    assert ("apps", "--udid=" + PHONE["Udid"]) in calls
    assert window.confirmed is (confirm_version == "42")
    rows = history.entries(window.service.catalog)
    if confirm_version == "42":
        assert len(rows) == 1
        assert rows[0].source_name == test_file.name
        assert rows[0].device == history.fingerprint(PHONE["Udid"])
        assert "подтверждена" in window.status.text()
    else:
        assert not rows
        assert "версию" in window.status.text() and window.message_kind == "error"


def test_device_absence_and_bad_ipa_do_not_start_install(native, pump, tmp_path, monkeypatch):
    bridge = Mock(return_value=[{"deviceList": []}])
    monkeypatch.setattr(usb, "command", bridge)
    window = native(monitor_device=True)
    pump(lambda: window.connection.text() == "iPhone не подключён")
    corrupt = tmp_path / "broken.ipa"
    corrupt.write_bytes(b"not an IPA")
    assert window.select(corrupt)
    pump(lambda: not window.busy)
    assert window.path is None and window.message_kind == "error"
    assert window.select(ipa(tmp_path / "valid.ipa"))
    pump(lambda: not window.busy)
    assert window.path and not window.primary.isEnabled()
    assert all(call.args[0] == "list" for call in bridge.call_args_list)
    assert not history.entries(window.service.catalog)


def test_existing_003_catalog_and_history_migrate_without_guessing_filename(tmp_path):
    folder = tmp_path / "legacy"
    folder.mkdir()
    original = ipa(folder / "old-archive.ipa")
    with original.open("rb") as stream:
        digest = history.file_digest(stream, "sha256").hexdigest()
    engine = create_engine(URL.create("sqlite", database=str(folder / "catalog.db")))
    config = Config()
    config.set_main_option("script_location", str(Path(quick.__file__).with_name("migrations")))
    with engine.begin() as conn:
        config.attributes["connection"] = conn
        command.upgrade(config, "003")
        conn.execute(text("""
            INSERT INTO ipa_files(id,name,bundle_id,version,build,file_name,size,sha256)
            VALUES (101,'Архивное название','org.invalid.signflow','1.2','42','old-archive.ipa',:size,:digest)
        """), {"size": original.stat().st_size, "digest": digest})
        conn.execute(text("""
            INSERT INTO installations(id,build_id,device,team,expires)
            VALUES (102,101,'fixture-usb','fixture-team','2029-01-02T00:00:00+00:00')
        """))
    engine.dispose()

    catalog = Catalog(folder)
    row, = history.entries(catalog)
    assert (row.id, row.build_id, row.name, row.file_name, row.team) == (102, 101, "Архивное название", "old-archive.ipa", "fixture-team")
    assert row.source_name is None and row.sha256 == digest
    external = tmp_path / "Переоткрытый IPA.ipa"
    external.write_bytes(original.read_bytes())
    # Choosing the same content gives the filename, never the temporary source path.
    bid, archived, meta = history.archive(catalog, external)
    assert bid == 101 and archived == original and meta.build == "42"
    row, = history.entries(catalog)
    assert row.source_name == external.name
    assert str(tmp_path) not in row.source_name
    assert original.read_bytes() == external.read_bytes()
    with catalog.engine.connect() as conn:
        assert conn.scalar(text("SELECT version_num FROM alembic_version")) == "004"
    catalog.engine.dispose()


def test_apple_steps_and_dpapi_remember_then_logout(tmp_path, monkeypatch):
    events = iter([
        {"event": "code", "sms": True},
        {"event": "teams", "items": [{"id": "test-team", "name": "Test"}]},
        {"event": "ready", "team": "test-team", "resume": {"token": "test-only", "adsid": "test", "duration": 2, "expiry": 9}},
    ])
    sessions = []
    exchanges = []

    class FakeSession:
        def __init__(self):
            self.team = None
            self.closed = False
            sessions.append(self)

        def exchange(self, request):
            exchanges.append(dict(request))
            event = next(events)
            if event["event"] == "ready":
                self.team = event["team"]
            return event

        def close(self):
            self.closed = True

    monkeypatch.setattr(quick, "Session", FakeSession)
    installer = quick.Installer(tmp_path)
    installer.open()
    credentials = {"email": "example@example.invalid", "password": "transient_test"}
    code = {"code": "123456"}
    assert installer.start_login(credentials, remember=True).kind == "code"
    assert not credentials
    assert installer.login_step(code).teams == (("test-team", "Test"),)
    assert not code
    result = installer.login_step({"team": "test-team"})
    assert result.kind == "ready" and result.team == "test-team"
    assert installer.account == "example@example.invalid"
    encrypted = installer.auth_file.read_bytes()
    assert b"test-only" not in encrypted and b"transient_test" not in encrypted
    assert set(vault.load(installer.auth_file)) == {"email", "team", "resume"}
    installer.logout(forget=True)
    assert not installer.auth_file.exists() and sessions[0].closed and not installer.team
    installer.close()


def test_existing_session_and_same_device_reinstall(native, pump, tmp_path, monkeypatch):
    session = Mock(team="test-team")

    def exchange(data):
        assert data["team"] == "test-team" and "password" not in data
        return {"event": "ready", "team": "test-team", "resume": data["resume"]}

    session.exchange.side_effect = exchange
    session.install.side_effect = lambda path, _: (quick.read_ipa(path), "2029-01-02T00:00:00+00:00")
    monkeypatch.setattr(quick, "Session", lambda: session)
    monkeypatch.setattr(usb, "device", lambda: PHONE)
    folder = tmp_path / "existing-test-profile"
    folder.mkdir()
    vault.save(folder / "session.bin", "test@example.invalid", {"token": "qa", "adsid": "qa", "duration": 2, "expiry": 9}, "test-team")
    installer = quick.Installer(folder)
    window = native(installer=installer, monitor_device=True, restore_saved=True)
    pump(lambda: bool(window.phone and window.service.team))
    assert window.account.accessibleName() == "Выйти из Apple ID"
    original = ipa(tmp_path / "Выбранный оригинал.ipa")
    window.select(original)
    pump(lambda: not window.busy)
    mouse(window.primary)
    pump(lambda: not window.busy)
    assert len(window.rows) == 1 and window.rows[0].team == "test-team"
    original.unlink()
    mouse(window.history_button)
    window.library.open_file(window.rows[0].build_id)
    action, _, first = window.library._detail_buttons[0]
    assert action.isEnabled()
    mouse(action)
    pump(lambda: not window.busy)
    assert session.install.call_count == 2 and len(window.rows) == 2
    assert {row.sha256 for row in window.rows} == {first.sha256}
    assert (folder / first.file_name).is_file()
    assert window.resign_reason(first) == ""
    window.phone = {**PHONE, "Udid": "other-synthetic-phone"}
    assert "тот" in window.resign_reason(first) or "который" in window.resign_reason(first)


def test_native_advanced_catalog_and_embedded_certificate_request(native, qapp, pump, tmp_path, monkeypatch):
    from app.desktop import Window

    window = native()
    source = ipa(tmp_path / "Локальный каталог.ipa")
    monkeypatch.setattr("app.desktop.QFileDialog.getOpenFileName", lambda *args: (str(source), ""))
    mouse(window.settings_button)
    settings = window.settings
    assert isinstance(settings, Window) and window.pages.currentWidget() is settings
    assert settings.window() is window and not settings.isWindow()
    assert window.windowTitle() == "Signflow"
    pump(lambda: not settings.busy)
    mouse(settings.add_ipa)
    pump(lambda: not settings.busy)
    assert settings.tree.rowCount() == 1
    assert settings.selected()[0] == window.service.catalog.builds()[0].id
    assert not settings.sign_button.isEnabled() and not settings.export_button.isEnabled()
    mouse(settings.close_btn)
    assert window.pages.currentWidget() is window.home_page

    session = Mock(team="test-team")
    session.certificates.return_value = {
        "items": [{"machine": "Signflow test", "issued": 1700000000, "expires": 1800000000, "serial": "SYNTHETIC-CERT"}],
        "matched": True, "key": True, "pending": None,
    }
    window.service.session = session
    window._render()
    before = {widget for widget in qapp.topLevelWidgets() if widget.isVisible()}
    mouse(window.cert)
    pump(lambda: window.certificate_page is not None and not window.busy)
    page = window.certificate_page
    assert window.pages.currentWidget() is page
    assert not page.isWindow() and page.window() is window
    assert {widget for widget in qapp.topLevelWidgets() if widget.isVisible()} == before
    assert qapp.activeModalWidget() is None
    session.certificates.assert_called_once_with()
    session.revoke_certificate.assert_not_called()
    page.back_requested.emit()
    assert window.pages.currentWidget() is window.home_page

def test_inline_confirm_revoke_then_refresh_failure_and_failed_logout(native, qapp, pump, monkeypatch):
    from app import certificates

    window = native()
    serial = "SYNTHETIC-DEVELOPMENT-CERT-92E5A042"
    session = Mock(team="test-team")
    session.certificates.side_effect = [
        {"items": [{"machine": "Signflow test", "issued": 1700000000,
                    "expires": 1800000000, "serial": serial}],
         "matched": True, "key": True, "pending": None},
        ValueError("Synthetic list refresh failure"),
    ]
    window.service.session = session
    window._render()
    mouse(window.cert)
    pump(lambda: not window.busy and window.certificate_page is not None)
    page = window.certificate_page
    page.rows.selectRow(0)
    mouse(page.revoke)
    assert page.confirmation.isVisible() and qapp.activeModalWidget() is None
    session.revoke_certificate.assert_not_called()
    mouse(page.perform)
    pump(lambda: not window.busy)
    session.revoke_certificate.assert_called_once_with(serial)
    assert page.summary_title.text() == "Не удалось получить сертификаты"
    assert "Сертификат отозван." in page.summary_detail.text()
    assert window.pages.currentWidget() is page

    # A directory simulates an unlink failure without touching any real token.
    window.service.auth_file.mkdir()
    monkeypatch.setattr(certificates, "confirm", lambda *args: True)
    mouse(window.account)
    pump(lambda: not window.busy and window.certificate_page is None)
    assert window.pages.currentWidget() is window.home_page
    assert not window.service.team and window.message_kind == "error"
    session.close.assert_called_once()
