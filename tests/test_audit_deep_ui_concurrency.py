"""Independent strictly-typed deep Qt UI, concurrency & desktop tests (Campaign 4 Suite M)."""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from zipfile import ZipFile

import pytest
from PySide6.QtCore import QEvent, QItemSelectionModel, QObject, QPoint, Qt, QVariantAnimation
from PySide6.QtWidgets import QScrollBar

import desktop
from app.installer import Installer
from app.storage.catalog import Catalog
from app.integrations.apple_driver import DriverStatus
from app.integrations.devices import DeviceInfo, InstalledApp
from app.ui import jobs as jobs_mod
from app.ui.components.phone import Horizon
from app.ui.jobs import Jobs, error_message
from app.ui.main_window import CONNECT_HINT, MainWindow
from app.ui.pages import devices as devices_page_mod
from app.ui.pages.devices import DevicePage
from app.ui.pages.library import size_of
from app.ui.pages.settings import Window as SettingsWindow


class _MockDeviceController:
    def __init__(
        self,
        profile_dir: Path,
        *,
        overview_gate: threading.Event | None = None,
        uninstall_succeed_refresh_fail: bool = False,
        fail_wifi_toggle: bool = False,
    ) -> None:
        self.local: Installer = Installer(profile_dir)
        self.wifi_enabled: bool = False
        self.probe: Callable[[], dict[str, Any] | None] = lambda: None
        self.overview_gate: threading.Event | None = overview_gate
        self.uninstall_succeed_refresh_fail: bool = uninstall_succeed_refresh_fail
        self.fail_wifi_toggle: bool = fail_wifi_toggle
        self.driver: DriverStatus = DriverStatus(
            usbmuxd_ready=True,
            service_status="missing",
            bonjour_status="running",
            driver_installed=True,
            driver_kind="appleusb_winusb",
            apple_store_installed=False,
            itunes_installed=False,
            usb_devices=(),
            recommended_action="ready",
            summary="Встроенная служба Signflow активна.",
            mux_mode="embedded",
            mux_address="127.0.0.1:27015",
        )
        self.devices_list: tuple[DeviceInfo, ...] = (
            DeviceInfo(
                udid="UDID-A",
                connection_type="USB",
                mux_device_id=1,
                device_name="Phone A",
                product_type="iPhone16,2",
                model_name="iPhone 15 Pro Max",
                product_version="18.3",
                build_version="22D60",
                paired=True,
                trusted=True,
                pair_status="trusted",
                wifi_sync_enabled=False,
                battery_level=80,
                battery_charging=False,
                disk_total_bytes=128 * 1024**3,
                disk_free_bytes=32 * 1024**3,
                developer_mode_enabled=False,
            ),
        )
        self.apps: tuple[InstalledApp, ...] = (
            InstalledApp("com.test.app", "Test App", "1.0", "1"),
        )
        self.pair_raises: bool = False

    def set_wifi_enabled(self, enabled: bool) -> None:
        if self.fail_wifi_toggle:
            raise RuntimeError("boom")
        self.wifi_enabled = enabled

    def ensure_usbmux(self) -> str:
        return "127.0.0.1:27015"

    def driver_status(self) -> DriverStatus:
        return self.driver

    def devices_overview(self, *, usb_only: bool = False) -> tuple[DeviceInfo, ...]:
        if self.overview_gate is not None:
            self.overview_gate.wait(timeout=3.0)
        return self.devices_list

    def pair_device(self, udid: str) -> Any:
        if self.pair_raises:
            raise RuntimeError("pair failed")
        return SimpleNamespace(udid=udid, host_id="H", trusted=True)

    def list_device_apps(self, _udid: str, _transport: str = "USB") -> tuple[InstalledApp, ...]:
        if self.uninstall_succeed_refresh_fail and not self.apps:
            raise OSError("wifi drop")
        return self.apps

    def uninstall_device_app(self, _udid: str, _transport: str, _bundle_id: str) -> None:
        self.apps = ()

    def __getattr__(self, name: str) -> Any:
        return getattr(self.local, name)


def test_m01_poll_timer_survives_device_page_refresh_and_error(
    native: Callable[..., Any], pump: Callable[..., None], tmp_path: Path
) -> None:
    gate = threading.Event()
    controller = _MockDeviceController(tmp_path / "m01", overview_gate=gate)
    gate.set()
    window: MainWindow = native(installer=controller, monitor_device=True)
    pump(lambda: window.poll_timer.isActive())

    # Block next devices_overview on gate, open DevicePage, simulate timer firing while busy, then release.
    gate.clear()
    window._open_devices()
    assert window.device_page is not None and window.device_page.busy is True
    window.poll_timer.stop()
    window._probe()  # Called while device_page.busy == True.
    assert not window.poll_timer.isActive() and not window._probing
    gate.set()
    pump(lambda: window.device_page is not None and not window.device_page.busy)
    assert window.poll_timer.isActive() or window._probing, (
        "poll_timer died permanently after DevicePage refresh while timer fired during busy"
    )

    # Also test refresh_home=True failure path (_device_pair error).
    window.poll_timer.stop()
    controller.pair_raises = True
    window._device_pair("UDID-A")
    pump(lambda: window.device_page is not None and not window.device_page.busy)
    assert window.poll_timer.isActive() or window._probing, (
        "poll_timer died permanently after failed DevicePage action"
    )


def test_m02_device_page_clears_confirm_bar_on_disconnect_hide_and_busy(qapp: Any) -> None:
    page = DevicePage()
    dev_a = DeviceInfo(
        "UDID-A", "USB", 1, "Phone A", "iPhone16,2", "iPhone 15 Pro Max", "18.3", "22D60",
        True, True, "trusted", False, 80, False, 100, 50, False,
    )
    dev_b = replace(dev_a, udid="UDID-B", device_name="Phone B", mux_device_id=2)
    app1 = InstalledApp("com.test.one", "One", "1.0", "1")
    power_emits: list[tuple[str, str, str]] = []
    page.power_requested.connect(lambda u, t, c: power_emits.append((u, t, c)))

    page.set_devices([dev_a, dev_b])
    page.set_apps([app1])
    page.show()
    qapp.processEvents()

    page.shutdown_btn.click()
    assert page.confirm_bar.isVisible()

    # Disconnecting dev_a must clear confirm_bar and block stale signal emit.
    page.set_devices([dev_b])
    assert not page.confirm_bar.isVisible()
    page.confirm_accept.click()
    assert power_emits == []

    # set_busy(True) and hide() must also clear confirm_bar.
    page.shutdown_btn.click()
    assert page.confirm_bar.isVisible()
    page.set_busy(True)
    assert not page.confirm_bar.isVisible()
    page.set_busy(False)
    page.shutdown_btn.click()
    assert page.confirm_bar.isVisible()
    page.hide()
    qapp.processEvents()
    assert not page.confirm_bar.isVisible()
    page.close()
    page.deleteLater()


def test_m03_close_event_disables_pages_and_handles_already_closed_jobs(
    qapp: Any, pump: Callable[..., None], tmp_path: Path
) -> None:
    gate = threading.Event()
    controller = _MockDeviceController(tmp_path / "m03a")
    controller.probe = lambda: (gate.wait(timeout=2.0), None)[1]
    window = MainWindow(tmp_path / "m03a-prof", installer=controller, monitor_device=False, restore_saved=False)
    window.show()
    pump(lambda: window.catalog_loaded and not window.busy)
    window._settings()
    assert window.settings is not None
    pump(lambda: window.settings is not None and not window.busy)

    # Hold _probe in flight while initiating closeEvent.
    window.monitor_device = True
    window._probe()
    assert window._probing is True
    window.close()
    assert window._closing is True
    assert not window.pages.isEnabled(), "pages must be disabled while shutdown is queued"
    gate.set()
    pump(lambda: window._exit_ready)
    window.deleteLater()
    qapp.processEvents()

    # Part B: closing when Jobs is already closed must NOT raise RuntimeError or leave unclosable window.
    window2 = MainWindow(tmp_path / "m03b-prof", monitor_device=False, restore_saved=False)
    window2.show()
    pump(lambda: window2.catalog_loaded and not window2.busy)
    window2.jobs.close()
    window2.close()
    assert window2._exit_ready is True
    assert not window2.isVisible()
    window2.deleteLater()
    qapp.processEvents()


def test_m04_jobs_nonblocking_close_destruction_and_ui_busy_rollback(
    qapp: Any, tmp_path: Path
) -> None:
    parent = QObject()
    jobs = Jobs(parent)
    parent.deleteLater()
    qapp.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    qapp.processEvents()
    assert jobs.is_closed() is True

    # Non-blocking close(wait=False) returns rapidly despite blocked worker.
    release = threading.Event()
    jobs2 = Jobs(None)
    started = threading.Event()

    def _blocked_work() -> None:
        started.set()
        release.wait(timeout=3.0)

    jobs2.run(_blocked_work, lambda _f: None)
    assert started.wait(timeout=1.0)
    t0 = time.monotonic()
    jobs2.close(wait=False)
    elapsed = time.monotonic() - t0
    release.set()
    assert elapsed < 0.5, f"Jobs.close(wait=False) blocked for {elapsed:.2f}s"

    # Settings._run on closed Jobs must roll back busy=False.
    cat = Catalog(tmp_path / "m04-cat")
    try:
        settings = SettingsWindow(None, cat, jobs2)
        with pytest.raises(RuntimeError):
            settings._run(lambda: None, "ok")
        assert settings.busy is False
        settings.deleteLater()
    finally:
        cat.close()


def test_m05_startup_survives_usbmux_error_and_start_login_releases_lock(
    qapp: Any, pump: Callable[..., None], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(Installer, "ensure_usbmux", lambda _self: (_ for _ in ()).throw(RuntimeError("mux down")))
    ready_fired = {"ok": False}
    window = MainWindow(tmp_path / "m05-prof", monitor_device=True, restore_saved=False)
    try:
        window.ready.connect(lambda: ready_fired.__setitem__("ok", True))
        window.show()
        pump(lambda: window.catalog_loaded and not window.busy)
        assert ready_fired["ok"] is True
        assert "недоступна" not in window.status.text().casefold()
    finally:
        window.close()
        pump(lambda: window._exit_ready)
        window.deleteLater()
        qapp.processEvents()

    # Installer.start_login must NOT hold Installer._lock while Session() spawns subprocess.
    inst = Installer(tmp_path / "m05-lock")
    entered = threading.Event()
    proceed = threading.Event()

    class _SlowSession:
        def __init__(self) -> None:
            entered.set()
            proceed.wait(timeout=3.0)
            self.team = None

        def exchange(self, _req: dict[str, Any]) -> dict[str, str]:
            return {"event": "closed"}

        def close(self) -> None:
            pass

    monkeypatch.setattr("app.installer.Session", _SlowSession)
    t = threading.Thread(
        target=lambda: inst.start_login({"email": "a@example.com", "password": "pw"}, remember=False),
        daemon=True,
    )
    t.start()
    assert entered.wait(timeout=1.0)
    t0 = time.monotonic()
    _ = inst.team
    lock_wait = time.monotonic() - t0
    proceed.set()
    t.join(timeout=2.0)
    inst.close()
    assert lock_wait < 0.05, f"Installer.team blocked on Installer._lock during Session spawn ({lock_wait:.3f}s)"


def test_m06_device_page_layout_a11y_sanitization_partial_refresh_and_busy_guards(
    native: Callable[..., Any], pump: Callable[..., None], qapp: Any, tmp_path: Path
) -> None:
    controller = _MockDeviceController(tmp_path / "m06", uninstall_succeed_refresh_fail=True)
    window: MainWindow = native(installer=controller, monitor_device=False)

    # Logged-in nav bar at 680x600 must fit without horizontal clipping.
    controller.local.session = SimpleNamespace(team="TEAM-12345", account="dev@example.com")
    window.resize(680, 600)
    window._render()
    qapp.processEvents()
    central_layout = window.centralWidget().layout()
    assert central_layout is not None
    assert central_layout.minimumSize().width() <= 680
    assert window.history_button.geometry().right() <= window.centralWidget().rect().right()

    # Open DevicePage at minimum window size 568x560 with an 80-char device name.
    window.resize(568, 560)
    window._open_devices()
    pump(lambda: window.device_page is not None and not window.device_page.busy)
    page = window.device_page
    assert page is not None

    long_dev = replace(
        controller.devices_list[0],
        device_name="X\nFake\u202eAlert " + ("Y" * 70),
        wifi_sync_enabled=True,
    )
    page.set_devices([long_dev])
    qapp.processEvents()
    assert "\n" not in page.device_summary.text() and "\u202e" not in page.device_summary.text()
    assert page.scroll.horizontalScrollBar().maximum() == 0, (
        f"DevicePage overflowed horizontally: max={page.scroll.horizontalScrollBar().maximum()}"
    )

    # A11y & QSS checks.
    assert 'QPushButton[destructive="true"]:disabled' in devices_page_mod.STYLE
    assert ":focus" in devices_page_mod.STYLE
    assert page.apps_table.tabKeyNavigation() is False
    assert bool(page.accessibleName()) and bool(page.apps_table.accessibleName())

    # restart_or_check action must still display start_service_btn.
    page.set_driver_status(
        DriverStatus(
            usbmuxd_ready=False,
            service_status="missing",
            bonjour_status="missing",
            driver_installed=True,
            driver_kind="usbaapl64",
            apple_store_installed=False,
            itunes_installed=False,
            usb_devices=(),
            recommended_action="restart_or_check",
            summary="Check USB.",
        )
    )
    assert not page.start_service_btn.isHidden()

    # Untrusting device clears stale apps table; Network device blocks _emit_pair/_emit_wifi_sync.
    page.set_apps([InstalledApp("com.test.app", "Demo", "1.0", "1")])
    assert page.apps_table.rowCount() == 1
    assert page.apps_table.item(0, 0).toolTip() == "Demo"
    del_btn = page.apps_table.cellWidget(0, 3)
    assert del_btn is not None and "Demo" in del_btn.accessibleName()
    page.set_devices([replace(controller.devices_list[0], trusted=False, paired=False, pair_status="unpaired")])
    assert page.apps_table.rowCount() == 0

    # Network device blocks USB-only _emit_pair / _emit_wifi_sync.
    net_pair_emits: list[str] = []
    page.pair_requested.connect(net_pair_emits.append)
    page.set_devices([replace(controller.devices_list[0], connection_type="Network")])
    page._emit_pair()
    page._emit_wifi_sync()
    assert net_pair_emits == []

    # Successful uninstall + failing post-refresh must report uninstall success (not failure) & clear app.
    page.set_devices(controller.devices_list)
    page.set_apps([InstalledApp("com.test.app", "Demo", "1.0", "1")])
    window._device_uninstall_app("UDID-A", "USB", "com.test.app")
    pump(lambda: not page.busy)
    assert "удален" in page.feedback_label.text().casefold()
    assert "не удалось удалить" not in page.feedback_label.text().casefold()
    assert page.apps_table.rowCount() == 0

    # While DevicePage is busy: _settings() blocked, closeEvent writes wait text to feedback_label,
    # and navigation home keeps devices_button enabled.
    page.set_busy(True, "Working...")
    window._settings()
    assert window.pages.currentWidget() is page and window.settings is None
    window.close()
    assert page.feedback_label.isVisible() and "закрыть" in page.feedback_label.text().casefold()
    window.navigate_home()
    assert window.devices_button.isEnabled() is True
    page.set_busy(False)


def test_m07_certificates_heading_settings_selected_desktop_cli_and_misc_ui(
    native: Callable[..., Any], pump: Callable[..., None], qapp: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # 1. CertificatePage heading reset on list failure after prior revoke failure.
    controller = _MockDeviceController(tmp_path / "m07")
    fail_mode = {"fail": True}

    def _certs(action: str = "list", value: object = None) -> dict[str, Any]:
        if fail_mode["fail"]:
            raise OSError("timeout")
        return {"event": "certificates", "items": [], "key": True, "matched": False, "pending": ""}

    controller.certificates = _certs  # type: ignore[method-assign]
    controller.local.session = SimpleNamespace(team="T1", account="a@example.com")
    window: MainWindow = native(installer=controller, monitor_device=False)
    window._render()

    fail_mode["fail"] = False
    window._open_certificates()
    pump(lambda: window.certificate_page is not None and window.certificate_page._phase != "loading")
    assert window.certificate_page is not None
    # Simulate failed revoke leaving _request == "revoke".
    fail_mode["fail"] = True
    window.certificate_page._request = "revoke"
    window._certificates("list")
    pump(lambda: window.certificate_page is not None and window.certificate_page._phase != "loading")
    assert window.certificate_page.summary_title.text() == "Не удалось получить сертификаты"

    # 2. Settings.selected() ignores unselected currentRow moved via Ctrl+Arrow.
    ipa_path = tmp_path / "dummy.ipa"
    with ZipFile(ipa_path, "w") as zf:
        zf.writestr(
            "Payload/App.app/Info.plist",
            __import__("plistlib").dumps(
                {
                    "CFBundleName": "App",
                    "CFBundleExecutable": "App",
                    "CFBundleIdentifier": "org.test.sel",
                    "CFBundleVersion": "1",
                    "CFBundleShortVersionString": "1.0",
                }
            ),
        )
    cat = Catalog(tmp_path / "sel-cat")
    try:
        cat.add(ipa_path)
        cat_b2 = tmp_path / "dummy2.ipa"
        with ZipFile(cat_b2, "w") as zf:
            zf.writestr(
                "Payload/App2.app/Info.plist",
                __import__("plistlib").dumps(
                    {
                        "CFBundleName": "App2",
                        "CFBundleExecutable": "App2",
                        "CFBundleIdentifier": "org.test.sel2",
                        "CFBundleVersion": "1",
                        "CFBundleShortVersionString": "1.0",
                    }
                ),
            )
        cat.add(cat_b2)
        jobs = Jobs(None)
        sw = SettingsWindow(None, cat, jobs)
        sw.present()
        pump(lambda: not sw.busy)
        assert sw.tree.rowCount() == 2
        sw.tree.selectRow(0)
        sw.tree.setCurrentCell(1, 0, QItemSelectionModel.SelectionFlag.NoUpdate)
        assert sw.selected() is None
        jobs.close()
        sw.deleteLater()
    finally:
        cat.close()

    # 3. desktop.main(["--self-check"]) returns 2 without launching GUI, and restores QT_QPA_PLATFORM.
    with monkeypatch.context() as mp:
        mp.setattr(desktop, "make_app", lambda _a: (_ for _ in ()).throw(AssertionError("must not launch GUI")))
        assert desktop.main(["--self-check"]) == 2
        assert desktop.main(["--self-check", ""]) == 2
    before_qpa = os.environ.get("QT_QPA_PLATFORM")
    monkeypatch.setenv("QT_QPA_PLATFORM", "windows")
    # Trigger early error inside self_check with invalid app failure to ensure env always restores.
    with monkeypatch.context() as mp:
        mp.setattr(desktop, "make_app", lambda _a: qapp)
        mp.setattr(desktop, "MainWindow", lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("stop")))
        with pytest.raises(RuntimeError):
            desktop.self_check(tmp_path / "sc.json")
        assert os.environ.get("QT_QPA_PLATFORM") == "windows"
    if before_qpa is not None:
        os.environ["QT_QPA_PLATFORM"] = before_qpa

    # 4. error_message rejects internal ValueError subclasses & preserves UAC cancel text.
    assert error_message(UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad"), "fallback") == "fallback"
    uac_msg = error_message(PermissionError("Запрос прав администратора отменён пользователем."), "fallback")
    assert "файл" not in uac_msg.casefold()

    # 5. Hidden Horizon does not run QVariantAnimation; library.size_of handles negative/NaN/bad values;
    #    _set_wifi_enabled error restores CONNECT_HINT; _begin("install") allocates _install_ticket & updates height.
    horizon = Horizon()
    horizon.hide()
    monkeypatch.setattr("app.ui.components.phone.animated", lambda: True)
    horizon.connected(True)
    assert horizon._motion.state() != QVariantAnimation.State.Running
    horizon.deleteLater()

    assert size_of(SimpleNamespace(size=-5)) == ""
    assert size_of(SimpleNamespace(size="nan")) == ""
    assert size_of(SimpleNamespace(size="not-a-number")) == ""

    controller.fail_wifi_toggle = True
    window.navigate_home()
    window._set_wifi_enabled(True)
    pump(lambda: not window.busy)
    assert window.device_details == CONNECT_HINT

    window.resize(568, 560)
    window._begin("install", "Ок")
    assert window._install_ticket is not None
    window._show_progress(window._install_ticket, "install", None)
    assert window.status.minimumHeight() >= max(0, window.status.heightForWidth(window._controls_width))
    window._finish("", "neutral")
