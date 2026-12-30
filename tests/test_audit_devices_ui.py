from __future__ import annotations

from collections.abc import Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest
from PySide6.QtCore import QPoint, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QLabel, QMessageBox

from app.integrations.apple_driver import DriverStatus, UsbHardwareDevice
from app.integrations.devices import DeviceInfo, InstalledApp
from app.installer import Installer
from test_native_workflow import PHONE


class _DeviceFakeController:
    def __init__(self, profile_path: Any) -> None:
        self.local: Installer = Installer(profile_path)
        self.wifi_enabled: bool = False
        self.probe: Mock = Mock(return_value=PHONE)
        self.driver: DriverStatus = DriverStatus(
            usbmuxd_ready=False,
            service_status="stopped",
            bonjour_status="running",
            driver_installed=True,
            driver_kind="appleusb_winusb",
            apple_store_installed=True,
            itunes_installed=False,
            usb_devices=(
                UsbHardwareDevice(
                    instance_id=r"USB\VID_05AC&PID_12A8\00008130",
                    vid="05AC",
                    pid="12A8",
                    mode="normal",
                ),
            ),
            recommended_action="start_service",
            summary="Служба Apple Mobile Device Service остановлена.",
        )
        self.devices_list: tuple[DeviceInfo, ...] = (
            DeviceInfo(
                udid=PHONE["Udid"],
                connection_type="USB",
                mux_device_id=1,
                device_name="Мишин iPhone",
                product_type="iPhone16,2",
                model_name="iPhone 15 Pro Max",
                product_version="18.3",
                build_version="22D60",
                paired=False,
                trusted=False,
                pair_status="unpaired",
                wifi_sync_enabled=None,
                battery_level=None,
                battery_charging=None,
                disk_total_bytes=None,
                disk_free_bytes=None,
                developer_mode_enabled=None,
            ),
        )
        self.apps: tuple[InstalledApp, ...] = (
            InstalledApp(
                bundle_id="org.example.demo",
                name="Demo App",
                version="1.0",
                build="10",
            ),
        )
        self.started_service_calls: int = 0
        self.installed_driver_calls: int = 0
        self.pair_calls: list[str] = []
        self.unpair_calls: list[str] = []
        self.wifi_sync_calls: list[tuple[str, bool]] = []
        self.dev_mode_calls: list[str] = []
        self.uninstall_calls: list[tuple[str, str, str]] = []
        self.power_calls: list[tuple[str, str, str]] = []

    def set_wifi_enabled(self, value: bool) -> None:
        self.wifi_enabled = value

    def driver_status(self) -> DriverStatus:
        return self.driver

    def start_apple_service(self) -> DriverStatus:
        self.started_service_calls += 1
        self.driver = DriverStatus(
            usbmuxd_ready=True,
            service_status="running",
            bonjour_status="running",
            driver_installed=True,
            driver_kind="appleusb_winusb",
            apple_store_installed=True,
            itunes_installed=False,
            usb_devices=self.driver.usb_devices,
            recommended_action="ready",
            summary="Подсистема подключения Apple готова.",
        )
        return self.driver

    def install_apple_driver(self) -> DriverStatus:
        self.installed_driver_calls += 1
        return self.start_apple_service()

    def devices_overview(self, *, usb_only: bool = False) -> tuple[DeviceInfo, ...]:
        return self.devices_list

    def pair_device(self, udid: str) -> Any:
        self.pair_calls.append(udid)
        self.devices_list = (
            DeviceInfo(
                udid=udid,
                connection_type="USB",
                mux_device_id=1,
                device_name="Мишин iPhone",
                product_type="iPhone16,2",
                model_name="iPhone 15 Pro Max",
                product_version="18.3",
                build_version="22D60",
                paired=True,
                trusted=True,
                pair_status="trusted",
                wifi_sync_enabled=False,
                battery_level=88,
                battery_charging=True,
                disk_total_bytes=256 * 1024**3,
                disk_free_bytes=64 * 1024**3,
                developer_mode_enabled=False,
            ),
        )
        return SimpleNamespace(udid=udid, host_id="HOST-1", trusted=True)

    def unpair_device(self, udid: str) -> None:
        self.unpair_calls.append(udid)

    def set_device_wifi_sync(self, udid: str, enabled: bool) -> Any:
        self.wifi_sync_calls.append((udid, enabled))
        cur = self.devices_list[0]
        self.devices_list = (
            DeviceInfo(
                udid=cur.udid,
                connection_type=cur.connection_type,
                mux_device_id=cur.mux_device_id,
                device_name=cur.device_name,
                product_type=cur.product_type,
                model_name=cur.model_name,
                product_version=cur.product_version,
                build_version=cur.build_version,
                paired=True,
                trusted=True,
                pair_status="trusted",
                wifi_sync_enabled=enabled,
                battery_level=88,
                battery_charging=True,
                disk_total_bytes=256 * 1024**3,
                disk_free_bytes=64 * 1024**3,
                developer_mode_enabled=True,
            ),
        )
        return SimpleNamespace(udid=udid, enabled=enabled)

    def reveal_developer_mode(self, udid: str) -> Any:
        self.dev_mode_calls.append(udid)
        return SimpleNamespace(udid=udid, revealed=True, enabled=False)

    def list_device_apps(self, _udid: str, _transport: str = "USB") -> tuple[InstalledApp, ...]:
        return self.apps

    def uninstall_device_app(self, udid: str, transport: str, bundle_id: str) -> None:
        self.uninstall_calls.append((udid, transport, bundle_id))
        self.apps = ()

    def device_power(self, udid: str, transport: str, command: str) -> None:
        self.power_calls.append((udid, transport, command))

    def __getattr__(self, name: str) -> Any:
        return getattr(self.local, name)


def test_dm_u01_devices_page_navigation_escape_and_568x560_layout_invariants(
    native: Callable[..., Any],
    pump: Callable[..., None],
    tmp_path: Any,
) -> None:
    controller = _DeviceFakeController(tmp_path / "c3-nav")
    window = native(installer=controller, monitor_device=True)
    controller.local.session = SimpleNamespace(team="TEAM-12345", account="dev@example.com")
    window.resize(568, 560)
    window._render()
    pump(lambda: window.cert.isVisible())

    assert hasattr(window, "devices_button")
    assert window.devices_button.isVisible()

    # Home page contracts remain intact.
    assert window.device_row.layout().count() == 2
    home_labels = " ".join(
        lbl.text() for lbl in window.home_page.findChildren(QLabel) if lbl.isVisible()
    )
    assert "Доверять" not in home_labels

    # All visible top nav buttons must fit inside 568px without clipping.
    for btn in (
        window.account,
        window.cert,
        window.devices_button,
        window.settings_button,
        window.history_button,
    ):
        assert btn.isVisible()
        pos = btn.mapTo(window, QPoint(0, 0))
        assert 0 <= pos.x()
        assert pos.x() + btn.width() <= window.width(), (
            f"Top nav button {btn.text() or btn.accessibleName()!r} clipped at "
            f"{pos.x() + btn.width()} > {window.width()}"
        )

    QTest.mouseClick(window.devices_button, Qt.MouseButton.LeftButton)
    pump(lambda: window.device_page is not None and window.pages.currentWidget() is window.device_page)
    page = window.device_page
    assert page is not None
    assert not page.isWindow()

    QTest.keyClick(page.close_btn, Qt.Key.Key_Escape)
    pump(lambda: window.pages.currentWidget() is window.home_page)


def test_dm_u02_devices_page_driver_actions_pair_wifi_devmode_apps_and_inline_confirm(
    native: Callable[..., Any],
    pump: Callable[..., None],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    def _no_modal(*_args: Any, **_kwargs: Any) -> int:
        raise AssertionError("QMessageBox modal dialog is forbidden on DevicePage")

    monkeypatch.setattr(QMessageBox, "question", _no_modal)
    monkeypatch.setattr(QMessageBox, "warning", _no_modal)

    controller = _DeviceFakeController(tmp_path / "c3-flow")
    window = native(installer=controller, monitor_device=True)
    QTest.mouseClick(window.devices_button, Qt.MouseButton.LeftButton)
    pump(
        lambda: window.device_page is not None
        and window.pages.currentWidget() is window.device_page
        and not window.device_page.busy
    )
    page = window.device_page
    assert page is not None

    # Service stopped -> start_service_btn shown and clickable.
    assert page.start_service_btn.isVisible()
    QTest.mouseClick(page.start_service_btn, Qt.MouseButton.LeftButton)
    pump(lambda: controller.started_service_calls == 1 and not page.busy)

    # Unpaired device displayed -> pair enabled, wifi_sync disabled.
    assert page.pair_btn.isEnabled()
    assert not page.wifi_sync_btn.isEnabled()

    # Click Pair -> becomes trusted -> battery/storage shown & wifi_sync/dev_mode enabled.
    QTest.mouseClick(page.pair_btn, Qt.MouseButton.LeftButton)
    pump(lambda: controller.pair_calls == [PHONE["Udid"]] and not page.busy)
    assert page.wifi_sync_btn.isEnabled()
    assert page.dev_mode_btn.isEnabled()

    # Toggle Wi-Fi sync ON.
    QTest.mouseClick(page.wifi_sync_btn, Qt.MouseButton.LeftButton)
    pump(lambda: controller.wifi_sync_calls == [(PHONE["Udid"], True)] and not page.busy)

    # Load user apps -> click Uninstall -> inline confirm_bar -> Cancel keeps, Confirm uninstalls.
    QTest.mouseClick(page.load_apps_btn, Qt.MouseButton.LeftButton)
    pump(lambda: page.apps_table.rowCount() == 1 and not page.busy)
    uninstall_btn = page.apps_table.cellWidget(0, 3)
    assert uninstall_btn is not None
    QTest.mouseClick(uninstall_btn, Qt.MouseButton.LeftButton)
    assert page.confirm_bar.isVisible()
    QTest.mouseClick(page.confirm_cancel, Qt.MouseButton.LeftButton)
    assert not page.confirm_bar.isVisible()
    assert controller.uninstall_calls == []

    QTest.mouseClick(uninstall_btn, Qt.MouseButton.LeftButton)
    assert page.confirm_bar.isVisible()
    QTest.mouseClick(page.confirm_accept, Qt.MouseButton.LeftButton)
    pump(
        lambda: controller.uninstall_calls == [(PHONE["Udid"], "USB", "org.example.demo")]
        and page.apps_table.rowCount() == 0
        and not page.busy
    )

    # Restart requires inline confirmation too.
    QTest.mouseClick(page.restart_btn, Qt.MouseButton.LeftButton)
    assert page.confirm_bar.isVisible()
    QTest.mouseClick(page.confirm_accept, Qt.MouseButton.LeftButton)
    pump(lambda: controller.power_calls == [(PHONE["Udid"], "USB", "restart")] and not page.busy)

    # Missing driver scenario shows install_driver_btn.
    controller.driver = DriverStatus(
        usbmuxd_ready=False,
        service_status="missing",
        bonjour_status="missing",
        driver_installed=False,
        driver_kind="none",
        apple_store_installed=False,
        itunes_installed=False,
        usb_devices=controller.driver.usb_devices,
        recommended_action="install_driver",
        summary="Драйвер Apple USB не установлен.",
    )
    QTest.mouseClick(page.refresh_btn, Qt.MouseButton.LeftButton)
    pump(lambda: not page.busy and page.install_driver_btn.isVisible())
