from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from PySide6.QtCore import QPoint, Qt, QVariantAnimation
from PySide6.QtGui import QAccessible
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QPushButton

from app.installer import Installer
from test_native_workflow import PHONE, ipa


NETWORK = {**PHONE, "ConnectionType": "Network"}


class SimulatedController:
    """Only transport is synthetic; the real shell/catalog/IPA inspection still run."""
    def __init__(self, path):
        self.local = Installer(path)
        self.wifi_enabled = False
        self.set_requests = []
        self.probe = Mock(return_value=PHONE)
        self.plan = Mock(return_value=SimpleNamespace(needs_password=False))
        self.cached_password = Mock(return_value=None)
        self.execute = Mock(return_value=SimpleNamespace(warning="", meta=SimpleNamespace(
            name="Сборка QA", version="1.2", build="42",
        )))

    def set_wifi_enabled(self, value):
        self.set_requests.append(value)
        self.wifi_enabled = value

    def __getattr__(self, name):
        return getattr(self.local, name)


def click(widget):
    QTest.mouseClick(widget, Qt.MouseButton.LeftButton)


def test_native_wifi_opt_in_stale_offline_and_verified_install_dispatch(native, pump, tmp_path):
    controller = SimulatedController(tmp_path / "wifi-profile")
    window = native(monitor_device=True, installer=controller)
    pump(lambda: window.phone == PHONE)
    assert window.device_chip.toolTip() == "По USB · iOS 19.2"
    assert window.wifi_toggle.text() == "Wi‑Fi"
    assert not window.wifi_toggle.isChecked()
    button = window.wifi_toggle
    assert isinstance(button, QPushButton) and button.isCheckable()
    assert button.focusPolicy() == Qt.FocusPolicy.StrongFocus
    assert QAccessible.queryAccessibleInterface(button).state().checkable
    def color(x, y=17):
        return button.grab().toImage().pixelColor(x, y).name()

    resting = color(3)
    off = button.grab().toImage()
    QTest.mousePress(button, Qt.MouseButton.LeftButton)
    assert button.isDown() and color(3) != resting
    QTest.mouseRelease(button, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier, QPoint(-3, -3))
    assert not button.isChecked() and not controller.set_requests
    assert not button.keyboard_focus
    assert button.accessibleName() == "Режим Wi‑Fi"
    assert "Применить" in window.wifi_toggle.toolTip()
    assert "одной сети" in window.wifi_toggle.toolTip()

    source = ipa(tmp_path / "fixture.ipa")
    assert window.select(source)
    pump(lambda: not window.busy)
    assert window.primary.isEnabled()

    controller.probe.return_value = NETWORK
    window.wifi_toggle.setFocus()
    QTest.keyClick(window.wifi_toggle, Qt.Key.Key_Space)
    assert window.phone is None and not window.primary.isEnabled()
    pump(lambda: window.phone == NETWORK and not window.busy)
    assert controller.set_requests == [True]
    assert window.wifi_toggle.hasFocus() and button.keyboard_focus
    assert window.wifi_toggle.isChecked() and window.wifi_toggle.text() == "Wi‑Fi"
    assert window.connection.text() == "iPhone по Wi‑Fi"
    assert QAccessible.queryAccessibleInterface(button).state().checked
    assert button.grab().toImage() != off
    assert window.device_chip.toolTip() == "По Wi‑Fi · iOS 19.2"
    assert window.device_chip.property("ready") is True
    assert window.primary.isEnabled()

    # Real click on Install, with explicit fake service: the exact verified object is sent.
    click(window.primary)
    assert not window.wifi_toggle.isEnabled()
    assert QAccessible.queryAccessibleInterface(button).state().disabled
    pump(lambda: window.confirmed and not window.busy)
    controller.plan.assert_called_once_with(source, NETWORK, None)
    controller.execute.assert_called_once_with(controller.plan.return_value, None)

    assert window.select(source)
    pump(lambda: not window.busy)
    controller.probe.side_effect = ValueError("iPhone не подтвердил доверие.")
    window.poll_timer.start(0)
    pump(lambda: window.phone is None and "подтвердил" in window.device_chip.toolTip())
    assert window.device_chip.property("ready") is False
    assert not window.primary.isEnabled()
    assert controller.execute.call_count == 1

    # Don't allow a previously trusted wireless response to arm Install once disabled.
    controller.probe.side_effect = None
    controller.probe.return_value = NETWORK
    click(window.wifi_toggle)
    assert not window.primary.isEnabled()
    pump(lambda: window.connection.text() == "iPhone не подключён" and not window._probing)
    assert controller.set_requests == [True, False]
    assert not window.wifi_toggle.isChecked() and not window.primary.isEnabled()
    assert controller.execute.call_count == 1

    controller.probe.return_value = PHONE
    window.poll_timer.start(0)
    pump(lambda: window.phone == PHONE)
    assert window.device_chip.toolTip() == "По USB · iOS 19.2"
    assert window.primary.isEnabled()


def test_old_inflight_probe_cannot_restore_ready_during_wifi_change(native, pump, tmp_path):
    controller = SimulatedController(tmp_path / "wifi-race-profile")
    started, release = Event(), Event()

    def probe():
        if not started.is_set():
            started.set()
            assert release.wait(5)
            return PHONE
        return None

    controller.probe.side_effect = probe
    window = native(monitor_device=True, installer=controller)
    pump(started.is_set)
    try:
        click(window.wifi_toggle)
        assert window.busy and window.phone is None and window.device_caption == "Поиск iPhone…"
    finally:
        release.set()
    pump(lambda: controller.probe.call_count >= 2 and window.connection.text() == "iPhone не подключён")
    assert window.phone is None and window.device_chip.property("ready") is False
    assert controller.set_requests == [True]
    controller.execute.assert_not_called()


@pytest.mark.parametrize("wifi", [False, True])
@pytest.mark.parametrize("dimensions", [(568, 560), (1280, 720)])
def test_bridge_and_helper_faults_are_not_empty_device_lists(native, pump, tmp_path, wifi, dimensions):
    from app.integrations import usb
    from app.ui.main_window import (
        BRIDGE_HINT, BRIDGE_UNAVAILABLE, HELPER_HINT, HELPER_UNAVAILABLE, NO_PHONE, PROBE_FAILED,
    )

    controller = SimulatedController(tmp_path / "bridge-profile")
    window = native(monitor_device=True, installer=controller)
    window.resize(*dimensions)
    pump(lambda: window.phone == PHONE)
    if wifi:
        controller.probe.return_value = NETWORK
        click(window.wifi_toggle)
        pump(lambda: window.phone == NETWORK and window.wifi_toggle.isChecked())
    chip, icon, caption_widget = window.device_chip, window.device_icon, window.connection
    assert (chip.width(), window.wifi_toggle.width(), window.device_row.width()) == (176, 80, 264)
    if wifi:
        assert caption_widget.text() == "iPhone по Wi‑Fi"
    assert caption_widget.x() - icon.x() - icon.width() == 6
    assert abs(icon.x() + caption_widget.x() + caption_widget.width() - chip.width()) <= 2
    assert abs(2 * icon.y() + icon.height() - chip.height()) <= 1
    assert abs(2 * caption_widget.y() + caption_widget.height() - chip.height()) <= 1
    assert window.select(ipa(tmp_path / "bridge-test.ipa"))
    pump(lambda: not window.busy and window.primary.isEnabled())
    row = window.device_row
    width = row.width()

    for failure, caption, hint in (
        (usb.BridgeUnavailable("bridge", "bridge detail"), BRIDGE_UNAVAILABLE, BRIDGE_HINT),
        (usb.DeviceProbeError("helper", "helper detail"), HELPER_UNAVAILABLE, HELPER_HINT),
        (usb.DeviceProbeError("probe_timeout", usb.TRANSFER_ERRORS["probe_timeout"]),
         PROBE_FAILED, usb.TRANSFER_ERRORS["probe_timeout"]),
        (None, NO_PHONE, None),
    ):
        controller.probe.side_effect = failure
        controller.probe.return_value = None
        window.poll_timer.start(0)
        pump(lambda: window.connection.accessibleName() == caption)
        assert window.phone is None and not window.primary.isEnabled()
        assert window.device_chip.property("ready") is False
        assert window._wifi.deadline is None
        assert row.width() == width
        assert abs(row.mapTo(window, QPoint()).x() + row.width() / 2 - window.width() / 2) <= 2
        assert window.connection.width() >= window.connection.fontMetrics().horizontalAdvance(window.connection.text())
        if hint:
            assert window.device_chip.toolTip() == hint
            assert window.primary.toolTip() == hint
        else:
            assert window.device_chip.toolTip() not in (BRIDGE_HINT, HELPER_HINT)
    controller.execute.assert_not_called()


def test_constellation_flows_inside_key_only_when_activated(native, monkeypatch, pump):
    monkeypatch.setattr("app.ui.main_window.animated", lambda: True)
    window = native()
    button = window.wifi_toggle
    motion = button._drift
    assert motion.state() == QVariantAnimation.State.Stopped
    button.set_switching(True)
    button.setChecked(True)
    assert motion.state() == QVariantAnimation.State.Stopped
    button.set_switching(False)
    assert motion.duration() == 4200 and motion.loopCount() == -1
    assert motion.state() == QVariantAnimation.State.Running
    motion.setCurrentTime(600)
    first = button.grab().toImage()
    motion.setCurrentTime(1500)
    second = button.grab().toImage()
    assert second != first
    assert any(first.pixelColor(x, y) != second.pixelColor(x, y)
               for x in range(10, 70) for y in range(6, 27))
    assert first.pixelColor(0, 0) == second.pixelColor(0, 0)
    window._wifi_enabled = True
    window._render()
    assert motion.currentTime() >= 1500
    motion.setCurrentTime(4300)
    assert motion.state() == QVariantAnimation.State.Running and motion.currentLoop() >= 1
    window.hide()
    assert motion.state() == QVariantAnimation.State.Stopped
    window.show()
    assert motion.state() == QVariantAnimation.State.Running
    button.setChecked(False)
    assert motion.state() == QVariantAnimation.State.Stopped


def test_constellation_key_uses_static_on_shape_when_animation_is_disabled(native, monkeypatch):
    monkeypatch.setattr("app.ui.main_window.animated", lambda: False)
    window = native()
    button = window.wifi_toggle
    off = button.grab().toImage()
    button.setChecked(True)
    assert button.grab().toImage() != off
    assert button._drift.state() == QVariantAnimation.State.Stopped

def test_passive_device_constellation_runs_through_disconnect_usb_and_wifi(native, pump, tmp_path, monkeypatch):
    from app.ui.main_window import NO_PHONE, WIFI_READY

    monkeypatch.setattr("app.ui.main_window.animated", lambda: True)
    controller = SimulatedController(tmp_path / "device-constellation")
    controller.probe.return_value = None
    window = native(monitor_device=True, installer=controller)
    chip = window.device_chip
    motion = chip._drift
    pump(lambda: window.connection.text() == NO_PHONE)
    assert motion.state() == QVariantAnimation.State.Running
    assert chip.focusPolicy() == Qt.FocusPolicy.NoFocus
    assert window.wifi_toggle._drift.state() == QVariantAnimation.State.Stopped
    motion.setCurrentTime(400)
    first = chip.grab().toImage()
    motion.setCurrentTime(1000)
    second = chip.grab().toImage()
    assert first != second and first.pixelColor(8, 16) == second.pixelColor(8, 16)
    controller.probe.return_value = PHONE
    window.poll_timer.start(0)
    pump(lambda: window.phone == PHONE)
    assert motion.currentTime() >= 1000 and motion.state() == QVariantAnimation.State.Running
    assert chip.property("link") == "usb" and chip.property("ready") is True
    controller.probe.return_value = NETWORK
    click(window.wifi_toggle)
    pump(lambda: window.connection.text() == WIFI_READY)
    assert motion.currentTime() >= 1000 and motion.state() == QVariantAnimation.State.Running
    assert chip.property("link") == "wifi" and chip.property("ready") is True
    window.hide()
    assert motion.state() == QVariantAnimation.State.Stopped
    monkeypatch.setattr("app.ui.main_window.animated", lambda: False)
    window.show()
    assert motion.state() == QVariantAnimation.State.Stopped
    assert window.wifi_toggle._drift.state() == QVariantAnimation.State.Stopped
