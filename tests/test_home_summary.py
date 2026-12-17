from unittest.mock import Mock

import pytest
from PySide6.QtCore import QPoint
from PySide6.QtWidgets import QLabel

from test_native_workflow import PHONE, ipa
from test_wifi_ui import NETWORK, SimulatedController, click


@pytest.mark.parametrize("size", [(1280, 720), (568, 560)])
def test_selected_ipa_summary_account_and_exact_transport_colors(native, pump, tmp_path, size):
    controller = SimulatedController(tmp_path / "separate-profile")
    window = native(installer=controller, monitor_device=True)
    window.resize(*size)
    pump(lambda: window.phone == PHONE)
    controller.local.session = Mock(team="SYNTHETIC-TEAM-NEVER-SHOW-IN-STATUS")
    window._render()
    long_name = "Очень длинное исходное название тестовой сборки " + "для проверки без реального телефона " * 2 + ".ipa"
    path = ipa(tmp_path / long_name)
    assert window.select(path)
    pump(lambda: window.path == path and not window.busy and window.primary.isVisible())
    assert window.selection_card.isVisible() and window.account.text() == "Выйти"
    assert window.home_page.findChild(QLabel, "accountBadge") is None
    assert window.device_row.layout().count() == 2
    assert window.selection.toolTip() == long_name and window.selection.accessibleName() == long_name
    assert window.selection.text() != long_name and "…" in window.selection.text()
    assert "Синтетическая сборка" in window.selection_details.text()
    assert "1.2 (42)" in window.selection_details.text()
    assert not window.status.isVisible()
    assert window.primary.height() == window.replace.height() == 44

    def sample():
        return window.device_chip.grab().toImage().pixelColor(8, 16).name()

    assert window.device_chip.property("link") == "usb"
    assert sample() == "#234946"
    controller.probe.return_value = NETWORK
    click(window.wifi_toggle)
    pump(lambda: window.phone == NETWORK and window.primary.isEnabled())
    assert window.device_chip.property("link") == "wifi" and sample() == "#244763"
    for widget in (window.device_row, window.selection_card, window.primary, window.replace):
        position = widget.mapTo(window, QPoint())
        assert 0 <= position.x() and position.x() + widget.width() <= window.width()
        assert 0 <= position.y() and position.y() + widget.height() <= window.height()
    device = window.device_row
    assert abs(device.mapTo(window, QPoint()).x() + device.width() / 2 - window.width() / 2) <= 1

    click(window.primary)
    pump(lambda: window.confirmed and not window.busy)
    assert window.status.text() == "Установка подтверждена."
    assert "1.2 (42)" in window.selection_details.text()
    assert "Синтетическая сборка" not in window.status.text()
