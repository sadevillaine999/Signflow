"""Embedded Apple driver, pairing, Wi-Fi sync, developer mode, and app manager page."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from functools import partial

from PySide6.QtCore import QSignalBlocker, Qt, Signal
from PySide6.QtGui import QHideEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.integrations.apple_driver import DriverStatus
from app.integrations.devices import DEFAULT_COMPANION_BUNDLE_ID, DeviceInfo, InstalledApp
from app.ui.components.widgets import FlowButton, label

STYLE: str = """
QWidget#deviceSheet { color: #17283d; background: #f6f7fa; border-radius: 20px; }
QWidget#deviceBody { color: #17283d; background: #f6f7fa; }
QWidget#deviceSheet QScrollArea { border: none; background: transparent; }
QWidget#deviceSheet QLabel { color: #23384c; font-size: 13px; background: transparent; }
QWidget#deviceSheet QLabel#devicePageTitle { color: #182b3f; font-size: 28px; font-weight: 600; }
QWidget#deviceSheet QLabel#deviceSectionTitle { color: #1b3148; font-size: 15px; font-weight: 600; }
QWidget#deviceSheet QLabel#deviceMuted { color: #53687e; font-size: 12px; }
QWidget#deviceSheet QLabel#deviceFeedback[tone="ok"] { color: #25624f; font-weight: 600; }
QWidget#deviceSheet QLabel#deviceFeedback[tone="error"] { color: #8d413e; font-weight: 600; }
QFrame#deviceDriverCard, QFrame#deviceMainCard, QFrame#deviceAppsCard {
    background: #ffffff; border: 1px solid #dfe7ef; border-radius: 16px;
}
QFrame#deviceConfirmBar {
    background: #fff8f7; border: 1px solid #e3c2bf; border-radius: 14px;
}
QWidget#deviceSheet QPushButton {
    background: #ffffff; color: #1d354d; border: 1px solid #c9d6e4;
    border-radius: 10px; padding: 5px 10px; font-size: 12px; font-weight: 600;
}
QWidget#deviceSheet QPushButton:hover { background: #edf4fb; }
QWidget#deviceSheet QPushButton:disabled {
    color: #7c8e9f; background: #f4f6f9; border-color: #e3e9f0;
}
QWidget#deviceSheet QPushButton:focus,
QWidget#deviceSheet QComboBox:focus,
QWidget#deviceSheet QTableWidget:focus {
    border: 2px solid #2b6cb0; outline: none;
}
QWidget#deviceSheet QPushButton[accent="true"] {
    background: #1d4e7d; color: #ffffff; border-color: #1d4e7d;
}
QWidget#deviceSheet QPushButton[accent="true"]:hover { background: #265f95; }
QWidget#deviceSheet QPushButton[accent="true"]:disabled {
    background: #b5c6d8; border-color: #b5c6d8; color: #ffffff;
}
QWidget#deviceSheet QPushButton[destructive="true"] {
    background: #fff8f7; color: #842e38; border: 1px solid #c9888f;
}
QWidget#deviceSheet QPushButton[destructive="true"]:hover { background: #f9e9ea; }
QWidget#deviceSheet QPushButton[destructive="true"]:disabled {
    color: #a9888b; background: #fbf7f7; border-color: #eadbdd;
}
QWidget#deviceSheet QComboBox {
    background: #ffffff; color: #172e45; border: 1px solid #c9d6e4;
    border-radius: 9px; padding: 5px 10px; font-size: 13px;
}
QWidget#deviceSheet QTableWidget {
    background: #ffffff; color: #24394f; border: 1px solid #dfe7ef;
    border-radius: 10px; gridline-color: #edf2f7; outline: 0;
}
"""


def _clean_display_text(value: object) -> str:
    raw = "" if value is None else str(value)
    cleaned = "".join(
        " "
        if ch in ("\r", "\n", "\t")
        else (
            ""
            if (
                ord(ch) < 0x20
                or ord(ch) == 0x7F
                or 0x202A <= ord(ch) <= 0x202E
                or 0x2066 <= ord(ch) <= 0x2069
                or ch in ("\u200e", "\u200f", "\u061c")
            )
            else ch
        )
        for ch in raw
    )
    return " ".join(cleaned.split())


def _format_gb(num_bytes: int | None) -> str:
    if num_bytes is None or num_bytes < 0:
        return "—"
    return f"{num_bytes / (1024 ** 3):.1f} ГБ"


def _action_button(
    text: str,
    parent: QWidget,
    *,
    accent: bool = False,
    destructive: bool = False,
) -> QPushButton:
    btn = QPushButton(text, parent)
    btn.setAutoDefault(False)
    btn.setDefault(False)
    btn.setCursor(Qt.CursorShape.PointingHandCursor)
    if accent:
        btn.setProperty("accent", True)
    if destructive:
        btn.setProperty("destructive", True)
    return btn


class DevicePage(QWidget):
    """Minimal, self-contained embedded replacement for Apple Devices on Windows."""

    back_requested = Signal()
    refresh_requested = Signal()
    start_service_requested = Signal()
    install_driver_requested = Signal()
    pair_requested = Signal(str)
    unpair_requested = Signal(str)
    wifi_sync_requested = Signal(str, bool)
    dev_mode_requested = Signal(str, str)
    apps_requested = Signal(str, str)
    uninstall_requested = Signal(str, str, str)
    power_requested = Signal(str, str, str)
    provision_companion_requested = Signal(str, str)
    export_pairing_requested = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("deviceSheet")
        self.setAccessibleName("Устройства Apple")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setStyleSheet(STYLE)

        self.busy: bool = False
        self._driver_status: DriverStatus | None = None
        self._devices: tuple[DeviceInfo, ...] = ()
        self._selected_udid: str | None = None
        self._pending_confirm: Callable[[], None] | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(10)

        header = QHBoxLayout()
        header.setSpacing(10)
        self.close_btn: FlowButton = FlowButton("Назад", self, style="outline", icon="left")
        self.close_btn.setObjectName("deviceBackBtn")
        self.close_btn.setMinimumWidth(96)
        self.close_btn.clicked.connect(self.back_requested.emit)
        header.addWidget(self.close_btn)

        title = label("Устройства Apple", "devicePageTitle", self)
        header.addWidget(title)
        header.addStretch(1)

        self.refresh_btn: QPushButton = _action_button("Обновить", self)
        self.refresh_btn.setObjectName("deviceRefreshBtn")
        self.refresh_btn.clicked.connect(self.refresh_requested.emit)
        header.addWidget(self.refresh_btn)
        root.addLayout(header)

        self.feedback_label: QLabel = label("", "deviceFeedback", self, wrap=True)
        self.feedback_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Minimum)
        self.feedback_label.setProperty("tone", "neutral")
        self.feedback_label.hide()
        root.addWidget(self.feedback_label)

        # Inline destructive confirmation bar (non-modal).
        self.confirm_bar: QFrame = QFrame(self)
        self.confirm_bar.setObjectName("deviceConfirmBar")
        confirm_layout = QHBoxLayout(self.confirm_bar)
        confirm_layout.setContentsMargins(12, 10, 12, 10)
        confirm_layout.setSpacing(8)
        self.confirm_label: QLabel = label("", "deviceConfirmText", self.confirm_bar, wrap=True)
        self.confirm_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Minimum)
        confirm_layout.addWidget(self.confirm_label, 1)
        self.confirm_cancel: QPushButton = _action_button("Отмена", self.confirm_bar)
        self.confirm_cancel.clicked.connect(self.clear_confirm)
        confirm_layout.addWidget(self.confirm_cancel)
        self.confirm_accept: QPushButton = _action_button(
            "Подтвердить", self.confirm_bar, destructive=True
        )
        self.confirm_accept.clicked.connect(self._accept_confirm)
        confirm_layout.addWidget(self.confirm_accept)
        self.confirm_bar.hide()
        root.addWidget(self.confirm_bar)

        self.scroll: QScrollArea = QScrollArea(self)
        self.scroll.setWidgetResizable(True)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.body: QWidget = QWidget(self.scroll)
        self.body.setObjectName("deviceBody")
        self.body.setMinimumWidth(0)
        body_layout = QVBoxLayout(self.body)
        body_layout.setContentsMargins(0, 0, 4, 0)
        body_layout.setSpacing(12)

        # 1. Embedded USB Subsystem & Driver Card
        self.driver_card: QFrame = QFrame(self.body)
        self.driver_card.setObjectName("deviceDriverCard")
        drv_layout = QVBoxLayout(self.driver_card)
        drv_layout.setContentsMargins(12, 12, 12, 12)
        drv_layout.setSpacing(6)
        drv_layout.addWidget(
            label("Подсистема подключения iPhone (встроенная)", "deviceSectionTitle", self.driver_card)
        )
        self.driver_summary: QLabel = label("Проверка драйверов и подсистемы…", "", self.driver_card, wrap=True)
        self.driver_summary.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Minimum)
        drv_layout.addWidget(self.driver_summary)
        self.driver_details: QLabel = label("", "deviceMuted", self.driver_card, wrap=True)
        self.driver_details.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Minimum)
        drv_layout.addWidget(self.driver_details)

        drv_actions = QHBoxLayout()
        drv_actions.setSpacing(8)
        self.start_service_btn: QPushButton = _action_button(
            "Запустить встроенную службу", self.driver_card, accent=True
        )
        self.start_service_btn.clicked.connect(self.start_service_requested.emit)
        self.start_service_btn.hide()
        drv_actions.addWidget(self.start_service_btn)

        self.install_driver_btn: QPushButton = _action_button(
            "Установить драйвер Apple", self.driver_card, accent=True
        )
        self.install_driver_btn.clicked.connect(self.install_driver_requested.emit)
        self.install_driver_btn.hide()
        drv_actions.addWidget(self.install_driver_btn)
        drv_actions.addStretch(1)
        drv_layout.addLayout(drv_actions)
        body_layout.addWidget(self.driver_card)

        # 2. Connected Device Telemetry & Actions Card
        self.device_card: QFrame = QFrame(self.body)
        self.device_card.setObjectName("deviceMainCard")
        dev_layout = QVBoxLayout(self.device_card)
        dev_layout.setContentsMargins(12, 12, 12, 12)
        dev_layout.setSpacing(8)
        dev_layout.addWidget(label("Выбранный iPhone", "deviceSectionTitle", self.device_card))

        self.device_selector: QComboBox = QComboBox(self.device_card)
        self.device_selector.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        self.device_selector.setMinimumContentsLength(10)
        self.device_selector.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed
        )
        self.device_selector.setMinimumWidth(0)
        self.device_selector.currentIndexChanged.connect(self._on_device_selected)
        dev_layout.addWidget(self.device_selector)

        self.device_summary: QLabel = label(
            "Подключённые устройства не найдены.", "", self.device_card, wrap=True
        )
        self.device_summary.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Minimum)
        dev_layout.addWidget(self.device_summary)
        self.device_telemetry: QLabel = label("", "deviceMuted", self.device_card, wrap=True)
        self.device_telemetry.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Minimum)
        dev_layout.addWidget(self.device_telemetry)

        row1 = QHBoxLayout()
        row1.setSpacing(6)
        self.pair_btn: QPushButton = _action_button("Доверять (Pair)", self.device_card, accent=True)
        self.pair_btn.clicked.connect(self._emit_pair)
        row1.addWidget(self.pair_btn)

        self.wifi_sync_btn: QPushButton = _action_button("Показ по Wi‑Fi", self.device_card)
        self.wifi_sync_btn.clicked.connect(self._emit_wifi_sync)
        row1.addWidget(self.wifi_sync_btn)

        self.dev_mode_btn: QPushButton = _action_button("Режим разработчика", self.device_card)
        self.dev_mode_btn.clicked.connect(self._emit_dev_mode)
        row1.addWidget(self.dev_mode_btn)
        row1.addStretch(1)
        dev_layout.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(6)
        self.unpair_btn: QPushButton = _action_button("Забыть ПК", self.device_card, destructive=True)
        self.unpair_btn.clicked.connect(self._ask_unpair)
        row2.addWidget(self.unpair_btn)

        self.restart_btn: QPushButton = _action_button("Перезагрузить", self.device_card, destructive=True)
        self.restart_btn.clicked.connect(partial(self._ask_power, "restart"))
        row2.addWidget(self.restart_btn)

        self.shutdown_btn: QPushButton = _action_button("Выключить", self.device_card, destructive=True)
        self.shutdown_btn.clicked.connect(partial(self._ask_power, "shutdown"))
        row2.addWidget(self.shutdown_btn)
        row2.addStretch(1)
        dev_layout.addLayout(row2)

        self.companion_bundle_edit: QLineEdit = QLineEdit(self.device_card)
        self.companion_bundle_edit.setObjectName("companionBundleEdit")
        self.companion_bundle_edit.setAccessibleName("Bundle ID приложения SignflowRefresh")
        self.companion_bundle_edit.setPlaceholderText("Bundle ID компаньона (app.signflow.refresh)")
        self.companion_bundle_edit.setText(DEFAULT_COMPANION_BUNDLE_ID)
        self.companion_bundle_edit.setMinimumWidth(0)
        self.companion_bundle_edit.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed
        )
        dev_layout.addWidget(self.companion_bundle_edit)

        row3 = QHBoxLayout()
        row3.setSpacing(6)
        self.provision_companion_btn: QPushButton = _action_button(
            "Настроить SignflowRefresh", self.device_card, accent=True
        )
        self.provision_companion_btn.clicked.connect(self._emit_provision_companion)
        row3.addWidget(self.provision_companion_btn)

        self.export_pairing_btn: QPushButton = _action_button(
            "Экспорт Pairing", self.device_card
        )
        self.export_pairing_btn.clicked.connect(self._emit_export_pairing)
        row3.addWidget(self.export_pairing_btn)
        row3.addStretch(1)
        dev_layout.addLayout(row3)
        body_layout.addWidget(self.device_card)

        # 3. Installed User Apps Card
        self.apps_card: QFrame = QFrame(self.body)
        self.apps_card.setObjectName("deviceAppsCard")
        apps_layout = QVBoxLayout(self.apps_card)
        apps_layout.setContentsMargins(12, 12, 12, 12)
        apps_layout.setSpacing(8)

        apps_hdr = QHBoxLayout()
        apps_hdr.addWidget(label("Приложения на iPhone", "deviceSectionTitle", self.apps_card))
        apps_hdr.addStretch(1)
        self.load_apps_btn: QPushButton = _action_button("Загрузить приложения", self.apps_card)
        self.load_apps_btn.clicked.connect(self._emit_apps)
        apps_hdr.addWidget(self.load_apps_btn)
        apps_layout.addLayout(apps_hdr)

        self.apps_table: QTableWidget = QTableWidget(0, 4, self.apps_card)
        self.apps_table.setAccessibleName("Установленные приложения на iPhone")
        self.apps_table.setTabKeyNavigation(False)
        self.apps_table.setMinimumWidth(0)
        self.apps_table.setHorizontalHeaderLabels(["Приложение", "Bundle ID", "Версия", ""])
        self.apps_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.apps_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.apps_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        vertical_header = self.apps_table.verticalHeader()
        if vertical_header is not None:
            vertical_header.hide()
        horiz = self.apps_table.horizontalHeader()
        if horiz is not None:
            horiz.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
            horiz.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
            horiz.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
            horiz.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.apps_table.setMinimumHeight(180)
        apps_layout.addWidget(self.apps_table)
        body_layout.addWidget(self.apps_card)

        body_layout.addStretch(1)
        self.scroll.setWidget(self.body)
        root.addWidget(self.scroll, 1)

        self._sync_controls()

    def current_device(self) -> DeviceInfo | None:
        idx = self.device_selector.currentIndex()
        if 0 <= idx < len(self._devices):
            return self._devices[idx]
        return None

    def set_busy(self, busy: bool, message: str = "") -> None:
        self.busy = bool(busy)
        if self.busy:
            self.clear_confirm()
        if message:
            self.set_feedback(message, "neutral")
        self._sync_controls()

    def set_feedback(self, message: str, tone: str = "neutral") -> None:
        text = message.strip()
        if self.feedback_label.property("tone") != tone:
            self.feedback_label.setProperty("tone", tone)
            st = self.feedback_label.style()
            if st is not None:
                st.unpolish(self.feedback_label)
                st.polish(self.feedback_label)
        self.feedback_label.setText(text)
        self.feedback_label.setVisible(bool(text))

    def set_driver_status(self, status: DriverStatus) -> None:
        self._driver_status = status
        self.driver_summary.setText(status.summary)
        usb_desc = (
            ", ".join(f"{d.mode} ({d.vid}:{d.pid})" for d in status.usb_devices)
            if status.usb_devices
            else "Apple USB не обнаружены"
        )
        if status.mux_mode == "embedded":
            addr_part = f" ({status.mux_address})" if status.mux_address else ""
            self.driver_details.setText(
                f"Встроенный usbmuxd Signflow: работает{addr_part} · "
                f"Драйвер USB: {status.driver_kind} · Bonjour: {status.bonjour_status} · USB: {usb_desc}"
            )
        elif status.usbmuxd_ready:
            self.driver_details.setText(
                f"usbmuxd: готов · Apple Mobile Device: {status.service_status} · "
                f"Bonjour: {status.bonjour_status} · Драйвер USB: {status.driver_kind} · USB: {usb_desc}"
            )
        else:
            self.driver_details.setText(
                f"usbmuxd: не запущен · Драйвер USB: {status.driver_kind} · "
                f"Bonjour: {status.bonjour_status} · USB: {usb_desc}"
            )
        self.start_service_btn.setText(
            "Запустить встроенную службу"
            if status.driver_kind == "appleusb_winusb"
            else "Запустить службу"
        )
        self.start_service_btn.setVisible(
            status.recommended_action in ("start_service", "restart_or_check")
        )
        self.install_driver_btn.setVisible(status.recommended_action == "install_driver")
        self._sync_controls()

    def set_devices(self, devices: Sequence[DeviceInfo]) -> None:
        prev_devices = self._devices
        prev_udid = self._selected_udid
        self._devices = tuple(devices)
        with QSignalBlocker(self.device_selector):
            self.device_selector.clear()
            for dev in self._devices:
                route_label = "USB" if dev.connection_type == "USB" else "Wi‑Fi"
                clean_name = _clean_display_text(dev.device_name) or "iPhone"
                clean_model = _clean_display_text(dev.model_name) or "Apple"
                self.device_selector.addItem(
                    f"{clean_name} ({clean_model} · {route_label})", dev.udid
                )
            selected_idx = 0
            if prev_udid is not None:
                for i, dev in enumerate(self._devices):
                    if dev.udid == prev_udid:
                        selected_idx = i
                        break
            if self._devices:
                self.device_selector.setCurrentIndex(selected_idx)
        cur = self.current_device()
        new_udid = cur.udid if cur is not None else None
        if prev_devices != self._devices or new_udid != prev_udid or cur is None or not cur.trusted:
            self.clear_confirm()
        if new_udid != prev_udid or cur is None or not cur.trusted:
            self.set_apps(())
        self._selected_udid = new_udid
        self._sync_controls()

    def set_apps(self, apps: Sequence[InstalledApp]) -> None:
        self.clear_confirm()
        self.apps_table.setRowCount(0)
        for row_idx, app_item in enumerate(apps):
            self.apps_table.insertRow(row_idx)
            self.apps_table.setRowHeight(row_idx, 38)
            clean_name = _clean_display_text(app_item.name) or _clean_display_text(app_item.bundle_id)
            clean_bundle = _clean_display_text(app_item.bundle_id)
            clean_ver = _clean_display_text(app_item.version)
            clean_build = _clean_display_text(app_item.build)
            ver_text = (
                f"{clean_ver} ({clean_build})" if clean_build else clean_ver
            )
            name_item = QTableWidgetItem(clean_name)
            name_item.setToolTip(clean_name)
            bundle_item = QTableWidgetItem(clean_bundle)
            bundle_item.setToolTip(clean_bundle)
            ver_item = QTableWidgetItem(ver_text)
            ver_item.setToolTip(ver_text)
            self.apps_table.setItem(row_idx, 0, name_item)
            self.apps_table.setItem(row_idx, 1, bundle_item)
            self.apps_table.setItem(row_idx, 2, ver_item)
            btn = _action_button("Удалить", self.apps_table, destructive=True)
            btn.setAccessibleName(f"Удалить {clean_name}")
            btn.clicked.connect(
                partial(self._ask_uninstall, app_item.bundle_id, clean_name)
            )
            self.apps_table.setCellWidget(row_idx, 3, btn)
        self._sync_controls()

    def remove_app(self, bundle_id: str) -> None:
        clean_target = _clean_display_text(bundle_id)
        for row_idx in range(self.apps_table.rowCount() - 1, -1, -1):
            item = self.apps_table.item(row_idx, 1)
            if item is not None and item.text() in (bundle_id, clean_target):
                self.apps_table.removeRow(row_idx)
        self._sync_controls()

    def hideEvent(self, event: QHideEvent) -> None:
        self.clear_confirm()
        super().hideEvent(event)

    def clear_confirm(self) -> None:
        self._pending_confirm = None
        self.confirm_label.setText("")
        self.confirm_bar.hide()

    def escape(self) -> bool:
        if self.confirm_bar.isVisible():
            self.clear_confirm()
            return True
        return False

    def _on_device_selected(self, _index: int) -> None:
        cur = self.current_device()
        self._selected_udid = cur.udid if cur is not None else None
        self.clear_confirm()
        self.set_apps(())
        self._sync_controls()

    def _sync_controls(self) -> None:
        enabled = not self.busy
        self.refresh_btn.setEnabled(enabled)
        self.start_service_btn.setEnabled(enabled)
        self.install_driver_btn.setEnabled(enabled)
        self.close_btn.setEnabled(enabled)
        self.device_selector.setEnabled(enabled and len(self._devices) > 0)

        dev = self.current_device()
        if dev is None:
            self.device_summary.setText("Подключённые iPhone не найдены.")
            self.device_telemetry.setText(
                "Подключите iPhone по USB-кабелю или проверьте статус драйвера и службы выше."
            )
            for btn in (
                self.pair_btn,
                self.unpair_btn,
                self.wifi_sync_btn,
                self.dev_mode_btn,
                self.restart_btn,
                self.shutdown_btn,
                self.load_apps_btn,
                self.companion_bundle_edit,
                self.provision_companion_btn,
                self.export_pairing_btn,
            ):
                btn.setEnabled(False)
            self.wifi_sync_btn.setText("Показ по Wi‑Fi")
        else:
            status_map = {
                "trusted": "Доверие подтверждено",
                "untrusted": "Требуется повторное доверие",
                "unpaired": "Не связан с этим ПК",
            }
            clean_ver = _clean_display_text(dev.product_version)
            clean_build = _clean_display_text(dev.build_version)
            clean_name = _clean_display_text(dev.device_name) or "iPhone"
            clean_model = _clean_display_text(dev.model_name) or "Apple"
            clean_udid = _clean_display_text(dev.udid)
            ios_ver = (
                f"iOS {clean_ver}"
                + (f" ({clean_build})" if clean_build else "")
                if clean_ver
                else "iOS —"
            )
            self.device_summary.setText(
                f"{clean_name} · {clean_model} · {ios_ver} · {dev.connection_type}"
            )
            bat = (
                f"{dev.battery_level}%{' (заряжается)' if dev.battery_charging else ''}"
                if dev.battery_level is not None
                else "—"
            )
            wifi_lbl = (
                "вкл"
                if dev.wifi_sync_enabled is True
                else ("выкл" if dev.wifi_sync_enabled is False else "—")
            )
            dev_lbl = (
                "вкл"
                if dev.developer_mode_enabled is True
                else ("выкл" if dev.developer_mode_enabled is False else "—")
            )
            self.device_telemetry.setText(
                f"Статус: {status_map.get(dev.pair_status, dev.pair_status)} · "
                f"UDID: {clean_udid} · Wi‑Fi показ: {wifi_lbl} · "
                f"Батарея: {bat} · Свободно: {_format_gb(dev.disk_free_bytes)} / {_format_gb(dev.disk_total_bytes)} · "
                f"Режим разработчика: {dev_lbl}"
            )
            is_usb = dev.connection_type == "USB"
            self.pair_btn.setEnabled(enabled and is_usb)
            self.unpair_btn.setEnabled(enabled and dev.paired)
            self.wifi_sync_btn.setEnabled(enabled and is_usb and dev.trusted)
            self.wifi_sync_btn.setText(
                "Отключить Wi‑Fi показ"
                if dev.wifi_sync_enabled is True
                else "Включить Wi‑Fi показ"
            )
            self.dev_mode_btn.setEnabled(enabled and dev.trusted)
            self.restart_btn.setEnabled(enabled and dev.trusted)
            self.shutdown_btn.setEnabled(enabled and dev.trusted)
            self.load_apps_btn.setEnabled(enabled and dev.trusted)
            companion_ready = enabled and is_usb and dev.trusted
            self.companion_bundle_edit.setEnabled(companion_ready)
            self.provision_companion_btn.setEnabled(companion_ready)
            self.export_pairing_btn.setEnabled(companion_ready)

        for r in range(self.apps_table.rowCount()):
            cell = self.apps_table.cellWidget(r, 3)
            if isinstance(cell, QPushButton):
                cell.setEnabled(enabled and dev is not None and dev.trusted)

    def _ask_confirm(self, prompt: str, action: Callable[[], None]) -> None:
        self._pending_confirm = action
        self.confirm_label.setText(prompt)
        self.confirm_bar.show()
        self.confirm_cancel.setFocus(Qt.FocusReason.OtherFocusReason)

    def _accept_confirm(self) -> None:
        action = self._pending_confirm
        self.clear_confirm()
        if action is not None and not self.busy:
            action()

    def _emit_pair(self) -> None:
        dev = self.current_device()
        if dev is not None and dev.connection_type == "USB" and not self.busy:
            self.clear_confirm()
            self.pair_requested.emit(dev.udid)

    def _emit_wifi_sync(self) -> None:
        dev = self.current_device()
        if (
            dev is not None
            and dev.connection_type == "USB"
            and dev.trusted
            and not self.busy
        ):
            self.clear_confirm()
            self.wifi_sync_requested.emit(dev.udid, not bool(dev.wifi_sync_enabled))

    def _emit_dev_mode(self) -> None:
        dev = self.current_device()
        if dev is not None and dev.trusted and not self.busy:
            self.clear_confirm()
            self.dev_mode_requested.emit(dev.udid, dev.connection_type)

    def _emit_apps(self) -> None:
        dev = self.current_device()
        if dev is not None and dev.trusted and not self.busy:
            self.clear_confirm()
            self.apps_requested.emit(dev.udid, dev.connection_type)

    def _ask_unpair(self) -> None:
        dev = self.current_device()
        if dev is None or not dev.paired or self.busy:
            return
        udid = dev.udid
        clean_name = _clean_display_text(dev.device_name) or udid
        self._ask_confirm(
            f"Сбросить доверие (Unpair) для «{clean_name}»?",
            lambda: self.unpair_requested.emit(udid),
        )

    def _ask_uninstall(self, bundle_id: str, name: str) -> None:
        dev = self.current_device()
        if dev is None or not dev.trusted or self.busy:
            return
        udid, transport = dev.udid, dev.connection_type
        clean_bundle = _clean_display_text(bundle_id)
        clean_name = _clean_display_text(name) or clean_bundle
        self._ask_confirm(
            f"Удалить приложение «{clean_name}» ({clean_bundle}) с iPhone?",
            lambda: self.uninstall_requested.emit(udid, transport, bundle_id),
        )

    def _ask_power(self, command: str) -> None:
        dev = self.current_device()
        if dev is None or not dev.trusted or self.busy:
            return
        udid, transport = dev.udid, dev.connection_type
        title = "Перезагрузить" if command == "restart" else "Выключить"
        clean_name = _clean_display_text(dev.device_name) or udid
        self._ask_confirm(
            f"{title} подключённый iPhone «{clean_name}»?",
            lambda: self.power_requested.emit(udid, transport, command),
        )

    def _emit_provision_companion(self) -> None:
        dev = self.current_device()
        if (
            dev is not None
            and dev.connection_type == "USB"
            and dev.trusted
            and not self.busy
        ):
            self.clear_confirm()
            bundle_id = self.companion_bundle_edit.text().strip() or DEFAULT_COMPANION_BUNDLE_ID
            self.provision_companion_requested.emit(dev.udid, bundle_id)

    def _emit_export_pairing(self) -> None:
        dev = self.current_device()
        if (
            dev is not None
            and dev.connection_type == "USB"
            and dev.trusted
            and not self.busy
        ):
            self.clear_confirm()
            self.export_pairing_requested.emit(dev.udid)
