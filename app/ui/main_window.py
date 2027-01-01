"""Signflow's real native desktop entry and application-state presentation."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from concurrent.futures import Future
from math import ceil, cos, sin, tau
from pathlib import Path
from time import monotonic
from typing import Any, Final

from PySide6.QtCore import QEvent, QPointF, QRectF, Qt, QTimer, QVariantAnimation, Signal
from PySide6.QtGui import (
    QCloseEvent,
    QColor,
    QDragEnterEvent,
    QDragLeaveEvent,
    QDropEvent,
    QFocusEvent,
    QFont,
    QHideEvent,
    QKeyEvent,
    QKeySequence,
    QLinearGradient,
    QMouseEvent,
    QPainter,
    QPainterPath,
    QPaintEvent,
    QPen,
    QRadialGradient,
    QResizeEvent,
    QShortcut,
    QShowEvent,
)
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from app.installer import Installer, InstallResult
from app.integrations import usb
from app.progress import STAGES, observer
from app.ui.components.phone import Horizon, PhoneView
from app.ui.components.widgets import FlowButton, animated, image, label
from app.ui.device_status import WifiContinuity
from app.ui.install_progress import InstallProgress
from app.ui.jobs import Jobs, error_message
from app.ui.pages import certificates
from app.ui.pages.devices import DevicePage, _clean_display_text
from app.ui.pages.library import Library
from app.ui.pages.login import PENDING, LoginPage
from app.ui.pages.logout import LogoutPage
from app.ui.pages.settings import Window

MAIN_STYLE: Final[str] = """
QLabel#wordmark { color: #f9fbff; }
QFrame#deviceChip { background-color: #284157; border: 1px solid #536e84; border-radius: 9px; }
QFrame#deviceChip[ready="true"] { background-color: #234946; border-color: #4a746b; }
QFrame#deviceChip[ready="true"][link="wifi"] { background-color: #244763; border-color: #517da0; }
QLabel#deviceCaption { color: #e8f0f8; font-size: 12px; font-weight: 600; }
QFrame#deviceChip[ready="true"] QLabel#deviceCaption { color: #d7f0e9; }
QFrame#deviceChip[ready="true"][link="wifi"] QLabel#deviceCaption { color: #d9edff; }
QFrame#fileSummary, QFrame#p12Prompt { background-color: #172d44; border: 1px solid #45627e; border-radius: 13px; }
QLineEdit#p12Input {
    background-color: #0e1e31; color: #f0f6fc; border: 1px solid #517395;
    border-radius: 8px; padding: 6px 10px;
}
QLineEdit#p12Input:focus { border: 2px solid #75baff; padding: 5px 9px; }
QLabel#fileSelection { color: #f0f6fc; font-size: 14px; font-weight: 600; }
QLabel#fileInfo { color: #c3d6e7; font-size: 12px; }
QLabel#feedback { color: #d5e6f4; font-size: 13px; }
QLabel#feedback[tone="error"] { color: #ffd0bb; }
QLabel#feedback[tone="ok"] { color: #a8ecd8; }
QLabel#feedback[tone="neutral"] { color: #d5e6f4; }
"""
CONNECT_HINT: Final[str] = "Подключите iPhone по USB, разблокируйте и нажмите «Доверять»."
WIFI_HINT: Final[str] = (
    "Подключите iPhone кабелем и нажмите «Доверять».\n"
    "«Устройства» → «Показ по Wi‑Fi» (Применить).\n"
    "iPhone и компьютер должны быть в одной сети."
)
WIFI_CHECKING: Final[str] = "Проверяем связь по Wi‑Fi…"
WIFI_UNVERIFIED: Final[str] = "Связь по Wi‑Fi не подтверждена"
WIFI_READY: Final[str] = "iPhone по Wi‑Fi"
NO_PHONE: Final[str] = "iPhone не подключён"
PROBE_FAILED: Final[str] = "Нет связи с iPhone"
BRIDGE_UNAVAILABLE: Final[str] = "Служба подключения недоступна"
BRIDGE_HINT: Final[str] = "Откройте раздел «Устройства» в Signflow и проверьте подключение iPhone."
HELPER_UNAVAILABLE: Final[str] = "Ошибка проверки iPhone"
HELPER_HINT: Final[str] = "Перезапустите Signflow. Если ошибка повторится, переустановите Signflow."
WRONG_PHONE: Final[str] = "Обнаружен другой iPhone"
WIFI_WAIT_HINT: Final[str] = "Установка будет доступна, когда Signflow подтвердит связь с тем же iPhone."
HOME_ACTION_HEIGHT: Final[int] = 44
HOME_PRIMARY_WIDTH: Final[int] = 156
HOME_PICK_HEIGHT: Final[int] = 48
HOME_PICK_WIDTH: Final[int] = 264
DEVICE_ROW_GAP: Final[int] = 8
DEVICE_BUTTON_WIDTH: Final[int] = 80
DEVICE_CHIP_WIDTH: Final[int] = HOME_PICK_WIDTH - DEVICE_ROW_GAP - DEVICE_BUTTON_WIDTH
DEVICE_CAPTION_GAP: Final[int] = 6
DEVICE_CONTROL_HEIGHT: Final[int] = 34
DEVICE_SHORT_CAPTIONS: Final[Mapping[str, str]] = {
    "iPhone подключён": "iPhone по USB",
    WIFI_CHECKING: "Проверка Wi‑Fi…",
    WIFI_UNVERIFIED: "Wi‑Fi не проверен",
    BRIDGE_UNAVAILABLE: "Сбой подключения",
    PROBE_FAILED: "Нет связи",
    HELPER_UNAVAILABLE: "Ошибка проверки",
    WRONG_PHONE: "Другой iPhone",
}
POLL_MS: Final[int] = 3000


def _constellation(
    painter: QPainter, bounds: QRectF, phase: float, *, softness: float = 1.0
) -> None:
    """Paint two quiet depth layers without touching the widget's real label."""
    painter.save()
    painter.translate(bounds.left(), bounds.top())
    painter.scale(bounds.width() / 80, bounds.height() / 34)
    center = QPointF(40 + 12 * sin(phase), 15 + 2 * cos(phase))
    glow = QRadialGradient(center, 43)
    glow.setColorAt(0, QColor(68, 139, 201, round(101 * softness)))
    glow.setColorAt(0.62, QColor(42, 109, 175, round(55 * softness)))
    glow.setColorAt(1, QColor(20, 50, 91, 0))
    painter.fillRect(QRectF(0, 0, 80, 34), glow)
    painter.setPen(Qt.PenStyle.NoPen)
    for layer, points, radius, alpha in (
        (0, ((13, 8), (25, 24), (41, 8), (56, 21), (69, 9)), 0.50, 124),
        (1, ((16, 21), (31, 8), (49, 25), (63, 14)), 0.82, 195),
    ):
        for index, (x, y) in enumerate(points):
            phi = phase + index * 0.61 + layer * 1.3
            px = x + (3.2 + layer * 2.7) * sin(phi)
            py = y + (1.25 + layer * 1.15) * cos(phi + 0.4)
            if layer:
                painter.setBrush(
                    QColor(119, 197, 245, round(31 * softness))
                )
                painter.drawEllipse(QPointF(px, py), 2.1, 2.1)
            painter.setBrush(
                QColor(184, 216, 248, round(alpha * softness))
            )
            painter.drawEllipse(QPointF(px, py), radius, radius)
    painter.restore()


class ConstellationMotion(QVariantAnimation):
    """A low-rate paint clock; a hidden control generates no wakeups."""

    def __init__(self, owner: QWidget) -> None:
        super().__init__(owner)
        self._owner: QWidget = owner
        self._frame: int = -1
        self.setDuration(4200)
        self.setStartValue(0.0)
        self.setEndValue(tau)
        self.setLoopCount(-1)
        self.valueChanged.connect(self._paint_frame)

    def _paint_frame(self, _value: object) -> None:
        frame = self.currentLoopTime() // 42
        if frame != self._frame:
            self._frame = frame
            self._owner.update()

    def sync(self, active: bool) -> None:
        moving = self.state() == QVariantAnimation.State.Running
        if active and self._owner.isVisible() and animated():
            if not moving:
                self.start()
        elif moving:
            self.stop()
        self._owner.update()

    def phase(self) -> float:
        return (
            float(self.currentValue() or 0.0)
            if self.state() == QVariantAnimation.State.Running
            else 0.0
        )


class DeviceChip(QFrame):
    def __init__(self, parent: QWidget | None) -> None:
        super().__init__(parent)
        self._drift: ConstellationMotion = ConstellationMotion(self)

    def showEvent(self, event: QShowEvent) -> None:
        super().showEvent(event)
        self._drift.sync(True)

    def hideEvent(self, event: QHideEvent) -> None:
        self._drift.stop()
        super().hideEvent(event)

    def paintEvent(self, event: QPaintEvent) -> None:
        super().paintEvent(event)
        if self.width() <= 0 or self.height() <= 0:
            return
        painter = QPainter(self)
        if not painter.isActive():
            return
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        inset = QRectF(self.rect()).adjusted(13, 2, -13, -2)
        clip = QPainterPath()
        clip.addRoundedRect(inset, 7, 7)
        painter.setClipPath(clip)
        # Keep the connection color and readable foreground independent of decoration.
        _constellation(
            painter,
            inset,
            self._drift.phase(),
            softness=0.37 if self.property("ready") else 0.28,
        )


class WifiSwitch(QPushButton):
    """Native checkable action with a quiet animated glass surface."""

    def __init__(self, parent: QWidget | None) -> None:
        super().__init__("Wi‑Fi", parent)
        self.setCheckable(True)
        self.keyboard_focus: bool = False
        self._switching: bool = False
        self._drift: ConstellationMotion = ConstellationMotion(self)
        self.toggled.connect(self._sync_drift)

    def set_switching(self, switching: bool) -> None:
        self._switching = switching
        self._sync_drift()

    def _sync_drift(self) -> None:
        self._drift.sync(self.isChecked() and not self._switching)

    def showEvent(self, event: QShowEvent) -> None:
        super().showEvent(event)
        self._sync_drift()

    def hideEvent(self, event: QHideEvent) -> None:
        self._drift.stop()
        super().hideEvent(event)

    def focusInEvent(self, event: QFocusEvent) -> None:
        if event.reason() != Qt.FocusReason.ActiveWindowFocusReason:
            self.keyboard_focus = event.reason() in (
                Qt.FocusReason.TabFocusReason,
                Qt.FocusReason.BacktabFocusReason,
                Qt.FocusReason.ShortcutFocusReason,
            )
        super().focusInEvent(event)
        self.update()

    def focusOutEvent(self, event: QFocusEvent) -> None:
        if event.reason() != Qt.FocusReason.ActiveWindowFocusReason:
            self.keyboard_focus = False
        super().focusOutEvent(event)
        self.update()

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() in (Qt.Key.Key_Space, Qt.Key.Key_Select):
            self.keyboard_focus = True
            self.update()
        super().keyPressEvent(event)

    def mousePressEvent(self, event: QMouseEvent) -> None:
        self.keyboard_focus = False
        super().mousePressEvent(event)
        self.update()

    @staticmethod
    def _glass_path(rect: QRectF) -> QPainterPath:
        x, y, r, b = rect.left(), rect.top(), rect.right(), rect.bottom()
        path = QPainterPath(QPointF(x + 7, y))
        path.lineTo(r - 8, y)
        path.quadTo(r - 5, y, r - 3.5, y + 2.5)
        path.quadTo(r, y + 5.5, r, y + 8.5)
        path.lineTo(r, b - 8)
        path.quadTo(r, b - 5, r - 2.5, b - 3)
        path.quadTo(r - 5.5, b, r - 8.5, b)
        path.lineTo(x + 8, b)
        path.quadTo(x + 5, b, x + 3, b - 2.5)
        path.quadTo(x, b - 5.5, x, b - 8.5)
        path.lineTo(x, y + 8)
        path.quadTo(x, y + 5, x + 2.5, y + 3)
        path.quadTo(x + 5, y, x + 7, y)
        path.closeSubpath()
        return path

    def paintEvent(self, event: QPaintEvent) -> None:
        if self.width() <= 0 or self.height() <= 0:
            return
        painter = QPainter(self)
        if not painter.isActive():
            return
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        enabled = self.isEnabled()
        active = self.isChecked() and not self._switching
        body = QRectF(self.rect()).adjusted(2.5, 2.5, -2.5, -2.5)
        if self.isDown():
            body.adjust(1, 1, -1, -1)
        shape = self._glass_path(body)
        if enabled and self.hasFocus() and self.keyboard_focus:
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.setPen(QPen(QColor("#c4e9ff"), 1.15))
            painter.drawPath(
                self._glass_path(body.adjusted(-1.7, -1.7, 1.7, 1.7))
            )

        glass = QLinearGradient(body.topLeft(), body.bottomLeft())
        glass.setColorAt(0, QColor("#233653" if active else "#2b4259"))
        glass.setColorAt(0.50, QColor("#141c3b" if active else "#21364b"))
        glass.setColorAt(1, QColor("#101932" if active else "#162a3e"))
        painter.fillPath(shape, glass)
        if active:
            painter.save()
            painter.setClipPath(shape)
            _constellation(painter, QRectF(self.rect()), self._drift.phase())
            tint = QLinearGradient(body.topLeft(), body.bottomLeft())
            tint.setColorAt(0, QColor(211, 234, 255, 22))
            tint.setColorAt(0.40, QColor(83, 129, 165, 0))
            tint.setColorAt(1, QColor(10, 28, 55, 60))
            painter.fillPath(shape, tint)
            painter.restore()
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.setPen(
            QPen(QColor("#5d779d" if active else "#58728a"), 0.95)
        )
        painter.drawPath(shape)

        x, y = 21.0, self.height() / 2 + 4
        ink = QColor("#e6f8ff" if active else "#a5b4c3")
        painter.setPen(
            QPen(
                ink,
                1.25,
                Qt.PenStyle.SolidLine,
                Qt.PenCapStyle.RoundCap,
            )
        )
        for ring in (3.4, 6.2, 9.0):
            painter.drawArc(
                QRectF(x - ring, y - ring, ring * 2, ring * 2),
                47 * 16,
                86 * 16,
            )
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(ink)
        painter.drawEllipse(QPointF(x, y), 1.05, 1.05)
        if not active:
            start, end = QPointF(x - 6, y - 10), QPointF(x + 6, y + 1)
            painter.setPen(
                QPen(
                    QColor("#192b3e"),
                    3,
                    Qt.PenStyle.SolidLine,
                    Qt.PenCapStyle.RoundCap,
                )
            )
            painter.drawLine(start, end)
            painter.setPen(
                QPen(
                    ink,
                    1.2,
                    Qt.PenStyle.SolidLine,
                    Qt.PenCapStyle.RoundCap,
                )
            )
            painter.drawLine(start, end)

        font = QFont(self.font())
        font.setPixelSize(13)
        font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(font)
        painter.setPen(QColor("#f4faff" if enabled else "#9aafc1"))
        painter.drawText(
            QRectF(34, 0, max(0, self.width() - 42), self.height()),
            Qt.AlignmentFlag.AlignCenter,
            self.text(),
        )


class MainWindow(QMainWindow):
    ready = Signal()
    install_update = Signal(object, str, object)

    def __init__(
        self,
        folder: Path,
        *,
        installer: Any = None,
        monitor_device: bool = True,
        restore_saved: bool = True,
        device_clock: Callable[[], float] = monotonic,
    ) -> None:
        super().__init__()
        self.setWindowTitle("Signflow")
        self.setObjectName("signflowWindow")
        self.resize(1100, 765)
        self.setMinimumSize(568, 560)
        self.setAcceptDrops(True)
        self.monitor_device: bool = monitor_device
        self.restore_saved: bool = restore_saved
        self.service: Any = installer or Installer(folder)
        self._wifi_enabled: bool = (
            getattr(self.service, "wifi_enabled", False) is True
        )
        self._wifi_requested: bool | None = None
        self._device_art: tuple[str, bool] | None = None
        self._device_clock: Callable[[], float] = device_clock
        self._wifi: WifiContinuity = WifiContinuity()
        self._probe_ticket: object | None = None
        self.wifi_deadline: QTimer = QTimer(self)
        self.wifi_deadline.setSingleShot(True)
        self.wifi_deadline.setTimerType(Qt.TimerType.PreciseTimer)
        self.wifi_deadline.timeout.connect(self._expire_wifi)
        self.jobs: Jobs = Jobs(self)
        self.poll_timer: QTimer = QTimer(self)
        self.poll_timer.setSingleShot(True)
        self.poll_timer.timeout.connect(self._probe)
        self._probing: bool = False
        self._closing: bool = False
        self._exit_ready: bool = False
        self.catalog_loaded: bool = False
        self._wifi_install: bool = False
        self.operation: str = "catalog"
        self.path: Path | None = None
        self.metadata: Any = None
        self.phone: dict[str, Any] | None = None
        self.rows: tuple[Any, ...] = ()
        self.settings: Window | None = None
        self.library: Library | None = None
        self.certificate_page: certificates.CertificatePage | None = None
        self.device_page: DevicePage | None = None
        self.logout_page: LogoutPage | None = None
        self.login_page: LoginPage | None = None
        self._logout_origin: QWidget | None = None
        self._login_origin: QWidget | None = None
        self.confirmed: bool = False
        self.receiving: bool = False
        self._controls_width: int = 640
        self._card_width: int = 404
        self._pending_p12_install: tuple[Any, dict[str, Any] | None, bool] | None = None
        self.device_caption: str = (
            "Поиск iPhone…" if monitor_device else "USB не проверяется"
        )
        self.device_details: str = CONNECT_HINT
        self.message: str = "Открываем библиотеку…"
        self.message_kind: str = "neutral"

        self.sky: Horizon = Horizon()
        self.sky.setStyleSheet(MAIN_STYLE)
        self.setCentralWidget(self.sky)
        root = QVBoxLayout(self.sky)
        root.setContentsMargins(28, 20, 28, 28)
        root.setSpacing(8)
        self._nav_layout: QHBoxLayout = QHBoxLayout()
        self._nav_layout.setSpacing(8)
        wordmark = QLabel(
            '<span style="font-family:Arial; font-weight:600; font-size:32px;">Sign</span>'
            '<span style="font-family:Georgia; font-style:italic; font-size:35px;">flow</span>'
        )
        wordmark.setObjectName("wordmark")
        wordmark.setTextFormat(Qt.TextFormat.RichText)
        wordmark.setAccessibleName("Signflow")
        self._nav_layout.addWidget(wordmark)
        self._nav_layout.addStretch(1)

        self.account: FlowButton = FlowButton(
            "Войти в Apple ID", self, style="quiet"
        )
        self.account.setMinimumWidth(128)
        self.account.clicked.connect(self._account)
        self._nav_layout.addWidget(self.account)
        self.cert: FlowButton = FlowButton("Сертификаты", self, style="quiet")
        self.cert.setMinimumWidth(106)
        self.cert.clicked.connect(self._open_certificates)
        self._nav_layout.addWidget(self.cert)
        self.devices_button: FlowButton = FlowButton("Устройства", self, style="quiet")
        self.devices_button.setMinimumWidth(96)
        self.devices_button.setAccessibleName("Устройства Apple")
        self.devices_button.clicked.connect(self._open_devices)
        self._nav_layout.addWidget(self.devices_button)
        self.settings_button: FlowButton = FlowButton(
            parent=self, style="nav", icon="settings"
        )
        self.settings_button.setAccessibleName("Настройки подписи")
        self.settings_button.setToolTip("Настройки подписи")
        self.settings_button.clicked.connect(self._settings)
        self._nav_layout.addWidget(self.settings_button)
        self.history_button: FlowButton = FlowButton(
            "История", self, style="nav", icon="history"
        )
        self.history_button.setMinimumWidth(102)
        self.history_button.setAccessibleName("История установок")
        self.history_button.clicked.connect(self._history)
        self._nav_layout.addWidget(self.history_button)
        root.addLayout(self._nav_layout)

        self.pages: QStackedWidget = QStackedWidget(self.sky)
        self.pages.setObjectName("signflowPages")
        root.addWidget(self.pages, 1)
        self.home_page: QWidget = QWidget(self.pages)
        self.home_page.setObjectName("homePage")
        self.pages.addWidget(self.home_page)
        home = QVBoxLayout(self.home_page)
        home.setContentsMargins(0, 0, 0, 0)
        home.setSpacing(8)
        home.addStretch(1)
        self.phone_view: PhoneView = PhoneView(self.home_page)
        self.phone_view.setToolTip(
            "Перетащите для поворота. Shift вращает в плоскости, двойной щелчок сбрасывает поворот."
        )
        home.addWidget(self.phone_view, alignment=Qt.AlignmentFlag.AlignHCenter)
        home.addSpacing(6)

        self.controls: QWidget = QWidget(self.home_page)
        copy_layout = QVBoxLayout(self.controls)
        copy_layout.setContentsMargins(0, 0, 0, 0)
        copy_layout.setSpacing(10)
        self.device_row: QWidget = QWidget(self.controls)
        device_layout = QHBoxLayout(self.device_row)
        device_layout.setContentsMargins(0, 0, 0, 0)
        device_layout.setSpacing(DEVICE_ROW_GAP)
        self.device_row.setFixedWidth(HOME_PICK_WIDTH)
        self.device_chip: DeviceChip = DeviceChip(self.device_row)
        self.device_chip.setObjectName("deviceChip")
        self.device_chip.setFixedSize(
            DEVICE_CHIP_WIDTH, DEVICE_CONTROL_HEIGHT
        )
        self.device_chip.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        chip_layout = QHBoxLayout(self.device_chip)
        chip_layout.setContentsMargins(6, 0, 6, 0)
        chip_layout.setSpacing(0)
        chip_layout.addStretch(1)
        self.device_icon: QLabel = QLabel(self.device_chip)
        self.device_icon.setFixedSize(16, 16)
        self.connection: QLabel = label(
            "", "deviceCaption", self.device_chip
        )
        chip_layout.addWidget(
            self.device_icon, alignment=Qt.AlignmentFlag.AlignVCenter
        )
        chip_layout.addSpacing(DEVICE_CAPTION_GAP)
        chip_layout.addWidget(
            self.connection, alignment=Qt.AlignmentFlag.AlignVCenter
        )
        chip_layout.addStretch(1)
        device_layout.addWidget(self.device_chip)
        self.wifi_toggle: WifiSwitch = WifiSwitch(self.device_row)
        self.wifi_toggle.setObjectName("wifiTransport")
        self.wifi_toggle.setFixedSize(
            DEVICE_BUTTON_WIDTH, DEVICE_CONTROL_HEIGHT
        )
        self.wifi_toggle.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.wifi_toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        self.wifi_toggle.setAutoDefault(False)
        self.wifi_toggle.setToolTip(WIFI_HINT)
        self.wifi_toggle.setAccessibleDescription(
            " ".join(WIFI_HINT.splitlines())
        )
        self.wifi_toggle.clicked.connect(self._set_wifi_enabled)
        device_layout.addWidget(self.wifi_toggle)
        copy_layout.addWidget(
            self.device_row, alignment=Qt.AlignmentFlag.AlignHCenter
        )

        self.selection_card: QFrame = QFrame(self.controls)
        self.selection_card.setObjectName("fileSummary")
        self.selection_card.setFixedHeight(53)
        file_row = QHBoxLayout(self.selection_card)
        file_row.setContentsMargins(11, 6, 12, 6)
        file_row.setSpacing(10)
        file_icon = QLabel(self.selection_card)
        file_icon.setFixedSize(27, 31)
        file_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        file_icon.setPixmap(image("ipa", 28))
        file_row.addWidget(file_icon)
        file_text = QVBoxLayout()
        file_text.setContentsMargins(0, 0, 0, 0)
        file_text.setSpacing(2)
        file_text.addStretch()
        self.selection: QLabel = label(
            "", "fileSelection", self.selection_card
        )
        self.selection_details: QLabel = label(
            "", "fileInfo", self.selection_card
        )
        for field in (self.selection, self.selection_details):
            field.setSizePolicy(
                QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred
            )
            file_text.addWidget(field)
        file_text.addStretch()
        file_row.addLayout(file_text, 1)
        copy_layout.addWidget(
            self.selection_card, alignment=Qt.AlignmentFlag.AlignHCenter
        )
        self.status: QLabel = label("", "feedback", self.controls, wrap=True)
        self.status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        copy_layout.addWidget(self.status)
        self.progress: InstallProgress = InstallProgress(
            self.controls, HOME_PICK_WIDTH
        )
        copy_layout.addWidget(
            self.progress, alignment=Qt.AlignmentFlag.AlignHCenter
        )

        # Inline P12 password prompt (avoids nested modal event loops).
        self.p12_prompt: QFrame = QFrame(self.controls)
        self.p12_prompt.setObjectName("p12Prompt")
        p12_layout = QHBoxLayout(self.p12_prompt)
        p12_layout.setContentsMargins(10, 8, 10, 8)
        p12_layout.setSpacing(8)
        self.p12_field: QLineEdit = QLineEdit(self.p12_prompt)
        self.p12_field.setObjectName("p12Input")
        self.p12_field.setEchoMode(QLineEdit.EchoMode.Password)
        self.p12_field.setInputMethodHints(
            Qt.InputMethodHint.ImhHiddenText
            | Qt.InputMethodHint.ImhNoPredictiveText
            | Qt.InputMethodHint.ImhSensitiveData
        )
        self.p12_field.setAccessibleName("Пароль P12 на этот сеанс")
        self.p12_field.setPlaceholderText("Пароль P12 на этот сеанс")
        self.p12_field.textChanged.connect(self._sync_p12_prompt)
        self.p12_field.returnPressed.connect(self._submit_p12_prompt)
        p12_layout.addWidget(self.p12_field, 1)
        self.p12_cancel: FlowButton = FlowButton(
            "Отмена", self.p12_prompt, style="quiet"
        )
        self.p12_cancel.setMinimumWidth(84)
        self.p12_cancel.clicked.connect(self._cancel_p12_prompt)
        p12_layout.addWidget(self.p12_cancel)
        self.p12_submit: FlowButton = FlowButton(
            "Подписать", self.p12_prompt, style="primary"
        )
        self.p12_submit.setMinimumWidth(108)
        self.p12_submit.clicked.connect(self._submit_p12_prompt)
        p12_layout.addWidget(self.p12_submit)
        copy_layout.addWidget(
            self.p12_prompt, alignment=Qt.AlignmentFlag.AlignHCenter
        )
        self.p12_prompt.hide()

        self._install_ticket: object | None = None
        self.install_update.connect(
            self._show_progress, Qt.ConnectionType.QueuedConnection
        )
        actions = QHBoxLayout()
        actions.setSpacing(8)
        actions.addStretch(1)
        self.primary: FlowButton = FlowButton(
            "Выбрать IPA", self, style="primary"
        )
        self.primary.setFixedHeight(HOME_PICK_HEIGHT)
        self.primary.clicked.connect(self._primary)
        actions.addWidget(self.primary)
        self.replace: FlowButton = FlowButton(
            "Заменить IPA", self, style="quiet"
        )
        self.replace.setFixedHeight(HOME_ACTION_HEIGHT)
        self.replace.setMinimumWidth(
            max(
                112,
                self.replace.fontMetrics().horizontalAdvance(
                    self.replace.text()
                )
                + 26,
            )
        )
        self.replace.clicked.connect(self.pick)
        actions.addWidget(self.replace, alignment=Qt.AlignmentFlag.AlignVCenter)
        actions.addStretch(1)
        copy_layout.addLayout(actions)
        home.addWidget(self.controls, alignment=Qt.AlignmentFlag.AlignHCenter)
        home.addStretch(2)
        QShortcut(QKeySequence.StandardKey.Open, self, activated=self.pick)
        self.page_escape: QShortcut = QShortcut(
            QKeySequence(Qt.Key.Key_Escape), self, activated=self._escape_page
        )
        self.page_escape.setEnabled(False)
        self._resize_layout()
        self._render()

        def _startup_open() -> Any:
            entries = self.service.open()
            if self.monitor_device and isinstance(self.service, Installer):
                try:
                    self.service.ensure_usbmux()
                except Exception:
                    pass
            return entries

        self._submit_job(
            _startup_open,
            self._opened,
            on_rejected=lambda: self._status(
                "Не удалось запустить открытие библиотеки.", "error"
            ),
        )

    def _submit_job(
        self,
        work: Callable[[], Any],
        done: Callable[[Future[Any]], Any],
        *,
        on_rejected: Callable[[], None] | None = None,
    ) -> bool:
        try:
            self.jobs.run(work, done)
            return True
        except RuntimeError:
            if on_rejected is not None:
                on_rejected()
            return False

    @property
    def busy(self) -> bool:
        return bool(
            self.operation
            or self._wifi_requested is not None
            or (self.settings is not None and self.settings.busy)
            or (self.device_page is not None and self.device_page.busy)
        )

    @property
    def login_open(self) -> bool:
        return (
            self.login_page is not None
            and self.pages.currentWidget() is self.login_page
        )

    def changeEvent(self, event: QEvent) -> None:
        kind = event.type()
        if kind == QEvent.Type.WindowDeactivate:
            self.device_chip._drift.sync(False)
            self.wifi_toggle._drift.sync(False)
        elif kind == QEvent.Type.WindowActivate and not self._closing:
            self.device_chip._drift.sync(True)
            self.wifi_toggle._sync_drift()
        super().changeEvent(event)

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        if hasattr(self, "selection_card"):
            self._resize_layout()

    def _resize_layout(self) -> None:
        controls_w = max(0, min(640, self.width() - 56))
        card_w = min(404, controls_w)
        self._controls_width = controls_w
        self._card_width = card_w
        self.controls.setFixedWidth(controls_w)
        self.selection_card.setFixedWidth(card_w)
        self.p12_prompt.setFixedWidth(card_w)
        if self.message:
            self.status.setMinimumHeight(
                max(0, self.status.heightForWidth(controls_w))
            )
        self._size_phone()
        if self.path is not None and not self.receiving:
            self._show_file(self.path.name, self.metadata)
        self._resize_nav()

    def _size_phone(self) -> None:
        height = min(445, round(self.height() * 0.54))
        if self.pages.height() >= 350:
            layout = self.controls.layout()
            if layout is not None:
                layout.invalidate()
                required = max(
                    layout.heightForWidth(self._controls_width),
                    layout.minimumSize().height(),
                )
                height = min(height, max(100, self.pages.height() - required - 28))
        self.phone_view.setFixedSize(
            max(100, min(590, self.width() - 94)), max(100, height)
        )

    def _resize_nav(self) -> None:
        compact = self.width() <= 720
        self._nav_layout.setSpacing(4 if compact else 8)
        logged_in = bool(self.service.team)
        self.account.setText(
            "Выйти"
            if logged_in
            else ("Apple ID" if compact else "Войти в Apple ID")
        )
        self.account.setMinimumWidth(68 if compact else 128)
        self.cert.setText("Сертиф." if (compact and logged_in) else "Сертификаты")
        self.cert.setMinimumWidth(68 if compact else 112)
        self.devices_button.setMinimumWidth(82 if compact else 98)
        self.history_button.setText("История" if not (compact and logged_in) else "")
        self.history_button.setMinimumWidth(38 if (compact and logged_in) else 102)

    def _show_file(self, title: str, meta: Any = None) -> None:
        available = max(0, self._card_width - 63)
        self.selection.setText(
            self.selection.fontMetrics().elidedText(
                title, Qt.TextElideMode.ElideMiddle, available
            )
        )
        self.selection.setToolTip(title)
        self.selection.setAccessibleName(title)
        self.selection.setVisible(bool(title))
        self.selection_card.setVisible(bool(title))
        if not title or meta is None:
            self.selection_details.setText("")
            self.selection_details.setAccessibleName("")
            self.selection_details.hide()
            return
        version = f"{meta.version} ({meta.build})"
        metrics = self.selection_details.fontMetrics()
        name = metrics.elidedText(
            meta.name,
            Qt.TextElideMode.ElideRight,
            max(0, available - metrics.horizontalAdvance(" · " + version)),
        )
        info = f"{name} · {version}" if name else version
        self.selection_details.setText(
            metrics.elidedText(info, Qt.TextElideMode.ElideRight, available)
        )
        self.selection_details.setAccessibleName(
            f"{meta.name}, версия {meta.version}, сборка {meta.build}"
        )
        self.selection_details.show()

    def _render(self) -> None:
        enabled = (
            self.catalog_loaded
            and not self.busy
            and not self._closing
            and not self.login_open
        )
        phone = self._fresh_phone()
        connected = phone is not None
        verifying = (
            connected
            and phone is not None
            and phone.get("ConnectionType") == "Network"
            and self._probing
        )
        wifi_present = self._wifi_enabled or self._wifi_requested is True
        icon = (
            "wifi"
            if wifi_present
            and (not phone or phone.get("ConnectionType") == "Network")
            else "usb"
        )
        if self._device_art != (icon, connected):
            self._device_art = (icon, connected)
            self.device_chip.setProperty("ready", connected)
            self.device_chip.setProperty("link", icon)
            for widget in (self.device_chip, self.connection):
                style = widget.style()
                if style is not None:
                    style.unpolish(widget)
                    style.polish(widget)
            color = (
                "#bedfff"
                if connected and icon == "wifi"
                else "#c8eddf" if connected else "#c1d6e8"
            )
            self.device_icon.setPixmap(image(icon, 16, color))
        self.wifi_toggle.setEnabled(enabled and self.monitor_device)
        self.wifi_toggle.set_switching(self._wifi_requested is not None)
        self.wifi_toggle.setChecked(
            self._wifi_enabled
            if self._wifi_requested is None
            else self._wifi_requested
        )
        self.wifi_toggle.setAccessibleName(
            "Переключаем режим Wi‑Fi"
            if self._wifi_requested is not None
            else "Режим Wi‑Fi"
        )
        self.device_chip._drift.sync(not self._closing and self.isActiveWindow())
        caption, details = self.device_caption, self.device_details
        if self._wifi_install:
            caption = "Установка по Wi‑Fi"
            details = (
                "Для установки выбран Wi‑Fi. После завершения проверим связь с iPhone."
            )
        self.device_chip.setToolTip(details)
        chip_layout = self.device_chip.layout()
        margins = (
            chip_layout.contentsMargins()
            if chip_layout is not None
            else None
        )
        margin_sum = (margins.left() + margins.right()) if margins else 12
        available = max(
            0,
            DEVICE_CHIP_WIDTH - 16 - DEVICE_CAPTION_GAP - margin_sum,
        )
        accessible_caption = caption
        caption = DEVICE_SHORT_CAPTIONS.get(caption, caption)
        metrics = self.connection.fontMetrics()
        text = metrics.elidedText(caption, Qt.TextElideMode.ElideRight, available)
        self.connection.setFixedWidth(metrics.horizontalAdvance(text))
        self.connection.setText(text)
        self.connection.setAccessibleName(accessible_caption)
        self.connection.setAccessibleDescription(details)
        self.connection.setToolTip(details)
        self._resize_nav()
        self.account.setEnabled(enabled)
        self.account.setAccessibleName(
            "Выйти из Apple ID" if self.service.team else "Войти в Apple ID"
        )
        self.account.setToolTip(
            self.service.account or "Использовать Apple ID для подписи"
        )
        self.cert.setVisible(bool(self.service.team))
        self.cert.setEnabled(enabled)
        self.devices_button.setEnabled(
            enabled
            or (
                self.device_page is not None
                and self.device_page.busy
                and not self._closing
                and not self.operation
                and self._wifi_requested is None
                and not self.login_open
                and self.catalog_loaded
            )
        )
        self.settings_button.setEnabled(
            enabled
            or (
                self.settings is not None
                and self.settings.busy
                and not self._closing
            )
        )
        self.history_button.setEnabled(
            self.catalog_loaded
            and self.operation not in ("login", "password")
            and not self._closing
            and not self.login_open
        )

        receiving = self.receiving and enabled
        self._show_file(
            "Отпустите IPA"
            if receiving
            else (self.path.name if self.path else ""),
            None if receiving else self.metadata,
        )
        if self.status.property("tone") != self.message_kind:
            self.status.setProperty("tone", self.message_kind)
            status_style = self.status.style()
            if status_style is not None:
                status_style.unpolish(self.status)
                status_style.polish(self.status)
        self.status.setText(self.message)
        self.status.setVisible(bool(self.message))
        self.status.setMinimumHeight(
            max(0, self.status.heightForWidth(self._controls_width))
            if self.message
            else 0
        )
        install = self.path is not None and not self.confirmed
        self.primary.setText(
            "Установить на iPhone"
            if install
            else ("Выбрать другой IPA" if self.confirmed else "Выбрать IPA")
        )
        action_height = HOME_ACTION_HEIGHT if install else HOME_PICK_HEIGHT
        self.primary.setFixedHeight(action_height)
        action_width = HOME_PRIMARY_WIDTH if install else HOME_PICK_WIDTH
        self.primary.setMinimumWidth(
            max(
                action_width,
                self.primary.fontMetrics().horizontalAdvance(
                    self.primary.text()
                )
                + 28,
            )
        )
        self.primary.setEnabled(
            enabled and (not install or (connected and not verifying))
        )
        self.primary.setToolTip(
            WIFI_WAIT_HINT
            if install and verifying
            else (
                self.device_details
                if install and not connected
                else "Можно также перетащить один IPA в окно."
                if not install
                else ""
            )
        )
        self.replace.setVisible(install)
        self.replace.setEnabled(enabled)
        self.phone_view.display(
            "Обработка" if self.operation in ("install", "prepare") else "",
            selected=self.path is not None or self.receiving,
        )
        self._size_phone()
        # Polling pauses during installation. Stale discovery does not mean disconnect.
        if (
            self.operation not in ("prepare", "install", "password")
            and self.device_caption != WIFI_CHECKING
        ):
            self.sky.connected(connected)
        if self.library is not None:
            self.library.update_availability()

    def _status(self, message: str = "", tone: str = "neutral") -> None:
        self.message, self.message_kind = message, tone
        self._render()

    def _show_progress(
        self, ticket: object, stage: str, percent: int | None
    ) -> None:
        if ticket is not self._install_ticket or self._closing:
            return
        self.progress.update_stage(percent)
        text = (
            f"Передано {percent}%"
            if percent is not None
            else STAGES.get(stage, "Обработка…")
        )
        self.status.setText(text)
        self.status.setVisible(bool(text))
        self.status.setMinimumHeight(
            max(0, self.status.heightForWidth(self._controls_width))
            if text
            else 0
        )
        self.message = text

    def _begin(self, kind: str, message: str) -> None:
        if kind in ("prepare", "install"):
            self._install_ticket = object()
            self.progress.update_stage(None)
            self.progress.show()
        self.operation = kind
        self._status(message)

    def _resume_poll_if_idle(self, *, immediate: bool = False) -> None:
        if (
            self.monitor_device
            and not self._closing
            and not self.busy
            and not self._probing
            and (immediate or not self.poll_timer.isActive())
        ):
            self.poll_timer.start(0)

    def _hide_p12_prompt(self) -> None:
        self._pending_p12_install = None
        self.p12_field.setText("")
        self.p12_prompt.hide()

    def _finish(self, message: str = "", tone: str = "neutral") -> None:
        self._hide_p12_prompt()
        self.progress.hide()
        self._install_ticket = None
        refresh_wifi = self._wifi_install
        self._wifi_install = False
        if refresh_wifi:
            self.phone = None
            self.device_caption, self.device_details = (
                WIFI_CHECKING,
                WIFI_WAIT_HINT,
            )
        self.operation = ""
        self._status(message, tone)
        self.page_escape.setEnabled(
            self.pages.currentWidget() is not self.home_page
        )
        self._resume_poll_if_idle(immediate=refresh_wifi)
        if self._wifi_enabled and self.monitor_device and not self._closing:
            self._schedule_wifi_deadline()

    def _opened(self, future: Future[Any]) -> None:
        try:
            self.rows = tuple(future.result())
        except Exception as exc:
            self.operation = ""
            self.device_caption = "Библиотека недоступна"
            self.device_details = (
                "Проверьте доступ к каталогу приложения и перезапустите Signflow."
            )
            self._status(
                error_message(
                    exc,
                    "Не удалось открыть библиотеку. Проверьте доступ к каталогу приложения.",
                ),
                "error",
            )
            return
        self.catalog_loaded = True
        self.ready.emit()
        if self.restore_saved:
            self._begin("login", "Проверяем сохранённый вход…")
            self._submit_job(
                self.service.resume_login,
                self._login_received,
                on_rejected=lambda: self._finish(
                    "Не удалось проверить сохранённый вход.", "error"
                ),
            )
        else:
            self._finish()

    def _probe(self) -> None:
        if self._closing or not self.monitor_device or self.busy or self._probing:
            return
        self._probing = True
        ticket = self._probe_ticket = object()
        if self.phone and self.phone.get("ConnectionType") == "Network":
            self._render()  # Keep the badge steady, but wait for the in-flight evidence before installing.
        self._submit_job(
            self.service.probe,
            lambda future: self._probed(future, ticket),
            on_rejected=self._invalidate_probe,
        )

    def _invalidate_probe(self) -> None:
        self._probe_ticket, self._probing = None, False

    def _schedule_wifi_deadline(self) -> None:
        self.wifi_deadline.stop()
        if self._wifi.deadline is not None and not self._closing:
            self.wifi_deadline.start(
                max(
                    1,
                    ceil((self._wifi.deadline - self._device_clock()) * 1000),
                )
            )

    def _expire_wifi(self) -> None:
        if (
            self._closing
            or not self._wifi_enabled
            or self.operation == "password"
        ):
            return
        if self._wifi.expire(self._device_clock()):
            self.phone = None
            self.device_caption, self.device_details = (
                WIFI_UNVERIFIED,
                WIFI_WAIT_HINT,
            )
            self._render()
        self._schedule_wifi_deadline()

    def _fresh_phone(self) -> dict[str, Any] | None:
        if self.phone and self.phone.get("ConnectionType") == "Network":
            if not self._wifi_enabled or not self._wifi.fresh(
                self._device_clock()
            ):
                return None
        return self.phone

    def _install_phone(self) -> dict[str, Any] | None:
        phone = self._fresh_phone()
        return (
            None
            if phone and self._probing and phone.get("ConnectionType") == "Network"
            else phone
        )

    def _show_wifi_pending(self, state: str | None = None) -> None:
        effective = self._wifi.state if state is None else state
        if effective == "checking":
            self.device_caption, self.device_details = (
                WIFI_CHECKING,
                WIFI_WAIT_HINT,
            )
        elif effective == "unverified":
            self.device_caption, self.device_details = (
                WIFI_UNVERIFIED,
                WIFI_WAIT_HINT,
            )
        elif effective != "fault":
            self.device_caption, self.device_details = NO_PHONE, WIFI_HINT

    def _probed(self, future: Future[Any], ticket: object) -> None:
        if ticket is not self._probe_ticket or ticket is None:
            return
        self._invalidate_probe()
        if self._closing or self._wifi_requested is not None or self.busy:
            return
        self.phone = None
        now = self._device_clock()
        try:
            phone = future.result()
        except Exception as exc:
            self._wifi.fail()
            reason = exc.reason if isinstance(exc, usb.DeviceProbeError) else None
            if reason == "bridge":
                self.device_caption, self.device_details = (
                    BRIDGE_UNAVAILABLE,
                    BRIDGE_HINT,
                )
            elif reason == "helper":
                self.device_caption, self.device_details = (
                    HELPER_UNAVAILABLE,
                    HELPER_HINT,
                )
            else:
                self.device_caption = PROBE_FAILED
                self.device_details = error_message(
                    exc,
                    WIFI_HINT
                    if self._wifi_enabled
                    else "Не удалось проверить USB. Проверьте раздел «Устройства» и кабель.",
                )
        else:
            route = phone.get("ConnectionType") if isinstance(phone, dict) else None
            udid = phone.get("Udid") if isinstance(phone, dict) else None
            valid = (
                isinstance(udid, str)
                and bool(udid)
                and route in ("USB", "Network")
            )
            if valid and self._wifi_enabled and not self._wifi.accepts(udid):
                self._wifi.fail()
                self.device_caption = WRONG_PHONE
                self.device_details = (
                    "Для установки подключите тот же iPhone или переключите режим Wi‑Fi."
                )
            elif valid and route == "USB":
                self._wifi.wired(udid)
                self.phone = phone
                self.device_caption = "iPhone подключён"
                version = phone.get("ProductVersion")
                self.device_details = (
                    f"По USB · iOS {version}"
                    if version
                    else "iPhone подключён по USB."
                )
            elif valid and self._wifi_enabled and route == "Network":
                prev_state = self._wifi.state
                if self._wifi.wireless(
                    udid, phone.get("MuxDeviceID"), now
                ):
                    self.phone = phone
                    self.device_caption = WIFI_READY
                    version = phone.get("ProductVersion")
                    self.device_details = (
                        f"По Wi‑Fi · iOS {version}"
                        if version
                        else "iPhone подключён по Wi‑Fi."
                    )
                else:
                    display_state = (
                        prev_state
                        if prev_state in ("fault", "offline")
                        else self._wifi.state
                    )
                    self._show_wifi_pending(display_state)
            elif self._wifi_enabled and phone is None:
                self._wifi.missing(now)
                self._show_wifi_pending()
            elif self._wifi_enabled:
                self._wifi.fail()
                self.device_caption = PROBE_FAILED
                self.device_details = "Не удалось подтвердить, какой iPhone ответил."
            else:
                self.device_caption, self.device_details = (
                    NO_PHONE,
                    CONNECT_HINT,
                )
        self._schedule_wifi_deadline()
        self._render()
        if not self._closing and not self.busy:
            self.poll_timer.start(POLL_MS)

    def _set_wifi_enabled(self, enabled: bool) -> None:
        if (
            self.busy
            or self._closing
            or self.login_open
            or not self.monitor_device
            or not self.catalog_loaded
        ):
            self._render()
            return
        restore_focus = self.wifi_toggle.hasFocus()
        restore_reason = (
            Qt.FocusReason.TabFocusReason
            if self.wifi_toggle.keyboard_focus
            else Qt.FocusReason.OtherFocusReason
        )
        self.poll_timer.stop()
        self.wifi_deadline.stop()
        self._invalidate_probe()
        wired_udid = self._wifi.udid if enabled else None
        self._wifi.reset()
        if wired_udid:
            self._wifi.wired(wired_udid)
        self._wifi_requested = enabled
        # A previous detection isn't evidence of a current connection after a mode change.
        self.phone = None
        self.device_caption = "Поиск iPhone…"
        self.device_details = WIFI_HINT if enabled else CONNECT_HINT
        self._render()
        shifted_focus = self.focusWidget()

        def received(future: Future[Any]) -> None:
            self._wifi_requested = None
            self._wifi_enabled = self.service.wifi_enabled
            try:
                future.result()
            except Exception:
                self.device_caption = NO_PHONE
                self.device_details = (
                    WIFI_HINT if self._wifi_enabled else CONNECT_HINT
                )
                self._status("Не удалось изменить режим Wi‑Fi.", "error")
            else:
                self._render()
            if (
                restore_focus
                and self.focusWidget() is shifted_focus
                and self.pages.currentWidget() is self.home_page
            ):
                self.wifi_toggle.setFocus(restore_reason)
            if not self._closing and not self.busy:
                self.poll_timer.start(0)

        def rejected() -> None:
            self._wifi_requested = None
            self._wifi_enabled = self.service.wifi_enabled
            self.device_caption = NO_PHONE
            self.device_details = (
                WIFI_HINT if self._wifi_enabled else CONNECT_HINT
            )
            self._status("Не удалось изменить режим Wi‑Fi.", "error")
            if not self._closing and not self.busy:
                self.poll_timer.start(0)

        self._submit_job(
            lambda: self.service.set_wifi_enabled(enabled),
            received,
            on_rejected=rejected,
        )

    def _primary(self) -> None:
        if self.path is not None and not self.confirmed:
            self.start_install()
        else:
            self.pick()

    def pick(self) -> None:
        if self.busy or not self.catalog_loaded or self._closing or self.login_open:
            return
        current = self.pages.currentWidget()
        if self.settings is not None and current is self.settings:
            self.settings.add("ipa")
            return
        if current is not self.home_page:
            return
        name, _ = QFileDialog.getOpenFileName(
            self, "Signflow · Выбрать IPA", "", "Приложения iOS (*.ipa)"
        )
        if name:
            self.select(Path(name))

    @staticmethod
    def _local_drop(event: QDragEnterEvent | QDropEvent) -> Path | None:
        mime = event.mimeData()
        urls = mime.urls() if mime.hasUrls() else []
        if len(urls) != 1 or not urls[0].isLocalFile():
            return None
        path = Path(urls[0].toLocalFile())
        return path if path.suffix.casefold() == ".ipa" else None

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if (
            not self.busy
            and self.catalog_loaded
            and not self._closing
            and not self.login_open
            and self.pages.currentWidget() is self.home_page
            and self._local_drop(event)
        ):
            self.receiving = True
            self._render()
            event.acceptProposedAction()
        else:
            event.ignore()

    def dragLeaveEvent(self, event: QDragLeaveEvent) -> None:
        self.receiving = False
        if not self._closing:
            self._render()
        event.accept()

    def dropEvent(self, event: QDropEvent) -> None:
        self.receiving = False
        if (
            self.login_open
            or self.pages.currentWidget() is not self.home_page
        ):
            event.ignore()
            return
        path = self._local_drop(event)
        if path and self.select(path):
            event.acceptProposedAction()
        else:
            if not self.busy and self.catalog_loaded and not self._closing:
                self._clear_selection()
                self._status("Перетащите один локальный файл IPA.", "error")
            event.ignore()

    def _clear_selection(self) -> None:
        self.path = self.metadata = None
        self.confirmed = False

    def select(self, path: Path) -> bool:
        if (
            self.busy
            or self._closing
            or not self.catalog_loaded
            or self.login_open
        ):
            return False
        if self.pages.currentWidget() is not self.home_page:
            self.navigate_home()
        self._begin("file", "Проверяем файл IPA…")

        def received(future: Future[Any]) -> None:
            try:
                meta = future.result()
            except Exception as exc:
                self._clear_selection()
                self._finish(
                    error_message(
                        exc, "Не удалось прочитать IPA. Выберите другой файл."
                    ),
                    "error",
                )
                return
            self.path, self.metadata, self.confirmed = path, meta, False
            self._finish()

        def rejected() -> None:
            self._clear_selection()
            self._finish("Не удалось запустить проверку файла IPA.", "error")

        return self._submit_job(
            lambda: self.service.inspect(path), received, on_rejected=rejected
        )

    def _account(self) -> None:
        if self.busy or not self.catalog_loaded or self._closing:
            return
        if self.service.team:
            self._open_logout()
        elif not self.login_open:
            page = self._open_login()
            page.reset()
            page.show_credentials()

    def _open_login(self) -> LoginPage:
        if self.login_page is None:
            self.login_page = LoginPage(self.pages)
            self.login_page.submit_requested.connect(self._submit_login)
            self.login_page.cancel_requested.connect(self._cancel_login)
            self.pages.addWidget(self.login_page)
        if not self.login_open:
            self._login_origin = self.pages.currentWidget()
            self._switch_page(self.login_page)
        self._render()
        return self.login_page

    def _leave_login(self, reason: Qt.FocusReason | None = None) -> None:
        assert self.login_page is not None
        focus_reason = (
            self._dismissal_reason() if reason is None else reason
        )
        origin, self._login_origin = self._login_origin, None
        if self.login_open:
            self._switch_page(
                origin
                if origin is not None and self.pages.indexOf(origin) >= 0
                else self.home_page
            )
        self.login_page.reset()
        self._render()
        self.account.restore_focus(focus_reason)

    def _submit_login(
        self, stage: str, request: dict[str, Any], remember: bool
    ) -> None:
        if (
            self.busy
            or self._closing
            or not self.login_open
            or self.login_page is None
            or self.login_page.stage != stage
        ):
            request.clear()
            return
        message = PENDING[stage]
        self.login_page.set_working(message, submitted=True)
        self._begin("login", message)

        def work() -> Any:
            try:
                if stage == "credentials":
                    return self.service.start_login(
                        request, remember=remember
                    )
                return self.service.login_step(request)
            finally:
                request.clear()

        def rejected_login() -> None:
            request.clear()
            self._login_failed("Не удалось выполнить вход. Попробуйте снова.")

        self._submit_job(
            work, self._login_received, on_rejected=rejected_login
        )

    def _cancel_login(self, *, keyboard: bool = False) -> None:
        if (
            not self.login_open
            or self.login_page is None
            or self.busy
            or self._closing
        ):
            return
        reason = self._dismissal_reason(keyboard)
        if self.login_page.stage == "credentials":
            self._leave_login(reason)
            return
        self.login_page.set_working("Отменяем вход…")
        self._begin("login", "Отменяем вход…")

        def done(future: Future[Any]) -> None:
            try:
                message = future.result().message
            except Exception:
                message = "Не удалось завершить сеанс Windows."
            self.operation = ""
            self._leave_login(reason)
            self._finish(
                message, "neutral" if message == "Вход отменён." else "error"
            )

        def rejected_cancel() -> None:
            self.operation = ""
            if self.login_open and self.login_page is not None:
                self._leave_login(reason)
            self._finish("Не удалось завершить вход.", "error")

        self._submit_job(
            self.service.cancel_login, done, on_rejected=rejected_cancel
        )

    def _open_logout(self) -> None:
        if self.logout_page is None:
            self.logout_page = LogoutPage(self.pages)
            self.logout_page.cancel_requested.connect(self._cancel_logout)
            self.logout_page.confirm_requested.connect(self._confirm_logout)
            self.pages.addWidget(self.logout_page)
        current = self.pages.currentWidget()
        if current is not self.logout_page:
            self._logout_origin = current
            self._switch_page(self.logout_page)
        self.logout_page.present()

    def _cancel_logout(self, *, keyboard: bool = False) -> None:
        if self.pages.currentWidget() is not self.logout_page:
            return
        reason = self._dismissal_reason(keyboard)
        origin = self._logout_origin
        self._switch_page(
            origin
            if origin is not None and self.pages.indexOf(origin) >= 0
            else self.home_page
        )
        self.account.restore_focus(reason)

    def _confirm_logout(self) -> None:
        if (
            self.pages.currentWidget() is not self.logout_page
            or self.busy
            or self._closing
        ):
            return
        reason = self._dismissal_reason()
        if not self.service.team:
            self.navigate_home()
            return
        if self.certificate_page is not None:
            page, self.certificate_page = self.certificate_page, None
            self.pages.removeWidget(page)
            page.deleteLater()
        self._switch_page(self.home_page)
        self._begin("login", "Завершаем сеанс…")

        def done(future: Future[Any]) -> None:
            try:
                future.result()
            except Exception:
                self._finish(
                    "Не удалось удалить сохранённый сеанс Windows.", "error"
                )
            else:
                self._finish("Сеанс завершён.")
            if self.pages.currentWidget() is self.home_page:
                self.account.restore_focus(reason)

        self._submit_job(
            lambda: self.service.logout(forget=True),
            done,
            on_rejected=lambda: self._finish("Не удалось завершить сеанс.", "error"),
        )

    def _login_received(self, future: Future[Any]) -> None:
        fallback = "Не удалось завершить вход. Попробуйте снова."
        try:
            step = future.result()
        except Exception:
            self._login_failed(fallback)
            return
        kind = getattr(step, "kind", None)
        if kind == "ready":
            self.operation = ""
            if self.login_open:
                self._leave_login()
            self._finish(step.message, "error" if step.message else "neutral")
        elif kind in ("code", "teams"):
            self.operation = ""
            page = self._open_login()
            if kind == "code":
                page.show_code(step.sms)
            elif step.teams:
                page.show_teams(step.teams)
            else:
                self._login_failed(fallback)
                return
            self._finish()
        elif kind == "idle" and not self.login_open:
            self._finish()
        else:
            self._login_failed(getattr(step, "message", "") or fallback)

    def _login_failed(self, message: str) -> None:
        if self.login_open and self.login_page is not None:
            self.login_page.show_credentials(message)
            self._finish()
        else:
            self._finish(message, "error")

    def _switch_page(self, page: QWidget) -> None:
        if page is not self.logout_page:
            self._logout_origin = None
        self.pages.setCurrentWidget(page)
        self.page_escape.setEnabled(
            page is not self.home_page or self.operation == "password"
        )
        self.history_button.set_tone(
            "ink" if page is self.library else "nav"
        )
        self.settings_button.set_tone(
            "ink" if page is self.settings else "nav"
        )
        self.cert.set_tone(
            "ink" if page is self.certificate_page else "quiet"
        )
        self.devices_button.set_tone(
            "ink" if page is self.device_page else "quiet"
        )

    def _dismissal_reason(self, keyboard: bool = False) -> Qt.FocusReason:
        prior = self.focusWidget()
        is_kb = keyboard or (
            isinstance(prior, FlowButton) and prior.keyboard_focus_visible
        )
        return (
            Qt.FocusReason.TabFocusReason
            if is_kb
            else Qt.FocusReason.OtherFocusReason
        )

    def navigate_home(self, *, keyboard: bool = False) -> None:
        if self.login_open:
            self._cancel_login(keyboard=keyboard)
            return
        reason = self._dismissal_reason(keyboard)
        previous = self.pages.currentWidget()
        self._switch_page(self.home_page)
        if previous is self.library:
            self.history_button.restore_focus(reason)
        elif previous is self.settings:
            self.settings_button.restore_focus(reason)
        elif previous is self.certificate_page and self.cert.isVisible():
            self.cert.restore_focus(reason)
        elif previous is self.device_page:
            self.devices_button.restore_focus(reason)

    def _escape_page(self) -> None:
        current = self.pages.currentWidget()
        if current is self.home_page and self.operation == "password":
            self._cancel_p12_prompt()
        elif current is self.library and self.library is not None:
            if self.library.key is None:
                self.navigate_home(keyboard=True)
            else:
                self.library.escape()
        elif (
            current is self.certificate_page
            and self.certificate_page is not None
            and not self.certificate_page.escape()
        ):
            self.navigate_home(keyboard=True)
        elif (
            current is self.device_page
            and self.device_page is not None
            and not self.device_page.escape()
        ):
            self.navigate_home(keyboard=True)
        elif (
            current is self.settings
            and self.settings is not None
            and not self.settings.escape()
        ):
            self.navigate_home(keyboard=True)
        elif current is self.logout_page:
            self._cancel_logout(keyboard=True)
        elif current is self.login_page:
            self._cancel_login(keyboard=True)

    def _open_certificates(self) -> None:
        if self.busy or not self.service.team or self._closing:
            return
        if self.certificate_page is None:
            self.certificate_page = certificates.CertificatePage(self.pages)
            self.certificate_page.back_requested.connect(self.navigate_home)
            self.certificate_page.action_requested.connect(self._certificates)
            self.pages.addWidget(self.certificate_page)
        self._switch_page(self.certificate_page)
        self.certificate_page.back.setFocus(Qt.FocusReason.OtherFocusReason)
        self._certificates()

    def _certificates(self, action: str = "list", value: Any = None) -> None:
        page = self.certificate_page
        if page is None or self._closing:
            return
        if action not in ("list", "revoke", "clear"):
            return
        if not self.service.team:
            page.set_error(
                "Сеанс Apple ID завершён. Войдите снова.", operation=action
            )
            self._render()
            return
        if self.busy:
            page.set_error(
                "Дождитесь окончания текущей операции.", operation=action
            )
            return
        message = {
            "list": "Проверяем сертификаты команды…",
            "revoke": "Отзываем выбранный сертификат…",
            "clear": "Сбрасываем ожидание…",
        }[action]
        page.set_loading(message, operation=action)
        self._begin("certificates", message)

        def work() -> tuple[Any, str, str]:
            data = self.service.certificates(action, value)
            if action == "list":
                return data, "", ""
            notice = (
                "Сертификат отозван."
                if action == "revoke"
                else "Ожидание сброшено. Новый запрос не отправлен."
            )
            try:
                return self.service.certificates(), notice, ""
            except Exception:
                return None, notice, "Не удалось обновить список."

        def received(future: Future[Any]) -> None:
            try:
                data, notice, refresh_error = future.result()
            except Exception as exc:
                err_msg = error_message(
                    exc,
                    "Не удалось выполнить операцию. Проверьте подключение и повторите.",
                )
                page.set_error(err_msg, operation=action)
                self._finish(err_msg, "error")
                return
            if refresh_error:
                err_msg = notice + " " + refresh_error
                page.set_error(err_msg, operation="list")
                self._finish(err_msg, "error")
            else:
                page.set_data(data, notice)
                self._finish(notice, "ok" if notice else "neutral")

        def rejected() -> None:
            msg = "Не удалось выполнить операцию. Повторите попытку."
            page.set_error(msg, operation=action)
            self._finish(msg, "error")

        self._submit_job(work, received, on_rejected=rejected)

    def _open_devices(self) -> None:
        if (
            self.operation
            or self._wifi_requested is not None
            or (self.settings is not None and self.settings.busy)
            or not self.catalog_loaded
            or self._closing
            or self.login_open
        ):
            return
        if self.device_page is None:
            page = DevicePage(self.pages)
            page.back_requested.connect(self.navigate_home)
            page.refresh_requested.connect(lambda: self._refresh_devices())
            page.start_service_requested.connect(self._device_start_service)
            page.install_driver_requested.connect(self._device_install_driver)
            page.pair_requested.connect(self._device_pair)
            page.unpair_requested.connect(self._device_unpair)
            page.wifi_sync_requested.connect(self._device_set_wifi_sync)
            page.dev_mode_requested.connect(self._device_reveal_dev_mode)
            page.apps_requested.connect(self._device_load_apps)
            page.uninstall_requested.connect(self._device_uninstall_app)
            page.power_requested.connect(self._device_power)
            page.provision_companion_requested.connect(self._device_provision_companion)
            page.export_pairing_requested.connect(self._device_export_pairing)
            self.device_page = page
            self.pages.addWidget(page)
        self._switch_page(self.device_page)
        self.device_page.close_btn.setFocus(Qt.FocusReason.OtherFocusReason)
        if not self.device_page.busy:
            self._refresh_devices()

    def _fetch_device_snapshot(self) -> tuple[Any, tuple[Any, ...], str]:
        status = self.service.driver_status()
        if (
            isinstance(self.service, Installer)
            and not status.usbmuxd_ready
            and status.driver_installed
        ):
            self.service.ensure_usbmux()
            status = self.service.driver_status()
        dev_warning = ""
        devices: tuple[Any, ...] = ()
        try:
            devices = tuple(self.service.devices_overview())
        except Exception as exc:
            if status.usbmuxd_ready:
                dev_warning = error_message(
                    exc, "Не удалось получить список подключённых iPhone."
                )
        return status, devices, dev_warning

    def _run_device_task(
        self,
        pending_message: str,
        worker: Callable[[], str],
        *,
        fallback_error: str,
        refresh_home: bool = False,
    ) -> None:
        page = self.device_page
        if page is None or self._closing or self.busy:
            return
        page.clear_confirm()
        page.set_busy(True, pending_message)
        self._render()

        def work() -> tuple[str, Any, tuple[Any, ...], str]:
            notice = worker()
            status, devices, dev_warning = self._fetch_device_snapshot()
            return notice, status, devices, dev_warning

        def done(future: Future[Any]) -> None:
            if self._closing or self.device_page is None:
                return
            current_page = self.device_page
            current_page.set_busy(False)
            try:
                notice, status, devices, dev_warning = future.result()
            except Exception as exc:
                msg = error_message(exc, fallback_error)
                current_page.set_feedback(msg, "error")
                self._resume_poll_if_idle(immediate=refresh_home)
                self._render()
                return
            current_page.set_driver_status(status)
            current_page.set_devices(devices)
            if dev_warning:
                current_page.set_feedback(
                    f"{notice} {dev_warning}".strip(), "error"
                )
            elif notice:
                current_page.set_feedback(notice, "ok")
            else:
                current_page.set_feedback("")
            self._resume_poll_if_idle(immediate=refresh_home)
            self._render()

        def rejected() -> None:
            current_page = self.device_page
            if current_page is not None:
                current_page.set_busy(False)
                current_page.set_feedback(fallback_error, "error")
            self._resume_poll_if_idle(immediate=refresh_home)
            self._render()

        self._submit_job(work, done, on_rejected=rejected)

    def _refresh_devices(self, notice: str = "") -> None:
        self._run_device_task(
            "Обновляем состояние устройств Apple…",
            lambda: notice,
            fallback_error="Не удалось проверить состояние устройств и драйверов.",
        )

    def _device_start_service(self) -> None:
        def op() -> str:
            self.service.start_apple_service()
            return "Запрос запуска службы Apple выполнен."

        self._run_device_task(
            "Запускаем встроенную службу подключения Signflow…",
            op,
            fallback_error="Не удалось запустить службу подключения Signflow.",
            refresh_home=True,
        )

    def _device_install_driver(self) -> None:
        def op() -> str:
            self.service.install_apple_driver()
            return "Установка драйвера Apple завершена."

        self._run_device_task(
            "Загружаем и устанавливаем драйвер Apple USB…",
            op,
            fallback_error="Не удалось установить драйвер Apple USB.",
            refresh_home=True,
        )

    def _device_pair(self, udid: str) -> None:
        def op() -> str:
            self.service.pair_device(udid)
            return "Пара доверия с iPhone подтверждена и сохранена."

        self._run_device_task(
            "Нажмите «Доверять» на экране iPhone и введите код-пароль…",
            op,
            fallback_error="Не удалось подтвердить доверие с iPhone.",
            refresh_home=True,
        )

    def _device_unpair(self, udid: str) -> None:
        def op() -> str:
            self.service.unpair_device(udid)
            return "Запись доверия для этого iPhone удалена."

        self._run_device_task(
            "Сбрасываем доверие с iPhone…",
            op,
            fallback_error="Не удалось сбросить доверие для iPhone.",
            refresh_home=True,
        )

    def _device_set_wifi_sync(self, udid: str, enabled: bool) -> None:
        def op() -> str:
            outcome = self.service.set_device_wifi_sync(udid, enabled)
            state_txt = "включён" if outcome.enabled else "отключён"
            return f"Показ iPhone по Wi‑Fi {state_txt}."

        self._run_device_task(
            "Меняем настройку Wi‑Fi синхронизации на iPhone…",
            op,
            fallback_error="Не удалось изменить настройку Wi‑Fi на iPhone.",
            refresh_home=True,
        )

    def _device_reveal_dev_mode(self, udid: str, transport: str) -> None:
        def op() -> str:
            outcome = self.service.reveal_developer_mode(udid, transport)
            if outcome.enabled:
                return "Режим разработчика уже включён на iPhone."
            return (
                "Пункт «Режим разработчика» открыт на iPhone: Настройки → "
                "Конфиденциальность и безопасность → Режим разработчика."
            )

        self._run_device_task(
            "Проверяем и открываем «Режим разработчика»…",
            op,
            fallback_error="Не удалось управлять режимом разработчика на iPhone.",
        )

    def _device_load_apps(self, udid: str, transport: str) -> None:
        page = self.device_page
        if page is None or self._closing or self.busy:
            return
        page.clear_confirm()
        page.set_busy(True, "Загружаем список приложений с iPhone…")
        self._render()

        def work() -> tuple[Any, ...]:
            return tuple(self.service.list_device_apps(udid, transport))

        def done(future: Future[Any]) -> None:
            if self._closing or self.device_page is None:
                return
            current_page = self.device_page
            current_page.set_busy(False)
            try:
                apps = future.result()
            except Exception as exc:
                current_page.set_feedback(
                    error_message(exc, "Не удалось получить список приложений."),
                    "error",
                )
            else:
                current_page.set_apps(apps)
                current_page.set_feedback(
                    f"Загружено приложений: {len(apps)}.", "ok"
                )
            self._resume_poll_if_idle()
            self._render()

        def rejected() -> None:
            current_page = self.device_page
            if current_page is not None:
                current_page.set_busy(False)
                current_page.set_feedback(
                    "Не удалось получить список приложений.", "error"
                )
            self._resume_poll_if_idle()
            self._render()

        self._submit_job(work, done, on_rejected=rejected)

    def _device_uninstall_app(
        self, udid: str, transport: str, bundle_id: str
    ) -> None:
        page = self.device_page
        if page is None or self._closing or self.busy:
            return
        clean_bundle = _clean_display_text(bundle_id)
        page.clear_confirm()
        page.set_busy(True, f"Удаляем {clean_bundle} с iPhone…")
        self._render()

        def work() -> tuple[tuple[Any, ...] | None, bool]:
            self.service.uninstall_device_app(udid, transport, bundle_id)
            try:
                return tuple(self.service.list_device_apps(udid, transport)), False
            except Exception:
                return None, True

        def done(future: Future[Any]) -> None:
            if self._closing or self.device_page is None:
                return
            current_page = self.device_page
            current_page.set_busy(False)
            try:
                apps, refresh_failed = future.result()
            except Exception as exc:
                current_page.set_feedback(
                    error_message(exc, "Не удалось удалить приложение."),
                    "error",
                )
            else:
                if refresh_failed or apps is None:
                    current_page.remove_app(bundle_id)
                    current_page.set_feedback(
                        f"Приложение {clean_bundle} удалено, но не удалось обновить список.",
                        "ok",
                    )
                else:
                    current_page.set_apps(apps)
                    current_page.set_feedback(
                        f"Приложение {clean_bundle} удалено.", "ok"
                    )
            self._resume_poll_if_idle()
            self._render()

        def rejected() -> None:
            current_page = self.device_page
            if current_page is not None:
                current_page.set_busy(False)
                current_page.set_feedback("Не удалось удалить приложение.", "error")
            self._resume_poll_if_idle()
            self._render()

        self._submit_job(work, done, on_rejected=rejected)

    def _device_power(self, udid: str, transport: str, command: str) -> None:
        cmd: Any = command
        title = "Перезагрузка" if command == "restart" else "Выключение"

        def op() -> str:
            self.service.device_power(udid, transport, cmd)
            return f"Команда «{title}» отправлена на iPhone."

        self._run_device_task(
            f"Отправляем команду ({title.lower()}) на iPhone…",
            op,
            fallback_error="Не удалось отправить команду питания на iPhone.",
            refresh_home=True,
        )

    def _device_provision_companion(self, udid: str, bundle_id: str) -> None:
        clean_bundle = bundle_id.strip() or "app.signflow.refresh"
        page = self.device_page
        dev = page.current_device() if page is not None else None
        mux_id = dev.mux_device_id if dev is not None and dev.udid == udid else None

        def op() -> str:
            outcome = self.service.provision_companion_pairing(
                udid, clean_bundle, mux_device_id=mux_id
            )
            return f"Pairing записан в «{outcome.bundle_id}» ({outcome.remote_path})."

        self._run_device_task(
            "Записываем pairing в контейнер SignflowRefresh на iPhone…",
            op,
            fallback_error="Не удалось записать pairing в SignflowRefresh.",
        )

    def _device_export_pairing(self, udid: str) -> None:
        page = self.device_page
        if page is None or self._closing or self.busy:
            return
        selected, _ = QFileDialog.getSaveFileName(
            self,
            "Signflow · Экспорт Pairing",
            f"{udid}.mobiledevicepairing",
            "Apple Pairing Record (*.mobiledevicepairing)",
        )
        if not selected:
            return
        dest = Path(selected)
        if not dest.suffix:
            dest = dest.with_suffix(".mobiledevicepairing")

        def op() -> str:
            outcome = self.service.export_device_pairing(udid, dest)
            return f"Pairing сохранён в «{outcome.path.name}»."

        self._run_device_task(
            "Экспортируем pairing-файл с iPhone…",
            op,
            fallback_error="Не удалось экспортировать pairing-файл.",
        )

    def _settings(self) -> None:
        settings_busy = self.settings is not None and self.settings.busy
        if (
            self.operation
            or self._wifi_requested is not None
            or (self.device_page is not None and self.device_page.busy)
            or (self.busy and not settings_busy)
            or not self.catalog_loaded
            or self._closing
            or self.login_open
        ):
            return
        if self.settings is None:
            self.settings = Window(self.pages, self.service.catalog, self.jobs)
            self.settings.back_requested.connect(self.navigate_home)
            self.settings.busy_changed.connect(self._on_settings_busy)
            self.pages.addWidget(self.settings)
        self._switch_page(self.settings)
        self.settings.present()

    def _on_settings_busy(self, busy: bool) -> None:
        self._render()
        if (
            not busy
            and self.monitor_device
            and not self.busy
            and not self._closing
            and not self._probing
            and not self.poll_timer.isActive()
        ):
            self.poll_timer.start(0)

    def _history(self) -> None:
        if (
            not self.catalog_loaded
            or self.operation in ("login", "password")
            or self._closing
            or self.login_open
        ):
            return
        if self.library is None:
            self.library = Library(self.pages, self.resign_reason)
            self.library.install_requested.connect(self.start_install)
            self.library.back_requested.connect(self.navigate_home)
            self.pages.addWidget(self.library)
        self._switch_page(self.library)
        self.library.set_rows(self.rows)
        self.library.present()

    def resign_reason(self, row: Any) -> str:
        if self.busy or self._closing:
            return "Дождитесь окончания текущей операции."
        return str(self.service.resign_reason(row, self._install_phone()))

    def _sync_p12_prompt(self, *_: object) -> None:
        self.p12_submit.setEnabled(bool(self.p12_field.text()))

    def _cancel_p12_prompt(self) -> None:
        if self.operation != "password":
            return
        self._finish("Установка отменена.")
        if self.primary.isEnabled():
            self.primary.setFocus(Qt.FocusReason.OtherFocusReason)

    def _submit_p12_prompt(self) -> None:
        if self.operation != "password" or self._pending_p12_install is None:
            return
        password = self.p12_field.text()
        if not password:
            return
        plan, phone, from_history = self._pending_p12_install
        self._hide_p12_prompt()
        self.page_escape.setEnabled(
            self.pages.currentWidget() is not self.home_page
        )
        self._dispatch_install(
            plan, password, phone, from_history=from_history
        )

    @staticmethod
    def _sanitize_companion_remote_name(
        raw_name: str | None, fallback_title: str
    ) -> str:
        candidate = Path((raw_name or "").replace("\\", "/")).name
        cleaned = re.sub(r'[\\/:*?"<>|\x00-\x1f\x7f]+', "_", candidate).strip(". ")
        if not cleaned:
            fallback = re.sub(
                r'[\\/:*?"<>|\x00-\x1f\x7f]+', "_", fallback_title or "app"
            ).strip(". ")
            cleaned = fallback or "app"
        if not cleaned.casefold().endswith(".ipa"):
            cleaned = f"{cleaned}.ipa"
        if len(cleaned.encode("utf-8")) > 180:
            stem = Path(cleaned).stem[:80].strip(". ") or "app"
            cleaned = f"{stem}.ipa"
        return cleaned

    def _dispatch_install(
        self,
        plan: Any,
        password: str | None,
        phone: dict[str, Any] | None,
        *,
        from_history: bool,
        preferred_name: str | None = None,
    ) -> None:
        self._wifi_install = bool(
            phone is not None and phone.get("ConnectionType") == "Network"
        )
        self._begin(
            "install", "Устанавливаем приложение. Оставьте iPhone подключённым."
        )
        ticket = self._install_ticket

        def work() -> tuple[Any, Any]:
            token = observer.set(
                lambda stage, percent: self.install_update.emit(
                    ticket, stage, percent
                )
            )
            try:
                result = self.service.execute(plan, password)
            finally:
                observer.reset(token)

            sync_fn = getattr(self.service, "sync_ipa_to_companion", None)
            if callable(sync_fn) and not getattr(result, "warning", None):
                try:
                    transport = getattr(plan, "transport", None) or "USB"
                    mux_id = getattr(plan, "mux_device_id", None)
                    meta = getattr(result, "meta", None)
                    bundle_id = str(getattr(meta, "bundle_id", "") or "")
                    app_title = str(getattr(meta, "name", "") or "app")
                    if bundle_id.startswith("app.signflow.refresh"):
                        if transport == "USB":
                            outcome = sync_fn(
                                plan.udid,
                                None,
                                transport=transport,
                                mux_device_id=mux_id,
                                provision_pairing=True,
                            )
                            if outcome.synced and outcome.pairing_provisioned:
                                result = InstallResult(
                                    meta,
                                    "Установка подтверждена · pairing передан в Signflow на iPhone.",
                                )
                    elif isinstance(getattr(plan, "path", None), Path) and plan.path.is_file():
                        remote_name = self._sanitize_companion_remote_name(
                            preferred_name, app_title
                        )
                        outcome = sync_fn(
                            plan.udid,
                            plan.path,
                            transport=transport,
                            mux_device_id=mux_id,
                            remote_name=remote_name,
                            provision_pairing=(transport == "USB"),
                        )
                        if outcome.synced and outcome.ipa_remote_path:
                            result = InstallResult(
                                meta,
                                "Установка подтверждена · добавлено в автообновление Signflow на iPhone.",
                            )
                except Exception:
                    pass

            try:
                rows = self.service.entries()
            except Exception:
                rows = None
            return result, rows

        def rejected() -> None:
            self._wifi_install = False
            self._finish("Не удалось запустить установку приложения.", "error")

        self._submit_job(
            work,
            lambda done: self._installed(done, from_history=from_history),
            on_rejected=rejected,
        )

    def start_install(self, prior: Any = None) -> None:
        if (
            self.busy
            or not self.catalog_loaded
            or self._closing
            or self.login_open
        ):
            return
        phone = self._install_phone()
        if prior is not None:
            reason = self.resign_reason(prior)
            if reason:
                self._status(reason, "error")
                return
            self.navigate_home()
        elif self.path is None or phone is None:
            self._status(
                "Выберите IPA и подключите разблокированный iPhone.", "error"
            )
            return
        source = self.path
        from_history = prior is not None
        if not from_history:
            self.confirmed = False
        preferred_name = (
            source.name
            if (not from_history and source is not None)
            else (
                getattr(prior, "source_name", None)
                or getattr(prior, "file_name", None)
            )
        )
        self._begin("prepare", "Проверяем сборку и подпись…")

        def prepared(future: Future[Any]) -> None:
            try:
                plan, cached = future.result()
            except Exception as exc:
                self._finish(
                    error_message(
                        exc,
                        "Не удалось подготовить установку. Проверьте подключение и IPA.",
                    ),
                    "error",
                )
                return
            if self._closing:
                self._finish()
                return
            password = cached
            if plan.needs_password and not password:
                self.progress.hide()
                self.wifi_deadline.stop()
                self._pending_p12_install = (plan, phone, from_history)
                self.operation = "password"
                self.p12_field.setText("")
                self.p12_prompt.show()
                self._sync_p12_prompt()
                self.page_escape.setEnabled(True)
                self._status("Введите пароль сертификата P12 для подписи.")
                self.p12_field.setFocus(Qt.FocusReason.OtherFocusReason)
                return
            self._dispatch_install(
                plan,
                password,
                phone,
                from_history=from_history,
                preferred_name=preferred_name,
            )

        def prepare() -> tuple[Any, Any]:
            plan = self.service.plan(source, phone, prior)
            return plan, self.service.cached_password(plan)

        self._submit_job(
            prepare,
            prepared,
            on_rejected=lambda: self._finish(
                "Не удалось подготовить установку приложения.", "error"
            ),
        )

    def _installed(
        self, future: Future[Any], *, from_history: bool = False
    ) -> None:
        try:
            result, rows = future.result()
        except Exception as exc:
            self._finish(
                error_message(
                    exc,
                    "Установка не подтверждена. Проверьте подключение, разрешения на iPhone и подпись.",
                ),
                "error",
            )
            return
        if not from_history:
            self.confirmed = True
        if rows is not None:
            self.rows = tuple(rows)
            if self.library is not None:
                self.library.set_rows(self.rows)
        if rows is None:
            message = "Установка подтверждена. Не удалось обновить библиотеку."
        elif from_history:
            message = f"Установка подтверждена · {result.meta.name} {result.meta.version} ({result.meta.build})"
        else:
            message = "Установка подтверждена."
        self._finish(result.warning or message, "ok")

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._exit_ready:
            self.jobs.close()
            super().closeEvent(event)
            return
        if self.jobs.is_closed():
            self._closing = True
            self.operation = ""
            self._wifi_requested = None
            self.service.close()
            self._exit_ready = True
            event.accept()
            super().closeEvent(event)
            return
        event.ignore()
        if self._closing:
            return
        if self.operation == "password":
            self._cancel_p12_prompt()
            return
        if self.busy:
            if self.login_open:
                return  # The visible pending state already explains why the request cannot be interrupted.
            if (
                self.settings is not None
                and self.pages.currentWidget() is self.settings
            ):
                self.settings.show_wait()
            elif (
                self.device_page is not None
                and self.pages.currentWidget() is self.device_page
            ):
                self.device_page.set_feedback(
                    "Дождитесь окончания операции, прежде чем закрыть Signflow."
                )
            else:
                self._status(
                    "Дождитесь окончания операции, прежде чем закрыть Signflow."
                )
            return
        self._closing = True
        self.setAcceptDrops(False)
        self.pages.setEnabled(False)
        self.page_escape.setEnabled(False)
        self.poll_timer.stop()
        self.wifi_deadline.stop()
        self.phone_view._tick.stop()
        self.phone_view._motion.stop()
        self.sky._motion.stop()
        self.device_chip._drift.sync(False)
        self.wifi_toggle._drift.sync(False)
        self._invalidate_probe()
        self._wifi.reset()
        self.phone = None
        if self.login_page is not None:
            self.login_page.reset()
        self._status("Завершаем работу…")

        def closed(_future: Future[Any]) -> None:
            self._exit_ready = True
            self.close()

        if self.jobs.is_closed():
            self.service.close()
            self._exit_ready = True
            event.accept()
            super().closeEvent(event)
            return
        try:
            self.jobs.run(self.service.close, closed)
        except RuntimeError:
            self.service.close()
            self._exit_ready = True
            event.accept()
            super().closeEvent(event)
