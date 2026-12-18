"""Signflow's real native desktop entry and application-state presentation."""

from math import ceil, cos, sin, tau
from pathlib import Path
from time import monotonic

from PySide6.QtCore import QPointF, QRectF, Qt, QTimer, QVariantAnimation, Signal
from PySide6.QtGui import QColor, QFont, QKeySequence, QLinearGradient, QRadialGradient, QPainter, QPainterPath, QPen, QShortcut
from PySide6.QtWidgets import (
    QFileDialog, QFrame, QHBoxLayout, QInputDialog, QLabel, QLineEdit,
    QMainWindow, QPushButton, QSizePolicy, QStackedWidget, QVBoxLayout, QWidget,
)

from app.ui.pages import certificates
from app.integrations import usb
from app.ui.pages.settings import Window
from app.installer import Installer
from app.ui.device_status import WifiContinuity
from app.progress import observer, STAGES
from app.ui.install_progress import InstallProgress
from app.ui.jobs import Jobs, error_message
from app.ui.pages.library import Library
from app.ui.pages.login import PENDING, LoginPage
from app.ui.pages.logout import LogoutPage
from app.ui.components.phone import Horizon, PhoneView
from app.ui.components.widgets import FlowButton, animated, image, label


MAIN_STYLE = """
QLabel#wordmark { color: #f9fbff; }
QFrame#deviceChip { background-color: #284157; border: 1px solid #536e84; border-radius: 9px; }
QFrame#deviceChip[ready="true"] { background-color: #234946; border-color: #4a746b; }
QFrame#deviceChip[ready="true"][link="wifi"] { background-color: #244763; border-color: #517da0; }
QLabel#deviceCaption { color: #e8f0f8; font-size: 12px; font-weight: 600; }
QFrame#deviceChip[ready="true"] QLabel#deviceCaption { color: #d7f0e9; }
QFrame#deviceChip[ready="true"][link="wifi"] QLabel#deviceCaption { color: #d9edff; }
QFrame#fileSummary { background-color: #172d44; border: 1px solid #45627e; border-radius: 13px; }
QLabel#fileSelection { color: #f0f6fc; font-size: 14px; font-weight: 600; }
QLabel#fileInfo { color: #c3d6e7; font-size: 12px; }
QLabel#feedback { color: #d5e6f4; font-size: 13px; }
"""
CONNECT_HINT = "Подключите iPhone по USB, разблокируйте и нажмите «Доверять»."
WIFI_HINT = (
    "Подключите iPhone кабелем и нажмите «Доверять».\n"
    "«Устройства Apple» → «Основные» → показ по Wi‑Fi → «Применить».\n"
    "iPhone и компьютер должны быть в одной сети."
)
WIFI_CHECKING = "Проверяем связь по Wi‑Fi…"
WIFI_UNVERIFIED = "Связь по Wi‑Fi не подтверждена"
WIFI_READY = "iPhone по Wi‑Fi"
NO_PHONE = "iPhone не подключён"
PROBE_FAILED = "Нет связи с iPhone"
BRIDGE_UNAVAILABLE = "Служба Apple недоступна"
BRIDGE_HINT = "Откройте «Устройства Apple» и проверьте, видит ли приложение iPhone."
HELPER_UNAVAILABLE = "Ошибка проверки iPhone"
HELPER_HINT = "Перезапустите Signflow. Если ошибка повторится, переустановите Signflow."
WRONG_PHONE = "Обнаружен другой iPhone"
WIFI_WAIT_HINT = "Установка будет доступна, когда Signflow подтвердит связь с тем же iPhone."
HOME_ACTION_HEIGHT = 44
HOME_PRIMARY_WIDTH = 156
HOME_PICK_HEIGHT = 48
HOME_PICK_WIDTH = 264
DEVICE_ROW_GAP = 8
DEVICE_BUTTON_WIDTH = 80
DEVICE_CAPTION_GAP = 6
DEVICE_CONTROL_HEIGHT = 34
DEVICE_SHORT_CAPTIONS = {
    "iPhone подключён": "iPhone по USB",
    WIFI_CHECKING: "Проверка Wi‑Fi…",
    WIFI_UNVERIFIED: "Wi‑Fi не проверен",
    BRIDGE_UNAVAILABLE: "Сбой службы Apple",
    PROBE_FAILED: "Нет связи",
    HELPER_UNAVAILABLE: "Ошибка проверки",
    WRONG_PHONE: "Другой iPhone",
}
POLL_MS = 3000


def _constellation(painter, bounds, phase, *, softness=1.0):
    """Paint two quiet depth layers without touching the widget's real label."""
    painter.save()
    painter.translate(bounds.left(), bounds.top())
    painter.scale(bounds.width() / 80, bounds.height() / 34)
    center = QPointF(40 + 12 * sin(phase), 15 + 2 * cos(phase))
    glow = QRadialGradient(center, 43)
    glow.setColorAt(0, QColor(68, 139, 201, round(101 * softness)))
    glow.setColorAt(.62, QColor(42, 109, 175, round(55 * softness)))
    glow.setColorAt(1, QColor(20, 50, 91, 0))
    painter.fillRect(QRectF(0, 0, 80, 34), glow)
    painter.setPen(Qt.PenStyle.NoPen)
    for layer, points, radius, alpha in (
        (0, ((13, 8), (25, 24), (41, 8), (56, 21), (69, 9)), .50, 124),
        (1, ((16, 21), (31, 8), (49, 25), (63, 14)), .82, 195),
    ):
        for index, (x, y) in enumerate(points):
            phi = phase + index * .61 + layer * 1.3
            x += (3.2 + layer * 2.7) * sin(phi)
            y += (1.25 + layer * 1.15) * cos(phi + .4)
            if layer:
                painter.setBrush(QColor(119, 197, 245, round(31 * softness)))
                painter.drawEllipse(QPointF(x, y), 2.1, 2.1)
            painter.setBrush(QColor(184, 216, 248, round(alpha * softness)))
            painter.drawEllipse(QPointF(x, y), radius, radius)
    painter.restore()


class ConstellationMotion(QVariantAnimation):
    """A low-rate paint clock; a hidden control generates no wakeups."""

    def __init__(self, owner):
        super().__init__(owner)
        self._owner = owner
        self._frame = -1
        self.setDuration(4200)
        self.setStartValue(0.0)
        self.setEndValue(tau)
        self.setLoopCount(-1)
        self.valueChanged.connect(self._paint_frame)

    def _paint_frame(self, _value):
        frame = self.currentLoopTime() // 42
        if frame != self._frame:
            self._frame = frame
            self._owner.update()

    def sync(self, active):
        moving = self.state() == QVariantAnimation.State.Running
        if active and self._owner.isVisible() and animated():
            if not moving:
                self.start()
        elif moving:
            self.stop()
        self._owner.update()

    def phase(self):
        return float(self.currentValue() or 0.0) if self.state() == QVariantAnimation.State.Running else 0.0


class DeviceChip(QFrame):
    def __init__(self, parent):
        super().__init__(parent)
        self._drift = ConstellationMotion(self)

    def showEvent(self, event):
        super().showEvent(event)
        self._drift.sync(True)

    def hideEvent(self, event):
        self._drift.stop()
        super().hideEvent(event)

    def paintEvent(self, event):
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        inset = QRectF(self.rect()).adjusted(13, 2, -13, -2)
        clip = QPainterPath()
        clip.addRoundedRect(inset, 7, 7)
        painter.setClipPath(clip)
        # Keep the connection color and readable foreground independent of decoration.
        _constellation(painter, inset, self._drift.phase(),
                       softness=.37 if self.property("ready") else .28)


class WifiSwitch(QPushButton):
    """Native checkable action with a quiet animated glass surface."""

    def __init__(self, parent):
        super().__init__("Wi‑Fi", parent)
        self.setCheckable(True)
        self.keyboard_focus = False
        self._switching = False
        self._drift = ConstellationMotion(self)
        self.toggled.connect(self._sync_drift)

    def set_switching(self, switching):
        self._switching = switching
        self._sync_drift()

    def _sync_drift(self):
        self._drift.sync(self.isChecked() and not self._switching)

    def showEvent(self, event):
        super().showEvent(event)
        self._sync_drift()

    def hideEvent(self, event):
        self._drift.stop()
        super().hideEvent(event)

    def focusInEvent(self, event):
        if event.reason() != Qt.FocusReason.ActiveWindowFocusReason:
            self.keyboard_focus = event.reason() in (
                Qt.FocusReason.TabFocusReason, Qt.FocusReason.BacktabFocusReason, Qt.FocusReason.ShortcutFocusReason,
            )
        super().focusInEvent(event)
        self.update()

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key.Key_Space, Qt.Key.Key_Select):
            self.keyboard_focus = True
            self.update()
        super().keyPressEvent(event)

    def mousePressEvent(self, event):
        self.keyboard_focus = False
        super().mousePressEvent(event)
        self.update()

    @staticmethod
    def _glass_path(rect):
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

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        enabled, active = self.isEnabled(), self.isChecked() and not self._switching
        body = QRectF(self.rect()).adjusted(2.5, 2.5, -2.5, -2.5)
        if self.isDown():
            body.adjust(1, 1, -1, -1)
        shape = self._glass_path(body)
        if enabled and self.hasFocus() and self.keyboard_focus:
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.setPen(QPen(QColor("#c4e9ff"), 1.15))
            painter.drawPath(self._glass_path(body.adjusted(-1.7, -1.7, 1.7, 1.7)))

        glass = QLinearGradient(body.topLeft(), body.bottomLeft())
        glass.setColorAt(0, QColor("#233653" if active else "#2b4259"))
        glass.setColorAt(.50, QColor("#141c3b" if active else "#21364b"))
        glass.setColorAt(1, QColor("#101932" if active else "#162a3e"))
        painter.fillPath(shape, glass)
        if active:
            painter.save()
            painter.setClipPath(shape)
            _constellation(painter, QRectF(self.rect()), self._drift.phase())
            tint = QLinearGradient(body.topLeft(), body.bottomLeft())
            tint.setColorAt(0, QColor(211, 234, 255, 22))
            tint.setColorAt(.40, QColor(83, 129, 165, 0))
            tint.setColorAt(1, QColor(10, 28, 55, 60))
            painter.fillPath(shape, tint)
            painter.restore()
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.setPen(QPen(QColor("#5d779d" if active else "#58728a"), .95))
        painter.drawPath(shape)

        x, y = 21, self.height() / 2 + 4
        ink = QColor("#e6f8ff" if active else "#a5b4c3")
        painter.setPen(QPen(ink, 1.25, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        for ring in (3.4, 6.2, 9.0):
            painter.drawArc(QRectF(x - ring, y - ring, ring * 2, ring * 2), 47 * 16, 86 * 16)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(ink)
        painter.drawEllipse(QPointF(x, y), 1.05, 1.05)
        if not active:
            start, end = QPointF(x - 6, y - 10), QPointF(x + 6, y + 1)
            painter.setPen(QPen(QColor("#192b3e"), 3, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            painter.drawLine(start, end)
            painter.setPen(QPen(ink, 1.2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            painter.drawLine(start, end)

        font = QFont(self.font())
        font.setPixelSize(13)
        font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(font)
        painter.setPen(QColor("#f4faff" if enabled else "#9aafc1"))
        painter.drawText(QRectF(34, 0, self.width() - 42, self.height()),
                         Qt.AlignmentFlag.AlignCenter, self.text())


class MainWindow(QMainWindow):
    ready = Signal()
    install_update = Signal(object, str, object)

    def __init__(self, folder: Path, *, installer=None, monitor_device=True, restore_saved=True,
                 device_clock=monotonic):
        super().__init__()
        self.setWindowTitle("Signflow")
        self.setObjectName("signflowWindow")
        self.resize(1100, 765)
        self.setMinimumSize(568, 560)
        self.setAcceptDrops(True)
        self.monitor_device, self.restore_saved = monitor_device, restore_saved
        self.service = installer or Installer(folder)
        self._wifi_enabled = getattr(self.service, "wifi_enabled", False) is True
        self._wifi_requested = None
        self._device_art = None
        self._device_clock = device_clock
        self._wifi = WifiContinuity()
        self._probe_ticket = None
        self.wifi_deadline = QTimer(self)
        self.wifi_deadline.setSingleShot(True)
        self.wifi_deadline.setTimerType(Qt.TimerType.PreciseTimer)
        self.wifi_deadline.timeout.connect(self._expire_wifi)
        self.jobs = Jobs(self)
        self.poll_timer = QTimer(self)
        self.poll_timer.setSingleShot(True)
        self.poll_timer.timeout.connect(self._probe)
        self._probing = self._closing = self._exit_ready = False
        self.catalog_loaded = False
        self._wifi_install = False
        self.operation = "catalog"
        self.path = self.metadata = self.phone = None
        self.rows = ()
        self.settings = None
        self.library = self.certificate_page = self.logout_page = self.login_page = None
        self._logout_origin = self._login_origin = None
        self.confirmed = self.receiving = False
        self.device_caption = "Поиск iPhone…" if monitor_device else "USB не проверяется"
        self.device_details = CONNECT_HINT
        self.message = "Открываем библиотеку…"
        self.message_kind = "neutral"

        self.sky = Horizon()
        self.sky.setStyleSheet(MAIN_STYLE)
        self.setCentralWidget(self.sky)
        root = QVBoxLayout(self.sky)
        root.setContentsMargins(28, 20, 28, 28)
        root.setSpacing(8)
        nav = QHBoxLayout()
        nav.setSpacing(8)
        wordmark = QLabel('<span style="font-family:Arial; font-weight:600; font-size:32px;">Sign</span><span style="font-family:Georgia; font-style:italic; font-size:35px;">flow</span>')
        wordmark.setObjectName("wordmark")
        wordmark.setTextFormat(Qt.TextFormat.RichText)
        wordmark.setAccessibleName("Signflow")
        nav.addWidget(wordmark)
        nav.addStretch(1)

        self.account = FlowButton("Войти в Apple ID", self, style="quiet")
        self.account.setMinimumWidth(128)
        self.account.clicked.connect(self._account)
        nav.addWidget(self.account)
        self.cert = FlowButton("Сертификаты", self, style="quiet")
        self.cert.setMinimumWidth(106)
        self.cert.clicked.connect(self._open_certificates)
        nav.addWidget(self.cert)
        self.settings_button = FlowButton(parent=self, style="nav", icon="settings")
        self.settings_button.setAccessibleName("Настройки подписи")
        self.settings_button.setToolTip("Настройки подписи")
        self.settings_button.clicked.connect(self._settings)
        nav.addWidget(self.settings_button)
        self.history_button = FlowButton("История", self, style="nav", icon="history")
        self.history_button.setMinimumWidth(102)
        self.history_button.setAccessibleName("История установок")
        self.history_button.clicked.connect(self._history)
        nav.addWidget(self.history_button)
        root.addLayout(nav)

        self.pages = QStackedWidget(self.sky)
        self.pages.setObjectName("signflowPages")
        root.addWidget(self.pages, 1)
        self.home_page = QWidget(self.pages)
        self.home_page.setObjectName("homePage")
        self.pages.addWidget(self.home_page)
        home = QVBoxLayout(self.home_page)
        home.setContentsMargins(0, 0, 0, 0)
        home.setSpacing(8)
        home.addStretch(1)
        self.phone_view = PhoneView(self.home_page)
        self.phone_view.setToolTip(
            "Перетащите для поворота. Shift вращает в плоскости, двойной щелчок сбрасывает поворот."
        )
        home.addWidget(self.phone_view, alignment=Qt.AlignmentFlag.AlignHCenter)
        home.addSpacing(6)

        self.controls = QWidget(self.home_page)
        copy_layout = QVBoxLayout(self.controls)
        copy_layout.setContentsMargins(0, 0, 0, 0)
        copy_layout.setSpacing(10)
        self.device_row = QWidget(self.controls)
        device_layout = QHBoxLayout(self.device_row)
        device_layout.setContentsMargins(0, 0, 0, 0)
        device_layout.setSpacing(DEVICE_ROW_GAP)
        self.device_row.setFixedWidth(HOME_PICK_WIDTH)
        self.device_chip = DeviceChip(self.device_row)
        self.device_chip.setObjectName("deviceChip")
        self.device_chip.setFixedSize(HOME_PICK_WIDTH - DEVICE_ROW_GAP - DEVICE_BUTTON_WIDTH, DEVICE_CONTROL_HEIGHT)
        self.device_chip.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        chip_layout = QHBoxLayout(self.device_chip)
        chip_layout.setContentsMargins(6, 0, 6, 0)
        chip_layout.setSpacing(0)
        chip_layout.addStretch(1)
        self.device_icon = QLabel(self.device_chip)
        self.device_icon.setFixedSize(16, 16)
        self.connection = label("", "deviceCaption", self.device_chip)
        chip_layout.addWidget(self.device_icon, alignment=Qt.AlignmentFlag.AlignVCenter)
        chip_layout.addSpacing(DEVICE_CAPTION_GAP)
        chip_layout.addWidget(self.connection, alignment=Qt.AlignmentFlag.AlignVCenter)
        chip_layout.addStretch(1)
        device_layout.addWidget(self.device_chip)
        self.wifi_toggle = WifiSwitch(self.device_row)
        self.wifi_toggle.setObjectName("wifiTransport")
        self.wifi_toggle.setFixedSize(DEVICE_BUTTON_WIDTH, DEVICE_CONTROL_HEIGHT)
        self.wifi_toggle.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.wifi_toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        self.wifi_toggle.setAutoDefault(False)
        self.wifi_toggle.setToolTip(WIFI_HINT)
        self.wifi_toggle.setAccessibleDescription(" ".join(WIFI_HINT.splitlines()))
        self.wifi_toggle.clicked.connect(self._set_wifi_enabled)
        device_layout.addWidget(self.wifi_toggle)
        copy_layout.addWidget(self.device_row, alignment=Qt.AlignmentFlag.AlignHCenter)

        self.selection_card = QFrame(self.controls)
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
        self.selection = label("", "fileSelection", self.selection_card)
        self.selection_details = label("", "fileInfo", self.selection_card)
        for field in (self.selection, self.selection_details):
            field.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            file_text.addWidget(field)
        file_text.addStretch()
        file_row.addLayout(file_text, 1)
        copy_layout.addWidget(self.selection_card, alignment=Qt.AlignmentFlag.AlignHCenter)
        self.status = label("", "feedback", self.controls, wrap=True)
        self.status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        copy_layout.addWidget(self.status)
        self.progress = InstallProgress(self.controls, HOME_PICK_WIDTH)
        copy_layout.addWidget(self.progress, alignment=Qt.AlignmentFlag.AlignHCenter)
        self._install_ticket = None
        self.install_update.connect(self._show_progress, Qt.ConnectionType.QueuedConnection)
        actions = QHBoxLayout()
        actions.setSpacing(8)
        actions.addStretch(1)
        self.primary = FlowButton("Выбрать IPA", self, style="primary")
        self.primary.setFixedHeight(HOME_PICK_HEIGHT)
        self.primary.clicked.connect(self._primary)
        actions.addWidget(self.primary)
        self.replace = FlowButton("Заменить IPA", self, style="quiet")
        self.replace.setFixedHeight(HOME_ACTION_HEIGHT)
        self.replace.setMinimumWidth(max(112, self.replace.fontMetrics().horizontalAdvance(self.replace.text()) + 26))
        self.replace.clicked.connect(self.pick)
        actions.addWidget(self.replace, alignment=Qt.AlignmentFlag.AlignVCenter)
        actions.addStretch(1)
        copy_layout.addLayout(actions)
        home.addWidget(self.controls, alignment=Qt.AlignmentFlag.AlignHCenter)
        home.addStretch(2)
        QShortcut(QKeySequence.StandardKey.Open, self, activated=self.pick)
        self.page_escape = QShortcut(QKeySequence(Qt.Key.Key_Escape), self, activated=self._escape_page)
        self.page_escape.setEnabled(False)
        self._resize_layout()
        self._render()
        self.jobs.run(self.service.open, self._opened)

    @property
    def busy(self):
        return bool(self.operation or self._wifi_requested is not None
                    or self.settings is not None and self.settings.busy)

    @property
    def login_open(self):
        return self.login_page is not None and self.pages.currentWidget() is self.login_page

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, "selection_card"):
            self._resize_layout()

    def _resize_layout(self):
        self.controls.setFixedWidth(min(640, self.width() - 56))
        self.selection_card.setFixedWidth(min(404, self.controls.width()))
        if self.message:
            self.status.setMinimumHeight(max(0, self.status.heightForWidth(self.controls.width())))
        self._size_phone()
        if self.path is not None and not self.receiving:
            self._show_file(self.path.name, self.metadata)
        self._resize_nav()

    def _size_phone(self):
        height = min(445, round(self.height() * .54))
        if self.pages.height() >= 350:
            layout = self.controls.layout()
            layout.invalidate()
            required = max(layout.heightForWidth(self.controls.width()), layout.minimumSize().height())
            height = min(height, max(100, self.pages.height() - required - 28))
        self.phone_view.setFixedSize(min(590, self.width() - 94), height)

    def _resize_nav(self):
        self.account.setText("Выйти" if self.service.team else (
            "Apple ID" if self.width() < 660 else "Войти в Apple ID"
        ))
        self.account.setMinimumWidth(84 if self.width() < 660 else 128)
        self.cert.setMinimumWidth(101 if self.width() < 660 else 112)

    def _show_file(self, title, meta=None):
        available = max(0, self.selection_card.width() - 63)
        self.selection.setText(self.selection.fontMetrics().elidedText(
            title, Qt.TextElideMode.ElideMiddle, available,
        ))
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
        name = metrics.elidedText(meta.name, Qt.TextElideMode.ElideRight,
                                  max(0, available - metrics.horizontalAdvance(" · " + version)))
        info = f"{name} · {version}" if name else version
        self.selection_details.setText(metrics.elidedText(info, Qt.TextElideMode.ElideRight, available))
        self.selection_details.setAccessibleName(f"{meta.name}, версия {meta.version}, сборка {meta.build}")
        self.selection_details.show()

    def _render(self):
        enabled = self.catalog_loaded and not self.busy and not self._closing and not self.login_open
        phone = self._fresh_phone()
        connected = phone is not None
        verifying = connected and phone.get("ConnectionType") == "Network" and self._probing
        wifi_present = self._wifi_enabled or self._wifi_requested is True
        icon = "wifi" if wifi_present and (not phone or phone["ConnectionType"] == "Network") else "usb"
        if self._device_art != (icon, connected):
            self._device_art = (icon, connected)
            self.device_chip.setProperty("ready", connected)
            self.device_chip.setProperty("link", icon)
            for widget in (self.device_chip, self.connection):
                widget.style().unpolish(widget)
                widget.style().polish(widget)
            color = "#bedfff" if connected and icon == "wifi" else "#c8eddf" if connected else "#c1d6e8"
            self.device_icon.setPixmap(image(icon, 16, color))
        self.wifi_toggle.setEnabled(enabled and self.monitor_device)
        self.wifi_toggle.set_switching(self._wifi_requested is not None)
        self.wifi_toggle.setChecked(self._wifi_enabled if self._wifi_requested is None else self._wifi_requested)
        self.wifi_toggle.setAccessibleName(
            "Переключаем режим Wi‑Fi" if self._wifi_requested is not None else "Режим Wi‑Fi"
        )
        self.device_chip._drift.sync(True)
        caption, details = self.device_caption, self.device_details
        if self._wifi_install:
            caption = "Установка по Wi‑Fi"
            details = "Для установки выбран Wi‑Fi. После завершения проверим связь с iPhone."
        self.device_chip.setToolTip(details)
        margins = self.device_chip.layout().contentsMargins()
        available = (self.device_chip.width() - self.device_icon.width() - DEVICE_CAPTION_GAP
                     - margins.left() - margins.right())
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
        self.account.setAccessibleName("Выйти из Apple ID" if self.service.team else "Войти в Apple ID")
        self.account.setToolTip(self.service.account or "Использовать Apple ID для подписи")
        self.cert.setVisible(bool(self.service.team))
        self.cert.setEnabled(enabled)
        self.settings_button.setEnabled(enabled or (
            self.settings is not None and self.settings.busy and not self._closing
        ))
        self.history_button.setEnabled(self.catalog_loaded and self.operation != "login" and not self._closing and not self.login_open)

        receiving = self.receiving and enabled
        self._show_file("Отпустите IPA" if receiving else self.path.name if self.path else "",
                        None if receiving else self.metadata)
        self.status.setStyleSheet("color: " + {"error": "#ffd0bb", "ok": "#a8ecd8", "neutral": "#d5e6f4"}[self.message_kind] + ";")
        self.status.setText(self.message)
        self.status.setVisible(bool(self.message))
        self.status.setMinimumHeight(max(0, self.status.heightForWidth(self.controls.width())) if self.message else 0)
        install = self.path is not None and not self.confirmed
        self.primary.setText("Установить на iPhone" if install else ("Выбрать другой IPA" if self.confirmed else "Выбрать IPA"))
        action_height = HOME_ACTION_HEIGHT if install else HOME_PICK_HEIGHT
        self.primary.setFixedHeight(action_height)
        action_width = HOME_PRIMARY_WIDTH if install else HOME_PICK_WIDTH
        self.primary.setMinimumWidth(max(action_width, self.primary.fontMetrics().horizontalAdvance(self.primary.text()) + 28))
        self.primary.setEnabled(enabled and (not install or connected and not verifying))
        self.primary.setToolTip(
            WIFI_WAIT_HINT if install and verifying else self.device_details if install and not connected
            else "Можно также перетащить один IPA в окно." if not install else ""
        )
        self.replace.setVisible(install)
        self.replace.setEnabled(enabled)
        self.phone_view.display("Обработка" if self.operation in ("install", "prepare") else "",
                                selected=self.path is not None or self.receiving)
        self._size_phone()
        # Polling pauses during installation. Stale discovery does not mean disconnect.
        if self.operation not in ("prepare", "install") and self.device_caption != WIFI_CHECKING:
            self.sky.connected(connected)
        if self.library:
            self.library.update_availability()

    def _status(self, message="", tone="neutral"):
        self.message, self.message_kind = message, tone
        self._render()

    def _show_progress(self, ticket, stage, percent):
        if ticket is not self._install_ticket or self._closing:
            return
        self.progress.update_stage(percent)
        self.status.setText(f"Передано {percent}%" if percent is not None else STAGES[stage])
        self.message = self.status.text()

    def _begin(self, kind, message):
        if kind == "prepare":
            self._install_ticket = object()
            self.progress.update_stage(None)
            self.progress.show()
        self.operation = kind
        self._status(message)

    def _finish(self, message="", tone="neutral"):
        self.progress.hide()
        self._install_ticket = None
        refresh_wifi = self._wifi_install
        self._wifi_install = False
        if refresh_wifi:
            self.phone = None
            self.device_caption, self.device_details = WIFI_CHECKING, WIFI_WAIT_HINT
        self.operation = ""
        self._status(message, tone)
        if self.monitor_device and (refresh_wifi or not self.poll_timer.isActive()) and not self._probing and not self._closing:
            self.poll_timer.start(0)

    def _opened(self, future):
        try:
            self.rows = future.result()
        except Exception as exc:
            self.operation = ""
            self._status(error_message(exc, "Не удалось открыть библиотеку. Проверьте доступ к каталогу приложения."), "error")
            return
        self.catalog_loaded = True
        self.ready.emit()
        if self.restore_saved:
            self._begin("login", "Проверяем сохранённый вход…")
            self.jobs.run(self.service.resume_login, self._login_received)
        else:
            self._finish()

    def _probe(self):
        if self._closing or not self.monitor_device:
            return
        if self.busy:
            self.poll_timer.start(1000)
            return
        if self._probing:
            return
        self._probing = True
        ticket = self._probe_ticket = object()
        if self.phone and self.phone.get("ConnectionType") == "Network":
            self._render()  # Keep the badge steady, but wait for the in-flight evidence before installing.
        self.jobs.run(self.service.probe, lambda future: self._probed(future, ticket))

    def _invalidate_probe(self):
        self._probe_ticket, self._probing = None, False

    def _schedule_wifi_deadline(self):
        self.wifi_deadline.stop()
        if self._wifi.deadline is not None:
            self.wifi_deadline.start(max(1, ceil((self._wifi.deadline - self._device_clock()) * 1000)))

    def _expire_wifi(self):
        if self._closing or not self._wifi_enabled:
            return
        if self._wifi.expire(self._device_clock()):
            self.phone = None
            self.device_caption, self.device_details = WIFI_UNVERIFIED, WIFI_WAIT_HINT
            self._render()
        self._schedule_wifi_deadline()

    def _fresh_phone(self):
        if self.phone and self.phone.get("ConnectionType") == "Network":
            if not self._wifi_enabled or not self._wifi.fresh(self._device_clock()):
                return None
        return self.phone

    def _install_phone(self):
        phone = self._fresh_phone()
        return None if phone and self._probing and phone.get("ConnectionType") == "Network" else phone

    def _show_wifi_pending(self):
        state = self._wifi.state
        if state == "checking":
            self.device_caption, self.device_details = WIFI_CHECKING, WIFI_WAIT_HINT
        elif state == "unverified":
            self.device_caption, self.device_details = WIFI_UNVERIFIED, WIFI_WAIT_HINT
        elif state != "fault":
            self.device_caption, self.device_details = NO_PHONE, WIFI_HINT

    def _probed(self, future, ticket):
        if ticket is not self._probe_ticket or ticket is None:
            return
        self._invalidate_probe()
        if self._closing or self._wifi_requested is not None:
            return
        if self.busy:
            self.poll_timer.start(1000)
            return
        self.phone = None
        now = self._device_clock()
        try:
            phone = future.result()
        except Exception as exc:
            self._wifi.fail()
            reason = exc.reason if isinstance(exc, usb.DeviceProbeError) else None
            if reason == "bridge":
                self.device_caption, self.device_details = BRIDGE_UNAVAILABLE, BRIDGE_HINT
            elif reason == "helper":
                self.device_caption, self.device_details = HELPER_UNAVAILABLE, HELPER_HINT
            else:
                self.device_caption = PROBE_FAILED
                self.device_details = error_message(
                    exc, WIFI_HINT if self._wifi_enabled else "Не удалось проверить USB. Проверьте «Устройства Apple» и кабель."
                )
        else:
            route = phone.get("ConnectionType") if isinstance(phone, dict) else None
            udid = phone.get("Udid") if isinstance(phone, dict) else None
            valid = isinstance(udid, str) and bool(udid) and route in ("USB", "Network")
            if valid and self._wifi_enabled and not self._wifi.accepts(udid):
                self._wifi.fail()
                self.device_caption = WRONG_PHONE
                self.device_details = "Для установки подключите тот же iPhone или переключите режим Wi‑Fi."
            elif valid and route == "USB":
                self._wifi.wired(udid)
                self.phone = phone
                self.device_caption = "iPhone подключён"
                version = phone.get("ProductVersion")
                self.device_details = f"По USB · iOS {version}" if version else "iPhone подключён по USB."
            elif valid and self._wifi_enabled and route == "Network":
                if self._wifi.wireless(udid, phone.get("MuxDeviceID"), now):
                    self.phone = phone
                    self.device_caption = WIFI_READY
                    version = phone.get("ProductVersion")
                    self.device_details = f"По Wi‑Fi · iOS {version}" if version else "iPhone подключён по Wi‑Fi."
                else:
                    self._show_wifi_pending()
            elif self._wifi_enabled and phone is None:
                self._wifi.missing(now)
                self._show_wifi_pending()
            elif self._wifi_enabled:
                self._wifi.fail()
                self.device_caption = PROBE_FAILED
                self.device_details = "Не удалось подтвердить, какой iPhone ответил."
            else:
                self.device_caption, self.device_details = NO_PHONE, CONNECT_HINT
        self._schedule_wifi_deadline()
        self._render()
        self.poll_timer.start(POLL_MS)

    def _set_wifi_enabled(self, enabled):
        if self.busy or self._closing or self.login_open or not self.monitor_device or not self.catalog_loaded:
            self._render()
            return
        restore_focus = self.wifi_toggle.hasFocus()
        restore_reason = (Qt.FocusReason.TabFocusReason if self.wifi_toggle.keyboard_focus
                          else Qt.FocusReason.OtherFocusReason)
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

        def received(future):
            self._wifi_requested = None
            self._wifi_enabled = self.service.wifi_enabled
            try:
                future.result()
            except Exception:
                self._status("Не удалось изменить режим Wi‑Fi.", "error")
            else:
                self._render()
            if (restore_focus and self.focusWidget() is shifted_focus
                    and self.pages.currentWidget() is self.home_page):
                self.wifi_toggle.setFocus(restore_reason)
            self.poll_timer.start(0)

        self.jobs.run(lambda: self.service.set_wifi_enabled(enabled), received)

    def _primary(self):
        if self.path is not None and not self.confirmed:
            self.start_install()
        else:
            self.pick()

    def pick(self):
        if self.busy or not self.catalog_loaded or self._closing or self.login_open:
            return
        if self.settings is not None and self.pages.currentWidget() is self.settings:
            self.settings.add("ipa")
            return
        name, _ = QFileDialog.getOpenFileName(self, "Signflow · Выбрать IPA", "", "Приложения iOS (*.ipa)")
        if name:
            self.select(Path(name))

    @staticmethod
    def _local_drop(event):
        mime = event.mimeData()
        urls = mime.urls() if mime.hasUrls() else []
        if len(urls) != 1 or not urls[0].isLocalFile():
            return None
        path = Path(urls[0].toLocalFile())
        return path if path.suffix.casefold() == ".ipa" else None

    def dragEnterEvent(self, event):
        if not self.busy and self.catalog_loaded and not self._closing and not self.login_open and self._local_drop(event):
            self.receiving = True
            self._render()
            event.acceptProposedAction()
        else:
            event.ignore()

    def dragLeaveEvent(self, event):
        self.receiving = False
        if not self._closing:
            self._render()
        event.accept()

    def dropEvent(self, event):
        self.receiving = False
        if self.login_open:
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

    def _clear_selection(self):
        self.path = self.metadata = None
        self.confirmed = False

    def select(self, path):
        if self.busy or self._closing or not self.catalog_loaded or self.login_open:
            return False
        if self.pages.currentWidget() is not self.home_page:
            self.navigate_home()
        self._begin("file", "Проверяем файл IPA…")

        def received(future):
            try:
                meta = future.result()
            except Exception as exc:
                self._clear_selection()
                self._finish(error_message(exc, "Не удалось прочитать IPA. Выберите другой файл."), "error")
                return
            self.path, self.metadata, self.confirmed = path, meta, False
            self._finish()

        self.jobs.run(lambda: self.service.inspect(path), received)
        return True

    def _account(self):
        if self.busy or not self.catalog_loaded or self._closing:
            return
        if self.service.team:
            self._open_logout()
        elif not self.login_open:
            page = self._open_login()
            page.reset()
            page.show_credentials()

    def _open_login(self):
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

    def _leave_login(self, reason=None):
        reason = self._dismissal_reason() if reason is None else reason
        origin, self._login_origin = self._login_origin, None
        if self.login_open:
            self._switch_page(origin if origin is not None and self.pages.indexOf(origin) >= 0 else self.home_page)
        self.login_page.reset()
        self._render()
        self.account.restore_focus(reason)

    def _submit_login(self, stage, request, remember):
        if self.busy or self._closing or not self.login_open or self.login_page.stage != stage:
            request.clear()
            return
        message = PENDING[stage]
        self.login_page.set_working(message, submitted=True)
        self._begin("login", message)

        def work():
            try:
                if stage == "credentials":
                    return self.service.start_login(request, remember=remember)
                return self.service.login_step(request)
            finally:
                request.clear()

        self.jobs.run(work, self._login_received)

    def _cancel_login(self, *, keyboard=False):
        if not self.login_open or self.busy or self._closing:
            return
        reason = self._dismissal_reason(keyboard)
        if self.login_page.stage == "credentials":
            self._leave_login(reason)
            return
        self.login_page.set_working("Отменяем вход…")
        self._begin("login", "Отменяем вход…")

        def done(future):
            try:
                message = future.result().message
            except Exception:
                message = "Не удалось завершить сеанс Windows."
            self.operation = ""
            self._leave_login(reason)
            self._finish(message, "neutral" if message == "Вход отменён." else "error")

        self.jobs.run(self.service.cancel_login, done)

    def _open_logout(self):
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

    def _cancel_logout(self, *, keyboard=False):
        if self.pages.currentWidget() is not self.logout_page:
            return
        reason = self._dismissal_reason(keyboard)
        origin = self._logout_origin
        self._switch_page(origin if origin is not None and self.pages.indexOf(origin) >= 0 else self.home_page)
        self.account.restore_focus(reason)

    def _confirm_logout(self):
        if self.pages.currentWidget() is not self.logout_page or self.busy or self._closing:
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

        def done(future):
            try:
                future.result()
            except Exception:
                self._finish("Не удалось удалить сохранённый сеанс Windows.", "error")
            else:
                self._finish("Сеанс завершён.")
            if self.pages.currentWidget() is self.home_page:
                self.account.restore_focus(reason)

        self.jobs.run(lambda: self.service.logout(forget=True), done)

    def _login_received(self, future):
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

    def _login_failed(self, message):
        if self.login_open:
            self.login_page.show_credentials(message)
        self._finish(message, "error")

    def _switch_page(self, page):
        if page is not self.logout_page:
            self._logout_origin = None
        self.pages.setCurrentWidget(page)
        self.page_escape.setEnabled(page is not self.home_page)
        self.history_button.set_tone("ink" if page is self.library else "nav")
        self.settings_button.set_tone("ink" if page is self.settings else "nav")
        self.cert.set_tone("ink" if page is self.certificate_page else "quiet")

    def _dismissal_reason(self, keyboard=False):
        prior = self.focusWidget()
        keyboard = keyboard or isinstance(prior, FlowButton) and prior.keyboard_focus_visible
        return Qt.FocusReason.TabFocusReason if keyboard else Qt.FocusReason.OtherFocusReason

    def navigate_home(self, *, keyboard=False):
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

    def _escape_page(self):
        current = self.pages.currentWidget()
        if current is self.library:
            if self.library.key is None:
                self.navigate_home(keyboard=True)
            else:
                self.library.escape()
        elif current is self.certificate_page and not self.certificate_page.escape():
            self.navigate_home(keyboard=True)
        elif current is self.settings and not self.settings.escape():
            self.navigate_home(keyboard=True)
        elif current is self.logout_page:
            self._cancel_logout(keyboard=True)
        elif current is self.login_page:
            self._cancel_login(keyboard=True)

    def _open_certificates(self):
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

    def _certificates(self, action="list", value=None):
        page = self.certificate_page
        if self.busy or not self.service.team or page is None or self._closing:
            return
        if action not in ("list", "revoke", "clear"):
            return
        message = {
            "list": "Проверяем сертификаты команды…",
            "revoke": "Отзываем выбранный сертификат…",
            "clear": "Сбрасываем ожидание…",
        }[action]
        page.set_loading(message)
        self._begin("certificates", message)

        def work():
            data = self.service.certificates(action, value)
            if action == "list":
                return data, "", ""
            notice = "Сертификат отозван." if action == "revoke" else "Ожидание сброшено. Новый запрос не отправлен."
            try:
                return self.service.certificates(), notice, ""
            except Exception:
                return None, notice, "Не удалось обновить список."

        def received(future):
            try:
                data, notice, refresh_error = future.result()
            except Exception as exc:
                message = error_message(exc, "Не удалось выполнить операцию. Проверьте подключение и повторите.")
                page.set_error(message)
                self._finish(message, "error")
                return
            if refresh_error:
                message = notice + " " + refresh_error
                page.set_error(message, operation="list")
                self._finish(message, "error")
            else:
                page.set_data(data, notice)
                self._finish(notice, "ok" if notice else "neutral")

        self.jobs.run(work, received)

    def _settings(self):
        if self.operation or not self.catalog_loaded or self._closing or self.login_open:
            return
        if self.settings is None:
            self.settings = Window(self.pages, self.service.catalog, self.jobs)
            self.settings.back_requested.connect(self.navigate_home)
            self.settings.busy_changed.connect(lambda _: self._render())
            self.pages.addWidget(self.settings)
        self._switch_page(self.settings)
        self.settings.present()

    def _history(self):
        if not self.catalog_loaded or self.operation == "login" or self._closing or self.login_open:
            return
        if self.library is None:
            self.library = Library(self.pages, self.resign_reason)
            self.library.install_requested.connect(self.start_install)
            self.library.back_requested.connect(self.navigate_home)
            self.pages.addWidget(self.library)
        self._switch_page(self.library)
        self.library.set_rows(self.rows)
        self.library.present()

    def resign_reason(self, row):
        if self.busy or self._closing:
            return "Дождитесь окончания текущей операции."
        return self.service.resign_reason(row, self._install_phone())

    def start_install(self, prior=None):
        if self.busy or not self.catalog_loaded or self._closing or self.login_open:
            return
        phone = self._install_phone()
        if prior is not None:
            reason = self.resign_reason(prior)
            if reason:
                self._status(reason, "error")
                return
            self.navigate_home()
        elif self.path is None or phone is None:
            self._status("Выберите IPA и подключите разблокированный iPhone.", "error")
            return
        source = self.path
        self.confirmed = False
        self._wifi_install = phone is not None and phone.get("ConnectionType") == "Network"
        self._begin("prepare", "Проверяем сборку и подпись…")

        def prepared(future):
            try:
                plan, cached = future.result()
            except Exception as exc:
                self._finish(error_message(exc, "Не удалось подготовить установку. Проверьте подключение и IPA."), "error")
                return
            password = cached
            if plan.needs_password and not password:
                password, accepted = QInputDialog.getText(self, "Signflow · Подпись", "Пароль P12 на этот сеанс", QLineEdit.EchoMode.Password)
                if not accepted or not password:
                    self._finish("Установка отменена.")
                    return
            self._begin("install", "Устанавливаем приложение. Оставьте iPhone подключённым.")

            ticket = self._install_ticket

            def work():
                token = observer.set(lambda stage, percent: self.install_update.emit(ticket, stage, percent))
                try:
                    result = self.service.execute(plan, password)
                finally:
                    observer.reset(token)
                try:
                    rows = self.service.entries()
                except Exception:
                    rows = None
                return result, rows

            self.jobs.run(work, lambda done: self._installed(done, from_history=prior is not None))

        def prepare():
            plan = self.service.plan(source, phone, prior)
            return plan, self.service.cached_password(plan)

        self.jobs.run(prepare, prepared)

    def _installed(self, future, *, from_history=False):
        try:
            result, rows = future.result()
        except Exception as exc:
            self._finish(error_message(exc, "Установка не подтверждена. Проверьте подключение, разрешения на iPhone и подпись."), "error")
            return
        self.confirmed = True
        if rows is not None:
            self.rows = rows
            if self.library:
                self.library.set_rows(rows)
        if rows is None:
            message = "Установка подтверждена. Не удалось обновить библиотеку."
        elif from_history:
            message = f"Установка подтверждена · {result.meta.name} {result.meta.version} ({result.meta.build})"
        else:
            message = "Установка подтверждена."
        self._finish(result.warning or message, "ok")

    def closeEvent(self, event):
        if self._exit_ready:
            self.jobs.close()
            super().closeEvent(event)
            return
        event.ignore()
        if self._closing:
            return
        if self.busy:
            if self.login_open:
                return  # The visible pending state already explains why the request cannot be interrupted.
            if self.settings is not None and self.pages.currentWidget() is self.settings:
                self.settings.show_wait()
            else:
                self._status("Дождитесь окончания операции, прежде чем закрыть Signflow.")
            return
        if self.login_open:
            self._cancel_login()
            return
        self._closing = True
        self.poll_timer.stop()
        self.wifi_deadline.stop()
        self._invalidate_probe()
        self._wifi.reset()
        self.phone = None
        if self.login_page is not None:
            self.login_page.reset()
        self._status("Завершаем работу…")

        def closed(future):
            self._exit_ready = True
            self.close()

        self.jobs.run(self.service.close, closed)
