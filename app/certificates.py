"""Embedded Apple certificate management; backend ownership stays with the main window."""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from time import time
import unicodedata

from PySide6.QtCore import QPointF, QRect, QSignalBlocker, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QFontDatabase, QIcon, QPainter, QPen, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView, QBoxLayout, QFrame, QHBoxLayout, QHeaderView, QLabel,
    QMessageBox, QPushButton, QScrollArea, QSizePolicy, QStyle,
    QStyledItemDelegate, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from .ui.widgets import image, label


NAVY = "#0b1b2c"
INK = "#eff5fc"
MUTED = "#b4c5d6"
RULE = "#334b64"
FOCUS = "#9dd2ff"
STATUS = {
    "Действует": ("#214344", "#b8ebd9"),
    "Истёк": ("#513b39", "#ffddd0"),
    "Ещё не действует": ("#3f3d37", "#f7e4b7"),
    "Не указан": ("#293e52", "#d0deea"),
}

STYLE = """
QWidget#certificatePage { background: #0b1b2c; color: #eff5fc; }
QWidget#certificatePage QScrollArea#certificateScroll,
QWidget#certificateBody { background: #0b1b2c; border: 0; }
QWidget#certificatePage QLabel { background: transparent; color: #eff5fc; font-size: 13px; }
QWidget#certificatePage QLabel#certEyebrow { color: #9dc8f6; font-size: 11px; font-weight: 700; }
QWidget#certificatePage QLabel#certPageTitle { font-size: 34px; font-weight: 650; }
QWidget#certificatePage QLabel#certPanelTitle { font-size: 17px; font-weight: 650; }
QWidget#certificatePage QLabel#certMinorTitle { font-size: 14px; font-weight: 650; }
QWidget#certificatePage QLabel#certDetail { color: #b4c5d6; }
QWidget#certificatePage QLabel#certFootnote { color: #b4c5d6; font-size: 12px; }
QWidget#certificatePage QLabel#certNotice { color: #b8ebd9; }
QWidget#certificatePage QLabel#certCount {
    background: #243f5b; border: 1px solid #3b526c; border-radius: 10px;
    color: #dcecff; padding: 3px 8px; font-size: 11px; font-weight: 650;
}
QFrame#certificateSummary {
    background: #162c44; border: 1px solid #3b526c; border-radius: 15px;
}
QFrame#certificateSummary[mode="success"] { border-color: #3d6970; }
QFrame#certificateSummary[mode="error"] { border-color: #915e56; }
QFrame#certificateSummary QLabel#certSeal {
    background: #253f5a; border: 1px solid #4d6985; border-radius: 12px;
    color: #c3e1ff; font-size: 18px; font-weight: 650;
}
QFrame#certificateSummary[mode="success"] QLabel#certSeal {
    background: #234449; border-color: #487678; color: #c5f6df;
}
QFrame#certificateSummary[mode="error"] QLabel#certSeal {
    background: #543a3b; border-color: #915e56; color: #ffddd5;
}
QFrame#certificateLedger {
    background: #12263b; border: 1px solid #334b64; border-radius: 15px;
}
QFrame#certificateConfirm {
    background: #312833; border: 1px solid #855b62; border-radius: 12px;
}
QFrame#certificateConfirm QLabel#certMinorTitle { color: #ffe4e3; }
QWidget#certificatePage QPushButton {
    background: #192f47; border: 1px solid #4a637c; border-radius: 9px;
    color: #eff5fc; padding: 5px 13px; font-size: 13px; font-weight: 600;
}
QWidget#certificatePage QPushButton:hover { background: #294b68; }
QWidget#certificatePage QPushButton:pressed { background: #213e59; }
QWidget#certificatePage QPushButton[destructive="true"] {
    background: #583841; border-color: #ab747c; color: #ffe4e3;
}
QWidget#certificatePage QPushButton[destructive="true"]:hover { background: #704751; }
QWidget#certificatePage QPushButton[destructive="true"]:pressed { background: #4a3039; }
QWidget#certificatePage QPushButton:focus { border: 2px solid #9dd2ff; padding: 4px 12px; }
QWidget#certificatePage QPushButton:disabled {
    color: #93a6b8; background: #233344; border-color: #405167;
}
QWidget#certificatePage QTableWidget#certificateRows {
    background: #12263b; color: #eff5fc; border: 0; outline: 0;
}
QWidget#certificatePage QScrollBar:vertical {
    background: #12263b; border: 0; width: 12px; margin: 0;
}
QWidget#certificatePage QScrollBar::handle:vertical {
    background: #62809f; border: 2px solid #12263b; border-radius: 6px; min-height: 28px;
}
QWidget#certificatePage QScrollArea#certificateScroll > QScrollBar:vertical { background: #0b1b2c; }
QWidget#certificatePage QScrollBar::handle:vertical:disabled { background: transparent; border: 0; }
QWidget#certificatePage QScrollBar::add-line:vertical,
QWidget#certificatePage QScrollBar::sub-line:vertical { height: 0; }
"""


def date(seconds):
    try:
        if type(seconds) is not int or seconds <= 0:
            return "—"
        return datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%d.%m.%Y")
    except (ValueError, OverflowError, OSError):
        return "—"


def confirm(parent, title, description):
    """Legacy confirmation shared by logout and file actions, not used by this page."""
    box = QMessageBox(QMessageBox.Icon.Warning, title, description,
                      QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, parent)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setDefaultButton(QMessageBox.StandardButton.No)
    return box.exec() == QMessageBox.StandardButton.Yes


def _seal_icon(mode):
    # Draw the mark instead of requiring a glyph from the host's available fonts.
    pixmap = QPixmap(48, 48)
    pixmap.setDevicePixelRatio(2)
    pixmap.fill(Qt.GlobalColor.transparent)
    with QPainter(pixmap) as painter:
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        tone = {"success": "#c5f6df", "error": "#ffddd5"}.get(mode, "#c3e1ff")
        pen = QPen(QColor(tone), 1.8, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        painter.setPen(pen)
        if mode == "success":
            painter.drawLine(QPointF(5.5, 12.5), QPointF(10.0, 17.0))
            painter.drawLine(QPointF(10.0, 17.0), QPointF(18.5, 8.0))
        elif mode == "error":
            painter.drawLine(QPointF(12, 6), QPointF(12, 13))
            painter.drawPoint(QPointF(12, 17.5))
        elif mode == "loading":
            for dot in (7, 12, 17):
                painter.drawPoint(QPointF(dot, 12))
        elif mode == "initial":
            painter.drawLine(QPointF(8, 12), QPointF(16, 12))
        else:
            painter.drawPoint(QPointF(12, 6.5))
            painter.drawLine(QPointF(12, 11), QPointF(12, 17.5))
    return pixmap


def _plain(value, fallback):
    if not isinstance(value, str):
        return fallback
    one_line = " ".join(value[:2048].split())
    return "".join(c for c in one_line if unicodedata.category(c) not in ("Cc", "Cf")).strip() or fallback


def _token(value):
    # The helper expects the original opaque string, never a transformed display value.
    return value if (isinstance(value, str) and 0 < len(value) <= 512 and value.isprintable()
                     and not any(c.isspace() for c in value)) else ""


def _suffix(token):
    if not token:
        return "—"
    if len(token) == 1:
        return "•••"
    return "…" + token[-min(8, len(token) // 2):]


@dataclass(frozen=True)
class _Certificate:
    name: str
    serial: str
    issued: int | None
    expires: int | None

    @classmethod
    def from_item(cls, raw):
        issued, expires = raw.get("issued"), raw.get("expires")
        return cls(_plain(raw.get("machine"), "Компьютер не указан"), _token(raw.get("serial")),
                   issued if type(issued) is int else None, expires if type(expires) is int else None)

    @property
    def display_serial(self):
        return _suffix(self.serial)

    @property
    def visible_identity(self):
        return (self.name, date(self.issued), date(self.expires), self.display_serial)

    def state(self, now):
        if date(self.issued) == "—" or date(self.expires) == "—" or self.issued >= self.expires:
            return "Не указан"
        if now >= self.expires:
            return "Истёк"
        if now < self.issued:
            return "Ещё не действует"
        return "Действует"


class _LedgerDelegate(QStyledItemDelegate):
    def __init__(self, table):
        super().__init__(table)
        self.table = table

    def paint(self, painter, option, index):
        painter.save()
        painter.setClipRect(option.rect)
        rect = option.rect
        col = index.column()
        current = bool(option.state & QStyle.StateFlag.State_Selected)
        hovered = self.table.hover_row == index.row()
        focused = self.table.currentRow() == index.row() and self.table.hasFocus()
        base = "#254463" if current else "#1a314a" if hovered else "#12263b"
        painter.fillRect(rect, QColor(base))
        painter.setPen(QColor(RULE))
        painter.drawLine(rect.bottomLeft(), rect.bottomRight())
        if focused:
            painter.setPen(QColor(FOCUS))
            painter.drawLine(rect.left(), rect.top() + 1, rect.right(), rect.top() + 1)
            painter.drawLine(rect.left(), rect.bottom() - 1, rect.right(), rect.bottom() - 1)
            if col in (0, self.table.last_visible_column):
                x = rect.left() if col == 0 else rect.right()
                painter.drawLine(x, rect.top() + 1, x, rect.bottom() - 1)
        text = str(index.data(Qt.ItemDataRole.DisplayRole) or "")
        font = QFont(option.font)
        font.setPixelSize(13 if col == 0 else 12)
        align = Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        inset = rect.adjusted(12, 0, -9, 0)
        if col == 1:
            background, foreground = STATUS.get(text, STATUS["Не указан"])
            font.setWeight(QFont.Weight.DemiBold)
            painter.setFont(font)
            width = painter.fontMetrics().horizontalAdvance(text) + 18
            pill = QRect(inset.left(), rect.center().y() - 11, min(width, inset.width()), 24)
            painter.setRenderHint(painter.RenderHint.Antialiasing)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(background))
            painter.drawRoundedRect(pill, 11, 11)
            painter.setPen(QColor(foreground))
            painter.drawText(pill, Qt.AlignmentFlag.AlignCenter,
                             painter.fontMetrics().elidedText(text, Qt.TextElideMode.ElideRight, max(0, pill.width() - 10)))
        elif col == 0:
            font.setWeight(QFont.Weight.DemiBold)
            painter.setFont(font)
            painter.setPen(QColor(INK))
            if self.table.isColumnHidden(4):
                name = QRect(inset.left(), rect.top() + 7, inset.width(), 19)
                painter.drawText(name, align, painter.fontMetrics().elidedText(text, Qt.TextElideMode.ElideRight, name.width()))
                sparse = self.table.isColumnHidden(1)
                small = self.table.item(index.row(), 4).text()
                if sparse:
                    small = self.table.item(index.row(), 1).text() + "  ·  " + small
                font.setPixelSize(11)
                font.setWeight(QFont.Weight.Normal)
                painter.setFont(font)
                painter.setPen(QColor(MUTED))
                painter.drawText(QRect(inset.left(), rect.top() + 28, inset.width(), 15), align,
                                 painter.fontMetrics().elidedText(small, Qt.TextElideMode.ElideRight, inset.width()))
            else:
                painter.drawText(inset, align, painter.fontMetrics().elidedText(text, Qt.TextElideMode.ElideRight, inset.width()))
        else:
            if col == 4:
                font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
                font.setPixelSize(12)
            painter.setFont(font)
            painter.setPen(QColor(MUTED))
            painter.drawText(inset, align, painter.fontMetrics().elidedText(text, Qt.TextElideMode.ElideRight, inset.width()))
        painter.restore()


class _LedgerHeader(QHeaderView):
    """Native column geometry and accessibility without the Windows sheet header."""

    def paintSection(self, painter, rect, logical_index):
        painter.save()
        painter.setClipRect(rect)
        painter.fillRect(rect, QColor("#182d43"))
        painter.setPen(QColor(RULE))
        painter.drawLine(rect.bottomLeft(), rect.bottomRight())
        model_text = self.model().headerData(logical_index, self.orientation(), Qt.ItemDataRole.DisplayRole)
        painter.setPen(QColor(MUTED))
        style = QFont(self.font())
        style.setPixelSize(11)
        style.setWeight(QFont.Weight.DemiBold)
        painter.setFont(style)
        inset = rect.adjusted(12, 0, -5, 0)
        painter.drawText(inset, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                         painter.fontMetrics().elidedText(str(model_text or ""),
                                                         Qt.TextElideMode.ElideRight, inset.width()))
        painter.restore()


class _Ledger(QTableWidget):
    def __init__(self, parent):
        super().__init__(0, 5, parent)
        self.hover_row = -1
        self.last_visible_column = 4
        self.setObjectName("certificateRows")
        self.setAccessibleName("Сертификаты команды Apple")
        self.setAccessibleDescription("Стрелки выбирают строку. Клавиша Tab переводит к действиям выбранной записи.")
        self.setHorizontalHeader(_LedgerHeader(Qt.Orientation.Horizontal, self))
        self.setHorizontalHeaderLabels(("Компьютер", "Срок действия", "Выдан", "Истекает", "Серийный №"))
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setShowGrid(False)
        self.setMouseTracking(True)
        self.setWordWrap(False)
        self.setTabKeyNavigation(False)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.verticalHeader().hide()
        self.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self.verticalHeader().setDefaultSectionSize(50)
        self.horizontalHeader().setFixedHeight(34)
        for col, width in enumerate((0, 144, 84, 89, 113)):
            self.horizontalHeader().setSectionResizeMode(
                col, QHeaderView.ResizeMode.Fixed if col else QHeaderView.ResizeMode.Stretch)
            if col:
                self.setColumnWidth(col, width)
        self.cellEntered.connect(self._hover)
        self.setItemDelegate(_LedgerDelegate(self))

    def _hover(self, row, _col):
        if row != self.hover_row:
            self.hover_row = row
            self.viewport().update()

    def leaveEvent(self, event):
        self._hover(-1, -1)
        super().leaveEvent(event)

    def focusInEvent(self, event):
        super().focusInEvent(event)
        self.viewport().update()

    def focusOutEvent(self, event):
        super().focusOutEvent(event)
        self.viewport().update()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        width = self.width()
        narrow, sparse = width < 640, width < 414
        self.setColumnHidden(1, sparse)
        self.setColumnHidden(2, narrow)
        self.setColumnHidden(4, narrow)
        self.last_visible_column = 3 if narrow else 4

    def fill(self, records):
        now = time()
        with QSignalBlocker(self):
            self.clearSelection()
            self.setCurrentCell(-1, -1)
            self.hover_row = -1
            self.setRowCount(len(records))
            for row, item in enumerate(records):
                state = item.state(now)
                fields = (item.name, state, date(item.issued), date(item.expires), item.display_serial)
                for col, value in enumerate(fields):
                    cell = QTableWidgetItem(value)
                    if col == 0:
                        cell.setToolTip(item.name)
                        cell.setData(Qt.ItemDataRole.AccessibleTextRole, ", ".join((
                            item.name, state, "выдан " + fields[2], "истекает " + fields[3],
                            "серийный номер " + fields[4])))
                    self.setItem(row, col, cell)
        self.setFixedHeight(self.horizontalHeader().height() + 50 * min(len(records), 4))
        self.scrollToTop()


class CertificatePage(QWidget):
    """Single-window presenter. Only emits verified, explicitly selected action requests."""

    back_requested = Signal()
    action_requested = Signal(str, object)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("certificatePage")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        self.setAccessibleName("Сертификаты разработки")
        self.setStyleSheet(STYLE)
        self._items = ()
        self._identities = Counter()
        self._serials = Counter()
        self._pending = ""
        self._matched = False
        self._phase = "initial"
        self._request = "list"
        self._confirmation = None
        self._confirmation_scroll = QTimer(self)
        self._confirmation_scroll.setSingleShot(True)
        self._confirmation_scroll.timeout.connect(self._bring_confirmation_into_view)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        self.scroll = QScrollArea(self)
        self.scroll.setObjectName("certificateScroll")
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        self.scroll.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        outer.addWidget(self.scroll)
        body = QWidget()
        body.setObjectName("certificateBody")
        body.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        layout = QHBoxLayout(body)
        layout.setContentsMargins(21, 17, 21, 20)
        layout.addStretch(1)
        self.content = QWidget(body)
        self.content.setMaximumWidth(1056)
        self.content.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        layout.addWidget(self.content, 100)
        layout.addStretch(1)
        self.scroll.setWidget(body)

        col = QVBoxLayout(self.content)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(12)
        nav = QHBoxLayout()
        nav.setSpacing(8)
        self.back = self._button("Назад", self._go_back)
        self.back.setIcon(QIcon(image("left", 14, INK)))
        self.refresh = self._button("Обновить список", self._ask_list)
        nav.addWidget(self.back)
        nav.addStretch(1)
        nav.addWidget(self.refresh)
        col.addLayout(nav)

        heading = QVBoxLayout()
        heading.setContentsMargins(0, 1, 0, 3)
        heading.setSpacing(5)
        heading.addWidget(label("APPLE DEVELOPER", "certEyebrow"))
        self.heading = label("Сертификаты", "certPageTitle", wrap=True)
        heading.addWidget(self.heading)
        heading.addWidget(label("Сертификаты вашей команды Apple и готовность к подписи на этом ПК.",
                                "certDetail", wrap=True))
        col.addLayout(heading)

        self.summary = QFrame(self.content)
        self.summary.setObjectName("certificateSummary")
        summary = QHBoxLayout(self.summary)
        summary.setContentsMargins(15, 13, 15, 13)
        summary.setSpacing(13)
        self.seal = label("", "certSeal")
        self.seal.setFixedSize(40, 40)
        self.seal.setAlignment(Qt.AlignmentFlag.AlignCenter)
        summary.addWidget(self.seal, 0, Qt.AlignmentFlag.AlignTop)
        summary_text = QVBoxLayout()
        summary_text.setSpacing(4)
        self.summary_title = label("", "certPanelTitle", wrap=True)
        self.summary_detail = label("", "certDetail", wrap=True)
        summary_text.addWidget(self.summary_title)
        summary_text.addWidget(self.summary_detail)
        summary.addLayout(summary_text, 1)
        col.addWidget(self.summary)

        self.notice = label("", "certNotice", wrap=True)
        col.addWidget(self.notice)
        self.ledger = QFrame(self.content)
        self.ledger.setObjectName("certificateLedger")
        ledger = QVBoxLayout(self.ledger)
        ledger.setContentsMargins(1, 1, 1, 1)
        ledger.setSpacing(0)
        list_header = QHBoxLayout()
        list_header.setContentsMargins(14, 11, 14, 10)
        list_header.addWidget(label("Сертификаты команды", "certPanelTitle", wrap=True), 1)
        self.count = label("", "certCount")
        list_header.addWidget(self.count, 0, Qt.AlignmentFlag.AlignVCenter)
        ledger.addLayout(list_header)
        self.rows = _Ledger(self.ledger)
        self.rows.itemSelectionChanged.connect(self._selection_changed)
        self.rows.currentCellChanged.connect(self._selection_changed)
        ledger.addWidget(self.rows)
        self.empty = label("У команды пока нет сертификатов разработки.", "certDetail", wrap=True)
        self.empty.setContentsMargins(14, 6, 14, 15)
        ledger.addWidget(self.empty)
        col.addWidget(self.ledger)

        self.actions = QBoxLayout(QBoxLayout.Direction.LeftToRight)
        self.actions.setSpacing(9)
        self.explanation = label("", "certFootnote", wrap=True)
        self.explanation.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction)
        self.actions.addWidget(self.explanation, 1)
        self.revoke = self._button("Отозвать…", lambda: self._start_confirmation("revoke"), destructive=True)
        self.revoke.setAccessibleName("Отозвать выбранный сертификат")
        self.actions.addWidget(self.revoke, 0, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight)
        col.addLayout(self.actions)

        self.clear = self._button("Сбросить ожидание выпуска…", lambda: self._start_confirmation("clear"))
        col.addWidget(self.clear, 0, Qt.AlignmentFlag.AlignLeft)

        self.confirmation = QFrame(self.content)
        self.confirmation.setObjectName("certificateConfirm")
        self.confirmation.setAccessibleName("Подтверждение действия с сертификатом")
        confirm_body = QVBoxLayout(self.confirmation)
        confirm_body.setContentsMargins(13, 12, 13, 12)
        confirm_body.setSpacing(7)
        self.confirm_title = label("", "certMinorTitle", wrap=True)
        self.confirm_detail = label("", "certDetail", wrap=True)
        confirm_body.addWidget(self.confirm_title)
        confirm_body.addWidget(self.confirm_detail)
        self.confirm_actions = QBoxLayout(QBoxLayout.Direction.LeftToRight)
        self.confirm_actions.setSpacing(8)
        self.cancel = self._button("Отмена", self.escape)
        self.perform = self._button("", self._perform_confirmation, destructive=True)
        self.confirm_actions.addWidget(self.cancel)
        self.confirm_actions.addWidget(self.perform)
        self.confirm_actions.addStretch(1)
        confirm_body.addLayout(self.confirm_actions)
        col.addWidget(self.confirmation)
        col.addStretch(1)

        self.setTabOrder(self.back, self.refresh)
        self.setTabOrder(self.refresh, self.rows)
        self.setTabOrder(self.rows, self.revoke)
        self.setTabOrder(self.revoke, self.clear)
        self.setTabOrder(self.clear, self.cancel)
        self.setTabOrder(self.cancel, self.perform)
        self._reset_confirmation()
        self._refresh_widgets()
        self._banner("initial", "Статус подписи не проверен",
                     "Обновите список, чтобы получить данные от Apple.")

    def _button(self, title, callback, *, destructive=False):
        button = QPushButton(title, self.content)
        if destructive:
            button.setProperty("destructive", True)
        button.setMinimumHeight(40)
        button.setAutoDefault(False)
        button.setAutoRepeat(False)
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        button.clicked.connect(callback)
        return button

    def resizeEvent(self, event):
        super().resizeEvent(event)
        compact = self.width() < 505
        self.actions.setDirection(QBoxLayout.Direction.TopToBottom if compact else QBoxLayout.Direction.LeftToRight)
        confirm_narrow = self.width() < 410
        self.confirm_actions.setDirection(
            QBoxLayout.Direction.TopToBottom if confirm_narrow else QBoxLayout.Direction.LeftToRight)

    def hideEvent(self, event):
        self._reset_confirmation()
        super().hideEvent(event)

    def _banner(self, mode, title, detail):
        self.summary.setProperty("mode", mode)
        for widget in (self.summary, self.seal):
            widget.style().unpolish(widget)
            widget.style().polish(widget)
        self.seal.setPixmap(_seal_icon(mode))
        self.summary_title.setText(title)
        self.summary_detail.setText(detail)

    def _replace(self, phase):
        self._phase = phase
        self._reset_confirmation()
        self._items = ()
        self._identities.clear()
        self._serials.clear()
        self._pending = ""
        self._matched = False
        self.notice.clear()
        self.rows.fill(())

    def set_loading(self, message="Проверяем сертификаты у Apple…"):
        self._replace("loading")
        self._banner("loading", message or "Загрузка сертификатов…", "Дождитесь ответа Apple.")
        self._refresh_widgets()

    def set_data(self, data, notice=""):
        items = data.get("items") if isinstance(data, dict) else None
        if not isinstance(items, (list, tuple)) or not all(isinstance(item, dict) for item in items):
            self.set_error("Apple вернула неполный список. Обновите его ещё раз.")
            return
        self._replace("ready")
        self._request = "list"
        self._items = tuple(_Certificate.from_item(item) for item in items)
        self._identities = Counter(item.visible_identity for item in self._items)
        self._serials = Counter(item.serial for item in self._items)
        self._matched = data.get("matched") is True
        self._pending = _token(data.get("pending"))
        if self._matched:
            self._banner("success", "Есть подходящий сертификат",
                         "У ключа Signflow на этом ПК есть соответствующий сертификат команды Apple.")
        elif self._pending:
            self._banner("neutral", "Выпуск сертификата не подтверждён",
                         "Сначала обновите список. Если предыдущая попытка прервалась, можно сбросить ожидание.")
        elif data.get("key") is True:
            self._banner("neutral", "Не найден подходящий сертификат",
                         "Локальный ключ есть, но у Apple нет подходящего действующего сертификата.")
        else:
            self._banner("neutral", "Нет локального ключа Signflow",
                         "Список команды доступен. Для подписи на этом ПК понадобится ключ.")
        self.notice.setText(notice)
        self.rows.fill(self._items)
        self._refresh_widgets()

    def set_error(self, message, *, operation=None):
        self._replace("error")
        if operation is not None:
            self._request = operation
        heading = {"revoke": "Не удалось подтвердить отзыв", "clear": "Не удалось сбросить ожидание"}.get(
            self._request, "Не удалось получить сертификаты")
        self._banner("error", heading, message or "Проверьте подключение и обновите список.")
        self._refresh_widgets()

    def _go_back(self):
        self._reset_confirmation()
        self.back_requested.emit()

    def _ask_list(self):
        if self._phase != "loading":
            self._request = "list"
            self.set_loading()
            self.action_requested.emit("list", None)

    def _selected(self):
        if self._phase == "ready":
            row = self.rows.currentRow()
            selected_rows = {index.row() for index in self.rows.selectedIndexes()}
            if 0 <= row < len(self._items) and selected_rows == {row}:
                return row, self._items[row]
        return None

    def _revocable(self, item):
        return bool(item.serial and self._serials[item.serial] == 1 and
                    self._identities[item.visible_identity] == 1)

    def _selection_changed(self, *_):
        self._reset_confirmation()
        self._refresh_widgets()

    def _refresh_widgets(self):
        ready = self._phase == "ready"
        self.refresh.setEnabled(self._phase != "loading")
        self.refresh.setText("Повторить" if self._phase == "error" else "Обновить список")
        self.ledger.setVisible(ready)
        self.rows.setVisible(ready and bool(self._items))
        self.empty.setVisible(ready and not self._items)
        self.count.setText(str(len(self._items)))
        self.count.setAccessibleName(f"Всего сертификатов: {len(self._items)}")
        self.notice.setVisible(bool(self.notice.text()))
        self.clear.setVisible(ready and bool(self._pending) and not self._matched)
        choice = self._selected()
        if choice:
            _, item = choice
            details = f"Выдан {date(item.issued)}  ·  Истекает {date(item.expires)}  ·  № {item.display_serial}"
            if not self._revocable(item):
                details += ("\nApple не вернула серийный номер." if not item.serial else
                            "\nЗапись не уникальна. Сверьте её в кабинете Apple Developer перед отзывом.")
        else:
            details = "Даты в UTC. Для отзыва выберите сертификат в списке."
        self.explanation.setText(details)
        self.explanation.setVisible(ready and bool(self._items))
        self.revoke.setVisible(ready and bool(self._items))
        self.revoke.setEnabled(bool(choice and self._revocable(choice[1]) and not self._confirmation))

    def _start_confirmation(self, action):
        if self._phase != "ready" or self._confirmation:
            return
        if action == "revoke":
            choice = self._selected()
            if not choice or not self._revocable(choice[1]):
                return
            row, item = choice
            self._confirmation = ("revoke", item.serial, row)
            self.confirm_title.setText("Отозвать этот сертификат?")
            self.confirm_detail.setText(
                f"{item.name}  ·  № {item.display_serial}  ·  выдан {date(item.issued)}\n"
                "Отзыв нельзя отменить. Приложения, подписанные этим сертификатом, "
                "могут перестать открываться на устройствах команды.")
            self.perform.setText("Отозвать в Apple")
        elif action == "clear" and self._pending and not self._matched:
            self._confirmation = ("clear", self._pending, None)
            self.confirm_title.setText("Сбросить ожидание выпуска?")
            self.confirm_detail.setText(
                "Signflow забудет незавершённый запрос. Это не отзывает сертификаты "
                "и не отправляет новый запрос прямо сейчас. При следующей установке "
                "может быть использован ещё один слот сертификата.")
            self.perform.setText("Сбросить ожидание")
        else:
            return
        self._refresh_widgets()
        self.clear.setEnabled(False)
        self.confirmation.show()
        self.perform.setEnabled(True)
        self.content.layout().activate()
        self.cancel.setFocus(Qt.FocusReason.OtherFocusReason)
        self._confirmation_scroll.start(0)

    def _bring_confirmation_into_view(self):
        if self._confirmation and self.confirmation.isVisible():
            self.scroll.ensureWidgetVisible(self.perform, 0, 16)

    def _reset_confirmation(self):
        active, self._confirmation = self._confirmation, None
        self._confirmation_scroll.stop()
        self.confirmation.hide()
        self.perform.setEnabled(False)
        self.clear.setEnabled(True)
        return active

    def escape(self):
        active = self._reset_confirmation()
        if not active:
            return False
        self._refresh_widgets()
        trigger = self.revoke if active[0] == "revoke" else self.clear
        if trigger.isVisible() and trigger.isEnabled():
            trigger.setFocus(Qt.FocusReason.OtherFocusReason)
        return True

    def _perform_confirmation(self):
        if self._phase != "ready" or not self._confirmation:
            return
        action, token, row = self._confirmation
        if action == "revoke":
            selected = self._selected()
            allowed = bool(selected and selected[0] == row and selected[1].serial == token
                           and self._revocable(selected[1]))
        else:
            allowed = bool(token and self._pending == token and not self._matched)
        if not allowed:
            self.escape()
            return
        self._request = action
        self.set_loading("Отзываем сертификат…" if action == "revoke" else "Сбрасываем ожидание…")
        self.action_requested.emit(action, token)
