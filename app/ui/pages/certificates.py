"""Embedded Apple certificate management; backend ownership stays with the main window."""

from __future__ import annotations

import unicodedata
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from time import time
from typing import Any, Final

from PySide6.QtCore import QEvent, QModelIndex, QObject, QPointF, QRect, QSignalBlocker, Qt, QTimer, Signal
from PySide6.QtGui import (
    QColor,
    QFocusEvent,
    QFont,
    QFontDatabase,
    QHideEvent,
    QPainter,
    QPen,
    QPixmap,
    QResizeEvent,
)
from PySide6.QtWidgets import (
    QAbstractItemView,
    QBoxLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QPushButton,
    QScrollArea,
    QStyle,
    QStyleOptionViewItem,
    QStyledItemDelegate,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.ui.components.widgets import FlowButton, label

# Paper, type and row tints are taken from the embedded History sheet.
INK: Final[str] = "#172e45"
MUTED: Final[str] = "#53687e"
RULE: Final[str] = "#dfe7ef"
FOCUS: Final[str] = "#3b75ae"
HEADER_HEIGHT: Final[int] = 34
ROW_HEIGHT: Final[int] = 50
STATUS: Final[Mapping[str, tuple[str, str]]] = {
    "Действует": ("#eaf5ee", "#25624f"),
    "Истёк": ("#f9ecea", "#8d413e"),
    "Ещё не действует": ("#faf2e2", "#78521d"),
    "Не указан": ("#eef2f6", "#506478"),
}

STYLE: Final[str] = """
QWidget#certificateSheet { color: #17283d; background: #f6f7fa; border-radius: 20px; }
QWidget#certificateBody { color: #17283d; background: #f6f7fa; }
QWidget#certificateSheet QScrollArea { border: none; background: transparent; }
QWidget#certificateSheet QLabel { color: #23384c; font-size: 13px; background: transparent; }
QWidget#certificateSheet QLabel#certPageTitle { color: #182b3f; font-size: 30px; font-weight: 600; }
QWidget#certificateSheet QLabel#certPanelTitle { color: #1b3148; font-size: 16px; font-weight: 600; }
QWidget#certificateSheet QLabel#certMinorTitle { color: #344f67; font-size: 15px; font-weight: 600; }
QWidget#certificateSheet QLabel#certDetail,
QWidget#certificateSheet QLabel#certFootnote { color: #53687e; font-size: 12px; }
QWidget#certificateSheet QLabel#certNotice { color: #25624f; }
QWidget#certificateSheet QLabel#certCount {
    background: #edf3fa; border: 1px solid #dfe7ef; border-radius: 10px;
    color: #40586e; padding: 3px 8px; font-size: 11px; font-weight: 600;
}
QFrame#certificateSummary, QFrame#certificateLedger {
    background: #ffffff; border: 1px solid #dfe7ef; border-radius: 17px;
}
QFrame#certificateSummary QLabel#certSeal {
    background: #edf4fb; border: 1px solid #d5e4f2; border-radius: 11px;
}
QFrame#certificateSummary[mode="success"] QLabel#certSeal {
    background: #eaf5ee; border-color: #cee7d7;
}
QFrame#certificateSummary[mode="error"] QLabel#certSeal {
    background: #f9ecea; border-color: #ebd1cd;
}
QFrame#certificateConfirm {
    background: #fff8f7; border: 1px solid #e3c2bf; border-radius: 17px;
}
QFrame#certificateConfirm QLabel#certMinorTitle { color: #7e3735; }
QWidget#certificateSheet QPushButton[destructive="true"] {
    background: #fff8f7; color: #842e38; border: 1px solid #c9888f;
    border-radius: 12px; padding: 5px 13px; font-size: 13px; font-weight: 600;
}
QWidget#certificateSheet QPushButton[destructive="true"]:hover { background: #f9e9ea; }
QWidget#certificateSheet QPushButton[destructive="true"]:pressed { background: #f2d9dc; }
QWidget#certificateSheet QPushButton[destructive="true"]:focus {
    border: 2px solid #3b75ae; padding: 4px 12px;
}
QWidget#certificateSheet QPushButton[destructive="true"]:disabled {
    color: #647589; background: #f6f7fa; border-color: #dfe7ef;
}
QWidget#certificateSheet QTableWidget#certificateRows {
    background: #ffffff; color: #24394f; border: 0; outline: 0;
}
QWidget#certificateSheet QScrollBar:vertical {
    width: 10px; margin: 4px 2px; background: transparent;
}
QWidget#certificateSheet QScrollBar::handle:vertical {
    min-height: 28px; border-radius: 3px; background: #b7c8da;
}
QWidget#certificateSheet QScrollBar::handle:vertical:hover { background: #809bb5; }
QWidget#certificateSheet QScrollBar::add-line:vertical,
QWidget#certificateSheet QScrollBar::sub-line:vertical { height: 0; }
QWidget#certificateSheet QScrollBar::sub-page:vertical,
QWidget#certificateSheet QScrollBar::add-page:vertical { background: transparent; }
"""


def date(seconds: int | None) -> str:
    try:
        if type(seconds) is not int or seconds <= 0:
            return "—"
        return datetime.fromtimestamp(seconds, tz=timezone.utc).strftime(
            "%d.%m.%Y"
        )
    except (ValueError, OverflowError, OSError):
        return "—"


def _seal_icon(mode: str) -> QPixmap:
    # Draw the mark instead of requiring a glyph from the host's available fonts.
    pixmap = QPixmap(48, 48)
    pixmap.setDevicePixelRatio(2)
    pixmap.fill(Qt.GlobalColor.transparent)
    with QPainter(pixmap) as painter:
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        tone = {"success": "#25624f", "error": "#8d413e"}.get(mode, "#466c93")
        pen = QPen(
            QColor(tone),
            1.8,
            Qt.PenStyle.SolidLine,
            Qt.PenCapStyle.RoundCap,
        )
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


def _plain(value: object, fallback: str) -> str:
    if not isinstance(value, str):
        return fallback
    one_line = " ".join(value[:2048].split())
    return (
        "".join(
            c
            for c in one_line
            if unicodedata.category(c) not in ("Cc", "Cf")
        ).strip()
        or fallback
    )


def _token(value: object) -> str:
    # The helper expects the original opaque string, never a transformed display value.
    return (
        value
        if (
            isinstance(value, str)
            and 0 < len(value) <= 512
            and value.isprintable()
            and not any(c.isspace() for c in value)
        )
        else ""
    )


def _suffix(token: str) -> str:
    if not token:
        return "—"
    if len(token) == 1:
        return "•••"
    return "…" + token[-min(8, len(token) // 2) :]


@dataclass(frozen=True)
class _Certificate:
    name: str
    serial: str
    issued: int | None
    expires: int | None

    @classmethod
    def from_item(cls, raw: Mapping[str, Any]) -> _Certificate:
        issued, expires = raw.get("issued"), raw.get("expires")
        return cls(
            _plain(raw.get("machine"), "Компьютер не указан"),
            _token(raw.get("serial")),
            issued if type(issued) is int else None,
            expires if type(expires) is int else None,
        )

    @property
    def display_serial(self) -> str:
        return _suffix(self.serial)

    @property
    def visible_identity(self) -> tuple[str, str, str, str]:
        return (
            self.name,
            date(self.issued),
            date(self.expires),
            self.display_serial,
        )

    def state(self, now: float) -> str:
        if (
            date(self.issued) == "—"
            or date(self.expires) == "—"
            or self.issued is None
            or self.expires is None
            or self.issued >= self.expires
        ):
            return "Не указан"
        if now >= self.expires:
            return "Истёк"
        if now < self.issued:
            return "Ещё не действует"
        return "Действует"


class _LedgerDelegate(QStyledItemDelegate):
    def __init__(self, table: _Ledger) -> None:
        super().__init__(table)
        self.table: _Ledger = table
        self._fixed_font: QFont = QFontDatabase.systemFont(
            QFontDatabase.SystemFont.FixedFont
        )
        self._fixed_font.setPixelSize(12)

    def paint(
        self,
        painter: QPainter,
        option: QStyleOptionViewItem,
        index: QModelIndex,
    ) -> None:
        painter.save()
        painter.setClipRect(option.rect)
        rect = option.rect
        col = index.column()
        current = bool(option.state & QStyle.StateFlag.State_Selected)
        hovered = self.table.hover_row == index.row()
        focused = (
            self.table.currentRow() == index.row() and self.table.hasFocus()
        )
        base = "#d7e8f8" if current else "#f5f8fc" if hovered else "#ffffff"
        painter.fillRect(rect, QColor(base))
        painter.setPen(QColor(RULE))
        painter.drawLine(rect.bottomLeft(), rect.bottomRight())
        if focused:
            painter.setPen(QColor(FOCUS))
            painter.drawLine(
                rect.left(), rect.top() + 1, rect.right(), rect.top() + 1
            )
            painter.drawLine(
                rect.left(), rect.bottom() - 1, rect.right(), rect.bottom() - 1
            )
            if col in (0, self.table.last_visible_column):
                x = rect.left() if col == 0 else rect.right()
                painter.drawLine(x, rect.top() + 1, x, rect.bottom() - 1)
        text = str(index.data(Qt.ItemDataRole.DisplayRole) or "")
        font = QFont(option.font)
        font.setPixelSize(14 if col == 0 else 12)
        align = Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        inset = rect.adjusted(12, 0, -9, 0)
        avail_w = max(0, inset.width())
        if col == 1:
            background, foreground = STATUS.get(text, STATUS["Не указан"])
            font.setWeight(QFont.Weight.DemiBold)
            painter.setFont(font)
            width = painter.fontMetrics().horizontalAdvance(text) + 18
            pill = QRect(
                inset.left(),
                rect.center().y() - 11,
                max(0, min(width, avail_w)),
                24,
            )
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(background))
            painter.drawRoundedRect(pill, 11, 11)
            painter.setPen(QColor(foreground))
            painter.drawText(
                pill,
                Qt.AlignmentFlag.AlignCenter,
                painter.fontMetrics().elidedText(
                    text,
                    Qt.TextElideMode.ElideRight,
                    max(0, pill.width() - 10),
                ),
            )
        elif col == 0:
            font.setWeight(QFont.Weight.DemiBold)
            painter.setFont(font)
            painter.setPen(QColor(INK))
            if self.table.isColumnHidden(4):
                name_rect = QRect(inset.left(), rect.top() + 7, avail_w, 19)
                painter.drawText(
                    name_rect,
                    align,
                    painter.fontMetrics().elidedText(
                        text, Qt.TextElideMode.ElideRight, avail_w
                    ),
                )
                serial_idx = index.siblingAtColumn(4)
                small = (
                    str(serial_idx.data(Qt.ItemDataRole.DisplayRole) or "")
                    if serial_idx.isValid()
                    else ""
                )
                if self.table.isColumnHidden(1):
                    status_idx = index.siblingAtColumn(1)
                    status_text = (
                        str(status_idx.data(Qt.ItemDataRole.DisplayRole) or "")
                        if status_idx.isValid()
                        else ""
                    )
                    if status_text and small:
                        small = f"{status_text}  ·  {small}"
                    elif status_text:
                        small = status_text
                font.setPixelSize(11)
                font.setWeight(QFont.Weight.Normal)
                painter.setFont(font)
                painter.setPen(QColor(MUTED))
                painter.drawText(
                    QRect(inset.left(), rect.top() + 28, avail_w, 15),
                    align,
                    painter.fontMetrics().elidedText(
                        small, Qt.TextElideMode.ElideRight, avail_w
                    ),
                )
            else:
                painter.drawText(
                    inset,
                    align,
                    painter.fontMetrics().elidedText(
                        text, Qt.TextElideMode.ElideRight, avail_w
                    ),
                )
        else:
            if col == 4:
                font = QFont(self._fixed_font)
            painter.setFont(font)
            painter.setPen(QColor(MUTED))
            painter.drawText(
                inset,
                align,
                painter.fontMetrics().elidedText(
                    text, Qt.TextElideMode.ElideRight, avail_w
                ),
            )
        painter.restore()


class _LedgerHeader(QHeaderView):
    """Native column geometry and accessibility without the Windows sheet header."""

    def paintSection(
        self, painter: QPainter, rect: QRect, logical_index: int
    ) -> None:
        painter.save()
        painter.setClipRect(rect)
        painter.fillRect(rect, QColor("#eaf0f6"))
        painter.setPen(QColor(RULE))
        painter.drawLine(rect.bottomLeft(), rect.bottomRight())
        model = self.model()
        model_text = (
            model.headerData(
                logical_index,
                self.orientation(),
                Qt.ItemDataRole.DisplayRole,
            )
            if model is not None
            else ""
        )
        painter.setPen(QColor(MUTED))
        style = QFont(self.font())
        style.setPixelSize(11)
        style.setWeight(QFont.Weight.DemiBold)
        painter.setFont(style)
        inset = rect.adjusted(12, 0, -5, 0)
        painter.drawText(
            inset,
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
            painter.fontMetrics().elidedText(
                str(model_text or ""),
                Qt.TextElideMode.ElideRight,
                max(0, inset.width()),
            ),
        )
        painter.restore()


class _Ledger(QTableWidget):
    def __init__(self, parent: QWidget | None) -> None:
        super().__init__(0, 5, parent)
        self.hover_row: int = -1
        self.last_visible_column: int = 4
        self.setObjectName("certificateRows")
        self.setAccessibleName("Сертификаты команды Apple")
        self.setAccessibleDescription(
            "Стрелки выбирают строку. Клавиша Tab переводит к действиям выбранной записи."
        )
        self.setHorizontalHeader(
            _LedgerHeader(Qt.Orientation.Horizontal, self)
        )
        self.setHorizontalHeaderLabels(
            ("Компьютер", "Срок действия", "Выдан", "Истекает", "Серийный №")
        )
        self.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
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
        self.verticalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Fixed
        )
        self.verticalHeader().setDefaultSectionSize(ROW_HEIGHT)
        self.horizontalHeader().setFixedHeight(HEADER_HEIGHT)
        self.horizontalHeader().setToolTip("Даты указаны в UTC.")
        for col, width in enumerate((0, 144, 84, 89, 113)):
            self.horizontalHeader().setSectionResizeMode(
                col,
                QHeaderView.ResizeMode.Fixed
                if col
                else QHeaderView.ResizeMode.Stretch,
            )
            if col:
                self.setColumnWidth(col, width)
        self.cellEntered.connect(self._hover)
        self.setItemDelegate(_LedgerDelegate(self))

    def _hover(self, row: int, _col: int) -> None:
        if row != self.hover_row:
            self.hover_row = row
            self.viewport().update()

    def viewportEvent(self, event: QEvent) -> bool:
        if event.type() == QEvent.Type.Leave:
            self._hover(-1, -1)
        return super().viewportEvent(event)

    def leaveEvent(self, event: QEvent) -> None:
        self._hover(-1, -1)
        super().leaveEvent(event)

    def focusInEvent(self, event: QFocusEvent) -> None:
        super().focusInEvent(event)
        self.viewport().update()

    def focusOutEvent(self, event: QFocusEvent) -> None:
        super().focusOutEvent(event)
        self.viewport().update()

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        width = self.width()
        narrow, sparse = width < 640, width < 414
        self.setColumnHidden(1, sparse)
        self.setColumnHidden(2, narrow)
        self.setColumnHidden(4, narrow)
        self.last_visible_column = 3 if narrow else 4

    def fill(self, records: Sequence[_Certificate]) -> None:
        now = time()
        with QSignalBlocker(self):
            self.clearSelection()
            self.setCurrentCell(-1, -1)
            self.hover_row = -1
            self.setRowCount(len(records))
            for row, item in enumerate(records):
                state = item.state(now)
                fields = (
                    item.name,
                    state,
                    date(item.issued),
                    date(item.expires),
                    item.display_serial,
                )
                for col, value in enumerate(fields):
                    cell = QTableWidgetItem(value)
                    if col == 0:
                        cell.setToolTip(item.name)
                        cell.setData(
                            Qt.ItemDataRole.AccessibleTextRole,
                            ", ".join(
                                (
                                    item.name,
                                    state,
                                    "выдан " + fields[2],
                                    "истекает " + fields[3],
                                    "серийный номер " + fields[4],
                                )
                            ),
                        )
                    if col in (2, 3) and value != "—":
                        cell.setToolTip(f"{value} (UTC)")
                    self.setItem(row, col, cell)
        self.setFixedHeight(
            HEADER_HEIGHT + ROW_HEIGHT * min(len(records), 4)
        )
        self.scrollToTop()


class CertificatePage(QWidget):
    """Single-window presenter. Only emits verified, explicitly selected action requests."""

    back_requested = Signal()
    action_requested = Signal(str, object)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("certificatePage")
        self.setAccessibleName("Сертификаты разработки")
        self._items: tuple[_Certificate, ...] = ()
        self._identities: Counter[tuple[str, str, str, str]] = Counter()
        self._serials: Counter[str] = Counter()
        self._pending: str = ""
        self._matched: bool = False
        self._phase: str = "initial"
        self._request: str = "list"
        self._confirmation: tuple[str, str, int | None] | None = None
        self._confirmation_scroll: QTimer = QTimer(self)
        self._confirmation_scroll.setSingleShot(True)
        self._confirmation_scroll.timeout.connect(
            self._bring_confirmation_into_view
        )

        # Same centered embedded sheet bounds, gutters and close affordance as History.
        self.sheet: QWidget = QWidget(self)
        self.sheet.setObjectName("certificateSheet")
        self.sheet.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.sheet.setStyleSheet(STYLE)
        outer = QVBoxLayout(self.sheet)
        # All children are inset beyond the radius, so the transparent corners stay clear.
        outer.setContentsMargins(25, 23, 25, 20)
        outer.setSpacing(12)

        self.scroll: QScrollArea = QScrollArea(self.sheet)
        self.scroll.setObjectName("certificateScroll")
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        self.scroll.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.content: QWidget = QWidget()
        self.content.setObjectName("certificateBody")
        self.content.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.scroll.setWidget(self.content)

        self.toolbar: QGridLayout = QGridLayout()
        self.toolbar.setColumnStretch(0, 1)
        self.toolbar.setVerticalSpacing(6)
        self.heading = label("Сертификаты", "certPageTitle", wrap=True)
        self.toolbar.addWidget(self.heading, 0, 0)
        self.back: FlowButton = FlowButton(
            parent=self.sheet, style="clear", icon="close"
        )
        self.back.setAccessibleName("Закрыть сертификаты")
        self.back.setToolTip("Закрыть")
        self.back.clicked.connect(self._go_back)
        self.toolbar.addWidget(self.back, 0, 2, Qt.AlignmentFlag.AlignTop)
        self.refresh: QPushButton = self._button(
            "Обновить список", self._ask_list, parent=self.sheet
        )
        self.toolbar.addWidget(
            self.refresh, 0, 1, Qt.AlignmentFlag.AlignRight
        )
        self._stack_refresh: bool = False
        outer.addLayout(self.toolbar)
        outer.addWidget(self.scroll, 1)

        col = QVBoxLayout(self.content)
        col.setContentsMargins(0, 0, 0, 1)
        col.setSpacing(12)

        self.summary: QFrame = QFrame(self.content)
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
        self.ledger: QFrame = QFrame(self.content)
        self.ledger.setObjectName("certificateLedger")
        ledger = QVBoxLayout(self.ledger)
        ledger.setContentsMargins(1, 1, 1, 1)
        ledger.setSpacing(0)
        list_header = QHBoxLayout()
        list_header.setContentsMargins(14, 11, 14, 10)
        list_header.addWidget(
            label("Сертификаты команды", "certPanelTitle", wrap=True), 1
        )
        self.count = label("", "certCount")
        list_header.addWidget(self.count, 0, Qt.AlignmentFlag.AlignVCenter)
        ledger.addLayout(list_header)
        self.rows: _Ledger = _Ledger(self.ledger)
        self.rows.itemSelectionChanged.connect(self._selection_changed)
        self.rows.currentCellChanged.connect(self._selection_changed)
        ledger.addWidget(self.rows)
        self.empty = label(
            "У команды пока нет сертификатов разработки.", "certDetail", wrap=True
        )
        self.empty.setContentsMargins(14, 6, 14, 15)
        ledger.addWidget(self.empty)

        self.action_strip: QFrame = QFrame(self.ledger)
        self.action_strip.setAccessibleName("Действия с выбранным сертификатом")
        self.actions: QBoxLayout = QBoxLayout(
            QBoxLayout.Direction.LeftToRight, self.action_strip
        )
        self.actions.setContentsMargins(13, 9, 13, 10)
        self.actions.setSpacing(9)
        self.explanation = label("", "certFootnote", wrap=True)
        self.explanation.setToolTip("Даты указаны в UTC.")
        self.actions.addWidget(self.explanation, 1)
        self.revoke: QPushButton = self._button(
            "Отозвать",
            lambda: self._start_confirmation("revoke"),
            destructive=True,
            parent=self.action_strip,
        )
        self.revoke.setAccessibleName("Отозвать выбранный сертификат")
        self.actions.addWidget(
            self.revoke,
            0,
            Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight,
        )
        ledger.addWidget(self.action_strip)
        col.addWidget(self.ledger)

        self.clear: QPushButton = self._button(
            "Сбросить ожидание выпуска…",
            lambda: self._start_confirmation("clear"),
        )
        col.addWidget(self.clear, 0, Qt.AlignmentFlag.AlignLeft)

        self.confirmation: QFrame = QFrame(self.content)
        self.confirmation.setObjectName("certificateConfirm")
        self.confirmation.setAccessibleName(
            "Подтверждение действия с сертификатом"
        )
        confirm_body = QVBoxLayout(self.confirmation)
        confirm_body.setContentsMargins(13, 12, 13, 12)
        confirm_body.setSpacing(7)
        self.confirm_title = label("", "certMinorTitle", wrap=True)
        self.confirm_detail = label("", "certDetail", wrap=True)
        confirm_body.addWidget(self.confirm_title)
        confirm_body.addWidget(self.confirm_detail)
        self.confirm_actions: QBoxLayout = QBoxLayout(
            QBoxLayout.Direction.LeftToRight
        )
        self.confirm_actions.setSpacing(8)
        self.cancel: QPushButton = self._button("Отмена", self.escape)
        self.perform: QPushButton = self._button(
            "", self._perform_confirmation, destructive=True
        )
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
        self._banner(
            "initial",
            "Статус подписи не проверен",
            "Обновите список, чтобы получить данные от Apple.",
        )

    def _button(
        self,
        title: str,
        callback: Callable[[], object],
        *,
        destructive: bool = False,
        parent: QWidget | None = None,
    ) -> QPushButton:
        owner = self.content if parent is None else parent
        button: QPushButton
        if destructive:
            button = QPushButton(title, owner)
            button.setProperty("destructive", True)
        else:
            button = FlowButton(title, owner, style="outline")
            button.setMinimumWidth(
                button.fontMetrics().horizontalAdvance(title) + 24
            )
        button.setMinimumHeight(38)
        button.setAutoDefault(False)
        button.setAutoRepeat(False)
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        button.clicked.connect(callback)
        return button

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        width, height = min(850, self.width()), min(790, self.height())
        self.sheet.setGeometry(
            (self.width() - width) // 2,
            (self.height() - height) // 2,
            width,
            height,
        )
        stack_refresh = width < 454
        if stack_refresh != self._stack_refresh:
            self._stack_refresh = stack_refresh
            self.toolbar.removeWidget(self.refresh)
            if stack_refresh:
                self.toolbar.addWidget(
                    self.refresh, 1, 0, 1, 3, Qt.AlignmentFlag.AlignRight
                )
            else:
                self.toolbar.addWidget(
                    self.refresh, 0, 1, Qt.AlignmentFlag.AlignRight
                )
        compact = width < 505
        self.actions.setDirection(
            QBoxLayout.Direction.TopToBottom
            if compact
            else QBoxLayout.Direction.LeftToRight
        )
        confirm_narrow = width < 410
        self.confirm_actions.setDirection(
            QBoxLayout.Direction.TopToBottom
            if confirm_narrow
            else QBoxLayout.Direction.LeftToRight
        )

    def hideEvent(self, event: QHideEvent) -> None:
        self._reset_confirmation()
        super().hideEvent(event)

    def _banner(self, mode: str, title: str, detail: str) -> None:
        if self.summary.property("mode") != mode:
            self.summary.setProperty("mode", mode)
            for widget in (self.summary, self.seal):
                style = widget.style()
                if style is not None:
                    style.unpolish(widget)
                    style.polish(widget)
        self.seal.setPixmap(_seal_icon(mode))
        self.summary_title.setText(title)
        self.summary_detail.setText(detail)

    def _replace(self, phase: str) -> None:
        self._phase = phase
        self._reset_confirmation()
        self._items = ()
        self._identities.clear()
        self._serials.clear()
        self._pending = ""
        self._matched = False
        self.notice.clear()
        self.rows.fill(())

    def set_loading(
        self,
        message: str = "Проверяем сертификаты у Apple…",
        *,
        operation: str | None = None,
    ) -> None:
        if operation is not None:
            self._request = operation
        self._replace("loading")
        self._banner(
            "loading",
            message or "Загрузка сертификатов…",
            "Дождитесь ответа Apple.",
        )
        self._refresh_widgets()

    def set_data(self, data: Any, notice: str = "") -> None:
        items = data.get("items") if isinstance(data, dict) else None
        if not isinstance(items, (list, tuple)) or not all(
            isinstance(item, dict) for item in items
        ):
            self.set_error("Apple вернула неполный список. Обновите его ещё раз.")
            return
        self._replace("ready")
        self._request = "list"
        self._items = tuple(_Certificate.from_item(item) for item in items)
        self._identities = Counter(
            item.visible_identity for item in self._items
        )
        self._serials = Counter(item.serial for item in self._items)
        self._matched = data.get("matched") is True
        self._pending = _token(data.get("pending"))
        if self._matched:
            self._banner(
                "success",
                "Есть подходящий сертификат",
                "У ключа Signflow на этом ПК есть соответствующий сертификат команды Apple.",
            )
        elif self._pending:
            self._banner(
                "neutral",
                "Выпуск сертификата не подтверждён",
                "Сначала обновите список. Если предыдущая попытка прервалась, можно сбросить ожидание.",
            )
        elif data.get("key") is True:
            self._banner(
                "neutral",
                "Не найден подходящий сертификат",
                "Локальный ключ есть, но у Apple нет подходящего действующего сертификата.",
            )
        else:
            self._banner(
                "neutral",
                "Нет локального ключа Signflow",
                "Список команды доступен. Для подписи на этом ПК понадобится ключ.",
            )
        self.notice.setText(notice)
        self.rows.fill(self._items)
        self._refresh_widgets()

    def set_error(
        self, message: str, *, operation: str | None = None
    ) -> None:
        self._replace("error")
        if operation is not None:
            self._request = operation
        heading = {
            "revoke": "Не удалось подтвердить отзыв",
            "clear": "Не удалось сбросить ожидание",
        }.get(self._request, "Не удалось получить сертификаты")
        self._banner(
            "error",
            heading,
            message or "Проверьте подключение и обновите список.",
        )
        self._refresh_widgets()

    def _go_back(self) -> None:
        self._reset_confirmation()
        self.back_requested.emit()

    def _ask_list(self) -> None:
        if self._phase != "loading":
            self._request = "list"
            self.action_requested.emit("list", None)

    def _selected(self) -> tuple[int, _Certificate] | None:
        if self._phase == "ready":
            row = self.rows.currentRow()
            selected_rows = {
                index.row() for index in self.rows.selectedIndexes()
            }
            if 0 <= row < len(self._items) and selected_rows == {row}:
                return row, self._items[row]
        return None

    def _revocable(self, item: _Certificate) -> bool:
        return bool(
            item.serial
            and self._serials[item.serial] == 1
            and self._identities[item.visible_identity] == 1
        )

    def _selection_changed(self, *_: object) -> None:
        self._reset_confirmation()
        self._refresh_widgets()

    def _refresh_widgets(self) -> None:
        ready = self._phase == "ready"
        self.refresh.setEnabled(self._phase != "loading")
        self.refresh.setText(
            "Повторить" if self._phase == "error" else "Обновить список"
        )
        self.ledger.setVisible(ready)
        self.rows.setVisible(ready and bool(self._items))
        self.empty.setVisible(ready and not self._items)
        self.count.setText(str(len(self._items)))
        self.count.setAccessibleName(
            f"Всего сертификатов: {len(self._items)}"
        )
        self.notice.setVisible(bool(self.notice.text()))
        self.clear.setVisible(
            ready and bool(self._pending) and not self._matched
        )
        choice = self._selected()
        if choice:
            _, item = choice
            details = (
                f"{item.name}  ·  № {item.display_serial}\n"
                f"Выдан {date(item.issued)}  ·  Истекает {date(item.expires)}"
            )
            if not self._revocable(item):
                details += (
                    "\nApple не вернула серийный номер."
                    if not item.serial
                    else "\nЗапись не уникальна. Сверьте её в кабинете Apple Developer перед отзывом."
                )
        else:
            details = ""
        self.explanation.setText(details)
        self.action_strip.setVisible(choice is not None)
        self.revoke.setEnabled(
            bool(
                choice
                and self._revocable(choice[1])
                and not self._confirmation
            )
        )

    def _start_confirmation(self, action: str) -> None:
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
                "могут перестать открываться на устройствах команды."
            )
            self.perform.setText("Отозвать в Apple")
        elif action == "clear" and self._pending and not self._matched:
            self._confirmation = ("clear", self._pending, None)
            self.confirm_title.setText("Сбросить ожидание выпуска?")
            self.confirm_detail.setText(
                "Signflow забудет незавершённый запрос. Это не отзывает сертификаты "
                "и не отправляет новый запрос прямо сейчас. При следующей установке "
                "может быть использован ещё один слот сертификата."
            )
            self.perform.setText("Сбросить ожидание")
        else:
            return
        self._refresh_widgets()
        self.clear.setEnabled(False)
        self.confirmation.show()
        self.perform.setEnabled(True)
        layout = self.content.layout()
        if layout is not None:
            layout.activate()
        self.cancel.setFocus(Qt.FocusReason.OtherFocusReason)
        self._confirmation_scroll.start(0)

    def _bring_confirmation_into_view(self) -> None:
        if self._confirmation and self.confirmation.isVisible():
            self.scroll.ensureWidgetVisible(self.perform, 0, 16)

    def _reset_confirmation(self) -> tuple[str, str, int | None] | None:
        active, self._confirmation = self._confirmation, None
        self._confirmation_scroll.stop()
        self.confirmation.hide()
        self.perform.setEnabled(False)
        self.clear.setEnabled(True)
        return active

    def escape(self) -> bool:
        active = self._reset_confirmation()
        if not active:
            return False
        self._refresh_widgets()
        trigger = self.revoke if active[0] == "revoke" else self.clear
        if trigger.isVisible() and trigger.isEnabled():
            trigger.setFocus(Qt.FocusReason.OtherFocusReason)
        return True

    def _perform_confirmation(self) -> None:
        if self._phase != "ready" or not self._confirmation:
            return
        action, token, row = self._confirmation
        if action == "revoke":
            selected = self._selected()
            allowed = bool(
                selected
                and selected[0] == row
                and selected[1].serial == token
                and self._revocable(selected[1])
            )
        else:
            allowed = bool(
                token and self._pending == token and not self._matched
            )
        if not allowed:
            self.escape()
            return
        self._request = action
        self.set_loading(
            "Отзываем сертификат…"
            if action == "revoke"
            else "Сбрасываем ожидание…"
        )
        self.action_requested.emit(action, token)
