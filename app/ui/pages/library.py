"""Searchable library of confirmed installs; detail navigation keeps the grid alive."""

from __future__ import annotations

import math
import weakref
from collections import defaultdict
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any
from unicodedata import normalize

from PySide6.QtCore import QEvent, QObject, QRectF, QSize, Qt, QTimer, Signal
from PySide6.QtGui import (
    QColor,
    QFocusEvent,
    QFont,
    QHideEvent,
    QKeyEvent,
    QMouseEvent,
    QPainter,
    QPaintEvent,
    QPen,
    QResizeEvent,
    QShowEvent,
)
from PySide6.QtWidgets import (
    QAbstractButton,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from app.ui.components.carousel import Carousel
from app.ui.components.widgets import LIGHT, FlowButton, image, label


def display_name(row: Any) -> str:
    return str(getattr(row, "source_name", None) or row.name)


def date(value: object) -> str:
    if not value:
        return "Не сохранено"
    try:
        if not isinstance(value, datetime):
            if not isinstance(value, str):
                return "Не сохранено"
            value = datetime.fromisoformat(value)
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.astimezone().strftime("%d.%m.%Y %H:%M")
    except (TypeError, ValueError, OverflowError, OSError):
        return "Не сохранено"


def size_of(row: Any) -> str:
    amount_raw = getattr(row, "size", None)
    if amount_raw is None or isinstance(amount_raw, bool):
        return ""
    try:
        amount = float(amount_raw)
    except (TypeError, ValueError):
        return ""
    if not math.isfinite(amount) or amount < 0:
        return ""
    unit = "Б"
    for next_unit in ("КБ", "МБ", "ГБ"):
        if amount < 1024:
            break
        unit = next_unit
        amount /= 1024
    return (
        (f"{amount:.1f}".replace(".", ",") if unit != "Б" else str(int(amount)))
        + " "
        + unit
    )


def normalized(text: str) -> str:
    return normalize("NFC", text).casefold()


def artwork(sz: int) -> QLabel:
    icon = QLabel()
    icon.setPixmap(image("ipa", sz))
    icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
    return icon


def card_box() -> QFrame:
    f = QFrame()
    f.setObjectName("paper")
    return f


class GridCard(QFrame):
    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("paper")
        self.keyboard_focus: bool = False

    def show_keyboard_focus(self, visible: bool) -> None:
        if self.keyboard_focus != visible:
            self.keyboard_focus = visible
            self.update()

    def paintEvent(self, event: QPaintEvent) -> None:
        super().paintEvent(event)
        if self.keyboard_focus:
            painter = QPainter(self)
            if not painter.isActive():
                return
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            painter.setPen(QPen(QColor("#2b6095"), 2))
            painter.drawRoundedRect(
                QRectF(self.rect()).adjusted(1.3, 1.3, -1.3, -1.3), 16, 16
            )


class FileLink(QAbstractButton):
    def __init__(self, row: Any, parent: QWidget | None) -> None:
        super().__init__(parent)
        self.row: Any = row
        self._keyboard_focus: bool = False
        title = display_name(row)
        self.setText(title)
        self.setAccessibleName("Открыть " + title)
        self.setToolTip(title)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed
        )
        self.setMinimumHeight(110)

    def set_row(self, row: Any) -> None:
        self.row = row
        title = display_name(row)
        if title != self.text():
            self.setText(title)
            self.setAccessibleName("Открыть " + title)
            self.setToolTip(title)
        self.update()

    def sizeHint(self) -> QSize:
        return QSize(201, 111)

    def _outline(self, visible: bool) -> None:
        card = self.parentWidget()
        if isinstance(card, GridCard):
            card.show_keyboard_focus(visible)

    def enterEvent(self, event: QEvent) -> None:
        self.update()
        super().enterEvent(event)

    def leaveEvent(self, event: QEvent) -> None:
        self.update()
        super().leaveEvent(event)

    def focusInEvent(self, event: QFocusEvent) -> None:
        reason = event.reason()
        if reason != Qt.FocusReason.ActiveWindowFocusReason:
            self._keyboard_focus = reason in (
                Qt.FocusReason.TabFocusReason,
                Qt.FocusReason.BacktabFocusReason,
                Qt.FocusReason.ShortcutFocusReason,
            )
        super().focusInEvent(event)
        self._outline(self._keyboard_focus)

    def focusOutEvent(self, event: QFocusEvent) -> None:
        if event.reason() != Qt.FocusReason.ActiveWindowFocusReason:
            self._keyboard_focus = False
            self._outline(False)
        super().focusOutEvent(event)

    def mousePressEvent(self, event: QMouseEvent) -> None:
        self._keyboard_focus = False
        self._outline(False)
        super().mousePressEvent(event)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            if not event.isAutoRepeat():
                self.click()
            event.accept()
            return
        super().keyPressEvent(event)

    def paintEvent(self, event: QPaintEvent) -> None:
        if self.width() <= 0 or self.height() <= 0:
            return
        p = QPainter(self)
        if not p.isActive():
            return
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.drawPixmap(4, 6 if self.underMouse() else 9, image("ipa", 51))
        font = QFont(self.font())
        font.setPixelSize(16)
        font.setWeight(QFont.Weight.DemiBold)
        p.setFont(font)
        p.setPen(QColor("#172e45"))
        name = p.fontMetrics().elidedText(
            self.text(), Qt.TextElideMode.ElideRight, max(0, self.width() - 9)
        )
        p.drawText(4, 83, name)
        font.setPixelSize(12)
        font.setWeight(QFont.Weight.Normal)
        p.setFont(font)
        p.setPen(QColor("#576d84"))
        meta = f"{self.row.version} ({self.row.build}) · {date(self.row.created_at)}"
        p.drawText(
            4,
            106,
            p.fontMetrics().elidedText(
                meta, Qt.TextElideMode.ElideRight, max(0, self.width() - 9)
            ),
        )


class Library(QWidget):
    install_requested = Signal(object)
    back_requested = Signal()

    def __init__(
        self,
        parent: QWidget | None,
        eligibility: Callable[[Any], str],
    ) -> None:
        super().__init__(parent)
        # Keep the original history sheet inside the main window's page stack.
        self.setObjectName("historyPage")
        self.setAccessibleName("История установок")
        self.sheet: QWidget = QWidget(self)
        self.sheet.setObjectName("libraryPane")
        self.sheet.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.sheet.setStyleSheet(
            LIGHT + 'QWidget#libraryPane { border-radius: 20px; }'
        )
        self.eligibility: Callable[[Any], str] = eligibility
        self._grid_y: int = 0
        self._displayed_columns: int = 0
        self.key: Any = None
        self._records: tuple[Any, ...] | None = None
        self.groups: dict[Any, list[Any]] = {}
        self.files: dict[Any, list[Any]] = {}
        self._search_keys: dict[Any, str] = {}
        self._card_pool: dict[Any, tuple[GridCard, FileLink]] = {}
        self._last_filtered_keys: tuple[Any, ...] | None = None
        self.cards: list[tuple[GridCard, FileLink]] = []
        self._detail_buttons: list[tuple[FlowButton, QLabel, Any]] = []
        self._expanded: set[Any] = set()
        self._availability_dirty: bool = False
        self._scroll_timer: QTimer = QTimer(self)
        self._scroll_timer.setSingleShot(True)
        self._scroll_timer.timeout.connect(self._restore_grid_scroll)

        layout = QVBoxLayout(self.sheet)
        layout.setContentsMargins(25, 23, 25, 20)
        layout.setSpacing(12)
        head = QHBoxLayout()
        heading = label("История установок", "heading", wrap=True)
        head.addWidget(heading, 1)
        self.close_btn: FlowButton = FlowButton(
            parent=self, style="clear", icon="close"
        )
        self.close_btn.setAccessibleName("Закрыть историю")
        self.close_btn.setToolTip("Закрыть")
        self.close_btn.clicked.connect(self.back_requested)
        head.addWidget(self.close_btn, alignment=Qt.AlignmentFlag.AlignTop)
        layout.addLayout(head)
        self.summary = label("", "muted", wrap=True)
        layout.addWidget(self.summary)
        self.search: QLineEdit = QLineEdit()
        self.search.setObjectName("historySearch")
        self.search.setAccessibleName("Поиск по названию IPA")
        self.search.setPlaceholderText("Поиск по названию IPA")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._filter)
        layout.addWidget(self.search)

        self.stack: QStackedWidget = QStackedWidget()
        layout.addWidget(self.stack, 1)
        self.grid_scroll: QScrollArea = self._scroll("historyGrid")
        self.grid_body: QWidget = QWidget()
        grid_wrap = QVBoxLayout(self.grid_body)
        grid_wrap.setContentsMargins(0, 5, 0, 12)
        self.grid: QGridLayout = QGridLayout()
        self.grid.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.grid.setHorizontalSpacing(13)
        self.grid.setVerticalSpacing(13)
        grid_wrap.addLayout(self.grid)
        grid_wrap.addStretch(1)
        self.grid_scroll.setWidget(self.grid_body)
        self.grid_scroll.viewport().installEventFilter(self)
        self.stack.addWidget(self.grid_scroll)

        self.empty: QWidget = QWidget(self)
        self.empty_body = QVBoxLayout(self.empty)
        self.empty_body.addStretch(2)
        self.empty_body.addWidget(artwork(63))
        self.empty_title = label("", "detailTitle", wrap=True)
        self.empty_msg = label("", "muted", wrap=True)
        for widget in (self.empty_title, self.empty_msg):
            widget.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self.empty_body.addWidget(widget)
        self.empty_body.addStretch(3)
        self.stack.addWidget(self.empty)

        self.detail: QWidget = QWidget(self)
        detail_body = QVBoxLayout(self.detail)
        detail_body.setContentsMargins(0, 2, 0, 0)
        detail_body.setSpacing(10)
        self.carousel: Carousel = Carousel(self.detail)
        self.carousel.selected.connect(self._choose)
        self.carousel.back.connect(self.back_to_grid)
        detail_body.addWidget(self.carousel)
        self.detail_scroll: QScrollArea = self._scroll("fileDetail")
        detail_body.addWidget(self.detail_scroll, 1)
        self.stack.addWidget(self.detail)
        self.set_rows(())

    def _scroll(self, name: str) -> QScrollArea:
        scroll = QScrollArea(self)
        scroll.setObjectName(name)
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        return scroll

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        # Match the previous 850×790 maximum, without a second native window.
        width = min(850, self.width())
        height = min(790, self.height())
        self.sheet.setGeometry(
            (self.width() - width) // 2,
            (self.height() - height) // 2,
            width,
            height,
        )

    def showEvent(self, event: QShowEvent) -> None:
        super().showEvent(event)
        if self._availability_dirty and self.key is not None:
            self.update_availability()

    def hideEvent(self, event: QHideEvent) -> None:
        self._scroll_timer.stop()
        super().hideEvent(event)

    def present(self) -> None:
        target: QWidget = (
            self.carousel.back_button
            if self.key is not None
            else (self.search if self.search.isEnabled() else self.close_btn)
        )
        target.setFocus(Qt.FocusReason.OtherFocusReason)
        if self._availability_dirty and self.key is not None:
            self.update_availability()

    def escape(self) -> None:
        if self.key is not None:
            self.back_to_grid(keyboard=True)
        else:
            self.back_requested.emit()

    def set_rows(self, rows: Sequence[Any]) -> None:
        rows_tuple = tuple(rows)
        if rows_tuple == self._records:
            self.update_availability()
            return
        self._records = rows_tuple
        folders: dict[Any, list[Any]] = defaultdict(list)
        for row in rows_tuple:
            folders[row.build_id].append(row)
        self.groups = dict(folders)
        self._search_keys = {
            key: normalized(
                " ".join(
                    (display_name(items[0]), items[0].name, items[0].bundle_id)
                )
            )
            for key, items in self.groups.items()
        }
        stale = [k for k in self._card_pool if k not in self.groups]
        for key in stale:
            card, _ = self._card_pool.pop(key)
            self.grid.removeWidget(card)
            card.hide()
            card.deleteLater()
        for key, group_rows in self.groups.items():
            existing = self._card_pool.get(key)
            if existing is not None:
                existing[1].set_row(group_rows[0])
        self._last_filtered_keys = None
        self._rebuild_grid(force_reflow=True)

    def _filter(self) -> None:
        if self.key is not None:
            self.key = None
        self._grid_y = 0
        self._rebuild_grid()
        self.grid_scroll.verticalScrollBar().setValue(0)

    def _create_card(self, key: Any, row: Any) -> tuple[GridCard, FileLink]:
        f = GridCard()
        body = QVBoxLayout(f)
        body.setContentsMargins(13, 11, 13, 12)
        body.setSpacing(6)
        link = FileLink(row, f)
        link.clicked.connect(lambda _, index=key: self.open_file(index))
        body.addWidget(link)
        status = label("Установка подтверждена", "muted")
        status.setStyleSheet("padding: 0 0 4px 4px;")
        body.addWidget(status)
        return f, link

    def _rebuild_grid(self, *, force_reflow: bool = False) -> None:
        query = normalized(self.search.text().strip())
        self.files = {
            key: items
            for key, items in self.groups.items()
            if not query or query in self._search_keys[key]
        }
        file_count = len(self.groups)
        total_count = len(self._records or ())
        self.summary.setText(
            f"Файлов: {file_count} · Подтверждённых установок: {total_count}"
            if file_count
            else "В этой библиотеке сохраняются подтверждённые установки."
        )
        self.search.setEnabled(bool(file_count))

        filtered_keys = tuple(self.files.keys())
        if force_reflow or filtered_keys != self._last_filtered_keys:
            self._last_filtered_keys = filtered_keys
            visible_set = set(filtered_keys)
            for key, (card, _) in self._card_pool.items():
                if key not in visible_set:
                    self.grid.removeWidget(card)
                    card.hide()
            new_cards: list[tuple[GridCard, FileLink]] = []
            for key in filtered_keys:
                pair = self._card_pool.get(key)
                if pair is None:
                    pair = self._create_card(key, self.files[key][0])
                    self._card_pool[key] = pair
                new_cards.append(pair)
            self.cards = new_cards
            self._displayed_columns = 0

        if self.key not in self.files:
            self.key = None
        if not self.files:
            self.empty_title.setText(
                "Файлы не найдены" if file_count else "Здесь пока пусто"
            )
            self.empty_msg.setText(
                "Попробуйте другое название IPA."
                if file_count
                else "После подтверждённой установки IPA появится здесь."
            )
            self.stack.setCurrentWidget(self.empty)
        else:
            self.stack.setCurrentWidget(
                self.grid_scroll if self.key is None else self.detail
            )
            self._reflow()
            if self.key is not None:
                self.carousel.set_files(self.file_list(), self.key)
                self._render_detail()
            else:
                self._scroll_timer.start(0)

    def file_list(self) -> list[tuple[Any, str]]:
        return [
            (key, display_name(rows[0])) for key, rows in self.files.items()
        ]

    def _reflow(self) -> None:
        if not hasattr(self, "grid") or not self.cards:
            return
        width = self.grid_scroll.viewport().width()
        cols = max(1, min(4, (width + 13) // (194 + 13)))
        if cols == self._displayed_columns:
            return
        self._displayed_columns = cols
        for col in range(4):
            self.grid.setColumnStretch(col, 1 if col < cols else 0)
        for i, (f, _) in enumerate(self.cards):
            self.grid.removeWidget(f)
            self.grid.addWidget(f, i // cols, i % cols)
            f.show()

    def eventFilter(self, subject: QObject, event: QEvent) -> bool:
        if (
            subject is self.grid_scroll.viewport()
            and event.type() == QEvent.Type.Resize
        ):
            self._reflow()
        return super().eventFilter(subject, event)

    def open_file(self, key: Any) -> None:
        if key not in self.files:
            return
        if self.key is None:
            self._grid_y = self.grid_scroll.verticalScrollBar().value()
        self.key = key
        self.stack.setCurrentWidget(self.detail)
        self.carousel.set_files(self.file_list(), key)
        self._render_detail()
        self.carousel.back_button.setFocus(Qt.FocusReason.OtherFocusReason)

    def _choose(self, key: Any) -> None:
        if key in self.files:
            self.key = key
            self._render_detail()

    def _restore_grid_scroll(self) -> None:
        self.grid_scroll.verticalScrollBar().setValue(self._grid_y)

    def back_to_grid(self, *, keyboard: bool = False) -> None:
        selected, self.key = self.key, None
        self.stack.setCurrentWidget(
            self.grid_scroll if self.files else self.empty
        )
        if selected in self.files:
            i = list(self.files).index(selected)
            self.cards[i][1].setFocus(
                Qt.FocusReason.TabFocusReason
                if keyboard
                else Qt.FocusReason.OtherFocusReason
            )
        self._scroll_timer.start(0)

    def _render_detail(self) -> None:
        rows = self.files.get(self.key)
        if not rows:
            return
        old = self.detail_scroll.takeWidget()
        if old is not None:
            old.deleteLater()
        self._detail_buttons = []
        last, *past = rows
        outer = QWidget()
        column = QVBoxLayout(outer)
        column.setContentsMargins(0, 0, 0, 3)
        column.setSpacing(12)
        paper = card_box()
        content = QVBoxLayout(paper)
        content.setContentsMargins(22, 23, 22, 20)
        content.setSpacing(12)
        artwork_label = artwork(76)
        content.addWidget(artwork_label)
        heading = label(display_name(last), "detailTitle", wrap=True)
        heading.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        heading.setAlignment(Qt.AlignmentFlag.AlignCenter)
        heading.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred
        )
        heading.setToolTip(display_name(last))
        content.addWidget(heading)
        parts = (
            last.name
            if getattr(last, "source_name", None)
            else "Имя исходного IPA не сохранено",
            f"Версия {last.version} ({last.build})",
            size_of(last),
        )
        subtitle = label(" · ".join(p for p in parts if p), "muted", wrap=True)
        subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        subtitle.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred
        )
        content.addWidget(subtitle)
        # No border or separator between the file information and its action.
        content.addSpacing(8)
        self._outcome(content, last, last_install=True)
        column.addWidget(paper)
        if past:
            toggle = FlowButton("", outer)
            toggle.setMinimumWidth(255)
            toggle.setCheckable(True)
            key = self.key
            past_count = len(past)
            past_list = QWidget(outer)
            history_rows = QVBoxLayout(past_list)
            history_rows.setContentsMargins(0, 0, 0, 0)
            history_rows.setSpacing(8)
            for record in past:
                record_box = card_box()
                history_item = QVBoxLayout(record_box)
                history_item.setContentsMargins(14, 11, 14, 11)
                self._outcome(history_item, record, last_install=False)
                history_rows.addWidget(record_box)

            self_ref = weakref.ref(self)
            toggle_ref = weakref.ref(toggle)
            list_ref = weakref.ref(past_list)

            def expand(opened: bool) -> None:
                owner = self_ref()
                btn = toggle_ref()
                panel = list_ref()
                if owner is not None:
                    if opened:
                        owner._expanded.add(key)
                    else:
                        owner._expanded.discard(key)
                if btn is not None:
                    btn.setText(
                        f"{'Скрыть' if opened else 'Предыдущие установки'} ({past_count})"
                    )
                if panel is not None:
                    panel.setVisible(opened)

            toggle.setChecked(key in self._expanded)
            toggle.toggled.connect(expand)
            expand(toggle.isChecked())
            column.addWidget(toggle, 0, Qt.AlignmentFlag.AlignLeft)
            column.addWidget(past_list)
        column.addStretch(1)
        self.detail_scroll.setWidget(outer)
        self.detail_scroll.verticalScrollBar().setValue(0)
        self.update_availability(force=True)

    def _outcome(
        self, body: QVBoxLayout, row: Any, last_install: bool
    ) -> None:
        installed = label(
            "Установка подтверждена" if last_install else "Предыдущая установка",
            "sectionTitle",
            wrap=True,
        )
        body.addWidget(installed)
        expires = date(row.expires)
        body.addWidget(
            label(
                f"{date(row.created_at)} · Профиль до {expires}"
                if row.expires and expires != "Не сохранено"
                else f"{date(row.created_at)} · Срок профиля не сохранён",
                "muted",
                wrap=True,
            )
        )
        actions = QHBoxLayout()
        why = label("", "muted", wrap=True)
        actions.addWidget(why, 1)
        perform = FlowButton(
            "Переподписать", self, style="ink" if last_install else "outline"
        )
        perform.setMinimumWidth(152)
        perform.clicked.connect(lambda: self.install_requested.emit(row))
        actions.addWidget(perform, alignment=Qt.AlignmentFlag.AlignVCenter)
        body.addLayout(actions)
        self._detail_buttons.append((perform, why, row))

    def update_availability(self, *, force: bool = False) -> None:
        if not force and (not self.isVisible() or self.key is None):
            self._availability_dirty = True
            return
        self._availability_dirty = False
        for perform, message, row in self._detail_buttons:
            unavailable = self.eligibility(row)
            perform.setEnabled(not unavailable)
            perform.setToolTip(
                unavailable or "Подписать и установить эту сборку повторно"
            )
            message.setText(unavailable)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() == Qt.Key.Key_Escape:
            self.escape()
            return
        if self.key is not None:
            if (
                self.focusWidget() is not self.search
                and event.key() in (Qt.Key.Key_Left, Qt.Key.Key_Right)
            ):
                self.carousel.move_selection(
                    -1 if event.key() == Qt.Key.Key_Left else 1
                )
                return
        super().keyPressEvent(event)
