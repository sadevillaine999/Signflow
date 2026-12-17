"""Searchable library of confirmed installs; detail navigation keeps the grid alive."""

from collections import defaultdict
from datetime import UTC, datetime
from unicodedata import normalize

from PySide6.QtCore import QSize, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPalette
from PySide6.QtWidgets import (
    QAbstractButton, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QScrollArea, QSizePolicy, QStackedWidget, QVBoxLayout, QWidget,
)

from .carousel import Carousel
from .widgets import FlowButton, image, label


HISTORY_STYLE = """
QWidget#libraryPane {
  background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #142c45, stop:1 #0b1b2c);
  border: 1px solid #38516a; border-radius: 20px;
}
QLabel#heading { color: #eff5fc; font-size: 30px; font-weight: 600; }
QLabel#detailTitle { color: #eff5fc; font-size: 25px; font-weight: 600; }
QLabel#sectionTitle { color: #e5eef7; font-size: 14px; font-weight: 600; }
QLabel#muted { color: #b4c5d6; }
QLineEdit#historySearch {
  background: #0c2034; color: #f0f5fb; border: 1px solid #3c566f; border-radius: 10px;
  min-height: 22px; padding: 8px 12px;
}
QLineEdit#historySearch:focus { border: 2px solid #80acd2; padding: 7px 11px; }
QFrame#paper { background: #162c44; border: 1px solid #364f68; border-radius: 16px; }
QScrollArea { border: none; background: transparent; }
QScrollArea > QWidget > QWidget { background: transparent; }
QScrollBar:vertical { width: 10px; margin: 4px 2px; background: transparent; }
QScrollBar::handle:vertical { min-height: 26px; border-radius: 3px; background: #58718a; }
QScrollBar::handle:vertical:hover { background: #91abc2; }
QScrollBar::sub-line:vertical, QScrollBar::add-line:vertical { height: 0; }
QScrollBar::sub-page:vertical, QScrollBar::add-page:vertical { background: transparent; }
"""


def display_name(row):
    return getattr(row, "source_name", None) or row.name


def date(value):
    if not value:
        return "Не сохранено"
    try:
        if not isinstance(value, datetime):
            value = datetime.fromisoformat(value)
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.astimezone().strftime("%d.%m.%Y %H:%M")
    except (TypeError, ValueError, OverflowError):
        return "Не сохранено"


def size_of(row):
    amount = getattr(row, "size", None)
    if amount is None:
        return ""
    unit = "Б"
    for next_unit in ("КБ", "МБ", "ГБ"):
        if amount < 1024:
            break
        unit = next_unit
        amount /= 1024
    return (f"{amount:.1f}".replace(".", ",") if unit != "Б" else str(int(amount))) + " " + unit


def normalized(text):
    return normalize("NFC", text).casefold()


def artwork(sz):
    label = QLabel()
    label.setPixmap(image("ipa", sz))
    label.setAlignment(Qt.AlignmentFlag.AlignCenter)
    return label


def card_box():
    f = QFrame()
    f.setObjectName("paper")
    return f


class FileLink(QAbstractButton):
    def __init__(self, row, parent):
        super().__init__(parent)
        self.row = row
        title = display_name(row)
        self.setText(title)
        self.setAccessibleName("Открыть " + title)
        self.setToolTip(title)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.setFixedHeight(68)

    def sizeHint(self):
        return QSize(201, 68)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = self.rect().adjusted(0, 1, -1, -1)
        if self.underMouse() or self.isDown():
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor("#213b53" if self.isDown() else "#192f46"))
            p.drawRoundedRect(r.adjusted(0, 0, 0, -2), 8, 8)
        if self.hasFocus():
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.setPen(QColor("#83b1d5"))
            p.drawRoundedRect(r.adjusted(0, 0, 0, -2), 8, 8)
        p.setPen(QColor("#324a62"))
        p.drawLine(0, self.height() - 1, self.width(), self.height() - 1)
        p.drawPixmap(9, 14, image("ipa", 40))
        font = QFont(self.font())
        font.setPixelSize(16)
        font.setWeight(QFont.Weight.DemiBold)
        p.setFont(font)
        p.setPen(QColor("#edf4fb"))
        text_width = max(0, self.width() - 100)
        name = p.fontMetrics().elidedText(self.text(), Qt.TextElideMode.ElideMiddle, text_width)
        p.drawText(56, 29, name)
        font.setPixelSize(12)
        font.setWeight(QFont.Weight.Normal)
        p.setFont(font)
        p.setPen(QColor("#b4c5d6"))
        meta = f"{date(self.row.created_at)} · Версия {self.row.version} ({self.row.build})"
        p.drawText(56, 48, p.fontMetrics().elidedText(meta, Qt.TextElideMode.ElideRight, text_width))
        p.drawPixmap(self.width() - 28, 24, image("right", 17, "#9ab5cc"))


class Library(QWidget):
    install_requested = Signal(object)
    back_requested = Signal()

    def __init__(self, parent, eligibility):
        super().__init__(parent)
        self.setObjectName("libraryPane")
        self.setAccessibleName("История установок")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setStyleSheet(HISTORY_STYLE)
        self.eligibility = eligibility
        self._grid_y = 0
        self.key = None
        self._records = None
        self.groups = {}
        self.files = {}
        self.cards = []
        self._detail_buttons = []
        self._expanded = set()

        layout = QVBoxLayout(self)
        layout.setContentsMargins(23, 18, 23, 18)
        layout.setSpacing(12)
        top = QHBoxLayout()
        self.page_back = FlowButton("Главная", self, style="quiet", icon="left")
        self.page_back.setAccessibleName("На главную")
        self.page_back.setMinimumWidth(102)
        self.page_back.clicked.connect(self.back_requested)
        top.addWidget(self.page_back)
        top.addStretch(1)
        self.summary = label("", "muted")
        self.summary.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        top.addWidget(self.summary)
        layout.addLayout(top)
        layout.addWidget(label("История установок", "heading", wrap=True))

        self.search = QLineEdit(self)
        self.search.setObjectName("historySearch")
        self.search.setAccessibleName("Поиск по названию IPA")
        self.search.setPlaceholderText("Поиск по названию IPA")
        palette = self.search.palette()
        palette.setColor(QPalette.ColorRole.PlaceholderText, QColor("#a5bacd"))
        self.search.setPalette(palette)
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._filter)
        layout.addWidget(self.search)

        self.stack = QStackedWidget()
        layout.addWidget(self.stack, 1)
        self.grid_scroll = self._scroll("historyGrid")
        self.grid_body = QWidget()
        grid_wrap = QVBoxLayout(self.grid_body)
        grid_wrap.setContentsMargins(0, 5, 0, 12)
        self.grid = QVBoxLayout()
        self.grid.setSpacing(0)
        grid_wrap.addLayout(self.grid)
        grid_wrap.addStretch(1)
        self.grid_scroll.setWidget(self.grid_body)
        self.stack.addWidget(self.grid_scroll)

        self.empty = QWidget(self)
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

        self.detail = QWidget(self)
        detail_body = QVBoxLayout(self.detail)
        detail_body.setContentsMargins(0, 2, 0, 0)
        detail_body.setSpacing(10)
        self.carousel = Carousel(self.detail, dark=True)
        self.carousel.selected.connect(self._choose)
        self.carousel.back.connect(self.back_to_grid)
        detail_body.addWidget(self.carousel)
        self.detail_scroll = self._scroll("fileDetail")
        detail_body.addWidget(self.detail_scroll, 1)
        self.stack.addWidget(self.detail)
        self.set_rows(())

    def _scroll(self, name):
        scroll = QScrollArea(self)
        scroll.setObjectName(name)
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        return scroll

    def present(self):
        if self.key is not None:
            self.carousel.back_button.setFocus(Qt.FocusReason.OtherFocusReason)
        elif self.search.isEnabled():
            self.search.setFocus(Qt.FocusReason.OtherFocusReason)
        else:
            self.page_back.setFocus(Qt.FocusReason.OtherFocusReason)

    def escape(self):
        if self.key is not None:
            self.back_to_grid()
        else:
            self.back_requested.emit()

    def set_rows(self, rows):
        rows = tuple(rows)
        if rows == self._records:
            self.update_availability()
            return
        self._records = rows
        folders = defaultdict(list)
        for row in rows:
            folders[row.build_id].append(row)
        self.groups = dict(folders)
        self._rebuild_grid()

    def _filter(self):
        if self.key is not None:
            self.key = None
        self._grid_y = 0
        self._rebuild_grid()
        self.grid_scroll.verticalScrollBar().setValue(0)

    def _rebuild_grid(self):
        query = normalized(self.search.text().strip())
        self.files = {key: items for key, items in self.groups.items() if not query or query in normalized(
            " ".join((display_name(items[0]), items[0].name, items[0].bundle_id))
        )}
        file_count = len(self.groups)
        self.summary.setText(f"Файлов: {file_count} · Установок: {len(self._records)}")
        self.summary.setVisible(bool(file_count))
        self.search.setEnabled(bool(file_count))
        self.search.setVisible(bool(file_count))
        for link in self.cards:
            self.grid.removeWidget(link)
            link.hide()
            link.deleteLater()
        self.cards = []
        for key, rows in self.files.items():
            link = FileLink(rows[0], self.grid_body)
            link.clicked.connect(lambda _, index=key: self.open_file(index))
            self.grid.addWidget(link)
            self.cards.append(link)
        if self.key not in self.files:
            self.key = None
        if not self.files:
            self.empty_title.setText("Файлы не найдены" if file_count else "Установок пока нет")
            self.empty_msg.setText(
                "Попробуйте другое название IPA." if file_count
                else "После подтверждённой установки IPA появится здесь."
            )
            self.stack.setCurrentWidget(self.empty)
        else:
            self.stack.setCurrentWidget(self.grid_scroll if self.key is None else self.detail)
            if self.key is not None:
                self.carousel.set_files(self.file_list(), self.key)
                self._render_detail()
            else:
                QTimer.singleShot(0, self._restore_grid_scroll)

    def file_list(self):
        return [(key, display_name(rows[0])) for key, rows in self.files.items()]

    def open_file(self, key):
        if key not in self.files:
            return
        if self.key is None:
            self._grid_y = self.grid_scroll.verticalScrollBar().value()
        self.key = key
        self.stack.setCurrentWidget(self.detail)
        self.carousel.set_files(self.file_list(), key)
        self._render_detail()
        self.carousel.back_button.setFocus(Qt.FocusReason.OtherFocusReason)

    def _choose(self, key):
        if key in self.files:
            self.key = key
            self._render_detail()

    def _restore_grid_scroll(self):
        self.grid_scroll.verticalScrollBar().setValue(self._grid_y)

    def back_to_grid(self):
        selected, self.key = self.key, None
        self.stack.setCurrentWidget(self.grid_scroll if self.files else self.empty)
        if selected in self.files:
            i = list(self.files).index(selected)
            self.cards[i].setFocus(Qt.FocusReason.OtherFocusReason)
        QTimer.singleShot(0, self._restore_grid_scroll)

    def _render_detail(self):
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
        heading.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        heading.setAlignment(Qt.AlignmentFlag.AlignCenter)
        heading.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        heading.setToolTip(display_name(last))
        content.addWidget(heading)
        parts = (last.name if getattr(last, "source_name", None) else "Имя исходного IPA не сохранено",
                 f"Версия {last.version} ({last.build})", size_of(last))
        subtitle = label(" · ".join(p for p in parts if p), "muted", wrap=True)
        subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        subtitle.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        content.addWidget(subtitle)
        # No border or separator between the file information and its action.
        content.addSpacing(8)
        self._outcome(content, last, last_install=True)
        column.addWidget(paper)
        if past:
            toggle = FlowButton("", self, style="quiet")
            toggle.setMinimumWidth(255)
            toggle.setCheckable(True)
            key = self.key
            past_list = QWidget()
            history_rows = QVBoxLayout(past_list)
            history_rows.setContentsMargins(0, 0, 0, 0)
            history_rows.setSpacing(8)
            for record in past:
                record_box = card_box()
                history_item = QVBoxLayout(record_box)
                history_item.setContentsMargins(14, 11, 14, 11)
                self._outcome(history_item, record, last_install=False)
                history_rows.addWidget(record_box)

            def expand(opened):
                if opened:
                    self._expanded.add(key)
                else:
                    self._expanded.discard(key)
                toggle.setText(f"{'Скрыть' if opened else 'Предыдущие установки'} ({len(past)})")
                past_list.setVisible(opened)

            toggle.setChecked(key in self._expanded)
            toggle.toggled.connect(expand)
            expand(toggle.isChecked())
            column.addWidget(toggle, 0, Qt.AlignmentFlag.AlignLeft)
            column.addWidget(past_list)
        column.addStretch(1)
        self.detail_scroll.setWidget(outer)
        self.detail_scroll.verticalScrollBar().setValue(0)
        self.update_availability()

    def _outcome(self, body, row, last_install):
        installed = label("Установка подтверждена" if last_install else "Предыдущая установка", "sectionTitle", wrap=True)
        body.addWidget(installed)
        expires = date(row.expires)
        body.addWidget(label(
            f"{date(row.created_at)} · Профиль до {expires}" if row.expires and expires != "Не сохранено"
            else f"{date(row.created_at)} · Срок профиля не сохранён",
            "muted", wrap=True,
        ))
        actions = QHBoxLayout()
        why = label("", "muted", wrap=True)
        actions.addWidget(why, 1)
        perform = FlowButton("Переподписать", self, style="primary" if last_install else "quiet")
        perform.setMinimumWidth(152)
        perform.clicked.connect(lambda: self.install_requested.emit(row))
        actions.addWidget(perform, alignment=Qt.AlignmentFlag.AlignVCenter)
        body.addLayout(actions)
        self._detail_buttons.append((perform, why, row))

    def update_availability(self):
        for perform, message, row in self._detail_buttons:
            unavailable = self.eligibility(row)
            perform.setEnabled(not unavailable)
            perform.setToolTip(unavailable or "Подписать и установить эту сборку повторно")
            message.setText(unavailable)

    def keyPressEvent(self, event):
        if event.key() == Qt.Key.Key_Escape:
            self.escape()
            return
        if self.key is not None:
            if self.focusWidget() is not self.search and event.key() in (Qt.Key.Key_Left, Qt.Key.Key_Right):
                self.carousel.move_selection(-1 if event.key() == Qt.Key.Key_Left else 1)
                return
        super().keyPressEvent(event)
