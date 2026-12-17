"""Fixed-width history cards with one native scroll value and one animation."""

from PySide6.QtCore import QEvent, QEasingCurve, QPointF, QPropertyAnimation, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QScrollBar, QWidget

from .widgets import FlowButton, animated

CARD_WIDTH = 140
CARD_HEIGHT = 38
CARD_GAP = 8
SCROLL_MS = 360


class Track(QScrollBar):
    grabbed = Signal()
    released = Signal()

    def __init__(self, parent, *, dark=False):
        super().__init__(Qt.Orientation.Horizontal, parent)
        self.dark = dark
        self.setFixedHeight(16)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setAccessibleName("Положение ленты файлов")
        self._grip = None
        self.setMouseTracking(True)

    def geometry_for(self, value=None):
        width = self.width()
        if not self.maximum() or not width:
            return 0.0, float(width)
        thumb = min(width, max(28, width * self.pageStep() / (self.pageStep() + self.maximum())))
        on = self.value() if value is None else value
        return float(on / self.maximum() * (width - thumb)), float(thumb)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        y = self.height() / 2
        thick = 5 if self.underMouse() or self._grip is not None else 3
        painter.setBrush(QColor("#2b435a" if self.dark else "#dce4ec"))
        painter.drawRoundedRect(QRectF(0, y - thick / 2, self.width(), thick), 2.5, 2.5)
        offset, thumb = self.geometry_for()
        if self.dark:
            painter.setBrush(QColor("#a1bad0" if thick == 5 else "#658098"))
        else:
            painter.setBrush(QColor("#426887" if thick == 5 else "#889eb4"))
        painter.drawRoundedRect(QRectF(offset, y - thick / 2, thumb, thick), 2.5, 2.5)
        if self.hasFocus():
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.setPen(QPen(QColor("#659cd0"), 1))
            painter.drawRoundedRect(QRectF(.5, 2.5, self.width() - 1, self.height() - 5), 4, 4)

    def scrub(self, x):
        _, thumb = self.geometry_for()
        travel = self.width() - thumb
        if travel > 0:
            self.setValue(round((x - self._grip) * self.maximum() / travel))

    def mousePressEvent(self, event):
        if event.button() != Qt.MouseButton.LeftButton:
            return
        self.grabbed.emit()
        offset, thumb = self.geometry_for()
        x = event.position().x()
        self._grip = x - offset if offset <= x <= offset + thumb else thumb / 2
        self.scrub(x)
        self.update()
        event.accept()

    def mouseMoveEvent(self, event):
        if self._grip is not None:
            self.scrub(event.position().x())
        self.update()

    def mouseReleaseEvent(self, event):
        if self._grip is not None and event.button() == Qt.MouseButton.LeftButton:
            self.scrub(event.position().x())
            self._grip = None
            self.released.emit()
            self.update()
            event.accept()

    def hideEvent(self, event):
        self._grip = None
        super().hideEvent(event)

    def event(self, event):
        if event.type() == QEvent.Type.UngrabMouse and self._grip is not None:
            self._grip = None
            self.released.emit()
        return super().event(event)


class Carousel(QWidget):
    selected = Signal(object)
    back = Signal()

    def __init__(self, parent=None, *, dark=False):
        super().__init__(parent)
        self.dark = dark
        quiet = "quiet" if dark else "outline"
        self.setObjectName("fileCarousel")
        layout = QGridLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setHorizontalSpacing(8)
        layout.setVerticalSpacing(3)
        layout.setColumnStretch(2, 1)
        self.back_button = FlowButton("Все файлы", self, style=quiet)
        self.back_button.setMinimumWidth(94)
        self.back_button.clicked.connect(self.back)
        self.previous = FlowButton(parent=self, style=quiet, icon="left")
        self.next = FlowButton(parent=self, style=quiet, icon="right")
        for button, text in ((self.previous, "Предыдущий файл"), (self.next, "Следующий файл")):
            button.setAccessibleName(text)
            button.setToolTip(text)
        self.previous.clicked.connect(lambda: self.move_selection(-1))
        self.next.clicked.connect(lambda: self.move_selection(1))
        self.clip = QWidget(self)
        self.clip.setFixedHeight(CARD_HEIGHT)
        self.clip.setMinimumWidth(60)
        self.tape = QWidget(self.clip)
        self.cards = QHBoxLayout(self.tape)
        self.cards.setContentsMargins(0, 0, 0, 0)
        self.cards.setSpacing(CARD_GAP)
        self.track = Track(self, dark=dark)
        layout.addWidget(self.back_button, 0, 0, Qt.AlignmentFlag.AlignVCenter)
        layout.addWidget(self.previous, 0, 1, Qt.AlignmentFlag.AlignVCenter)
        layout.addWidget(self.clip, 0, 2)
        layout.addWidget(self.next, 0, 3, Qt.AlignmentFlag.AlignVCenter)
        layout.addWidget(self.track, 1, 2)
        self.buttons = []
        self.keys = []
        self.current = -1
        self.step = CARD_WIDTH + CARD_GAP
        self._grab: tuple[QPointF, int, bool] | None = None

        self.animation = QPropertyAnimation(self.track, b"value", self)
        self.animation.setDuration(SCROLL_MS)
        self.animation.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.track.valueChanged.connect(self._position)
        self.track.grabbed.connect(self.animation.stop)
        self.track.released.connect(self.snap)
        for widget in (self.clip, self.track, self.back_button, self.previous, self.next, self.tape):
            widget.installEventFilter(self)
        self.track.hide()

    def _position(self, value):
        self.tape.move(-value, 0)
        self.track.update()

    def set_files(self, files, key):
        self.animation.stop()
        self._grab = None
        while self.cards.count():
            button = self.cards.takeAt(0).widget()
            button.hide()
            button.deleteLater()
        self.buttons.clear()
        self.keys.clear()
        for index, (identity, name) in enumerate(files):
            b = FlowButton(name, self.tape, style="quiet" if self.dark else "outline", icon="ipa")
            # With text a parcel takes its normal inline size.
            b.setFixedSize(CARD_WIDTH, CARD_HEIGHT)
            b.setCheckable(True)
            b.setToolTip(name)
            b.setAccessibleName(name)
            b.clicked.connect(lambda _, i=index: self.select(i))
            b.installEventFilter(self)
            self.cards.addWidget(b)
            self.buttons.append(b)
            self.keys.append(identity)
        self.current = self.keys.index(key) if key in self.keys else (0 if self.keys else -1)
        self._resize_strip()
        self._mark()
        if self.current >= 0:
            self.seek(self.target(self.current), smooth=False)

    def _resize_strip(self):
        if not hasattr(self, "track") or not hasattr(self, "buttons"):
            return
        self.animation.stop()
        width = self.clip.width()
        card_width = min(CARD_WIDTH, max(1, width))
        self.step = card_width + CARD_GAP
        for button in self.buttons:
            button.setFixedWidth(card_width)
        count = len(self.buttons)
        total = max(0, count * self.step - CARD_GAP)
        self.tape.resize(total, CARD_HEIGHT)
        self.track.setPageStep(max(1, width))
        self.track.setSingleStep(self.step)
        self.track.setRange(0, max(0, total - width))
        self.track.setVisible(self.track.maximum() > 0)
        if self.current >= 0 and self._grab is None and self.track._grip is None:
            self.seek(self.target(self.current), smooth=False)
        self._position(self.track.value())

    def target(self, index):
        card_width = self.step - CARD_GAP
        center = index * self.step + card_width / 2
        return max(0, min(self.track.maximum(), round(center - self.clip.width() / 2)))

    def seek(self, offset, smooth=True):
        self.animation.stop()
        before = self.track.value()
        offset = min(max(offset, 0), self.track.maximum())
        if before == offset:
            return
        if not smooth or not animated():
            self.track.setValue(offset)
            return
        self.animation.setStartValue(before)
        self.animation.setEndValue(offset)
        self.animation.start()

    def snap(self):
        limit = self.track.maximum()
        if not self.keys or limit <= 0:
            return
        value = self.track.value()
        ideal = (value + self.clip.width() / 2 - (self.step - CARD_GAP) / 2) / self.step
        if value == 0:
            nearest = 0
        elif value == limit:
            nearest = len(self.keys) - 1
        else:
            nearest = min(range(len(self.keys)), key=lambda i: (abs(self.target(i) - value), abs(i - ideal)))
        # Commit selection on release, not while dragging or while the animation moves.
        self.select(nearest)

    def _mark(self):
        for i, button in enumerate(self.buttons):
            button.setChecked(i == self.current)
            button.set_tone(
                ("primary" if i == self.current else "quiet") if self.dark
                else ("ink" if i == self.current else "outline")
            )
        multiple = len(self.keys) > 1
        self.previous.setVisible(multiple)
        self.next.setVisible(multiple)
        self.previous.setEnabled(self.current > 0)
        self.next.setEnabled(self.current + 1 < len(self.keys))

    def select(self, index, *, emit=True):
        if not 0 <= index < len(self.keys):
            return
        change = index != self.current
        self.current = index
        self._mark()
        self.seek(self.target(index))
        if change and emit:
            self.selected.emit(self.keys[index])

    def move_selection(self, amount):
        if self.current >= 0:
            self.select(max(0, min(len(self.keys) - 1, self.current + amount)))

    def eventFilter(self, subject, event):
        kind = event.type()
        if kind == QEvent.Type.Resize and subject is self.clip:
            self._resize_strip()
        if kind == QEvent.Type.KeyPress:
            key = event.key()
            if key in (Qt.Key.Key_Left, Qt.Key.Key_Right):
                self.move_selection(-1 if key == Qt.Key.Key_Left else 1)
                return True
            if subject is self.track and key in (Qt.Key.Key_Home, Qt.Key.Key_End):
                self.move_selection(-len(self.keys) if key == Qt.Key.Key_Home else len(self.keys))
                return True
        if (subject in self.buttons or subject is self.clip or subject is self.tape):
            if kind == QEvent.Type.MouseButtonPress and event.button() == Qt.MouseButton.LeftButton:
                self.animation.stop()
                self._grab = event.globalPosition(), self.track.value(), False
            if kind == QEvent.Type.MouseMove and self._grab:
                pos, value, moving = self._grab
                diff = event.globalPosition() - pos
                if moving or abs(diff.x()) > 5 and abs(diff.x()) >= abs(diff.y()):
                    if subject in self.buttons:
                        subject.setDown(False)
                    self._grab = pos, value, True
                    self.track.setValue(value - round(diff.x()))
                    return True
            if kind in (QEvent.Type.MouseButtonRelease, QEvent.Type.UngrabMouse) and self._grab:
                _, _, moved = self._grab
                self._grab = None
                if moved:
                    if subject in self.buttons:
                        subject.setDown(False)
                    self.snap()
                    return True
            if kind == QEvent.Type.Wheel and self.track.maximum():
                delta = event.pixelDelta().x() or event.angleDelta().x()
                if not delta and event.modifiers() & Qt.KeyboardModifier.ShiftModifier:
                    delta = event.pixelDelta().y() or event.angleDelta().y()
                if delta:
                    self.animation.stop()
                    self.track.setValue(self.track.value() - delta)
                    event.accept()
                    return True
        return super().eventFilter(subject, event)
