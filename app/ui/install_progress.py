from math import cos, tau
from time import monotonic

from PySide6.QtCore import QRectF, QTimer
from PySide6.QtGui import QColor, QLinearGradient, QPainter
from PySide6.QtWidgets import QWidget


class InstallProgress(QWidget):
    """Show byte progress only during upload. Other stages use a moving highlight."""

    def __init__(self, parent, width):
        super().__init__(parent)
        self.setFixedSize(width, 6)
        self.setAccessibleName("Подготовка установки")
        self.percent = None
        self.timer = QTimer(self, interval=25)
        self.timer.timeout.connect(self.update)
        self.hide()

    def update_stage(self, percent):
        self.percent = percent
        self.setAccessibleName("Обработка" if percent is None else f"Передано {percent}%")
        if percent is None and self.isVisible():
            self.timer.start()
        else:
            self.timer.stop()
        self.update()

    def showEvent(self, event):
        if self.percent is None:
            self.timer.start()
        super().showEvent(event)

    def hideEvent(self, event):
        self.timer.stop()
        super().hideEvent(event)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QColor(0, 0, 0, 0))
        painter.setBrush(QColor(203, 228, 255, 48))
        painter.drawRoundedRect(QRectF(self.rect()), 3, 3)
        if self.percent is None:
            width = self.width() * 0.32
            left = (self.width() - width) * (1 - cos(monotonic() * tau / 2.6)) / 2
        else:
            left, width = 0, self.width() * self.percent / 100
        if width:
            glow = QLinearGradient(left, 0, left + width, 0)
            glow.setColorAt(0, QColor("#75baff"))
            glow.setColorAt(1, QColor("#d8f3ff"))
            painter.setBrush(glow)
            painter.drawRoundedRect(QRectF(left, 0, width, self.height()), 3, 3)
