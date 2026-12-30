"""Install progress bar widget."""

from __future__ import annotations

from math import cos, tau
from time import monotonic

from PySide6.QtCore import QRectF, Qt, QTimer
from PySide6.QtGui import QColor, QHideEvent, QLinearGradient, QPainter, QPaintEvent, QShowEvent
from PySide6.QtWidgets import QWidget

from app.ui.components.widgets import animated


class InstallProgress(QWidget):
    """Show byte progress only during upload. Other stages use a moving highlight."""

    def __init__(self, parent: QWidget | None, width: int) -> None:
        super().__init__(parent)
        self.setFixedSize(width, 6)
        self.setAccessibleName("Подготовка установки")
        self.percent: int | None = None
        self.timer: QTimer = QTimer(self, interval=25)
        self.timer.timeout.connect(self.update)
        self.hide()

    def update_stage(self, percent: int | None) -> None:
        if percent is not None:
            percent = max(0, min(100, percent))
        self.percent = percent
        self.setAccessibleName(
            "Обработка" if percent is None else f"Передано {percent}%"
        )
        if percent is None and self.isVisible() and animated():
            self.timer.start()
        else:
            self.timer.stop()
        self.update()

    def showEvent(self, event: QShowEvent) -> None:
        if self.percent is None and animated():
            self.timer.start()
        super().showEvent(event)

    def hideEvent(self, event: QHideEvent) -> None:
        self.timer.stop()
        super().hideEvent(event)

    def paintEvent(self, event: QPaintEvent) -> None:
        if self.width() <= 0 or self.height() <= 0:
            return
        painter = QPainter(self)
        if not painter.isActive():
            return
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(203, 228, 255, 48))
        painter.drawRoundedRect(QRectF(self.rect()), 3, 3)
        if self.percent is None:
            width = self.width() * 0.32
            if animated():
                left = (
                    (self.width() - width)
                    * (1 - cos(monotonic() * tau / 2.6))
                    / 2
                )
            else:
                left = (self.width() - width) / 2
        else:
            left, width = 0.0, self.width() * self.percent / 100
        if width > 0:
            glow = QLinearGradient(left, 0, left + width, 0)
            glow.setColorAt(0, QColor("#75baff"))
            glow.setColorAt(1, QColor("#d8f3ff"))
            painter.setBrush(glow)
            painter.drawRoundedRect(
                QRectF(left, 0, width, self.height()), 3, 3
            )
