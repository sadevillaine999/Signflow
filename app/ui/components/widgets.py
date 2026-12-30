"""Native paint and small, shared Signflow controls."""

from __future__ import annotations

import ctypes
import os
from collections.abc import Mapping
from ctypes import wintypes
from functools import cache
from time import monotonic
from typing import Any, Final

from PySide6.QtCore import QByteArray, QEasingCurve, QEvent, QPointF, QRectF, Qt, QVariantAnimation
from PySide6.QtGui import (
    QColor,
    QFocusEvent,
    QFont,
    QHideEvent,
    QIcon,
    QKeyEvent,
    QLinearGradient,
    QMouseEvent,
    QPainter,
    QPainterPath,
    QPaintEvent,
    QPen,
    QPixmap,
)
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QApplication, QLabel, QPushButton, QStyle, QWidget

if os.name == "nt":
    _user32: ctypes.WinDLL | None = ctypes.WinDLL("user32", use_last_error=True)
    _sys_params_info: Any = _user32.SystemParametersInfoW
    _sys_params_info.argtypes = (
        wintypes.UINT,
        wintypes.UINT,
        ctypes.c_void_p,
        wintypes.UINT,
    )
    _sys_params_info.restype = wintypes.BOOL
else:
    _user32 = None
    _sys_params_info = None

_ANIMATION_CACHE_TTL_S: Final[float] = 2.0
_animation_cache: tuple[float, bool] | None = None
_image_cache_hooked: bool = False

_KEYBOARD_FOCUS_REASONS: Final[frozenset[Qt.FocusReason]] = frozenset(
    {
        Qt.FocusReason.TabFocusReason,
        Qt.FocusReason.BacktabFocusReason,
        Qt.FocusReason.ShortcutFocusReason,
    }
)

ICONS: Final[Mapping[str, str]] = {
    "history": '<path d="M3 4v5h5m-4.7 0A9 9 0 1 1 4 16M12 7v5l3 2"/>',
    "left": '<path d="m15 5.5-6.5 6.5 6.5 6.5"/>',
    "right": '<path d="m9 5.5 6.5 6.5L9 18.5"/>',
    "close": '<path d="m6 6 12 12M18 6 6 18"/>',
    "settings": '<path d="M4 6h16M4 12h16M4 18h16"/><circle cx="9" cy="6" r="2" fill="CUR"/><circle cx="15" cy="12" r="2" fill="CUR"/><circle cx="10" cy="18" r="2" fill="CUR"/>',
    "wifi": '<path d="M2.8 8.3a14.6 14.6 0 0 1 18.4 0M6 12a9.5 9.5 0 0 1 12 0m-8.8 3.8a4.5 4.5 0 0 1 5.6 0"/><circle cx="12" cy="19.3" r=".75" fill="CUR" stroke="none"/>',
    "usb": '<path d="M12 21V4m-3 3 3-3 3 3M5 11v3a2 2 0 0 0 2 2h5m0-4h5a2 2 0 0 0 2-2V8"/><circle cx="5" cy="9" r="1.5"/><path d="M17.5 5.5h3v3h-3z"/>',
}
PARCEL: Final[str] = """
<path fill="#f3f8ff" stroke="#90acd0" stroke-width="1.8" d="M10 1h41l24 25v58q0 9-9 9H10q-9 0-9-9V10q0-9 9-9Z"/>
<path fill="#bfdafa" d="M50 1v18q0 8 8 8h17z"/>
<path fill="#d0dff2" d="M31 2h13v34H31z"/>
<path stroke="#6b90bf" stroke-width="4" stroke-dasharray="3.5 3.5" d="M34 2v34m6-31v31"/>
<path fill="none" stroke="#7193bb" stroke-width="3" d="M34 35h7q3 0 3 3v6q0 3-3 3h-7q-3 0-3-3v-6q0-3 3-3z"/>
<path d="M24 69v8m8-15v15m7 7V69h7a4 4 0 0 1 0 8h-7m16-7h4a5 5 0 0 1 5 5v8m0-6h-6a3 3 0 1 0 0 6h6" fill="none" stroke="#255688" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
"""


def animated() -> bool:
    global _animation_cache
    now = monotonic()
    if _animation_cache is not None and now - _animation_cache[0] < _ANIMATION_CACHE_TTL_S:
        return _animation_cache[1]
    result: bool | None = None
    if _sys_params_info is not None:
        try:
            ok = wintypes.BOOL()
            if _sys_params_info(0x1042, 0, ctypes.byref(ok), 0):
                result = bool(ok.value)
        except OSError:
            result = None
    if result is None:
        app = QApplication.instance()
        result = (
            app is not None
            and app.style().styleHint(QStyle.StyleHint.SH_Widget_Animation_Duration) > 0
        )
    _animation_cache = (now, result)
    return result


def _clear_image_cache() -> None:
    global _image_cache_hooked, _animation_cache
    _image_cache_hooked = False
    _animation_cache = None
    image.cache_clear()


@cache
def image(
    name: str, size: int, color: str = "#344963", scale: int = 2
) -> QPixmap:
    global _image_cache_hooked
    app = QApplication.instance()
    if app is not None and not _image_cache_hooked:
        _image_cache_hooked = True
        app.aboutToQuit.connect(_clear_image_cache)
    if name == "ipa":
        svg = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 76 94">{PARCEL}</svg>'
        ratio = 76 / 94
    else:
        content = ICONS[name].replace("CUR", color)
        svg = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">{content}</svg>'
        ratio = 1.0
    pix = QPixmap(round(size * ratio * scale), round(size * scale))
    pix.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pix)
    if painter.isActive():
        QSvgRenderer(QByteArray(svg.encode())).render(painter)
        painter.end()
    pix.setDevicePixelRatio(scale)
    return pix


def label(
    text: str = "",
    name: str = "",
    parent: QWidget | None = None,
    *,
    wrap: bool = False,
) -> QLabel:
    widget = QLabel(text, parent)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    if name:
        widget.setObjectName(name)
    widget.setWordWrap(wrap)
    return widget


THEMES: Final[Mapping[str, tuple[str, str, str, str]]] = {
    "primary": ("#f8fbff", "#142f4e", "#dce9f5", "#e4f2ff"),
    "outline": ("#ffffff", "#314961", "#d7e1eb", "#ecf6ff"),
    "ink": ("#213c58", "#ffffff", "#213c58", "#366082"),
    "nav": ("#163552", "#f7fbff", "#66829e", "#274e70"),
    "quiet": ("#142e49", "#dceaf8", "#36536e", "#203f5b"),
    "clear": ("#f6f7fa", "#344963", "#f6f7fa", "#ffffff"),
}


class FlowButton(QPushButton):
    """Native focus/shortcut semantics, with a paint-only light sweep."""

    def __init__(
        self,
        text: str = "",
        parent: QWidget | None = None,
        *,
        style: str = "outline",
        icon: str | None = None,
        roundness: int = 12,
    ) -> None:
        super().__init__(text, parent)
        self.tone: str = style
        self.symbol: str | None = icon
        self.roundness: int = roundness
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setMinimumHeight(38)
        self._hover: bool = False
        self._keyboard_focus: bool = False
        self._sweep: float = -0.5
        self._animation: QVariantAnimation = QVariantAnimation(self)
        self._animation.setStartValue(-0.45)
        self._animation.setEndValue(1.45)
        self._animation.setDuration(1300)
        self._animation.setEasingCurve(QEasingCurve.Type.InOutSine)
        self._animation.valueChanged.connect(self._set_sweep)
        if icon:
            swatch = image(icon, 19, THEMES[style][1])
            self.setIcon(QIcon(swatch))
            self.setIconSize(swatch.deviceIndependentSize().toSize())
            if not text:
                self.setFixedSize(38, 38)

    def set_tone(self, style: str) -> None:
        self.tone = style
        if self.symbol:
            self.setIcon(QIcon(image(self.symbol, 19, THEMES[style][1])))
        self.update()

    def _set_sweep(self, value: float) -> None:
        self._sweep = float(value)
        self.update()

    def _start_sweep(self) -> None:
        if self.isEnabled() and self.isVisible() and animated():
            self._animation.stop()
            self._animation.start()
        self.update()

    def enterEvent(self, event: QEvent) -> None:
        self._hover = True
        self._start_sweep()
        super().enterEvent(event)

    def leaveEvent(self, event: QEvent) -> None:
        self._hover = False
        self.update()
        super().leaveEvent(event)

    def hideEvent(self, event: QHideEvent) -> None:
        animation = self.__dict__.get("_animation")
        if animation is not None:
            animation.stop()
        self._hover = False
        super().hideEvent(event)

    def changeEvent(self, event: QEvent) -> None:
        if event.type() == QEvent.Type.EnabledChange and not self.isEnabled():
            animation = self.__dict__.get("_animation")
            if animation is not None:
                animation.stop()
            self._hover = False
        super().changeEvent(event)

    @property
    def keyboard_focus_visible(self) -> bool:
        return self.hasFocus() and self._keyboard_focus

    def restore_focus(self, reason: Qt.FocusReason) -> None:
        self._keyboard_focus = reason in _KEYBOARD_FOCUS_REASONS
        self.setFocus(reason)
        self.update()

    def focusInEvent(self, event: QFocusEvent) -> None:
        reason = event.reason()
        if reason != Qt.FocusReason.ActiveWindowFocusReason:
            self._keyboard_focus = reason in _KEYBOARD_FOCUS_REASONS
        if self._keyboard_focus:
            self._start_sweep()
        super().focusInEvent(event)
        self.update()

    def focusOutEvent(self, event: QFocusEvent) -> None:
        if event.reason() != Qt.FocusReason.ActiveWindowFocusReason:
            self._keyboard_focus = False
        super().focusOutEvent(event)
        self.update()

    def mousePressEvent(self, event: QMouseEvent) -> None:
        self._keyboard_focus = False
        super().mousePressEvent(event)
        self.update()

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() in (
            Qt.Key.Key_Space,
            Qt.Key.Key_Select,
            Qt.Key.Key_Return,
            Qt.Key.Key_Enter,
        ):
            self._keyboard_focus = True
            self.update()
        super().keyPressEvent(event)

    def paintEvent(self, event: QPaintEvent) -> None:
        if self.width() <= 0 or self.height() <= 0:
            return
        painter = QPainter(self)
        if not painter.isActive():
            return
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect()).adjusted(1.25, 1.25, -1.25, -1.25)
        base, ink, border, hover = (QColor(c) for c in THEMES[self.tone])
        if not self.isEnabled():
            base.setAlpha(126)
            ink.setAlpha(105)
            border.setAlpha(95)
        elif self._hover:
            base = hover
        if self.isDown():
            base = base.darker(110)
        shape = QPainterPath()
        shape.addRoundedRect(r, self.roundness, self.roundness)
        painter.fillPath(shape, base)
        if (
            self.isEnabled()
            and self._animation.state() == QVariantAnimation.State.Running
        ):
            shine = self._sweep * r.width()
            grad = QLinearGradient(
                shine - r.width() * 0.28,
                r.bottom(),
                shine + r.width() * 0.18,
                r.top(),
            )
            for stop, opacity in (
                (0.0, 0),
                (0.34, 30),
                (0.58, 140),
                (0.76, 48),
                (1.0, 0),
            ):
                grad.setColorAt(stop, QColor(204, 236, 255, opacity))
            painter.fillPath(shape, grad)
        painter.setPen(
            QPen(
                QColor("#5b96cb") if self.keyboard_focus_visible else border,
                1.6 if self.keyboard_focus_visible else 1.0,
            )
        )
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawPath(shape)
        font = QFont(self.font())
        if self.tone == "primary":
            font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(font)
        painter.setPen(ink)
        title = painter.fontMetrics().elidedText(
            self.text(),
            Qt.TextElideMode.ElideRight,
            max(0, self.width() - (38 if self.symbol else 20)),
        )
        advance = painter.fontMetrics().horizontalAdvance(title)
        icon_pix = image(self.symbol, 19, ink.name()) if self.symbol else None
        total = advance + (27 if icon_pix and title else 19 if icon_pix else 0)
        left = r.center().x() - total / 2
        if icon_pix is not None:
            painter.setOpacity(1.0 if self.isEnabled() else 0.44)
            painter.drawPixmap(QPointF(left, r.center().y() - 9.5), icon_pix)
            painter.setOpacity(1.0)
            left += 27
        painter.drawText(
            QRectF(left, r.top(), advance + 1, r.height()),
            Qt.AlignmentFlag.AlignVCenter,
            title,
        )


LIGHT: Final[str] = """
QWidget#libraryPane, QDialog#settingsWindow, QDialog#certificatesWindow, QDialog#loginWindow, QDialog#teamWindow {
  color: #17283d; background: #f6f7fa;
}
QLabel { color: #23384c; }
QLabel#muted { color: #53687e; }
QLabel#heading { color: #182b3f; font-size: 30px; font-weight: 600; }
QLabel#detailTitle { color: #1b3148; font-size: 25px; font-weight: 600; }
QLabel#sectionTitle { color: #344f67; font-size: 15px; font-weight: 600; }
QLineEdit, QComboBox {
  background: #ffffff; color: #172b42; border: 1px solid #d5dfe9;
  border-radius: 11px; min-height: 23px; padding: 8px 11px;
}
QLineEdit:focus, QComboBox:focus { border: 2px solid #5b96cb; padding: 7px 10px; }
QLineEdit { selection-background-color: #b7d8f6; selection-color: #172b42; }
QFrame#paper { background: white; border: 1px solid #dfe7ef; border-radius: 17px; }
QFrame#paper:hover { border: 1px solid #b2c8dd; }
QTableWidget {
  background: #ffffff; border: 1px solid #dae4ed; border-radius: 9px;
  color: #24394f; alternate-background-color: #f5f8fc; selection-background-color: #d7e8f8;
  selection-color: #112d48;
}
QHeaderView::section { padding: 7px; color: #40586e; background: #eaf0f6; border: none; }
QScrollArea { border: none; background: transparent; }
QScrollArea > QWidget > QWidget { background: transparent; }
QScrollBar:vertical { width: 10px; margin: 4px 2px; background: transparent; }
QScrollBar::handle:vertical { min-height: 28px; border-radius: 3px; background: #b7c8da; }
QScrollBar::handle:vertical:hover { background: #809bb5; }
QScrollBar::sub-line:vertical, QScrollBar::add-line:vertical { height: 0; }
QScrollBar::sub-page:vertical, QScrollBar::add-page:vertical { background: transparent; }
QCheckBox { color: #243a52; }
QCheckBox:focus { border: 1px solid #5b96cb; }
"""
