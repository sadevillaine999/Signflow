"""Native layered horizon and a projected, freely rotatable phone."""

import math

from PySide6.QtCore import QDateTime, QEvent, QEasingCurve, QPointF, QRectF, Qt, QTimer, QVariantAnimation
from PySide6.QtGui import (
    QColor, QFont, QLinearGradient, QPainter, QPainterPath, QPen, QPixmap,
    QPolygonF, QQuaternion, QRadialGradient, QTransform, QVector3D,
)
from PySide6.QtWidgets import QAbstractButton, QWidget

from app.ui.components.widgets import animated, image


def gradient(a, b, points):
    stop = QLinearGradient(QPointF(*a), QPointF(*b))
    for pos, color in points:
        stop.setColorAt(pos, QColor(color))
    return stop


def outline(w, h, radius, cx=0., cy=0., steps=10):
    pts = []
    for side_x, side_y, start in ((1, -1, -90), (1, 1, 0), (-1, 1, 90), (-1, -1, 180)):
        for i in range(steps + 1):
            t = math.radians(start + i * 90 / steps)
            pts.append((cx + side_x * (w / 2 - radius) + radius * math.cos(t),
                        cy + side_y * (h / 2 - radius) + radius * math.sin(t)))
    return pts


def ellipse(cx, cy, radius, steps=30):
    return [(cx + radius * math.cos(2 * math.pi * i / steps),
             cy + radius * math.sin(2 * math.pi * i / steps)) for i in range(steps)]


class Horizon(QWidget):
    COLORS = ("#a8a6b0", "#8c94ab", "#707f9c", "#4f6788", "#395475", "#243f60", "#132c49", "#0b1c34")

    def __init__(self):
        super().__init__()
        self._surface = QPixmap()
        self._cache_key = ()
        self.sunrise = 0.
        self._motion = QVariantAnimation(self)
        self._motion.setDuration(1450)
        self._motion.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._motion.valueChanged.connect(self._sun_height)

    def connected(self, connected):
        target = 1. if connected else 0.
        if self._motion.state() == QVariantAnimation.State.Running and self._motion.endValue() == target:
            return
        self._motion.stop()
        if animated() and abs(target - self.sunrise) > .001:
            self._motion.setStartValue(self.sunrise)
            self._motion.setEndValue(target)
            self._motion.start()
        else:
            self._sun_height(target)

    def _sun_height(self, value):
        self.sunrise = value
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        ratio = self.devicePixelRatioF()
        key = self.width(), self.height(), ratio, self.sunrise
        if key != self._cache_key:
            self._cache_key = key
            self._surface = QPixmap(round(self.width() * ratio), round(self.height() * ratio))
            self._surface.setDevicePixelRatio(ratio)
            self._surface.fill(QColor("#0b1c34"))
            brush = QPainter(self._surface)
            brush.setRenderHint(QPainter.RenderHint.Antialiasing)
            self._landscape(brush)
            brush.end()
        painter.drawPixmap(0, 0, self._surface)

    def _landscape(self, painter):
        w, h = self.width(), self.height()
        box = QRectF(0, 0, w, h)
        painter.fillRect(box, gradient((0, 0), (0, h), ((0, "#214468"), (.24, "#93b3cc"), (.42, "#ffdfc2"), (1, "#0d1e38"))))
        sky_y = h * (275 - self.sunrise * 56) / 740
        sky_x = w * .67
        r = 44 * min(w / 1000, h / 740)
        halo = QRadialGradient(QPointF(sky_x, sky_y), r * 2.45)
        for t, color in ((0, "#aaffedc8"), (.36, "#83fff1ce"), (.65, "#28fff1da"), (1, "#00fff1da")):
            halo.setColorAt(t, QColor(color))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(halo)
        painter.drawEllipse(QPointF(sky_x, sky_y), r * 2.45, r * 2.45)
        painter.setBrush(QColor("#fff6e3"))
        painter.drawEllipse(QPointF(sky_x, sky_y), r, r)
        for j, color in enumerate(self.COLORS):
            contour = QPainterPath()
            contour.moveTo(0, h + 1)
            for x in range(-10, 1011, 4):
                y = (291 + j * 37 + math.sin(x * .008 + j * 2) * 44
                     + math.cos(x * .019 + j) * 16 + math.sin(x * .044 + j) * 5
                     + math.sin(x * .069) * 3 + math.sin(x * 95 + j) * 1.25
                     + math.cos(x * .006 - 3) * 34)
                contour.lineTo(x * w / 1000, y * h / 740)
            contour.lineTo(w + 1, h + 1)
            contour.closeSubpath()
            painter.fillPath(contour, QColor(color))
        painter.fillRect(box, gradient((0, 0), (0, h), (
            (0, "#46041631"), (.31, "#00041631"), (.48, "#24ffdfcc"),
            (.59, "#28061329"), (.73, "#9d071a2d"), (1, "#f1031021"),
        )))


BODY = outline(100., 206., 16.)
CAMERA = outline(50., 50., 11.6, 19.2, -71.5)
LENSES = ((29., -83.4), (29., -59.3), (8.3, -71.5))


class PhoneView(QAbstractButton):
    WIDTH = 100.
    HEIGHT = 206.
    DEPTH = 575.

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("phoneModel")
        self.setAccessibleName("Вращение телефона")
        self.setAccessibleDescription("Стрелки для поворота, Shift для вращения в плоскости, пробел для другой стороны, Home для сброса")
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setCursor(Qt.CursorShape.OpenHandCursor)
        self.setMinimumHeight(190)
        self.setMouseTracking(True)
        self.pose = QQuaternion()
        self._drag = None
        self._dragged = False
        self._distance = 0.
        self._keyboard_focus = False
        self._notice = ""
        self._selected = False
        self._ready = False
        self._clock = ""
        self._face_cache = None
        self._scaled = 1.
        self._center = QPointF()
        self._motion = QVariantAnimation(self)
        self._motion.setStartValue(0.)
        self._motion.setEndValue(1.)
        self._motion.setDuration(480)
        self._motion.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._motion.valueChanged.connect(self._interpolate)
        self._from, self._to = self.pose, self.pose
        self._tick = QTimer(self)
        self._tick.setSingleShot(True)
        self._tick.timeout.connect(self._clock_tick)
        self._clock_tick()

    def _clock_tick(self):
        time = QDateTime.currentDateTime().time()
        new = time.toString("HH:mm")
        if new != self._clock:
            self._clock = new
            self._face_cache = None
            self.update()
        self._tick.start(max(50, 60000 - time.second() * 1000 - time.msec()))

    def display(self, notice="", *, selected=False, ready=False):
        if (notice, selected, ready) != (self._notice, self._selected, self._ready):
            self._notice, self._selected, self._ready = notice, selected, ready
            self._face_cache = None
            self.update()

    def _interpolate(self, t):
        self.pose = QQuaternion.slerp(self._from, self._to, t)
        self.update()

    def go_to(self, pose, smooth=True):
        self._motion.stop()
        if smooth and animated():
            self._from, self._to = self.pose, pose
            self._motion.start()
        else:
            self.pose = pose
            self.update()

    def flip(self):
        front = self.pose.rotatedVector(QVector3D(0, 0, 1)).z() >= 0
        self.go_to(QQuaternion.fromEulerAngles(-8, 166, 0) if front else QQuaternion())

    def turn(self, dx, dy, roll):
        self._motion.stop()
        angle = dx if roll else math.hypot(dx, dy)
        if abs(angle) < .001:
            return
        axis = QVector3D(0, 0, 1) if roll else QVector3D(-dy, dx, 0).normalized()
        self.pose = (QQuaternion.fromAxisAndAngle(axis, angle) * self.pose).normalized()
        self.update()

    def keyPressEvent(self, event):
        key = event.key()
        directions = {Qt.Key.Key_Left: (-15, 0), Qt.Key.Key_Right: (15, 0), Qt.Key.Key_Up: (0, -15), Qt.Key.Key_Down: (0, 15)}
        if key in directions:
            dx, dy = directions[key]
            self.turn(dx or (dy if event.modifiers() & Qt.KeyboardModifier.ShiftModifier else 0),
                      dy, bool(event.modifiers() & Qt.KeyboardModifier.ShiftModifier))
        elif key in (Qt.Key.Key_Home, Qt.Key.Key_Escape):
            self.go_to(QQuaternion())
        elif key in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self.flip()
        else:
            return super().keyPressEvent(event)
        event.accept()

    def focusInEvent(self, event):
        self._keyboard_focus = event.reason() in (
            Qt.FocusReason.TabFocusReason, Qt.FocusReason.BacktabFocusReason,
            Qt.FocusReason.ShortcutFocusReason,
        )
        self.update()
        super().focusInEvent(event)

    def focusOutEvent(self, event):
        self._keyboard_focus = False
        self.update()
        super().focusOutEvent(event)

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self._keyboard_focus = False
            self.update()
            self._motion.stop()
            self.setFocus(Qt.FocusReason.MouseFocusReason)
            self._drag, self._dragged, self._distance = event.position(), False, 0.
            self.setCursor(Qt.CursorShape.ClosedHandCursor)
            event.accept()

    def mouseMoveEvent(self, event):
        if self._drag is not None:
            delta = event.position() - self._drag
            self._drag = event.position()
            self._distance += math.hypot(delta.x(), delta.y())
            if self._distance > 3.:
                self._dragged = True
                self.turn(delta.x() * .86, delta.y() * .86, bool(event.modifiers() & Qt.KeyboardModifier.ShiftModifier))
            event.accept()

    def mouseReleaseEvent(self, event):
        if self._drag is not None:
            self._drag = None
            if not self._dragged:
                self.flip()
            self.setCursor(Qt.CursorShape.OpenHandCursor)
            event.accept()

    def mouseDoubleClickEvent(self, event):
        self._drag = None
        self.setCursor(Qt.CursorShape.OpenHandCursor)
        self.go_to(QQuaternion())
        event.accept()

    def event(self, event):
        if event.type() == QEvent.Type.UngrabMouse and self._drag is not None:
            self._drag = None
            self.setCursor(Qt.CursorShape.OpenHandCursor)
        return super().event(event)

    def point(self, x, y, z):
        v = self.pose.rotatedVector(QVector3D(x, y, z))
        factor = self.DEPTH / (self.DEPTH - v.z()) * self._scaled
        return QPointF(self._center.x() + v.x() * factor, self._center.y() + v.y() * factor)

    def _poly(self, painter, shape, color):
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(color)
        painter.drawPolygon(QPolygonF([self.point(*p) for p in shape]))

    def face_visible(self, normal, point):
        n = self.pose.rotatedVector(QVector3D(*normal))
        where = self.pose.rotatedVector(QVector3D(*point))
        return QVector3D.dotProduct(n, QVector3D(0, 0, self.DEPTH) - where) > 0

    def _metal(self, painter, ring, back_z, front_z, finish, shine=.88):
        xmid, ymid, s = self._center.x(), self._center.y(), self._scaled
        shell = gradient((xmid, ymid - 95 * s), (xmid + 39 * s, ymid + 84 * s),
                         ((0, "#898987"), (.10, "#e5e3de"), (.33, "#b1b2b1"),
                          (.64, "#d5d4ce"), (.86, "#fbfaf1"), (1, "#8c8d8a")))
        front_face = [(x, y, front_z) for x, y in ring]
        back_face = [(x, y, back_z) for x, y in ring]
        at_front = self.face_visible((0, 0, 1), (0, 0, front_z))
        near, far = (front_face, back_face) if at_front else (back_face, front_face)
        self._poly(painter, far, QColor("#aeaead"))
        for i, a in enumerate(far):
            j = (i + 1) % len(far)
            b = far[j]
            nx, ny = b[1] - a[1], a[0] - b[0]
            if self.face_visible((nx, ny, 0), a):
                self._poly(painter, [a, b, near[j], near[i]], shell)
        c = QColor(finish)
        self._poly(painter, near, c.lighter(round(100. * shine + 12.)))

    def _mapping(self, z):
        source = QPolygonF([QPointF(-50, -103), QPointF(50, -103), QPointF(50, 103), QPointF(-50, 103)])
        dest = QPolygonF([self.point(x, y, z) for x, y in ((-50, -103), (50, -103), (50, 103), (-50, 103))])
        transform = QTransform()
        return transform if QTransform.quadToQuad(source, dest, transform) else None

    def _port(self, painter):
        if self.face_visible((0, 1, 0), (0, 103, 0)):
            for w, h, color in ((18.3, 5.65, "#fffdf7"), (17.7, 5., "#6c6d69"),
                                (16.9, 4.45, "#14171c"), (11.8, 1.1, "#aaaca9")):
                self._poly(painter, [(x, 103.03, z) for x, z in outline(w, h, h / 2, steps=5)], QColor(color))
            for side, count in ((-1, 3), (1, 5)):
                for i in range(count):
                    x = side * (15.5 + 3.05 * i)
                    for rad, color in ((1.12, "#f0eee7"), (.82, "#424647")):
                        self._poly(painter, [(a, 103.04, z) for a, z in ellipse(x, 0, rad, 12)], QColor(color))
        for sign, keys in ((-1, ((-61, 10), (-40, 17), (-18, 17))), (1, ((-28, 29),))):
            if not self.face_visible((sign, 0, 0), (50 * sign, 0, 0)):
                continue
            for y, length in keys:
                for x, w, h, color in ((50.1, length + 1.1, 5.7, "#666b70"),
                                        (50.5, length, 4.3, "#eeeee9"),
                                        (50.7, length - 1, 3.4, "#aeb2b4")):
                    self._poly(painter, [(sign * x, a, z) for a, z in outline(w, h, h * .49, y, 0, 6)], QColor(color))

    def _front(self, painter):
        if self._face_cache is None:
            self._face_cache = QPixmap(500, 1030)
            self._face_cache.fill(Qt.GlobalColor.transparent)
            layer = QPainter(self._face_cache)
            layer.setRenderHint(QPainter.RenderHint.Antialiasing)
            layer.scale(5, 5)
            layer.translate(50, 103)
            self._paint_screen(layer)
            layer.end()
        transform = self._mapping(4.22)
        if transform is not None:
            painter.save()
            painter.setTransform(transform, True)
            painter.drawPixmap(QRectF(-50, -103, 100, 206), self._face_cache, QRectF(self._face_cache.rect()))
            painter.restore()

    def _back(self, painter):
        matrix = self._mapping(-4.22)
        if matrix is None:
            return
        painter.save()
        painter.setTransform(matrix, True)
        painter.setPen(QPen(QColor("#e9e9e2"), .7))
        painter.setBrush(gradient((-45, -90), (41, 96), ((0, "#fffef9"), (.54, "#f2f1ec"), (1, "#dddedb"))))
        painter.drawRoundedRect(QRectF(-48.3, -101.4, 96.6, 202.8), 15, 15)
        painter.scale(-.52, .52)
        mark = QPainterPath(QPointF(-18, 5))
        mark.cubicTo(-8, 5, -10, -10, 2, -10)
        mark.lineTo(17, -10)
        mark.moveTo(-17, 15)
        mark.lineTo(-2, 15)
        mark.cubicTo(9, 15, 8, 0, 18, 0)
        mark.moveTo(-7, 3)
        mark.lineTo(7, 3)
        painter.setPen(QPen(QColor("#939eaa"), 3, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        painter.drawPath(mark)
        painter.restore()

    def _camera(self, painter):
        self._metal(painter, CAMERA, -7, -4.13, "#e3e3db", .96)
        face = self.face_visible((0, 0, -1), (19.2, -71.5, -7.02))
        cam_mat = self._mapping(-7.02) if face else None
        if cam_mat is not None:
            painter.save()
            painter.setTransform(cam_mat, True)
            painter.setPen(QPen(QColor("#f8f7f4"), .52))
            painter.setBrush(gradient((0, -97), (48, -45), ((0, "#fcfbf7"), (.65, "#e5e5e0"), (1, "#c8cac7"))))
            painter.drawRoundedRect(QRectF(-5.4, -96, 49.2, 49), 11.6, 11.6)
            for x, y, center, rim in ((6.2, -87.8, "#fff0cb", "#c5c6bf"), (6.2, -53.1, "#162338", "#7c838c")):
                lens = QRadialGradient(QPointF(x, y), 4.)
                lens.setColorAt(0, QColor(center))
                lens.setColorAt(1, QColor(rim))
                painter.setPen(QPen(QColor("#aeb0ad"), .44))
                painter.setBrush(lens)
                painter.drawEllipse(QPointF(x, y), 3.6, 3.6)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor("#353f4d"))
            painter.drawEllipse(QPointF(1, -60.5), 1.03, 1.03)
            painter.restore()
        for x, y in sorted(LENSES, key=lambda p: self.pose.rotatedVector(QVector3D(*p, -9.)).z()):
            self._metal(painter, ellipse(x, y, 9.9), -10.65, -6.94, "#d2d3d0")
            if not self.face_visible((0, 0, -1), (x, y, -10.67)):
                continue
            lens_mat = self._mapping(-10.68)
            if lens_mat is None:
                continue
            painter.save()
            painter.setTransform(lens_mat, True)
            painter.setPen(QPen(QColor("#fbfdff"), .28))
            painter.setBrush(gradient((x - 6, y - 9), (x + 7, y + 9), ((0, "#e6e9ec"), (.25, "#737882"), (.43, "#dfe3e9"), (.70, "#424953"), (1, "#e0e3e7"))))
            painter.drawEllipse(QPointF(x, y), 9.62, 9.62)
            rings = QRadialGradient(QPointF(x, y), 8.53)
            for offset, color in ((0, "#080d19"), (.29, "#0b172e"), (.37, "#293f67"),
                                  (.44, "#070a0f"), (.69, "#1c283b"), (.79, "#111721"),
                                  (.91, "#04070b"), (1, "#565865")):
                rings.setColorAt(offset, QColor(color))
            painter.setPen(QPen(QColor("#171c21"), .46))
            painter.setBrush(rings)
            painter.drawEllipse(QPointF(x, y), 8.6, 8.6)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor("#758dba"))
            painter.drawEllipse(QPointF(x - 2.2, y - 2.7), .85, .55)
            painter.restore()

    def _paint_screen(self, painter):
        outer = QRectF(-49.1, -102.1, 98.2, 204.2)
        painter.setPen(QPen(QColor("#e4e6e4"), .8))
        painter.setBrush(QColor("#080b14"))
        painter.drawRoundedRect(outer, 15.9, 15.9)
        screen = QPainterPath()
        screen.addRoundedRect(outer.adjusted(3.2, 3.2, -3.2, -3.2), 13., 13.)
        painter.setClipPath(screen)
        painter.fillPath(screen, gradient((-43, -94), (34, 96), ((0, "#08122d"), (.38, "#07152f"), (.60, "#173d82"), (1, "#0b1842"))))
        band = QPainterPath(QPointF(-64, 34))
        band.cubicTo(-15, 26, 19, -10, 54, -63)
        band.lineTo(61, 40)
        band.cubicTo(32, 54, 2, 66, -53, 74)
        band.closeSubpath()
        painter.fillPath(band, gradient((-14, 54), (17, -14), ((0, "#0c1948"), (.35, "#183d86"), (.56, "#2864bb"), (.81, "#71b9ea"), (1, "#153b79"))))
        gleam = QPainterPath(QPointF(-58, 60))
        gleam.cubicTo(-17, 61, 37, 39, 59, -35)
        gleam.lineTo(58, 71)
        gleam.cubicTo(19, 92, -6, 89, -53, 91)
        gleam.closeSubpath()
        painter.fillPath(gleam, gradient((0, 40), (18, 91), ((0, "#5793e4"), (.29, "#6c9fe9"), (.51, "#2a55a0"), (.78, "#101d49"), (1, "#07102d"))))
        sheen = QLinearGradient(-51, -87, 47, 73)
        sheen.setColorAt(0, QColor(136, 186, 239, 13))
        sheen.setColorAt(.91, QColor(174, 218, 243, 0))
        painter.fillPath(screen, sheen)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#05070c"))
        painter.drawRoundedRect(QRectF(-15.4, -94, 30.8, 7.6), 4, 4)
        painter.setBrush(QColor("#152540"))
        painter.drawEllipse(QPointF(10.4, -90.3), 1.35, 1.35)
        font = QFont("Segoe UI")
        font.setPixelSize(18 if self._ready else 22)
        font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(font)
        painter.setPen(QColor("#f8fbff"))
        painter.drawText(QRectF(-46, -76 if self._ready else -59, 92, 29), Qt.AlignmentFlag.AlignCenter, self._clock)
        if self._selected:
            parcel = image("ipa", 41)
            painter.drawPixmap(QRectF(-16.5, -1, 33, 41), parcel, QRectF(parcel.rect()))
        if self._notice:
            font.setPixelSize(7)
            painter.setFont(font)
            painter.drawText(QRectF(-44, 49 if self._selected else -6, 88, 14), Qt.AlignmentFlag.AlignCenter, self._notice)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#f9fbfe"))
        painter.drawRoundedRect(QRectF(-16, 94.2, 32, 1.9), 1, 1)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHints(QPainter.RenderHint.Antialiasing | QPainter.RenderHint.SmoothPixmapTransform)
        self._scaled = max(.25, min(self.height() / 224., self.width() / 223.))
        self._center = QPointF(self.width() / 2, self.height() / 2)
        face = self.pose.rotatedVector(QVector3D(0, 0, 1)).z()
        if face >= 0:
            self._camera(painter)
        self._metal(painter, BODY, -4.15, 4.15, "#f1f0eb")
        if face > .013:
            self._front(painter)
        elif face < -.013:
            self._back(painter)
        if face < 0:
            self._camera(painter)
        self._port(painter)
        if self._keyboard_focus and self.hasFocus() and self._drag is None:
            # Focus belongs to keyboard operation, not to the phone's hardware finish.
            points = QPolygonF([self.point(x, y, z) for x, y in BODY for z in (-4.15, 4.15)])
            bounds = points.boundingRect().adjusted(-8, -8, 8, 8)
            painter.setPen(QPen(QColor("#f5f4ed"), 1.5))
            length = min(9., bounds.width() * .28, bounds.height() * .28)
            for x, y, dx, dy in (
                (bounds.left(), bounds.top(), 1, 1), (bounds.right(), bounds.top(), -1, 1),
                (bounds.left(), bounds.bottom(), 1, -1), (bounds.right(), bounds.bottom(), -1, -1),
            ):
                painter.drawLine(QPointF(x, y), QPointF(x + length * dx, y))
                painter.drawLine(QPointF(x, y), QPointF(x, y + length * dy))
