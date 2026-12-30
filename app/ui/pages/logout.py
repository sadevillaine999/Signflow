"""Confirm local Apple ID sign-out inside the main application window."""

from __future__ import annotations

from typing import Final

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QFrame, QHBoxLayout, QPushButton, QVBoxLayout, QWidget

from app.ui.components.widgets import LIGHT, FlowButton, label

STYLE: Final[str] = (
    LIGHT
    + """
QFrame#logoutSheet { background: #f6f7fa; border-radius: 20px; }
QFrame#logoutRule { background: #dce5ee; border: 0; }
QPushButton#logoutConfirm {
    color: #813638; background: #fff5f5; border: 1px solid #e6c6c8;
    border-radius: 12px; font-size: 13px; font-weight: 600;
    padding: 5px 16px;
}
QPushButton#logoutConfirm:hover { background: #fae7e8; }
QPushButton#logoutConfirm:pressed { background: #f3d9db; }
QPushButton#logoutConfirm:focus { border: 2px solid #3b75ae; padding: 4px 15px; }
QPushButton#logoutConfirm:disabled {
    color: #9aa8b8; background: #f6f7fa; border-color: #dfe7ef;
}
"""
)


class LogoutPage(QWidget):
    cancel_requested = Signal()
    confirm_requested = Signal()

    def __init__(self, parent: QWidget | None) -> None:
        super().__init__(parent)
        self.setObjectName("logoutPage")
        title = "Выйти из Apple ID?"
        self.setAccessibleName(title)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.sheet: QFrame = QFrame(self)
        self.sheet.setObjectName("logoutSheet")
        self.sheet.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.sheet.setMaximumWidth(566)
        self.sheet.setStyleSheet(STYLE)
        layout.addWidget(self.sheet, alignment=Qt.AlignmentFlag.AlignVCenter)

        body = QVBoxLayout(self.sheet)
        body.setContentsMargins(26, 22, 26, 23)
        body.setSpacing(16)
        heading = QHBoxLayout()
        heading.addWidget(label(title, "heading", self.sheet, wrap=True), 1)
        self.close_btn: FlowButton = FlowButton(
            parent=self.sheet, style="clear", icon="close"
        )
        self.close_btn.setAccessibleName("Отменить выход")
        self.close_btn.setToolTip("Закрыть")
        self.close_btn.clicked.connect(self.cancel_requested.emit)
        heading.addWidget(self.close_btn, alignment=Qt.AlignmentFlag.AlignTop)
        body.addLayout(heading)
        body.addWidget(
            label(
                "Сохранённый вход на этом компьютере будет удалён.",
                "muted",
                self.sheet,
                wrap=True,
            )
        )

        rule = QFrame(self.sheet)
        rule.setObjectName("logoutRule")
        rule.setFixedHeight(1)
        body.addWidget(rule)
        controls = QHBoxLayout()
        controls.setSpacing(8)
        controls.addStretch()
        self.cancel: FlowButton = FlowButton("Отмена", self.sheet)
        self.cancel.setAutoDefault(True)
        self.cancel.setDefault(True)
        self.cancel.setMinimumWidth(96)
        self.cancel.clicked.connect(self.cancel_requested.emit)
        controls.addWidget(self.cancel)
        self.confirm: QPushButton = QPushButton("Выйти", self.sheet)
        self.confirm.setCursor(Qt.CursorShape.PointingHandCursor)
        self.confirm.setAutoDefault(True)
        self.confirm.setObjectName("logoutConfirm")
        self.confirm.setAccessibleName(
            "Выйти из Apple ID и удалить сохранённый вход"
        )
        self.confirm.setFixedHeight(38)
        self.confirm.setMinimumWidth(96)
        self.confirm.clicked.connect(self.confirm_requested.emit)
        controls.addWidget(self.confirm)
        body.addLayout(controls)

    def present(self) -> None:
        self.cancel.setFocus(Qt.FocusReason.OtherFocusReason)
