"""Native in-window Apple ID credentials, verification and team selection."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Final

from PySide6.QtCore import QRegularExpression, QSize, Qt, Signal
from PySide6.QtGui import (
    QAccessible,
    QAccessibleAnnouncementEvent,
    QColor,
    QHideEvent,
    QPalette,
    QRegularExpressionValidator,
)
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QProgressBar,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from app.ui.components.widgets import LIGHT, FlowButton, animated, label

STYLE: Final[str] = (
    LIGHT
    + """
QFrame#loginSheet { background: #f6f7fa; border-radius: 20px; }
QScrollArea#loginScroll { border: none; background: transparent; }
QWidget#loginBody { background: transparent; }
QFrame#loginRule { background: #dce5ee; border: 0; }
QFrame#loginHelp { background: #edf2f7; border-radius: 10px; }
QProgressBar#loginProgress { background: #e0eaf4; border: 0; border-radius: 2px; }
QProgressBar#loginProgress::chunk { background: #3975ab; border-radius: 2px; }
QFrame#loginQuietProgress { background: #80a9ce; border: 0; border-radius: 2px; }
QListWidget#appleTeams {
    color: #23384c; background: #ffffff; border: 1px solid #d5dfe9;
    border-radius: 11px; padding: 5px;
}
QListWidget#appleTeams::item { min-height: 26px; padding-left: 6px; }
QListWidget#appleTeams::item:selected { background: #d7e8f8; color: #17283d; }
QListWidget#appleTeams:focus { border: 2px solid #3b75ae; padding: 4px; }
"""
)
DISCLOSURE: Final[str] = (
    "Для подписи используется неофициальный клиент и внешний сервис Anisette (ani.iloader.app)."
)
REMEMBER_DETAIL: Final[str] = (
    "Пароль не сохраняется. Windows защищает токен сеанса. При установке Apple может "
    "зарегистрировать iPhone, сертификат и идентификатор приложения."
)

PENDING: Final[Mapping[str, str]] = {
    "credentials": "Входим в Apple ID…",
    "code": "Проверяем код…",
    "teams": "Подключаем команду…",
}


class _SheetScrollArea(QScrollArea):
    """Grow up to content sizeHint when space permits, scroll smoothly when constrained."""

    def sizeHint(self) -> QSize:
        widget = self.widget()
        if widget is not None:
            hint = widget.sizeHint()
            return QSize(hint.width(), hint.height())
        return super().sizeHint()


class _HelpPanel(QFrame):
    """Report wrapped content height for the current width so sizeHint matches layout height."""

    def sizeHint(self) -> QSize:
        hint = super().sizeHint()
        if self.width() > 0 and self.hasHeightForWidth():
            return QSize(hint.width(), self.heightForWidth(self.width()))
        return hint


class LoginPage(QWidget):
    submit_requested = Signal(str, object, bool)
    cancel_requested = Signal()

    def __init__(self, parent: QWidget | None) -> None:
        super().__init__(parent)
        self.setObjectName("loginPage")
        self.setAccessibleName("Вход в Apple ID")
        self.stage: str = "credentials"
        self.working: bool = False
        frame = QHBoxLayout(self)
        frame.setContentsMargins(0, 0, 0, 0)
        self.sheet: QFrame = QFrame(self)
        self.sheet.setObjectName("loginSheet")
        self.sheet.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.sheet.setMaximumWidth(566)
        self.sheet.setStyleSheet(STYLE)
        frame.addWidget(self.sheet, alignment=Qt.AlignmentFlag.AlignVCenter)

        sheet_layout = QVBoxLayout(self.sheet)
        sheet_layout.setContentsMargins(0, 0, 0, 0)
        sheet_layout.setSpacing(0)

        self.scroll: _SheetScrollArea = _SheetScrollArea(self.sheet)
        self.scroll.setObjectName("loginScroll")
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        self.scroll.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.scroll.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred
        )
        self.scroll.setMinimumHeight(0)
        sheet_layout.addWidget(self.scroll)

        self.content: QWidget = QWidget()
        self.content.setObjectName("loginBody")
        self.scroll.setWidget(self.content)

        body = QVBoxLayout(self.content)
        body.setContentsMargins(26, 22, 26, 23)
        body.setSpacing(11)

        top = QHBoxLayout()
        self.title = label("", "heading", self.content, wrap=True)
        top.addWidget(self.title, 1)
        self.close_btn: FlowButton = FlowButton(
            parent=self.content, style="clear", icon="close"
        )
        self.close_btn.setAccessibleName("Отменить вход")
        self.close_btn.setToolTip("Закрыть")
        self.close_btn.clicked.connect(self.cancel_requested.emit)
        top.addWidget(self.close_btn, alignment=Qt.AlignmentFlag.AlignTop)
        body.addLayout(top)
        self.lead = label("", "muted", self.content, wrap=True)
        body.addWidget(self.lead)

        self.credentials: QWidget = QWidget(self.content)
        form = QVBoxLayout(self.credentials)
        form.setContentsMargins(0, 2, 0, 0)
        form.setSpacing(7)
        self.email: QLineEdit = QLineEdit(self.credentials)
        self.email.setAccessibleName("Электронная почта")
        self.email.setInputMethodHints(Qt.InputMethodHint.ImhEmailCharactersOnly)
        self.email.setMaxLength(320)
        self.secret: QLineEdit = QLineEdit(self.credentials)
        self.secret.setAccessibleName("Пароль Apple ID")
        self.secret.setEchoMode(QLineEdit.EchoMode.Password)
        self.secret.setInputMethodHints(
            Qt.InputMethodHint.ImhNoPredictiveText
            | Qt.InputMethodHint.ImhSensitiveData
        )
        for text, field in (
            ("Электронная почта", self.email),
            ("Пароль Apple ID", self.secret),
        ):
            field_title = label(text, parent=self.credentials)
            field_title.setBuddy(field)
            form.addWidget(field_title)
            form.addWidget(field)
        self.remember: QCheckBox = QCheckBox(
            "Запомнить вход на этом компьютере", self.credentials
        )
        self.remember.setChecked(True)
        form.addWidget(self.remember)
        self.help_toggle: FlowButton = FlowButton(
            "О входе и данных", self.credentials, style="clear"
        )
        self.help_toggle.setCheckable(True)
        self.help_toggle.setFixedHeight(30)
        self.help_toggle.setMinimumWidth(146)
        self.help_toggle.setAccessibleName("О входе и данных")
        self.help_toggle.setAccessibleDescription(
            "Сведения о сервисе входа и сохранении данных Windows."
        )
        form.addWidget(self.help_toggle, alignment=Qt.AlignmentFlag.AlignLeft)
        self.help_panel: QFrame = _HelpPanel(self.credentials)
        self.help_panel.setObjectName("loginHelp")
        help_text = QVBoxLayout(self.help_panel)
        help_text.setContentsMargins(10, 7, 10, 7)
        help_text.setSpacing(5)
        help_text.addWidget(label(DISCLOSURE, "muted", self.help_panel, wrap=True))
        help_text.addWidget(
            label(REMEMBER_DETAIL, "muted", self.help_panel, wrap=True)
        )
        form.addWidget(self.help_panel)
        self.help_toggle.toggled.connect(self._display_help)
        body.addWidget(self.credentials)

        self.code: QLineEdit = QLineEdit(self.content)
        self.code.setAccessibleName("Код подтверждения Apple ID")
        self.code.setEchoMode(QLineEdit.EchoMode.Password)
        self.code.setInputMethodHints(
            Qt.InputMethodHint.ImhDigitsOnly
            | Qt.InputMethodHint.ImhSensitiveData
        )
        self.code.setMaxLength(6)
        self.code.setValidator(
            QRegularExpressionValidator(QRegularExpression("[0-9]{6}"), self)
        )
        for field in (self.secret, self.code):
            palette = field.palette()
            palette.setColor(
                QPalette.ColorGroup.Disabled,
                QPalette.ColorRole.PlaceholderText,
                QColor("#53687e"),
            )
            field.setPalette(palette)
        body.addWidget(self.code)

        self.teams: QListWidget = QListWidget(self.content)
        self.teams.setObjectName("appleTeams")
        self.teams.setAccessibleName("Команда Apple")
        self.teams.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        self.teams.setFixedHeight(110)
        body.addWidget(self.teams)

        self.status = label("", "muted", self.content, wrap=True)
        body.addWidget(self.status)
        self.progress: QProgressBar = QProgressBar(self.content)
        self.progress.setObjectName("loginProgress")
        self.progress.setRange(0, 1)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(5)
        self.progress.setAccessibleName("Вход выполняется")
        body.addWidget(self.progress)
        self.static_progress: QFrame = QFrame(self.content)
        self.static_progress.setObjectName("loginQuietProgress")
        self.static_progress.setFixedHeight(5)
        body.addWidget(self.static_progress)
        rule = QFrame(self.content)
        rule.setObjectName("loginRule")
        rule.setFixedHeight(1)
        body.addWidget(rule)
        controls = QHBoxLayout()
        controls.setSpacing(8)
        controls.addStretch()
        self.cancel: FlowButton = FlowButton("Отмена", self.content)
        self.cancel.setMinimumWidth(96)
        self.cancel.clicked.connect(self.cancel_requested.emit)
        self.submit: FlowButton = FlowButton("", self.content, style="ink")
        self.submit.setMinimumWidth(129)
        self.submit.setAutoDefault(True)
        self.submit.clicked.connect(self._submit)
        controls.addWidget(self.cancel)
        controls.addWidget(self.submit)
        body.addLayout(controls)

        for field in (self.email, self.secret, self.code):
            field.textChanged.connect(self._controls)
            field.returnPressed.connect(self._submit)
        self.teams.currentItemChanged.connect(self._controls)
        self.teams.itemActivated.connect(self._submit)
        self.show_credentials(focus=False)

    def hideEvent(self, event: QHideEvent) -> None:
        self.scrub()
        super().hideEvent(event)

    def scrub(self) -> None:
        # setText also clears editor undo/redo history, unlike deleting the selection.
        self.secret.setText("")
        self.code.setText("")

    def reset(self) -> None:
        self.scrub()
        self.email.setText("")
        self.teams.clear()
        self.remember.setChecked(True)
        self.help_toggle.setChecked(False)
        self.show_credentials(focus=False)

    def _sync_sheet_geometry(self) -> None:
        self.content.adjustSize()
        self.scroll.updateGeometry()
        self.sheet.updateGeometry()

    def _display_help(self, expanded: bool) -> None:
        self.help_toggle.setText(
            "Скрыть сведения" if expanded else "О входе и данных"
        )
        self.help_panel.setVisible(
            expanded and self.stage == "credentials" and not self.working
        )
        self._sync_sheet_geometry()

    def _display_progress(self) -> None:
        motion = self.working and animated()
        self.progress.setRange(0, 0 if self.working else 1)
        self.progress.setVisible(motion)
        self.static_progress.setVisible(self.working and not motion)

    def _feedback(self, message: str = "", *, error: bool = False) -> None:
        changed = self.status.text() != message
        self.status.setText(message)
        self.status.setStyleSheet(
            "color: #8d3c31;"
            if error
            else "color: #274c70; font-weight: 600;" if self.working else ""
        )
        self.status.setVisible(bool(message))
        self._sync_sheet_geometry()
        if changed and message and QAccessible.isActive():
            event = QAccessibleAnnouncementEvent(self.status, message)
            event.setPoliteness(QAccessible.AnnouncementPoliteness.Polite)
            QAccessible.updateAccessibility(event)

    def _show_stage(
        self,
        stage: str,
        title: str,
        lead: str,
        action: str,
        field: QWidget,
        *,
        focus: bool = True,
        error: str = "",
    ) -> None:
        self.stage, self.working = stage, False
        self.title.setText(title)
        self.lead.setText(lead)
        self.lead.setVisible(bool(lead))
        self.submit.setText(action)
        self.secret.setPlaceholderText("")
        self.code.setPlaceholderText("")
        self.credentials.setVisible(stage == "credentials")
        self.code.setVisible(stage == "code")
        self.teams.setVisible(stage == "teams")
        self._display_help(self.help_toggle.isChecked())
        self._display_progress()
        self._feedback(error, error=bool(error))
        self._controls()
        self._sync_sheet_geometry()
        if focus:
            field.setFocus(Qt.FocusReason.OtherFocusReason)

    def show_credentials(self, error: str = "", *, focus: bool = True) -> None:
        self.scrub()
        self.teams.clear()
        self._show_stage(
            "credentials",
            "Вход в Apple ID",
            "",
            "Войти",
            self.secret
            if error and self.email.text().strip()
            else self.email,
            focus=focus,
            error=error,
        )

    def show_code(self, sms: bool) -> None:
        self.scrub()
        self.teams.clear()
        lead = (
            "Введите 6 цифр из SMS."
            if sms
            else "Введите 6 цифр с доверенного устройства."
        )
        self._show_stage(
            "code", "Подтверждение Apple ID", lead, "Подтвердить", self.code
        )

    def show_teams(self, teams: Sequence[tuple[str, str]]) -> None:
        self.scrub()
        self.teams.clear()
        for key, name in teams:
            item = QListWidgetItem(name)
            item.setData(Qt.ItemDataRole.UserRole, key)
            item.setToolTip(f"{name} ({key})" if key != name else name)
            self.teams.addItem(item)
        if self.teams.count():
            self.teams.setCurrentRow(0)
        self._show_stage(
            "teams",
            "Команда разработчика",
            "Выберите команду для подписи и установки.",
            "Продолжить",
            self.teams,
        )

    def set_working(self, message: str, *, submitted: bool = False) -> None:
        self.scrub()
        self.working = True
        self.submit.setText("Подождите")
        if submitted and self.stage == "credentials":
            self.secret.setPlaceholderText("Пароль введён")
        elif submitted and self.stage == "code":
            self.code.setPlaceholderText("Код введён")
        self._display_help(self.help_toggle.isChecked())
        self._display_progress()
        self._feedback(message)
        self._controls()

    def _valid(self) -> bool:
        if self.stage == "credentials":
            return bool(self.email.text().strip() and self.secret.text())
        if self.stage == "code":
            return self.code.hasAcceptableInput()
        return self.teams.currentItem() is not None

    def _controls(self, *_: object) -> None:
        for widget in (
            self.credentials,
            self.code,
            self.teams,
            self.cancel,
            self.close_btn,
        ):
            widget.setEnabled(not self.working)
        self.submit.setEnabled(not self.working and self._valid())

    def _submit(self, *_: object) -> None:
        if self.working or not self._valid():
            return
        if self.stage == "credentials":
            request: dict[str, object] = {
                "email": self.email.text().strip(),
                "password": self.secret.text(),
            }
        elif self.stage == "code":
            request = {"code": self.code.text()}
        else:
            current = self.teams.currentItem()
            if current is None:
                return
            request = {"team": current.data(Qt.ItemDataRole.UserRole)}
        self.scrub()
        self.submit_requested.emit(
            self.stage, request, self.remember.isChecked()
        )
