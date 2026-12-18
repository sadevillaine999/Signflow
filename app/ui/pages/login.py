"""Native in-window Apple ID credentials, verification and team selection."""

from PySide6.QtCore import QRegularExpression, Qt, Signal
from PySide6.QtGui import QAccessible, QAccessibleAnnouncementEvent, QColor, QPalette, QRegularExpressionValidator
from PySide6.QtWidgets import (
    QCheckBox, QFrame, QHBoxLayout, QLineEdit, QListWidget, QListWidgetItem, QProgressBar, QVBoxLayout, QWidget,
)

from app.ui.components.widgets import LIGHT, FlowButton, animated, label


STYLE = LIGHT + """
QFrame#loginSheet { background: #f6f7fa; border-radius: 20px; }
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
DISCLOSURE = (
    "Для подписи используется неофициальный клиент и внешний сервис Anisette (ani.iloader.app)."
)
REMEMBER_DETAIL = (
    "Пароль не сохраняется. Windows защищает токен сеанса. При установке Apple может "
    "зарегистрировать iPhone, сертификат и идентификатор приложения."
)


PENDING = {
    "credentials": "Входим в Apple ID…",
    "code": "Проверяем код…",
    "teams": "Подключаем команду…",
}


class LoginPage(QWidget):
    submit_requested = Signal(str, object, bool)
    cancel_requested = Signal()

    def __init__(self, parent):
        super().__init__(parent)
        self.setObjectName("loginPage")
        self.setAccessibleName("Вход в Apple ID")
        self.stage, self.working = "credentials", False
        frame = QHBoxLayout(self)
        frame.setContentsMargins(0, 0, 0, 0)
        self.sheet = QFrame(self)
        self.sheet.setObjectName("loginSheet")
        self.sheet.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.sheet.setMaximumWidth(566)
        self.sheet.setStyleSheet(STYLE)
        frame.addWidget(self.sheet, alignment=Qt.AlignmentFlag.AlignVCenter)
        body = QVBoxLayout(self.sheet)
        body.setContentsMargins(26, 22, 26, 23)
        body.setSpacing(11)

        top = QHBoxLayout()
        self.title = label("", "heading", self.sheet, wrap=True)
        top.addWidget(self.title, 1)
        self.close_btn = FlowButton(parent=self.sheet, style="clear", icon="close")
        self.close_btn.setAccessibleName("Отменить вход")
        self.close_btn.setToolTip("Закрыть")
        self.close_btn.clicked.connect(self.cancel_requested.emit)
        top.addWidget(self.close_btn, alignment=Qt.AlignmentFlag.AlignTop)
        body.addLayout(top)
        self.lead = label("", "muted", self.sheet, wrap=True)
        body.addWidget(self.lead)

        self.credentials = QWidget(self.sheet)
        form = QVBoxLayout(self.credentials)
        form.setContentsMargins(0, 2, 0, 0)
        form.setSpacing(7)
        self.email = QLineEdit(self.credentials)
        self.email.setAccessibleName("Электронная почта")
        self.email.setInputMethodHints(Qt.InputMethodHint.ImhEmailCharactersOnly)
        self.email.setMaxLength(320)
        self.secret = QLineEdit(self.credentials)
        self.secret.setAccessibleName("Пароль Apple ID")
        self.secret.setEchoMode(QLineEdit.EchoMode.Password)
        self.secret.setInputMethodHints(Qt.InputMethodHint.ImhNoPredictiveText | Qt.InputMethodHint.ImhSensitiveData)
        for text, field in (("Электронная почта", self.email), ("Пароль Apple ID", self.secret)):
            title = label(text, parent=self.credentials)
            title.setBuddy(field)
            form.addWidget(title)
            form.addWidget(field)
        self.remember = QCheckBox("Запомнить вход на этом компьютере", self.credentials)
        self.remember.setChecked(True)
        form.addWidget(self.remember)
        self.help_toggle = FlowButton("О входе и данных", self.credentials, style="clear")
        self.help_toggle.setCheckable(True)
        self.help_toggle.setFixedHeight(30)
        self.help_toggle.setMinimumWidth(146)
        self.help_toggle.setAccessibleName("О входе и данных")
        self.help_toggle.setAccessibleDescription("Сведения о сервисе входа и сохранении данных Windows.")
        form.addWidget(self.help_toggle, alignment=Qt.AlignmentFlag.AlignLeft)
        self.help_panel = QFrame(self.credentials)
        self.help_panel.setObjectName("loginHelp")
        help_text = QVBoxLayout(self.help_panel)
        help_text.setContentsMargins(10, 7, 10, 7)
        help_text.setSpacing(5)
        help_text.addWidget(label(DISCLOSURE, "muted", self.help_panel, wrap=True))
        help_text.addWidget(label(REMEMBER_DETAIL, "muted", self.help_panel, wrap=True))
        form.addWidget(self.help_panel)
        self.help_toggle.toggled.connect(self._display_help)
        body.addWidget(self.credentials)

        self.code = QLineEdit(self.sheet)
        self.code.setAccessibleName("Код подтверждения Apple ID")
        self.code.setEchoMode(QLineEdit.EchoMode.Password)
        self.code.setInputMethodHints(Qt.InputMethodHint.ImhDigitsOnly | Qt.InputMethodHint.ImhSensitiveData)
        self.code.setMaxLength(6)
        self.code.setValidator(QRegularExpressionValidator(QRegularExpression("[0-9]{6}"), self))
        for field in (self.secret, self.code):
            palette = field.palette()
            palette.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.PlaceholderText, QColor("#53687e"))
            field.setPalette(palette)
        body.addWidget(self.code)

        self.teams = QListWidget(self.sheet)
        self.teams.setObjectName("appleTeams")
        self.teams.setAccessibleName("Команда Apple")
        self.teams.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.teams.setFixedHeight(110)
        body.addWidget(self.teams)

        self.status = label("", "muted", self.sheet, wrap=True)
        body.addWidget(self.status)
        self.progress = QProgressBar(self.sheet)
        self.progress.setObjectName("loginProgress")
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(5)
        self.progress.setAccessibleName("Вход выполняется")
        body.addWidget(self.progress)
        self.static_progress = QFrame(self.sheet)
        self.static_progress.setObjectName("loginQuietProgress")
        self.static_progress.setFixedHeight(5)
        body.addWidget(self.static_progress)
        rule = QFrame(self.sheet)
        rule.setObjectName("loginRule")
        rule.setFixedHeight(1)
        body.addWidget(rule)
        controls = QHBoxLayout()
        controls.setSpacing(8)
        controls.addStretch()
        self.cancel = FlowButton("Отмена", self.sheet)
        self.cancel.setMinimumWidth(96)
        self.cancel.clicked.connect(self.cancel_requested.emit)
        self.submit = FlowButton("", self.sheet, style="ink")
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

    def scrub(self):
        # setText also clears editor undo/redo history, unlike deleting the selection.
        self.secret.setText("")
        self.code.setText("")

    def reset(self):
        self.scrub()
        self.email.setText("")
        self.teams.clear()
        self.remember.setChecked(True)
        self.help_toggle.setChecked(False)
        self.show_credentials(focus=False)

    def _display_help(self, expanded):
        self.help_toggle.setText("Скрыть сведения" if expanded else "О входе и данных")
        self.help_panel.setVisible(expanded and self.stage == "credentials" and not self.working)

    def _display_progress(self):
        motion = self.working and animated()
        self.progress.setVisible(motion)
        self.static_progress.setVisible(self.working and not motion)

    def _feedback(self, message="", *, error=False):
        changed = self.status.text() != message
        self.status.setText(message)
        self.status.setStyleSheet(
            "color: #8d3c31;" if error else "color: #274c70; font-weight: 600;" if self.working else ""
        )
        self.status.setVisible(bool(message))
        if changed and message and QAccessible.isActive():
            event = QAccessibleAnnouncementEvent(self.status, message)
            event.setPoliteness(QAccessible.AnnouncementPoliteness.Polite)
            QAccessible.updateAccessibility(event)

    def _show_stage(self, stage, title, lead, action, field, *, focus=True, error=""):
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
        if focus:
            field.setFocus(Qt.FocusReason.OtherFocusReason)

    def show_credentials(self, error="", *, focus=True):
        self.scrub()
        self.teams.clear()
        self._show_stage("credentials", "Вход в Apple ID", "", "Войти",
                         self.secret if error and self.email.text().strip() else self.email,
                         focus=focus, error=error)

    def show_code(self, sms):
        self.scrub()
        self.teams.clear()
        lead = "Введите 6 цифр из SMS." if sms else "Введите 6 цифр с доверенного устройства."
        self._show_stage("code", "Подтверждение Apple ID", lead, "Подтвердить", self.code)

    def show_teams(self, teams):
        self.scrub()
        self.teams.clear()
        for key, name in teams:
            item = QListWidgetItem(name)
            item.setData(Qt.ItemDataRole.UserRole, key)
            self.teams.addItem(item)
        if self.teams.count():
            self.teams.setCurrentRow(0)
        self._show_stage("teams", "Команда разработчика", "Выберите команду для подписи и установки.",
                         "Продолжить", self.teams)

    def set_working(self, message, *, submitted=False):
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

    def _valid(self):
        if self.stage == "credentials":
            return bool(self.email.text().strip() and self.secret.text())
        if self.stage == "code":
            return self.code.hasAcceptableInput()
        return self.teams.currentItem() is not None

    def _controls(self, *_):
        for widget in (self.credentials, self.code, self.teams, self.cancel, self.close_btn):
            widget.setEnabled(not self.working)
        self.submit.setEnabled(not self.working and self._valid())

    def _submit(self, *_):
        if self.working or not self._valid():
            return
        if self.stage == "credentials":
            request = {"email": self.email.text().strip(), "password": self.secret.text()}
        elif self.stage == "code":
            request = {"code": self.code.text()}
        else:
            request = {"team": self.teams.currentItem().data(Qt.ItemDataRole.UserRole)}
        self.scrub()
        self.submit_requested.emit(self.stage, request, self.remember.isChecked())
