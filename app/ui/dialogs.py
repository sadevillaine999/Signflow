"""Login and account prompts. Only the installer worker talks to Apple."""

from PySide6.QtCore import QRegularExpression, Qt
from PySide6.QtGui import QRegularExpressionValidator
from PySide6.QtWidgets import QCheckBox, QComboBox, QDialog, QHBoxLayout, QLineEdit, QVBoxLayout

from app.ui.components.widgets import LIGHT, FlowButton, label


def form(dialog, title, lead):
    dialog.setObjectName("loginWindow")
    dialog.setWindowTitle("Signflow · " + title)
    dialog.setStyleSheet(LIGHT)
    dialog.setModal(True)
    dialog.setMinimumWidth(405)
    layout = QVBoxLayout(dialog)
    layout.setContentsMargins(23, 21, 23, 22)
    layout.setSpacing(11)
    layout.addWidget(label(title, "detailTitle", wrap=True))
    layout.addWidget(label(lead, "muted", wrap=True))
    return layout


def actions(layout, dialog, name):
    bar = QHBoxLayout()
    bar.addStretch(1)
    cancel = FlowButton("Отмена", dialog)
    cancel.setMinimumWidth(94)
    cancel.clicked.connect(dialog.reject)
    bar.addWidget(cancel)
    accept = FlowButton(name, dialog, style="ink")
    accept.setMinimumWidth(128)
    accept.setDefault(True)
    accept.clicked.connect(dialog.accept)
    bar.addWidget(accept)
    layout.addLayout(bar)
    return accept


class Login(QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        body = form(
            self, "Вход в Apple ID",
            "Для подписи используется неофициальный клиент и внешний сервис Anisette (ani.iloader.app).",
        )
        self.setMinimumWidth(470)
        self.email = QLineEdit(self)
        self.email.setAccessibleName("Электронная почта")
        self.email.setInputMethodHints(Qt.InputMethodHint.ImhEmailCharactersOnly)
        self.email.setMaxLength(320)
        self.secret = QLineEdit(self)
        self.secret.setAccessibleName("Пароль Apple ID")
        self.secret.setEchoMode(QLineEdit.EchoMode.Password)
        self.secret.setInputMethodHints(Qt.InputMethodHint.ImhNoPredictiveText | Qt.InputMethodHint.ImhSensitiveData)
        title = label("Электронная почта")
        title.setBuddy(self.email)
        body.addWidget(title)
        body.addWidget(self.email)
        title = label("Пароль Apple ID")
        title.setBuddy(self.secret)
        body.addWidget(title)
        body.addWidget(self.secret)
        self.remember = QCheckBox("Запомнить вход на этом компьютере", self)
        self.remember.setChecked(True)
        body.addWidget(self.remember)
        body.addWidget(label(
            "Пароль не сохраняется. Windows защищает токен сеанса. При установке Apple может зарегистрировать iPhone, сертификат и идентификатор приложения.",
            "muted", wrap=True,
        ))
        self.submit = actions(body, self, "Войти")
        self.request = None
        self.email.textChanged.connect(self.validate)
        self.secret.textChanged.connect(self.validate)
        self.validate()
        self.email.setFocus()

    def validate(self):
        self.submit.setEnabled(bool(self.email.text().strip() and self.secret.text()))

    def accept(self):
        if not self.submit.isEnabled():
            return
        self.request = {"email": self.email.text().strip(), "password": self.secret.text()}
        self.secret.clear()
        super().accept()

    def reject(self):
        self.request = None
        self.secret.clear()
        super().reject()


class Code(QDialog):
    def __init__(self, parent, sms):
        super().__init__(parent)
        body = form(self, "Подтверждение Apple ID", "Введите 6 цифр из SMS." if sms else "Введите 6 цифр с доверенного устройства.")
        self.field = QLineEdit(self)
        self.field.setAccessibleName("Код подтверждения Apple ID")
        self.field.setEchoMode(QLineEdit.EchoMode.Password)
        self.field.setInputMethodHints(Qt.InputMethodHint.ImhDigitsOnly | Qt.InputMethodHint.ImhSensitiveData)
        self.field.setMaxLength(6)
        self.field.setValidator(QRegularExpressionValidator(QRegularExpression("[0-9]{6}"), self))
        body.addWidget(self.field)
        self.submit = actions(body, self, "Подтвердить")
        self.submit.setEnabled(False)
        self.field.textChanged.connect(lambda: self.submit.setEnabled(self.field.hasAcceptableInput()))
        self.code = ""
        self.field.setFocus()

    def accept(self):
        if self.field.hasAcceptableInput():
            self.code = self.field.text()
            self.field.clear()
            super().accept()

    def reject(self):
        self.code = ""
        self.field.clear()
        super().reject()


class Team(QDialog):
    def __init__(self, parent, teams):
        super().__init__(parent)
        body = form(self, "Команда разработчика", "Выберите команду Apple для подписи и установки.")
        self.teams = QComboBox(self)
        self.teams.setAccessibleName("Команда Apple")
        self.teams.setMinimumContentsLength(20)
        self.teams.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        for key, name in teams:
            self.teams.addItem(name, key)
            self.teams.setItemData(self.teams.count() - 1, name, Qt.ItemDataRole.ToolTipRole)
        body.addWidget(self.teams)
        actions(body, self, "Продолжить")
        self.teams.setFocus()
