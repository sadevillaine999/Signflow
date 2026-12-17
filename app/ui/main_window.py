"""Signflow's real native desktop entry and application-state presentation."""

from pathlib import Path

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QFont, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QDialog, QFileDialog, QHBoxLayout, QInputDialog, QLabel, QLineEdit,
    QMainWindow, QSizePolicy, QVBoxLayout, QWidget,
)

from .. import certificates
from ..desktop import Window
from ..quick import Installer
from .dialogs import Code, Login, Team
from .jobs import Jobs, error_message
from .library import Library
from .phone import Horizon, PhoneView
from .widgets import FlowButton, label


MAIN_STYLE = """
QLabel#wordmark { color: #f9fbff; }
QLabel#tag { color: #d3e2f1; font-size: 13px; font-weight: 600; }
QLabel#hero { color: #fbfcff; }
QLabel#hint { color: #deeaf5; font-size: 16px; }
QLabel#feedback { color: #d5e6f4; font-size: 13px; }
QLabel#footer { color: #b7c9dc; font-size: 12px; }
"""


class MainWindow(QMainWindow):
    ready = Signal()

    def __init__(self, folder: Path, *, installer=None, monitor_device=True, restore_saved=True):
        super().__init__()
        self.setWindowTitle("Signflow")
        self.setObjectName("signflowWindow")
        self.resize(1100, 765)
        self.setMinimumSize(568, 560)
        self.setAcceptDrops(True)
        self.monitor_device, self.restore_saved = monitor_device, restore_saved
        self.service = installer or Installer(folder)
        self.jobs = Jobs(self)
        self.poll_timer = QTimer(self)
        self.poll_timer.setSingleShot(True)
        self.poll_timer.timeout.connect(self._probe)
        self._probing = self._closing = self._exit_ready = False
        self.catalog_loaded = False
        self.operation = "catalog"
        self.path = self.metadata = self.phone = None
        self.rows = ()
        self.pending = self.settings = self.cert_dialog = None
        self.library = None
        self.confirmed = self.receiving = False
        self.device_caption = "USB · Поиск iPhone" if monitor_device else "USB · Проверка отключена"
        self.device_details = "Подключите iPhone по USB, разблокируйте и нажмите «Доверять» на телефоне."
        self.message = "Открываем библиотеку…"
        self.message_kind = "neutral"

        self.sky = Horizon()
        self.sky.setStyleSheet(MAIN_STYLE)
        self.setCentralWidget(self.sky)
        root = QVBoxLayout(self.sky)
        root.setContentsMargins(34, 20, 34, 14)
        root.setSpacing(8)
        nav = QHBoxLayout()
        nav.setSpacing(8)
        wordmark = QLabel('<span style="font-family:Arial; font-weight:600; font-size:32px;">Sign</span><span style="font-family:Georgia; font-style:italic; font-size:35px;">flow</span>')
        wordmark.setObjectName("wordmark")
        wordmark.setTextFormat(Qt.TextFormat.RichText)
        wordmark.setAccessibleName("Signflow")
        nav.addWidget(wordmark)
        nav.addStretch(1)

        self.account = FlowButton("Войти в Apple ID", self, style="quiet")
        self.account.setMinimumWidth(128)
        self.account.clicked.connect(self._account)
        nav.addWidget(self.account)
        self.cert = FlowButton("Сертификаты", self, style="quiet")
        self.cert.setMinimumWidth(106)
        self.cert.clicked.connect(lambda: self._certificates())
        nav.addWidget(self.cert)
        self.settings_button = FlowButton(parent=self, style="nav", icon="settings")
        self.settings_button.setAccessibleName("Настройки подписи")
        self.settings_button.setToolTip("Настройки подписи")
        self.settings_button.clicked.connect(self._settings)
        nav.addWidget(self.settings_button)
        self.history_button = FlowButton("История", self, style="nav", icon="history")
        self.history_button.setMinimumWidth(102)
        self.history_button.setAccessibleName("История установок")
        self.history_button.clicked.connect(self._history)
        nav.addWidget(self.history_button)
        root.addLayout(nav)

        self.phone_view = PhoneView(self.sky)
        self.phone_view.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Expanding)
        self.phone_view.setMaximumWidth(590)
        root.addWidget(self.phone_view, 1, Qt.AlignmentFlag.AlignHCenter)
        copy = QWidget(self.sky)
        copy.setMaximumWidth(680)
        copy.setMinimumWidth(410)
        copy.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        copy_layout = QVBoxLayout(copy)
        copy_layout.setContentsMargins(5, 0, 5, 0)
        copy_layout.setSpacing(7)
        self.connection = label("", "tag")
        self.title = label("", "hero", wrap=True)
        self.hint = label("", "hint", wrap=True)
        self.status = label("", "feedback", wrap=True)
        self.status.setMinimumHeight(20)
        for widget in (self.connection, self.title, self.hint, self.status):
            widget.setAlignment(Qt.AlignmentFlag.AlignCenter)
            copy_layout.addWidget(widget)
        self.hint.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.hint.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        actions = QHBoxLayout()
        actions.setSpacing(8)
        actions.addStretch(1)
        self.primary = FlowButton("Выбрать IPA", self, style="primary", roundness=24)
        self.primary.setMinimumSize(195, 47)
        self.primary.clicked.connect(self._primary)
        actions.addWidget(self.primary)
        self.replace = FlowButton("Заменить IPA", self, style="quiet")
        self.replace.setMinimumWidth(112)
        self.replace.clicked.connect(self.pick)
        actions.addWidget(self.replace, alignment=Qt.AlignmentFlag.AlignVCenter)
        actions.addStretch(1)
        copy_layout.addLayout(actions)
        root.addWidget(copy, 0, Qt.AlignmentFlag.AlignHCenter)
        root.addSpacing(8)
        footer = label("Вращайте мышью · Shift для поворота в плоскости · Двойной щелчок для сброса", "footer", wrap=True)
        footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        root.addWidget(footer)
        QShortcut(QKeySequence.StandardKey.Open, self, activated=self.pick)
        self._resize_copy()
        self._render()
        self.jobs.run(self.service.open, self._opened)

    @property
    def busy(self):
        return bool(self.operation)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, "title"):
            self._resize_copy()

    def _resize_copy(self):
        font = QFont("Segoe UI")
        font.setPixelSize(max(30, min(58, round(min(self.height() * .072, self.width() * .072)))))
        font.setWeight(QFont.Weight.DemiBold)
        self.title.setFont(font)
        available = max(410, min(680, self.width() - 68))
        self.title.parentWidget().setFixedWidth(available)
        self.account.setText(("Выйти" if self.width() < 660 else "Выйти из Apple ID") if self.service.team
                             else ("Apple ID" if self.width() < 660 else "Войти в Apple ID"))
        self.account.setMinimumWidth(84 if self.width() < 660 else 128)
        self.cert.setText("Сертификаты")
        self.cert.setMinimumWidth(101 if self.width() < 660 else 112)
        self.phone_view.setFixedWidth(min(590, self.width() - 94))

    def _render(self):
        enabled = self.catalog_loaded and not self.busy and not self._closing
        self.connection.setText(self.device_caption)
        self.connection.setToolTip(self.device_details)
        self.account.setEnabled(enabled)
        self.account.setAccessibleName("Выйти из Apple ID" if self.service.team else "Войти в Apple ID")
        self.account.setToolTip(self.service.account or "Использовать Apple ID для подписи")
        self.cert.setVisible(bool(self.service.team))
        self.cert.setEnabled(enabled)
        self.settings_button.setEnabled(enabled)
        self.history_button.setEnabled(self.catalog_loaded and self.operation != "login" and not self._closing)
        self._resize_copy()

        if self.receiving and enabled:
            title, hint = "Отпустите файл", "Signflow проверит IPA перед установкой."
        elif self.confirmed:
            title = "Установка подтверждена"
            hint = "Версия приложения проверена на подключённом iPhone."
        elif self.path is not None:
            title = "IPA выбран"
            hint = self.path.name if self.phone else f"{self.path.name}\nПодключите iPhone по USB для установки."
        else:
            title = "Горизонт"
            hint = "Выберите или перетащите один файл IPA. До 4 ГиБ."
            if self.monitor_device and not self.phone:
                hint += "\n" + self.device_details
        self.title.setText(title)
        self.hint.setText(hint)
        self.hint.setToolTip(self.path.name if self.path is not None else hint)
        self.status.setStyleSheet("color: " + {"error": "#ffd0bb", "ok": "#a8ecd8", "neutral": "#d5e6f4"}[self.message_kind] + ";")
        self.status.setText(self.message)
        install = self.path is not None and not self.confirmed
        self.primary.setText("Установить на iPhone" if install else ("Выбрать другой IPA" if self.confirmed else "Выбрать IPA"))
        self.primary.setEnabled(enabled and (not install or bool(self.phone)))
        self.primary.setToolTip("Подключите iPhone по USB" if install and not self.phone else "")
        self.replace.setVisible(install)
        self.replace.setEnabled(enabled)
        self.phone_view.display("Обработка" if self.operation in ("install", "prepare") else
                                "Подключено" if self.phone and not self.path else "",
                                selected=self.path is not None or self.receiving, ready=bool(self.phone))
        self.sky.connected(bool(self.phone))
        if self.library:
            self.library.update_availability()

    def _status(self, message="", tone="neutral"):
        self.message, self.message_kind = message, tone
        self._render()

    def _begin(self, kind, message):
        self.operation = kind
        self._status(message)

    def _finish(self, message="", tone="neutral"):
        self.operation = ""
        self._status(message, tone)
        if self.monitor_device and not self.poll_timer.isActive() and not self._probing and not self._closing:
            self.poll_timer.start(0)

    def _opened(self, future):
        try:
            self.rows = future.result()
        except Exception as exc:
            self.operation = ""
            self._status(error_message(exc, "Не удалось открыть библиотеку. Проверьте доступ к каталогу приложения."), "error")
            return
        self.catalog_loaded = True
        self.ready.emit()
        if self.restore_saved:
            self._begin("login", "Проверяем сохранённый вход…")
            self.jobs.run(self.service.resume_login, self._login_received)
        else:
            self._finish()

    def _probe(self):
        if self._closing:
            return
        if self.busy:
            self.poll_timer.start(1000)
            return
        if self._probing:
            return
        self._probing = True
        self.jobs.run(self.service.probe, self._probed)

    def _probed(self, future):
        self._probing = False
        if self._closing:
            return
        try:
            self.phone = future.result()
            if self.phone:
                version = self.phone.get("ProductVersion")
                self.device_caption = f"USB · iPhone подключён{(' · iOS ' + str(version)) if version else ''}"
                self.device_details = "Оставьте iPhone подключённым во время установки."
            else:
                self.device_caption = "USB · iPhone не подключён"
                self.device_details = "Подключите iPhone по USB, разблокируйте и нажмите «Доверять» на телефоне."
        except Exception as exc:
            self.phone = None
            self.device_caption = "USB · Нет связи с iPhone"
            self.device_details = error_message(exc, "Не удалось проверить USB. Проверьте «Устройства Apple» и кабель.")
        self._render()
        self.poll_timer.start(3000)

    def _primary(self):
        if self.path is not None and not self.confirmed:
            self.start_install()
        else:
            self.pick()

    def pick(self):
        if self.busy or not self.catalog_loaded or self._closing:
            return
        name, _ = QFileDialog.getOpenFileName(self, "Signflow · Выбрать IPA", "", "Приложения iOS (*.ipa)")
        if name:
            self.select(Path(name))

    @staticmethod
    def _local_drop(event):
        mime = event.mimeData()
        urls = mime.urls() if mime.hasUrls() else []
        if len(urls) != 1 or not urls[0].isLocalFile():
            return None
        path = Path(urls[0].toLocalFile())
        return path if path.suffix.casefold() == ".ipa" else None

    def dragEnterEvent(self, event):
        if not self.busy and self.catalog_loaded and not self._closing and self._local_drop(event):
            self.receiving = True
            self._render()
            event.acceptProposedAction()
        else:
            event.ignore()

    def dragLeaveEvent(self, event):
        self.receiving = False
        if not self._closing:
            self._render()
        event.accept()

    def dropEvent(self, event):
        self.receiving = False
        path = self._local_drop(event)
        if path and self.select(path):
            event.acceptProposedAction()
        else:
            self._status("Перетащите один локальный файл IPA.", "error")
            event.ignore()

    def select(self, path):
        if self.busy or self._closing or not self.catalog_loaded:
            return False
        self._begin("file", "Проверяем файл IPA…")

        def received(future):
            try:
                meta = future.result()
            except Exception as exc:
                self._finish(error_message(exc, "Не удалось прочитать IPA. Выберите другой файл."), "error")
                return
            self.path, self.metadata, self.confirmed = path, meta, False
            self._finish(f"{meta.name} · Версия {meta.version} ({meta.build})")

        self.jobs.run(lambda: self.service.inspect(path), received)
        return True

    def _account(self):
        if self.busy or not self.catalog_loaded:
            return
        if self.service.team:
            if not certificates.confirm(self, "Signflow · Выйти из Apple ID?", "Сохранённый вход на этом компьютере будет удалён."):
                return
            self._begin("login", "Завершаем сеанс…")

            def done(future):
                try:
                    future.result()
                except Exception:
                    self._finish("Не удалось удалить сохранённый сеанс Windows.", "error")
                else:
                    self._finish("Сеанс завершён.")

            self.jobs.run(lambda: self.service.logout(forget=True), done)
            return
        dialog = Login(self)
        accepted = dialog.exec() == QDialog.DialogCode.Accepted
        request, dialog.request = dialog.request, None
        remember = dialog.remember.isChecked()
        dialog.deleteLater()
        if accepted and request:
            self._begin("login", "Подключаемся к Apple…")
            self.jobs.run(lambda: self.service.start_login(request, remember=remember), self._login_received)

    def _login_received(self, future):
        try:
            step = future.result()
        except Exception as exc:
            self._finish(error_message(exc, "Не удалось завершить вход. Попробуйте снова."), "error")
            return
        if step.kind == "ready":
            self._finish(step.message or f"Аккаунт подключён. Команда {step.team}", "ok")
        elif step.kind in ("code", "teams"):
            dialog = Code(self, step.sms) if step.kind == "code" else Team(self, step.teams)
            if dialog.exec() == QDialog.DialogCode.Accepted:
                if isinstance(dialog, Code):
                    request = {"code": dialog.code}
                    dialog.code = ""
                else:
                    request = {"team": dialog.teams.currentData()}
                self._status("Подключаемся к Apple…")
                self.jobs.run(lambda: self.service.login_step(request), self._login_received)
            else:
                self.jobs.run(self.service.cancel_login, self._login_received)
            dialog.deleteLater()
        else:
            self._finish(step.message, "error" if step.kind == "failed" and step.message != "Вход отменён." else "neutral")

    def _certificates(self, action="list", value=None):
        if self.busy or not self.service.team:
            return
        self._begin("certificates", "Проверяем сертификаты команды…")

        def received(future):
            try:
                payload = future.result()
            except Exception as exc:
                self._finish(error_message(exc, "Не удалось проверить сертификаты Apple. Попробуйте снова."), "error")
                return
            if action == "list":
                self._finish()
                self.cert_dialog = certificates.show(self, payload, self._certificates)
                self.cert_dialog.finished.connect(self._forget_cert_dialog)
            elif action == "revoke":
                self._finish("Сертификат отозван. Можно повторить установку.")
            else:
                self._finish("Ожидание сброшено. Новый запрос пока не отправлен.")

        self.jobs.run(lambda: self.service.certificates(action, value), received)

    def _forget_cert_dialog(self, result):
        dialog, self.cert_dialog = self.cert_dialog, None
        if dialog is not None:
            dialog.deleteLater()

    def _settings(self):
        if self.busy or not self.catalog_loaded:
            return
        if self.settings is not None:
            self.settings.raise_()
            return
        self.settings = Window(self, self.service.catalog, self.jobs)
        self.settings.finished.connect(self._settings_closed)
        self.settings.open()

    def _settings_closed(self, result):
        dialog, self.settings = self.settings, None
        if dialog is not None:
            dialog.deleteLater()

    def _history(self):
        if not self.catalog_loaded:
            return
        if self.library is None:
            self.library = Library(self, self.resign_reason)
            self.library.install_requested.connect(self.start_install)
        self.library.set_rows(self.rows)
        self.library.open()

    def resign_reason(self, row):
        if self.busy or self._closing:
            return "Дождитесь окончания текущей операции."
        return self.service.resign_reason(row, self.phone)

    def start_install(self, prior=None):
        if self.busy or not self.catalog_loaded or self._closing:
            return
        if prior is not None:
            reason = self.resign_reason(prior)
            if reason:
                self._status(reason, "error")
                return
            if self.library:
                self.library.accept()
        elif self.path is None or self.phone is None:
            self._status("Выберите IPA и подключите разблокированный iPhone.", "error")
            return
        source, phone = self.path, self.phone
        self.confirmed = False
        self._begin("prepare", "Проверяем сборку и подпись…")

        def prepared(future):
            try:
                plan, cached = future.result()
            except Exception as exc:
                self._finish(error_message(exc, "Не удалось подготовить установку. Проверьте подключение и IPA."), "error")
                return
            password = cached
            if plan.needs_password and not password:
                password, accepted = QInputDialog.getText(self, "Signflow · Подпись", "Пароль P12 на этот сеанс", QLineEdit.EchoMode.Password)
                if not accepted or not password:
                    self._finish("Установка отменена.")
                    return
            self._begin("install", "Устанавливаем приложение. Оставьте iPhone подключённым.")

            def work():
                result = self.service.execute(plan, password)
                try:
                    rows = self.service.entries()
                except Exception:
                    rows = None
                return result, rows

            self.jobs.run(work, self._installed)

        def prepare():
            plan = self.service.plan(source, phone, prior)
            return plan, self.service.cached_password(plan)

        self.jobs.run(prepare, prepared)

    def _installed(self, future):
        try:
            result, rows = future.result()
        except Exception as exc:
            self._finish(error_message(exc, "Установка не подтверждена. Проверьте кабель, разрешения на iPhone и подпись."), "error")
            return
        self.confirmed = True
        if rows is not None:
            self.rows = rows
            if self.library:
                self.library.set_rows(rows)
        self._finish(
            result.warning or (f"{result.meta.name} · Версия {result.meta.version} ({result.meta.build})"
                               if rows is not None else "Версия подтверждена. Не удалось обновить библиотеку."),
            "ok",
        )

    def closeEvent(self, event):
        if self._exit_ready:
            self.jobs.close()
            super().closeEvent(event)
            return
        event.ignore()
        if self._closing:
            return
        if self.busy or self.settings is not None and self.settings.busy:
            self._status("Дождитесь окончания операции, прежде чем закрыть Signflow.")
            return
        self._closing = True
        self.poll_timer.stop()
        self._status("Завершаем работу…")

        def closed(future):
            self._exit_ready = True
            self.close()

        self.jobs.run(self.service.close, closed)
