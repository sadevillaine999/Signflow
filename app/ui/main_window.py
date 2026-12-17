"""Signflow's real native desktop entry and application-state presentation."""

from pathlib import Path

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QDialog, QFileDialog, QFrame, QHBoxLayout, QInputDialog, QLabel, QLineEdit,
    QMainWindow, QSizePolicy, QStackedWidget, QVBoxLayout, QWidget,
)

from .. import certificates
from ..desktop import Window
from ..quick import Installer
from .dialogs import Code, Login, Team
from .jobs import Jobs, error_message
from .library import Library
from .logout import LogoutPage
from .phone import Horizon, PhoneView
from .widgets import FlowButton, image, label


MAIN_STYLE = """
QLabel#wordmark { color: #f9fbff; }
QFrame#deviceChip { background-color: #284157; border: 1px solid #536e84; border-radius: 16px; }
QFrame#deviceChip[ready="true"] { background-color: #234946; border-color: #4a746b; }
QLabel#deviceCaption { color: #e8f0f8; font-size: 13px; font-weight: 600; }
QFrame#deviceChip[ready="true"] QLabel#deviceCaption { color: #d7f0e9; }
QLabel#fileSelection { color: #e8f0f8; font-size: 14px; }
QLabel#feedback { color: #d5e6f4; font-size: 13px; }
"""
CONNECT_HINT = "Подключите iPhone по USB, разблокируйте и нажмите «Доверять»."
WIFI_HINT = (
    "Для первого подключения используйте USB и подтвердите «Доверять» на iPhone. "
    "В «Устройства Apple» выберите iPhone → «Основные», включите показ по Wi‑Fi и нажмите «Применить». "
    "Подключите iPhone и компьютер к одной сети."
)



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
        self._wifi_enabled = getattr(self.service, "wifi_enabled", False) is True
        self._wifi_requested = None
        self._device_art = None
        self.jobs = Jobs(self)
        self.poll_timer = QTimer(self)
        self.poll_timer.setSingleShot(True)
        self.poll_timer.timeout.connect(self._probe)
        self._probing = self._closing = self._exit_ready = False
        self.catalog_loaded = False
        self.operation = "catalog"
        self.path = self.metadata = self.phone = None
        self.rows = ()
        self.settings = None
        self.library = self.certificate_page = self.logout_page = None
        self._logout_origin = None
        self.confirmed = self.receiving = False
        self.device_caption = "Поиск iPhone…" if monitor_device else "USB не проверяется"
        self.device_details = CONNECT_HINT
        self.message = "Открываем библиотеку…"
        self.message_kind = "neutral"

        self.sky = Horizon()
        self.sky.setStyleSheet(MAIN_STYLE)
        self.setCentralWidget(self.sky)
        root = QVBoxLayout(self.sky)
        root.setContentsMargins(28, 20, 28, 28)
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
        self.cert.clicked.connect(self._open_certificates)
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

        self.pages = QStackedWidget(self.sky)
        self.pages.setObjectName("signflowPages")
        root.addWidget(self.pages, 1)
        self.home_page = QWidget(self.pages)
        self.home_page.setObjectName("homePage")
        self.pages.addWidget(self.home_page)
        home = QVBoxLayout(self.home_page)
        home.setContentsMargins(0, 0, 0, 0)
        home.setSpacing(8)
        home.addStretch(1)
        self.phone_view = PhoneView(self.home_page)
        self.phone_view.setToolTip(
            "Перетащите для поворота. Shift вращает в плоскости, двойной щелчок сбрасывает поворот."
        )
        home.addWidget(self.phone_view, alignment=Qt.AlignmentFlag.AlignHCenter)
        home.addSpacing(6)

        self.controls = QWidget(self.home_page)
        copy_layout = QVBoxLayout(self.controls)
        copy_layout.setContentsMargins(0, 0, 0, 0)
        copy_layout.setSpacing(10)
        self.device_row = QWidget(self.controls)
        device_layout = QHBoxLayout(self.device_row)
        device_layout.setContentsMargins(0, 0, 0, 0)
        device_layout.setSpacing(8)
        self.device_chip = QFrame(self.device_row)
        self.device_chip.setObjectName("deviceChip")
        self.device_chip.setFixedHeight(32)
        self.device_chip.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        chip_layout = QHBoxLayout(self.device_chip)
        chip_layout.setContentsMargins(10, 0, 12, 0)
        chip_layout.setSpacing(7)
        self.device_icon = QLabel(self.device_chip)
        self.device_icon.setFixedSize(16, 16)
        self.connection = label("", "deviceCaption", self.device_chip)
        chip_layout.addWidget(self.device_icon)
        chip_layout.addWidget(self.connection)
        device_layout.addWidget(self.device_chip)
        self.wifi_toggle = FlowButton(parent=self.device_row, style="quiet")
        self.wifi_toggle.setObjectName("wifiTransport")
        self.wifi_toggle.setFixedSize(102, self.device_chip.height())
        self.wifi_toggle.setCheckable(True)
        self.wifi_toggle.setToolTip(WIFI_HINT)
        self.wifi_toggle.setAccessibleDescription(WIFI_HINT)
        self.wifi_toggle.clicked.connect(self._set_wifi_enabled)
        device_layout.addWidget(self.wifi_toggle)
        copy_layout.addWidget(self.device_row, alignment=Qt.AlignmentFlag.AlignHCenter)

        self.selection = label("", "fileSelection", self.controls)
        self.selection.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.selection.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        copy_layout.addWidget(self.selection)
        self.status = label("", "feedback", self.controls, wrap=True)
        self.status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        copy_layout.addWidget(self.status)
        actions = QHBoxLayout()
        actions.setSpacing(8)
        actions.addStretch(1)
        self.primary = FlowButton("Выбрать IPA", self, style="primary")
        self.primary.setFixedHeight(self.settings_button.height())
        self.primary.clicked.connect(self._primary)
        actions.addWidget(self.primary)
        self.replace = FlowButton("Заменить IPA", self, style="quiet")
        self.replace.setFixedHeight(self.settings_button.height())
        self.replace.setMinimumWidth(max(112, self.replace.fontMetrics().horizontalAdvance(self.replace.text()) + 26))
        self.replace.clicked.connect(self.pick)
        actions.addWidget(self.replace, alignment=Qt.AlignmentFlag.AlignVCenter)
        actions.addStretch(1)
        copy_layout.addLayout(actions)
        home.addWidget(self.controls, alignment=Qt.AlignmentFlag.AlignHCenter)
        home.addStretch(2)
        QShortcut(QKeySequence.StandardKey.Open, self, activated=self.pick)
        self.page_escape = QShortcut(QKeySequence(Qt.Key.Key_Escape), self, activated=self._escape_page)
        self.page_escape.setEnabled(False)
        self._resize_layout()
        self._render()
        self.jobs.run(self.service.open, self._opened)

    @property
    def busy(self):
        return bool(self.operation or self._wifi_requested is not None
                    or self.settings is not None and self.settings.busy)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, "controls"):
            self._resize_layout()

    def _resize_layout(self):
        self.controls.setFixedWidth(min(640, self.width() - 70))
        self.phone_view.setFixedSize(min(590, self.width() - 94), min(445, round(self.height() * .54)))
        if self.path is not None and not self.receiving:
            self._show_file(self.path.name)
        self._resize_nav()

    def _resize_nav(self):
        self.account.setText("Выйти" if self.service.team else (
            "Apple ID" if self.width() < 660 else "Войти в Apple ID"
        ))
        self.account.setMinimumWidth(84 if self.width() < 660 else 128)
        self.cert.setMinimumWidth(101 if self.width() < 660 else 112)

    def _show_file(self, title):
        self.selection.setText(self.selection.fontMetrics().elidedText(
            title, Qt.TextElideMode.ElideMiddle, self.controls.width() - 20,
        ))
        self.selection.setToolTip(title)
        self.selection.setAccessibleName(title)
        self.selection.setVisible(bool(title))

    def _render(self):
        enabled = self.catalog_loaded and not self.busy and not self._closing
        connected = bool(self.phone)
        if self.device_chip.property("ready") != connected:
            self.device_chip.setProperty("ready", connected)
            for widget in (self.device_chip, self.connection):
                widget.style().unpolish(widget)
                widget.style().polish(widget)
        icon = "wifi" if connected and self.phone.get("ConnectionType") == "Network" else "usb"
        if self._device_art != (icon, connected):
            self._device_art = (icon, connected)
            self.device_icon.setPixmap(image(icon, 16, "#c8eddf" if connected else "#c1d6e8"))
        self.wifi_toggle.setEnabled(enabled and self.monitor_device)
        self.wifi_toggle.setChecked(self._wifi_enabled if self._wifi_requested is None else self._wifi_requested)
        self.wifi_toggle.setText("Wi‑Fi: " + ("…" if self._wifi_requested is not None
                                           else "вкл." if self._wifi_enabled else "выкл."))
        self.wifi_toggle.setAccessibleName("Разрешить подключение по Wi‑Fi")
        self.wifi_toggle.set_tone("nav" if self._wifi_enabled else "quiet")
        self.device_chip.setToolTip(self.device_details)
        self.connection.setText(self.device_caption)
        # Refit immediately on device-state changes, including before the next layout pass.
        margins = self.device_chip.layout().contentsMargins()
        icon_and_padding = self.device_icon.width() + self.device_chip.layout().spacing() + margins.left() + margins.right()
        self.device_chip.setFixedWidth(self.connection.sizeHint().width() + icon_and_padding + 3)
        self.connection.setAccessibleDescription(self.device_details)
        self._resize_nav()
        self.account.setEnabled(enabled)
        self.account.setAccessibleName("Выйти из Apple ID" if self.service.team else "Войти в Apple ID")
        self.account.setToolTip(self.service.account or "Использовать Apple ID для подписи")
        self.cert.setVisible(bool(self.service.team))
        self.cert.setEnabled(enabled)
        self.settings_button.setEnabled(enabled or (
            self.settings is not None and self.settings.busy and not self._closing
        ))
        self.history_button.setEnabled(self.catalog_loaded and self.operation != "login" and not self._closing)

        self._show_file("Отпустите IPA" if self.receiving and enabled else self.path.name if self.path else "")
        self.status.setStyleSheet("color: " + {"error": "#ffd0bb", "ok": "#a8ecd8", "neutral": "#d5e6f4"}[self.message_kind] + ";")
        self.status.setText(self.message)
        self.status.setVisible(bool(self.message))
        install = self.path is not None and not self.confirmed
        self.primary.setText("Установить на iPhone" if install else ("Выбрать другой IPA" if self.confirmed else "Выбрать IPA"))
        self.primary.setMinimumWidth(max(112, self.primary.fontMetrics().horizontalAdvance(self.primary.text()) + 28))
        self.primary.setEnabled(enabled and (not install or bool(self.phone)))
        self.primary.setToolTip(
            self.device_details if install and not self.phone
            else "Можно также перетащить один IPA в окно." if not install else ""
        )
        self.replace.setVisible(install)
        self.replace.setEnabled(enabled)
        self.phone_view.display("Обработка" if self.operation in ("install", "prepare") else "",
                                selected=self.path is not None or self.receiving)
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
        if self._closing or self._wifi_requested is not None:
            return
        try:
            phone = future.result()
            transport = phone.get("ConnectionType") if isinstance(phone, dict) else None
            self.phone = phone if transport and phone.get("Udid") and (
                transport == "USB" or transport == "Network" and self._wifi_enabled
            ) else None
            if self.phone:
                version = self.phone.get("ProductVersion")
                if transport == "Network":
                    self.device_caption = "iPhone подключён по Wi‑Fi"
                    self.device_details = f"По Wi‑Fi · iOS {version}" if version else "iPhone подключён по Wi‑Fi."
                else:
                    self.device_caption = "iPhone подключён"
                    self.device_details = f"По USB · iOS {version}" if version else "iPhone подключён по USB."
            else:
                self.device_caption = "iPhone не подключён"
                self.device_details = WIFI_HINT if self._wifi_enabled else CONNECT_HINT
        except Exception as exc:
            self.phone = None
            self.device_caption = "Нет связи с iPhone"
            self.device_details = error_message(
                exc, WIFI_HINT if self._wifi_enabled else "Не удалось проверить USB. Проверьте «Устройства Apple» и кабель."
            )
        self._render()
        self.poll_timer.start(3000)

    def _set_wifi_enabled(self, enabled):
        if self.busy or self._closing or not self.monitor_device or not self.catalog_loaded:
            self._render()
            return
        restore_focus = self.wifi_toggle.hasFocus()
        self.poll_timer.stop()
        self._wifi_requested = enabled
        # A previous detection isn't evidence of a current connection after a mode change.
        self.phone = None
        self.device_caption = "Поиск iPhone…"
        self.device_details = WIFI_HINT if enabled else CONNECT_HINT
        self._render()
        shifted_focus = self.focusWidget()

        def received(future):
            self._wifi_requested = None
            self._wifi_enabled = self.service.wifi_enabled
            try:
                future.result()
            except Exception:
                self._status("Не удалось изменить режим Wi‑Fi.", "error")
            else:
                self._render()
            if (restore_focus and self.focusWidget() is shifted_focus
                    and self.pages.currentWidget() is self.home_page):
                self.wifi_toggle.setFocus(Qt.FocusReason.OtherFocusReason)
            self.poll_timer.start(0)

        self.jobs.run(lambda: self.service.set_wifi_enabled(enabled), received)

    def _primary(self):
        if self.path is not None and not self.confirmed:
            self.start_install()
        else:
            self.pick()

    def pick(self):
        if self.busy or not self.catalog_loaded or self._closing:
            return
        if self.settings is not None and self.pages.currentWidget() is self.settings:
            self.settings.add("ipa")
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
            if not self.busy and self.catalog_loaded and not self._closing:
                self._clear_selection()
                self._status("Перетащите один локальный файл IPA.", "error")
            event.ignore()

    def _clear_selection(self):
        self.path = self.metadata = None
        self.confirmed = False

    def select(self, path):
        if self.busy or self._closing or not self.catalog_loaded:
            return False
        if self.pages.currentWidget() is not self.home_page:
            self.navigate_home()
        self._begin("file", "Проверяем файл IPA…")

        def received(future):
            try:
                meta = future.result()
            except Exception as exc:
                self._clear_selection()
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
            self._open_logout()
            return
        dialog = Login(self)
        accepted = dialog.exec() == QDialog.DialogCode.Accepted
        request, dialog.request = dialog.request, None
        remember = dialog.remember.isChecked()
        dialog.deleteLater()
        if accepted and request:
            self._begin("login", "Подключаемся к Apple…")
            self.jobs.run(lambda: self.service.start_login(request, remember=remember), self._login_received)

    def _open_logout(self):
        if self.logout_page is None:
            self.logout_page = LogoutPage(self.pages)
            self.logout_page.cancel_requested.connect(self._cancel_logout)
            self.logout_page.confirm_requested.connect(self._confirm_logout)
            self.pages.addWidget(self.logout_page)
        current = self.pages.currentWidget()
        if current is not self.logout_page:
            self._logout_origin = current
            self._switch_page(self.logout_page)
        self.logout_page.present()

    def _cancel_logout(self):
        if self.pages.currentWidget() is not self.logout_page:
            return
        origin = self._logout_origin
        self._switch_page(origin if origin is not None and self.pages.indexOf(origin) >= 0 else self.home_page)
        self.account.setFocus(Qt.FocusReason.OtherFocusReason)

    def _confirm_logout(self):
        if self.pages.currentWidget() is not self.logout_page or self.busy or self._closing:
            return
        if not self.service.team:
            self.navigate_home()
            return
        if self.certificate_page is not None:
            page, self.certificate_page = self.certificate_page, None
            self.pages.removeWidget(page)
            page.deleteLater()
        self._switch_page(self.home_page)
        self._begin("login", "Завершаем сеанс…")

        def done(future):
            try:
                future.result()
            except Exception:
                self._finish("Не удалось удалить сохранённый сеанс Windows.", "error")
            else:
                self._finish("Сеанс завершён.")
            if self.pages.currentWidget() is self.home_page:
                self.account.setFocus(Qt.FocusReason.OtherFocusReason)

        self.jobs.run(lambda: self.service.logout(forget=True), done)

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

    def _switch_page(self, page):
        if page is not self.logout_page:
            self._logout_origin = None
        self.pages.setCurrentWidget(page)
        self.page_escape.setEnabled(page is not self.home_page)
        self.history_button.set_tone("ink" if page is self.library else "nav")
        self.settings_button.set_tone("ink" if page is self.settings else "nav")
        self.cert.set_tone("ink" if page is self.certificate_page else "quiet")

    def navigate_home(self):
        previous = self.pages.currentWidget()
        self._switch_page(self.home_page)
        if previous is self.library:
            self.history_button.setFocus(Qt.FocusReason.OtherFocusReason)
        elif previous is self.settings:
            self.settings_button.setFocus(Qt.FocusReason.OtherFocusReason)
        elif previous is self.certificate_page and self.cert.isVisible():
            self.cert.setFocus(Qt.FocusReason.OtherFocusReason)

    def _escape_page(self):
        current = self.pages.currentWidget()
        if current is self.library:
            self.library.escape()
        elif current is self.certificate_page and not self.certificate_page.escape():
            self.navigate_home()
        elif current is self.settings and not self.settings.escape():
            self.navigate_home()
        elif current is self.logout_page:
            self._cancel_logout()

    def _open_certificates(self):
        if self.busy or not self.service.team or self._closing:
            return
        if self.certificate_page is None:
            self.certificate_page = certificates.CertificatePage(self.pages)
            self.certificate_page.back_requested.connect(self.navigate_home)
            self.certificate_page.action_requested.connect(self._certificates)
            self.pages.addWidget(self.certificate_page)
        self._switch_page(self.certificate_page)
        self.certificate_page.back.setFocus(Qt.FocusReason.OtherFocusReason)
        self._certificates()

    def _certificates(self, action="list", value=None):
        page = self.certificate_page
        if self.busy or not self.service.team or page is None or self._closing:
            return
        if action not in ("list", "revoke", "clear"):
            return
        message = {
            "list": "Проверяем сертификаты команды…",
            "revoke": "Отзываем выбранный сертификат…",
            "clear": "Сбрасываем ожидание…",
        }[action]
        page.set_loading(message)
        self._begin("certificates", message)

        def work():
            data = self.service.certificates(action, value)
            if action == "list":
                return data, "", ""
            notice = "Сертификат отозван." if action == "revoke" else "Ожидание сброшено. Новый запрос не отправлен."
            try:
                return self.service.certificates(), notice, ""
            except Exception:
                return None, notice, "Не удалось обновить список."

        def received(future):
            try:
                data, notice, refresh_error = future.result()
            except Exception as exc:
                message = error_message(exc, "Не удалось выполнить операцию. Проверьте подключение и повторите.")
                page.set_error(message)
                self._finish(message, "error")
                return
            if refresh_error:
                message = notice + " " + refresh_error
                page.set_error(message, operation="list")
                self._finish(message, "error")
            else:
                page.set_data(data, notice)
                self._finish(notice, "ok" if notice else "neutral")

        self.jobs.run(work, received)

    def _settings(self):
        if self.operation or not self.catalog_loaded or self._closing:
            return
        if self.settings is None:
            self.settings = Window(self.pages, self.service.catalog, self.jobs)
            self.settings.back_requested.connect(self.navigate_home)
            self.settings.busy_changed.connect(lambda _: self._render())
            self.pages.addWidget(self.settings)
        self._switch_page(self.settings)
        self.settings.present()

    def _history(self):
        if not self.catalog_loaded or self.operation == "login" or self._closing:
            return
        if self.library is None:
            self.library = Library(self.pages, self.resign_reason)
            self.library.install_requested.connect(self.start_install)
            self.library.back_requested.connect(self.navigate_home)
            self.pages.addWidget(self.library)
        self._switch_page(self.library)
        self.library.set_rows(self.rows)
        self.library.present()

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
            self.navigate_home()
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
            self._finish(error_message(exc, "Установка не подтверждена. Проверьте подключение, разрешения на iPhone и подпись."), "error")
            return
        self.confirmed = True
        if rows is not None:
            self.rows = rows
            if self.library:
                self.library.set_rows(rows)
        self._finish(
            result.warning or (
                f"Установка подтверждена · {result.meta.name} {result.meta.version} ({result.meta.build})"
                if rows is not None else "Установка подтверждена. Не удалось обновить библиотеку."
            ),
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
        if self.busy:
            if self.settings is not None and self.pages.currentWidget() is self.settings:
                self.settings.show_wait()
            else:
                self._status("Дождитесь окончания операции, прежде чем закрыть Signflow.")
            return
        self._closing = True
        self.poll_timer.stop()
        self._status("Завершаем работу…")

        def closed(future):
            self._exit_ready = True
            self.close()

        self.jobs.run(self.service.close, closed)
