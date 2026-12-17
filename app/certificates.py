"""Display and explicitly confirm changes to real Apple development certificates."""

from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QMessageBox, QTableWidget, QTableWidgetItem, QVBoxLayout, QHeaderView, QAbstractItemView

from .ui.widgets import LIGHT, FlowButton, label


def date(seconds):
    if not seconds:
        return "Не указано"
    return datetime.fromtimestamp(seconds).strftime("%d.%m.%Y")


def confirm(parent, title, description):
    box = QMessageBox(QMessageBox.Icon.Warning, title, description, QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, parent)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setDefaultButton(QMessageBox.StandardButton.No)
    return box.exec() == QMessageBox.StandardButton.Yes


class Certificates(QDialog):
    def __init__(self, parent, data, change):
        super().__init__(parent)
        self.setObjectName("certificatesWindow")
        self.setWindowTitle("Signflow · Сертификаты разработки")
        self.setStyleSheet(LIGHT)
        self.resize(645, 375)
        self.setModal(True)
        self.data, self.change = data, change
        layout = QVBoxLayout(self)
        layout.setContentsMargins(23, 21, 23, 20)
        layout.setSpacing(12)
        layout.addWidget(label("Сертификаты разработки", "detailTitle", wrap=True))
        if data["matched"]:
            detail = "Есть сертификат с подходящим ключом."
        elif data["key"]:
            detail = "Ни один действующий сертификат не подходит к сохранённому ключу."
        else:
            detail = "Ключ для этого аккаунта на компьютере не найден."
        layout.addWidget(label(detail, "muted", wrap=True))
        self.table = QTableWidget(len(data["items"]), 4, self)
        self.table.setHorizontalHeaderLabels(("Компьютер", "Действует с", "Действует до", "Номер"))
        self.table.verticalHeader().hide()
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAccessibleName("Сертификаты команды Apple")
        self.table.setAlternatingRowColors(True)
        for row, item in enumerate(data["items"]):
            fields = (
                item["machine"] or "Не указан", date(item["issued"]),
                date(item["expires"]), (item["serial"] or "")[-8:],
            )
            for col, field in enumerate(fields):
                self.table.setItem(row, col, QTableWidgetItem(field))
        layout.addWidget(self.table, 1)
        actions = QHBoxLayout()
        self.revoke = FlowButton("Отозвать выбранный", self)
        self.revoke.setMinimumWidth(178)
        self.revoke.setEnabled(False)
        self.revoke.clicked.connect(self._revoke)
        self.table.itemSelectionChanged.connect(
            lambda: self.revoke.setEnabled(bool(self.selection() and self.selection()["serial"]))
        )
        actions.addWidget(self.revoke)
        if data["pending"] and not data["matched"]:
            reset = FlowButton("Сбросить ожидание", self)
            reset.setMinimumWidth(167)
            reset.clicked.connect(self._clear)
            actions.addWidget(reset)
        actions.addStretch(1)
        close = FlowButton("Закрыть", self)
        close.clicked.connect(self.reject)
        actions.addWidget(close)
        layout.addLayout(actions)

    def selection(self):
        row = self.table.currentRow()
        return self.data["items"][row] if self.table.selectedItems() and row >= 0 else None

    def _revoke(self):
        item = self.selection()
        if not item or not item["serial"]:
            return
        if confirm(self, "Signflow · Отозвать сертификат?", (
                f"Сертификат {item['serial']} от {date(item['issued'])}.\n\n"
                "Отзыв необратим. Приложения с этой подписью могут перестать работать на всех устройствах команды."
        )):
            self.accept()
            self.change("revoke", item["serial"])

    def _clear(self):
        if confirm(self, "Signflow · Сбросить ожидание?", (
                "Apple ещё не подтвердила выпуск. Если запрос обрабатывается, "
                "повторная установка может занять дополнительное место для сертификата. "
                "Разрешить новый запрос при следующей установке?"
        )):
            self.accept()
            self.change("clear", self.data["pending"])


def show(parent, data, change):
    window = Certificates(parent, data, change)
    window.open()
    return window
