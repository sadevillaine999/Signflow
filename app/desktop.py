"""Native advanced catalog and local signing settings."""

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QDialog, QFileDialog, QGridLayout, QHBoxLayout,
    QHeaderView, QInputDialog, QLineEdit, QTableWidget, QTableWidgetItem, QVBoxLayout,
)
from sqlalchemy.exc import IntegrityError

from .certificates import confirm
from .preflight import limited
from .signing import inventory, remove, sign, store
from .ui.jobs import error_message
from .ui.widgets import LIGHT, FlowButton, label


class Window(QDialog):
    def __init__(self, parent, catalog, jobs):
        super().__init__(parent)
        self.setObjectName("settingsWindow")
        self.setWindowTitle("Signflow · Настройки подписи")
        self.setStyleSheet(LIGHT)
        self.setModal(True)
        self.setMinimumSize(535, 440)
        self.resize(790, 528)
        self.catalog, self.jobs = catalog, jobs
        self.busy = False
        layout = QVBoxLayout(self)
        layout.setContentsMargins(23, 21, 23, 21)
        layout.setSpacing(13)
        heading = QHBoxLayout()
        heading.addWidget(label("Настройки подписи", "detailTitle"), 1)
        self.add_ipa = FlowButton("Добавить IPA", self)
        self.add_ipa.setMinimumWidth(128)
        self.add_ipa.clicked.connect(lambda: self.add("ipa"))
        heading.addWidget(self.add_ipa)
        layout.addLayout(heading)
        self.tree = QTableWidget(0, 4)
        self.tree.setAccessibleName("Каталог локальных сборок")
        self.tree.setHorizontalHeaderLabels(("Приложение", "Bundle ID", "Версия", "Статус"))
        self.tree.verticalHeader().hide()
        self.tree.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.tree.setAlternatingRowColors(True)
        self.tree.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.tree.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.tree.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.tree.itemSelectionChanged.connect(self.update_controls)
        layout.addWidget(self.tree, 1)
        self.boxes, self.buttons, self.delete_buttons = {}, [self.add_ipa], {}
        keys = QGridLayout()
        keys.setColumnStretch(0, 1)
        keys.setHorizontalSpacing(8)
        for row, (kind, title) in enumerate((("cert", "Сертификат P12"), ("profile", "Профиль установки"))):
            box = QComboBox()
            box.setAccessibleName(title)
            box.setMinimumContentsLength(12)
            box.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
            box.currentIndexChanged.connect(self.update_controls)
            field = label(title, "muted")
            field.setBuddy(box)
            keys.addWidget(field, row * 2, 0)
            keys.addWidget(box, row * 2 + 1, 0)
            self.boxes[kind] = box
            for col, (name, action) in enumerate((("Добавить", self.add), ("Удалить", self.delete)), 1):
                button = FlowButton(name, self)
                button.clicked.connect(lambda _, k=kind, fn=action: fn(k))
                button.setMinimumWidth(93)
                keys.addWidget(button, row * 2 + 1, col)
                self.buttons.append(button)
                if col == 2:
                    self.delete_buttons[kind] = button
        layout.addLayout(keys)
        self.status = label("", "muted", wrap=True)
        layout.addWidget(self.status)
        actions = QHBoxLayout()
        actions.addStretch(1)
        self.sign_button = FlowButton("Подписать", self, style="ink")
        self.sign_button.setMinimumWidth(123)
        self.sign_button.clicked.connect(self.submit)
        actions.addWidget(self.sign_button)
        self.export_button = FlowButton("Сохранить IPA…", self)
        self.export_button.setMinimumWidth(149)
        self.export_button.clicked.connect(self.save)
        actions.addWidget(self.export_button)
        layout.addLayout(actions)
        self._run(lambda: None, "Выберите сборку или добавьте IPA.")

    def selected(self):
        item = self.tree.item(self.tree.currentRow(), 0)
        return item.data(Qt.ItemDataRole.UserRole) if item and self.tree.selectedItems() else None

    def _render(self, builds, assets, chosen=None):
        previous = chosen or (self.selected() or (None,))[0]
        self.tree.blockSignals(True)
        self.tree.setRowCount(len(builds))
        index = 0
        for row, b in enumerate(builds):
            if b.id == previous:
                index = row
            for col, value in enumerate((b.name, b.bundle_id, f"{b.version} ({b.build})", "Подписано" if b.signed else "Исходная")):
                item = QTableWidgetItem(value)
                item.setToolTip(value)
                item.setData(Qt.ItemDataRole.UserRole, (b.id, bool(b.signed)))
                self.tree.setItem(row, col, item)
        if builds:
            self.tree.selectRow(index)
        self.tree.blockSignals(False)
        for key, box in self.boxes.items():
            previous = box.currentData()
            box.blockSignals(True)
            box.clear()
            for a in assets:
                if a.kind == key:
                    summary = f"{a.label} · до {a.expires[:10]} · {a.fingerprint[:8]}"
                    box.addItem(summary, a.id)
                    box.setItemData(box.count() - 1, summary, Qt.ItemDataRole.ToolTipRole)
            if previous is not None and (index := box.findData(previous)) >= 0:
                box.setCurrentIndex(index)
            box.blockSignals(False)

    def update_controls(self):
        if not hasattr(self, "sign_button"):
            return
        selected = self.selected()
        for button in self.buttons:
            button.setEnabled(not self.busy)
        for kind, button in self.delete_buttons.items():
            button.setEnabled(not self.busy and self.boxes[kind].currentIndex() >= 0)
        self.sign_button.setEnabled(not self.busy and bool(selected) and all(b.currentIndex() >= 0 for b in self.boxes.values()))
        self.export_button.setEnabled(not self.busy and bool(selected and selected[1]))

    def _run(self, action, success, *, select_new=False):
        if self.busy:
            return
        self.busy = True
        self.update_controls()
        self.status.setText("Обработка…")

        def work():
            result = action()
            return result, self.catalog.builds(), inventory(self.catalog.engine)

        def received(future):
            try:
                result, builds, assets = future.result()
                self._render(builds, assets, result if select_new else None)
                self.status.setText(success)
            except Exception as exc:
                self.status.setText(
                    "Такая запись уже существует." if isinstance(exc, IntegrityError)
                    else error_message(exc, "Не удалось выполнить операцию. Проверьте файл и попробуйте снова.")
                )
            finally:
                self.busy = False
                self.update_controls()

        self.jobs.run(work, received)

    def password(self):
        password, ok = QInputDialog.getText(self, "Signflow · Сертификат", "Пароль P12", QLineEdit.EchoMode.Password)
        return password if ok and password else None

    def add(self, kind):
        if self.busy:
            return
        patterns = {"ipa": "Приложения iOS (*.ipa)", "cert": "Сертификаты (*.p12 *.pfx)", "profile": "Профили (*.mobileprovision)"}
        name, _ = QFileDialog.getOpenFileName(self, "Signflow · Добавить файл", "", patterns[kind])
        if not name:
            return
        path = Path(name)
        if kind == "ipa":
            self._run(lambda: self.catalog.add(path), "Сборка добавлена.", select_new=True)
        else:
            password = self.password() if kind == "cert" else None
            if kind == "profile" or password:
                self._run(lambda: store(self.catalog.engine, kind, limited(path), password.encode() if password else None), "Запись добавлена.")

    def delete(self, kind):
        box = self.boxes[kind]
        key = box.currentData()
        if not self.busy and key is not None and confirm(self, "Signflow · Удалить запись?", box.currentText()):
            self._run(lambda: remove(self.catalog.engine, key), "Запись удалена.")

    def submit(self):
        chosen = self.selected()
        cert, profile = (self.boxes[k].currentData() for k in ("cert", "profile"))
        if self.busy or not chosen or cert is None or profile is None:
            return
        password = self.password()
        if password:
            self._run(lambda: sign(self.catalog.engine, self.catalog.folder, chosen[0], cert, profile, password.encode()), "Подпись проверена. Сохраните IPA.")

    def save(self):
        chosen = self.selected()
        if self.busy or not chosen or not chosen[1]:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Signflow · Сохранить IPA", "signed.ipa", "Приложения iOS (*.ipa)")
        if path:
            destination = Path(path)
            if destination.suffix.lower() != ".ipa":
                destination = destination.with_suffix(".ipa")
                if destination.exists() and not confirm(self, "Signflow · Заменить файл?", destination.name):
                    return
            self._run(lambda: self.catalog.export(chosen[0], destination), "Подписанный IPA сохранён.")

    def reject(self):
        if not self.busy:
            super().reject()

    def closeEvent(self, event):
        if self.busy:
            event.ignore()
        else:
            super().closeEvent(event)
