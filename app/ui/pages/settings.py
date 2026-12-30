"""Embedded native catalog and manual IPA-signing settings."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from concurrent.futures import Future
from pathlib import Path
from typing import Any, Final

from PySide6.QtCore import QPointF, QSignalBlocker, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QHideEvent, QPainter, QPaintEvent, QPen, QPolygonF, QResizeEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)
from sqlalchemy.exc import IntegrityError

from app.packages.preflight import limited
from app.packages.signing import inventory, remove, sign, store
from app.storage.catalog import Catalog
from app.ui.components.widgets import LIGHT, FlowButton, label
from app.ui.jobs import Jobs, error_message

PAGE_STYLE: Final[str] = (
    LIGHT
    + """
QWidget#settingsSheet { background: #f6f7fa; border-radius: 20px; }
QFrame#settingsCard, QFrame#settingsPrompt {
  background: #ffffff; border: 1px solid #dfe7ef; border-radius: 15px;
}
QLabel#settingsTitle { color: #182b3f; font-size: 30px; font-weight: 600; }
QLabel#settingsSection { color: #223b52; font-size: 15px; font-weight: 600; }
QLabel#settingsError { color: #8d3c31; }
QTableWidget#settingsCatalog { border: none; border-radius: 0; }
QTableWidget#settingsCatalog::item { border-bottom: 1px solid #e3ebf2; padding: 2px 6px; }
QComboBox { padding-right: 25px; }
QComboBox::drop-down { subcontrol-origin: padding; subcontrol-position: top right; border: 0; width: 23px; }
QHeaderView::section { border: none; background: #e8eff5; color: #38536a; padding: 7px; }
"""
)


class _AssetPicker(QComboBox):
    """Keep the arrow legible on the same flat light surface as the input."""

    def paintEvent(self, event: QPaintEvent) -> None:
        super().paintEvent(event)
        painter = QPainter(self)
        if not painter.isActive():
            return
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(
            QPen(
                QColor("#536c84" if self.isEnabled() else "#9aabbc"),
                1.4,
                Qt.PenStyle.SolidLine,
                Qt.PenCapStyle.RoundCap,
                Qt.PenJoinStyle.RoundJoin,
            )
        )
        x, y = self.width() - 13, self.height() / 2
        painter.drawPolyline(
            QPolygonF(
                [
                    QPointF(x - 3.6, y - 1.8),
                    QPointF(x, y + 1.8),
                    QPointF(x + 3.6, y - 1.8),
                ]
            )
        )


class Window(QWidget):
    """The existing signing/catalog workflows, hosted by Signflow's page stack."""

    back_requested = Signal()
    busy_changed = Signal(bool)

    def __init__(
        self, parent: QWidget | None, catalog: Catalog | None, jobs: Jobs
    ) -> None:
        super().__init__(parent)
        self.setObjectName("settingsPage")
        self.setAccessibleName("Настройки подписи")
        self.catalog: Catalog | None = catalog
        self.jobs: Jobs = jobs
        self.busy: bool = False
        self._prompt_action: Callable[[str | None], Any] | None = None
        self._prompt_source: QWidget | None = None
        self._status_text: str = ""
        self._status_error: bool = False
        self._reveal_timer: QTimer = QTimer(self)
        self._reveal_timer.setSingleShot(True)
        self._reveal_timer.timeout.connect(self._reveal_prompt)

        self.sheet: QWidget = QWidget(self)
        self.sheet.setObjectName("settingsSheet")
        self.sheet.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.sheet.setStyleSheet(PAGE_STYLE)
        layout = QVBoxLayout(self.sheet)
        layout.setContentsMargins(25, 23, 25, 20)
        layout.setSpacing(12)
        heading = QHBoxLayout()
        heading.addWidget(
            label("Настройки подписи", "settingsTitle", wrap=True), 1
        )
        self.close_btn: FlowButton = FlowButton(
            parent=self.sheet, style="clear", icon="close"
        )
        self.close_btn.setAccessibleName("Закрыть настройки")
        self.close_btn.setToolTip("Закрыть")
        self.close_btn.clicked.connect(self._back)
        heading.addWidget(self.close_btn, alignment=Qt.AlignmentFlag.AlignTop)
        layout.addLayout(heading)

        self.scroll: QScrollArea = QScrollArea(self.sheet)
        self.scroll.setWidgetResizable(True)
        self.scroll.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        self.scroll.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.content: QWidget = QWidget()
        self.scroll.setWidget(self.content)
        layout.addWidget(self.scroll, 1)
        body = QVBoxLayout(self.content)
        body.setContentsMargins(0, 0, 0, 1)
        body.setSpacing(10)

        catalog_card = QFrame(self.content)
        catalog_card.setObjectName("settingsCard")
        catalog_body = QVBoxLayout(catalog_card)
        catalog_body.setContentsMargins(14, 11, 14, 12)
        catalog_body.setSpacing(8)
        catalog_header = QHBoxLayout()
        catalog_header.addWidget(label("Каталог IPA", "settingsSection"), 1)
        self.add_ipa: FlowButton = FlowButton("Добавить IPA", catalog_card)
        self.add_ipa.setMinimumWidth(128)
        self.add_ipa.clicked.connect(lambda: self.add("ipa"))
        catalog_header.addWidget(self.add_ipa)
        catalog_body.addLayout(catalog_header)
        self.tree: QTableWidget = QTableWidget(0, 4)
        self.tree.setObjectName("settingsCatalog")
        self.tree.setAccessibleName("Каталог локальных сборок")
        self.tree.setHorizontalHeaderLabels(
            ("Приложение", "Bundle ID", "Версия", "Статус")
        )
        self.tree.verticalHeader().hide()
        self.tree.verticalHeader().setDefaultSectionSize(34)
        header = self.tree.horizontalHeader()
        header.setSectionsClickable(False)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.tree.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        self.tree.setShowGrid(False)
        self.tree.setTabKeyNavigation(False)
        self.tree.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.tree.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.tree.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.tree.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.tree.itemSelectionChanged.connect(self.update_controls)
        catalog_body.addWidget(self.tree)
        self.empty = label("В каталоге пока нет IPA.", "muted", wrap=True)
        catalog_body.addWidget(self.empty)
        self.tree.hide()
        body.addWidget(catalog_card)

        keys_card = QFrame(self.content)
        keys_card.setObjectName("settingsCard")
        keys_body = QVBoxLayout(keys_card)
        keys_body.setContentsMargins(14, 11, 14, 12)
        keys_body.setSpacing(8)
        keys_body.addWidget(label("Данные подписи", "settingsSection"))
        self.boxes: dict[str, _AssetPicker] = {}
        self.buttons: list[FlowButton] = [self.add_ipa]
        self.delete_buttons: dict[str, FlowButton] = {}
        self.add_buttons: dict[str, FlowButton] = {"ipa": self.add_ipa}
        keys = QGridLayout()
        keys.setColumnStretch(0, 1)
        keys.setHorizontalSpacing(8)
        keys.setVerticalSpacing(5)
        for row, (kind, title, empty_name) in enumerate(
            (
                ("cert", "Сертификат P12", "Нет сертификатов"),
                ("profile", "Профиль установки", "Нет профилей"),
            )
        ):
            box = _AssetPicker()
            box.setAccessibleName(title)
            box.setPlaceholderText(empty_name)
            box.setMinimumContentsLength(11)
            box.setSizeAdjustPolicy(
                QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
            )
            box.currentIndexChanged.connect(self.update_controls)
            field = label(title, "muted")
            field.setBuddy(box)
            keys.addWidget(field, row * 2, 0, 1, 3)
            keys.addWidget(box, row * 2 + 1, 0)
            self.boxes[kind] = box
            for col, (name, action) in enumerate(
                (("Добавить", self.add), ("Удалить", self.delete)), 1
            ):
                button = FlowButton(name, keys_card)
                button.setAccessibleName(f"{name} {title.lower()}")
                button.clicked.connect(
                    lambda _, k=kind, fn=action: fn(k)
                )
                button.setMinimumWidth(92)
                keys.addWidget(button, row * 2 + 1, col)
                self.buttons.append(button)
                if col == 2:
                    self.delete_buttons[kind] = button
                else:
                    self.add_buttons[kind] = button
        keys_body.addLayout(keys)
        body.addWidget(keys_card)

        self.prompt: QFrame = QFrame(self.content)
        self.prompt.setObjectName("settingsPrompt")
        prompt_body = QVBoxLayout(self.prompt)
        prompt_body.setContentsMargins(14, 11, 14, 12)
        prompt_body.setSpacing(8)
        self.prompt_title = label("", "settingsSection", wrap=True)
        self.prompt_detail = label("", "muted", wrap=True)
        self.password_field: QLineEdit = QLineEdit(self.prompt)
        self.password_field.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_field.setInputMethodHints(
            Qt.InputMethodHint.ImhHiddenText
            | Qt.InputMethodHint.ImhNoPredictiveText
            | Qt.InputMethodHint.ImhSensitiveData
        )
        self.password_field.setAccessibleName("Пароль P12")
        self.password_field.setPlaceholderText("Пароль P12")
        self.password_field.textChanged.connect(self._prompt_ready)
        self.password_field.returnPressed.connect(self._accept_prompt)
        prompt_body.addWidget(self.prompt_title)
        prompt_body.addWidget(self.prompt_detail)
        prompt_body.addWidget(self.password_field)
        prompt_actions = QHBoxLayout()
        prompt_actions.addStretch(1)
        self.cancel: FlowButton = FlowButton("Отмена", self.prompt)
        self.cancel.setMinimumWidth(88)
        self.cancel.clicked.connect(self.escape)
        prompt_actions.addWidget(self.cancel)
        self.proceed: FlowButton = FlowButton(
            "Продолжить", self.prompt, style="ink"
        )
        self.proceed.setMinimumWidth(112)
        self.proceed.clicked.connect(self._accept_prompt)
        prompt_actions.addWidget(self.proceed)
        prompt_body.addLayout(prompt_actions)
        body.addWidget(self.prompt)
        self.prompt.hide()

        self.status = label("", "muted", wrap=True)
        self.status.hide()
        body.addWidget(self.status)
        actions = QHBoxLayout()
        actions.addStretch(1)
        self.sign_button: FlowButton = FlowButton(
            "Подписать", self.content, style="ink"
        )
        self.sign_button.setMinimumWidth(118)
        self.sign_button.clicked.connect(self.submit)
        actions.addWidget(self.sign_button)
        self.export_button: FlowButton = FlowButton(
            "Сохранить IPA…", self.content
        )
        self.export_button.setMinimumWidth(149)
        self.export_button.clicked.connect(self.save)
        actions.addWidget(self.export_button)
        body.addLayout(actions)
        body.addStretch(1)
        self.update_controls()

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        width, height = min(850, self.width()), min(790, self.height())
        self.sheet.setGeometry(
            (self.width() - width) // 2,
            (self.height() - height) // 2,
            width,
            height,
        )
        self.tree.setColumnHidden(1, width < 555)

    def present(self) -> None:
        self.close_btn.setFocus(Qt.FocusReason.OtherFocusReason)
        if self._prompt_action is not None:
            return
        if not self.busy:
            self._status_text = ""
            self._status_error = False
            self._run(lambda: None, None)

    def _back(self) -> None:
        self._clear_prompt()
        self.back_requested.emit()

    def hideEvent(self, event: QHideEvent) -> None:
        self._reveal_timer.stop()
        self._clear_prompt()
        super().hideEvent(event)

    def escape(self) -> bool:
        if self._prompt_action is None:
            return False
        self._clear_prompt(restore=True)
        return True

    def _open_prompt(
        self,
        source: QWidget,
        title: str,
        details: str,
        action: Callable[[str | None], Any],
        confirm_label: str,
        *,
        password: bool = False,
    ) -> None:
        if self.busy or self._prompt_action is not None or not self.isVisible():
            return
        self._prompt_source = source
        self._prompt_action = action
        self.prompt_title.setText(title)
        self.prompt_detail.setText(details)
        self.password_field.clear()
        self.password_field.setVisible(password)
        self.proceed.setText(confirm_label)
        self.proceed.setMinimumWidth(
            max(
                112,
                self.proceed.fontMetrics().horizontalAdvance(confirm_label)
                + 26,
            )
        )
        self.prompt.show()
        self.update_controls()
        self._prompt_ready()
        target: QWidget = self.password_field if password else self.cancel
        target.setFocus(Qt.FocusReason.OtherFocusReason)
        self._reveal_timer.start(0)

    def _reveal_prompt(self) -> None:
        if self.prompt.isVisible() and self._prompt_action is not None:
            self.scroll.ensureWidgetVisible(self.proceed, 0, 14)

    def _prompt_ready(self, *_: object) -> None:
        self.proceed.setEnabled(
            not self.busy
            and self._prompt_action is not None
            and (
                self.password_field.isHidden()
                or bool(self.password_field.text())
            )
        )

    def _clear_prompt(self, *, restore: bool = False) -> None:
        self._reveal_timer.stop()
        if self._prompt_action is None:
            return
        source, self._prompt_source = self._prompt_source, None
        self._prompt_action = None
        self.password_field.clear()
        self.prompt.hide()
        self.update_controls()
        if (
            restore
            and source is not None
            and source.isEnabled()
            and source.isVisible()
        ):
            source.setFocus(Qt.FocusReason.OtherFocusReason)

    def _accept_prompt(self) -> None:
        if (
            self.busy
            or self._prompt_action is None
            or not self.proceed.isEnabled()
            or not self.prompt.isVisible()
        ):
            return
        action = self._prompt_action
        password = (
            self.password_field.text()
            if not self.password_field.isHidden()
            else None
        )
        self._clear_prompt()
        action(password)

    def selected(self) -> tuple[int, bool] | None:
        row = self.tree.currentRow()
        selected_rows = {index.row() for index in self.tree.selectedIndexes()}
        if row < 0 or selected_rows != {row}:
            return None
        item = self.tree.item(row, 0)
        return item.data(Qt.ItemDataRole.UserRole) if item is not None else None

    def _render(
        self,
        builds: Sequence[Any],
        assets: Sequence[Any],
        chosen: int | None = None,
    ) -> None:
        previous = (
            chosen if chosen is not None else (self.selected() or (None,))[0]
        )
        with QSignalBlocker(self.tree):
            self.tree.setRowCount(len(builds))
            index = 0
            for row, b in enumerate(builds):
                if b.id == previous:
                    index = row
                for col, value in enumerate(
                    (
                        b.name,
                        b.bundle_id,
                        f"{b.version} ({b.build})",
                        "Подписано" if b.signed else "Исходная",
                    )
                ):
                    item = QTableWidgetItem(value)
                    item.setToolTip(
                        f"{b.name}\n{b.bundle_id}" if col == 0 else value
                    )
                    item.setData(
                        Qt.ItemDataRole.UserRole, (b.id, bool(b.signed))
                    )
                    self.tree.setItem(row, col, item)
            if builds:
                self.tree.selectRow(index)
        self.tree.setVisible(bool(builds))
        self.tree.setFixedHeight(
            self.tree.horizontalHeader().sizeHint().height()
            + 34 * min(4, len(builds))
            + 2
        )
        self.empty.setVisible(not builds)
        for key, box in self.boxes.items():
            prev_asset = box.currentData()
            with QSignalBlocker(box):
                box.clear()
                for a in assets:
                    if a.kind == key:
                        expires = (a.expires or "")[:10]
                        fingerprint = (a.fingerprint or "")[:8]
                        summary = f"{a.label} · до {expires} · {fingerprint}"
                        box.addItem(summary, a.id)
                        box.setItemData(
                            box.count() - 1,
                            summary,
                            Qt.ItemDataRole.ToolTipRole,
                        )
                idx = (
                    box.findData(prev_asset) if prev_asset is not None else -1
                )
                if box.count():
                    box.setCurrentIndex(idx if idx >= 0 else 0)

    def update_controls(self) -> None:
        if not hasattr(self, "sign_button"):
            return
        selected = self.selected()
        enabled = not self.busy and self._prompt_action is None
        self.tree.setEnabled(enabled)
        for box in self.boxes.values():
            box.setEnabled(enabled and bool(box.count()))
            box.setToolTip(box.currentText())
        for button in self.buttons:
            button.setEnabled(enabled)
        for kind, button in self.delete_buttons.items():
            button.setEnabled(
                enabled and self.boxes[kind].currentIndex() >= 0
            )
        self.sign_button.setEnabled(
            enabled
            and bool(selected)
            and all(b.currentIndex() >= 0 for b in self.boxes.values())
        )
        self.export_button.setEnabled(
            enabled and bool(selected and selected[1])
        )
        if self._prompt_action is not None:
            self.prompt.setEnabled(not self.busy)
            self._prompt_ready()

    def _show_status(self, message: str, error: bool = False) -> None:
        target_name = "settingsError" if error else "muted"
        if self.status.objectName() != target_name:
            self.status.setObjectName(target_name)
            style = self.status.style()
            if style is not None:
                style.unpolish(self.status)
                style.polish(self.status)
        self.status.setText(message)
        self.status.setVisible(bool(message))

    def show_wait(self) -> None:
        self._show_status(
            "Дождитесь окончания операции, прежде чем закрыть Signflow."
        )

    def _run(
        self,
        action: Callable[[], Any],
        success: str | None,
        *,
        select_new: bool = False,
    ) -> None:
        if self.busy:
            return
        self.busy = True
        self.update_controls()
        self._show_status("Обработка…")
        self.busy_changed.emit(True)

        def work() -> tuple[Any, Sequence[Any], Sequence[Any]]:
            assert self.catalog is not None
            result = action()
            return (
                result,
                self.catalog.builds(),
                inventory(self.catalog.engine),
            )

        def received(future: Future[Any]) -> None:
            try:
                result, builds, assets = future.result()
                self._render(
                    builds, assets, result if select_new else None
                )
                if success is not None:
                    self._status_text, self._status_error = success, False
            except Exception as exc:
                self._status_text = (
                    "Такая запись уже существует."
                    if isinstance(exc, IntegrityError)
                    else error_message(
                        exc,
                        "Не удалось выполнить операцию. Проверьте файл и попробуйте снова.",
                    )
                )
                self._status_error = True
            finally:
                self.busy = False
                self.update_controls()
                self._show_status(self._status_text, self._status_error)
                self.busy_changed.emit(False)

        try:
            self.jobs.run(work, received)
        except Exception:
            self.busy = False
            self.update_controls()
            self._show_status("Очередь фоновых задач уже остановлена.", True)
            self.busy_changed.emit(False)
            raise

    def _blocked(self) -> bool:
        return (
            self.busy
            or self._prompt_action is not None
            or not self.isVisible()
        )

    def add(self, kind: str) -> None:
        if self._blocked():
            return
        patterns = {
            "ipa": "Приложения iOS (*.ipa)",
            "cert": "Сертификаты (*.p12 *.pfx)",
            "profile": "Профили (*.mobileprovision)",
        }
        name, _ = QFileDialog.getOpenFileName(
            self, "Signflow · Добавить файл", "", patterns[kind]
        )
        if not name or self._blocked():
            return
        path = Path(name)
        if kind == "ipa":
            self._run(
                lambda: self.catalog.add(path),  # type: ignore[union-attr]
                "Сборка добавлена.",
                select_new=True,
            )
        elif kind == "profile":
            self._run(
                lambda: store(self.catalog.engine, kind, limited(path)),  # type: ignore[union-attr]
                "Запись добавлена.",
            )
        else:

            def import_cert(password: str | None) -> None:
                pw = (password or "").encode()
                self._run(
                    lambda: store(
                        self.catalog.engine, kind, limited(path), pw  # type: ignore[union-attr]
                    ),
                    "Запись добавлена.",
                )

            self._open_prompt(
                self.add_buttons[kind],
                "Пароль сертификата",
                path.name,
                import_cert,
                "Добавить",
                password=True,
            )

    def delete(self, kind: str) -> None:
        box = self.boxes[kind]
        key = box.currentData()
        if self._blocked() or key is None:
            return
        self._open_prompt(
            self.delete_buttons[kind],
            "Удалить запись?",
            box.currentText(),
            lambda _: self._run(
                lambda: remove(self.catalog.engine, key),  # type: ignore[union-attr]
                "Запись удалена.",
            ),
            "Удалить",
        )

    def submit(self) -> None:
        chosen = self.selected()
        cert, profile = (
            self.boxes[k].currentData() for k in ("cert", "profile")
        )
        if self._blocked() or not chosen or cert is None or profile is None:
            return

        def sign_with(password: str | None) -> None:
            pw = (password or "").encode()
            self._run(
                lambda: sign(
                    self.catalog.engine,  # type: ignore[union-attr]
                    self.catalog.folder,  # type: ignore[union-attr]
                    chosen[0],
                    cert,
                    profile,
                    pw,
                ),
                "Подпись проверена. Сохраните IPA.",
            )

        current_item = self.tree.item(self.tree.currentRow(), 0)
        detail = current_item.text() if current_item is not None else ""
        self._open_prompt(
            self.sign_button,
            "Пароль сертификата",
            detail,
            sign_with,
            "Подписать",
            password=True,
        )

    def save(self) -> None:
        chosen = self.selected()
        if self._blocked() or not chosen or not chosen[1]:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Signflow · Сохранить IPA", "signed.ipa", "Приложения iOS (*.ipa)"
        )
        if not path or self._blocked():
            return
        destination = Path(path)
        needs_confirmation = False
        if destination.suffix.lower() != ".ipa":
            destination = destination.with_name(destination.name + ".ipa")
            needs_confirmation = destination.exists()

        def export(_: str | None = None) -> None:
            self._run(
                lambda: self.catalog.export(chosen[0], destination),  # type: ignore[union-attr]
                "Подписанный IPA сохранён.",
            )

        if needs_confirmation:
            self._open_prompt(
                self.export_button,
                "Заменить файл?",
                destination.name,
                export,
                "Заменить",
            )
        else:
            export()
