"""Signflow desktop launch; no browser, server, or web runtime is required."""

from __future__ import annotations

import ctypes
import json
import os
import sys
from collections.abc import Sequence
from ctypes import wintypes
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory
from typing import Any

from PySide6 import __version__ as pyside_version
from PySide6.QtCore import Qt, QTimer, qVersion
from PySide6.QtGui import QFont, QFontDatabase, QIcon
from PySide6.QtWidgets import QApplication, QMessageBox

from app.integrations import apple, usb
from app.packages.archive import is_reparse_point, reject_reparse_ancestors
from app.ui.main_window import (
    HOME_ACTION_HEIGHT,
    HOME_PICK_HEIGHT,
    HOME_PICK_WIDTH,
    MainWindow,
)

if os.name == "nt":
    _shell32: ctypes.WinDLL | None = ctypes.WinDLL("shell32", use_last_error=True)
    _set_app_user_model_id: Any = (
        _shell32.SetCurrentProcessExplicitAppUserModelID
    )
    _set_app_user_model_id.argtypes = (wintypes.LPCWSTR,)
    _set_app_user_model_id.restype = ctypes.HRESULT
else:
    _shell32 = None
    _set_app_user_model_id = None


def image_path() -> Path:
    base = getattr(sys, "_MEIPASS", None)
    root = Path(base) if base else Path(__file__).resolve().parent
    return root / "assets" / "Signflow.ico"


def _windir() -> Path:
    raw = os.environ.get("WINDIR") or os.environ.get("SystemRoot")
    return Path(raw) if raw else Path(r"C:\Windows")


def _local_appdata() -> Path:
    raw = os.environ.get("LOCALAPPDATA")
    return Path(raw) if raw else (Path.home() / "AppData" / "Local")


def _write_exclusive_json(output: Path, report: dict[str, Any]) -> None:
    reject_reparse_ancestors(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    reject_reparse_ancestors(output)
    if is_reparse_point(output):
        raise ValueError("Недопустимая символическая ссылка для отчёта.")
    if output.exists():
        raise FileExistsError(str(output))
    payload = json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8")
    temp: Path | None = None
    try:
        with NamedTemporaryFile(
            dir=output.parent,
            prefix=".signflow-report-",
            suffix=".tmp",
            mode="wb",
            delete=False,
        ) as file:
            temp = Path(file.name)
            file.write(payload)
            file.flush()
            os.fsync(file.fileno())
        if is_reparse_point(output):
            raise ValueError("Недопустимая символическая ссылка для отчёта.")
        try:
            os.link(temp, output)
        except FileExistsError:
            raise
        except OSError as exc:
            if output.exists():
                raise FileExistsError(str(output)) from exc
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            fd = os.open(os.fspath(output), flags, 0o600)
            try:
                with os.fdopen(fd, "wb") as dst:
                    dst.write(payload)
                    dst.flush()
                    os.fsync(dst.fileno())
            except BaseException:
                try:
                    os.close(fd)
                except OSError:
                    pass
                output.unlink(missing_ok=True)
                raise
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def make_app(args: Sequence[str]) -> QApplication:
    if _set_app_user_model_id is not None:
        try:
            _set_app_user_model_id("Signflow.Desktop")
        except OSError:
            pass
    app = QApplication(list(args))
    app.setApplicationName("Signflow")
    app.setApplicationDisplayName("Signflow")
    app.setStyle("Fusion")
    if os.name == "nt" and app.platformName() == "offscreen":
        fonts = _windir() / "Fonts"
        for name in (
            "segoeui.ttf",
            "seguisb.ttf",
            "segoeuib.ttf",
            "arial.ttf",
            "arialbd.ttf",
            "georgia.ttf",
            "georgiai.ttf",
        ):
            candidate = fonts / name
            if candidate.is_file():
                QFontDatabase.addApplicationFont(str(candidate))
    app.setFont(QFont("Segoe UI", 10))
    app.setWindowIcon(QIcon(str(image_path())))
    return app


def _run_self_check(output: Path) -> int:
    app = make_app(["Signflow"])
    with TemporaryDirectory(
        prefix="SignflowSelfCheck-", ignore_cleanup_errors=True
    ) as folder:
        window = MainWindow(
            Path(folder), monitor_device=False, restore_saved=False
        )
        timeout_timer = QTimer(window)
        timeout_timer.setSingleShot(True)
        timeout_timer.timeout.connect(lambda: app.exit(2))

        def finish() -> None:
            try:
                # The check reads no user's catalog, token, or credentials.
                icon = sorted(
                    s.width() for s in app.windowIcon().availableSizes()
                )
                helper = apple.executable().is_file()
                usb.tool()  # Existing hash guard; does not launch a USB process.
                if (
                    sorted(set(icon)) != [16, 24, 32, 48, 64, 128, 256]
                    or not helper
                ):
                    raise RuntimeError(
                        "Bundled resources did not match the release."
                    )
                window._history()
                app.processEvents()
                assert window.library is not None
                capture = window.library.grab()
                if (
                    capture.isNull()
                    or window.pages.currentWidget() is not window.library
                    or window.library.isWindow()
                    or window.library.stack.currentWidget()
                    is not window.library.empty
                ):
                    raise RuntimeError(
                        "The embedded native library didn't paint."
                    )
                window.navigate_home()
                report: dict[str, Any] = {
                    "native": True,
                    "application": app.applicationName(),
                    "title": window.windowTitle(),
                    "qt": qVersion(),
                    "pyside": pyside_version,
                    "icons": icon,
                    "helpers_present": helper,
                    "catalog_migrated": window.catalog_loaded,
                    "profile": "temporary",
                    "usb_checked": False,
                    "apple_login_checked": False,
                    "library_state": "empty",
                    "history_embedded": True,
                    "render_size": [capture.width(), capture.height()],
                }
                window._settings()
                settings = window.settings
                if settings is None:
                    raise RuntimeError("The Settings page did not open.")

                def on_busy_changed(busy: bool) -> None:
                    if not busy:
                        QTimer.singleShot(
                            0, lambda: record_settings(report)
                        )
                    else:
                        settings.busy_changed.connect(
                            on_busy_changed,
                            Qt.ConnectionType.SingleShotConnection,
                        )

                if settings.busy:
                    settings.busy_changed.connect(
                        on_busy_changed,
                        Qt.ConnectionType.SingleShotConnection,
                    )
                else:
                    record_settings(report)
            except Exception:
                app.exit(1)

        def record_settings(report: dict[str, Any]) -> None:
            try:
                settings = window.settings
                assert settings is not None
                capture = settings.sheet.grab()
                if (
                    capture.isNull()
                    or window.pages.currentWidget() is not settings
                    or settings.isWindow()
                    or settings.window() is not window
                    or settings.tree.rowCount() != 0
                    or any(
                        w.isVisible() and w is not window
                        for w in app.topLevelWidgets()
                    )
                    or window.primary.height() != HOME_PICK_HEIGHT
                    or window.replace.height() != HOME_ACTION_HEIGHT
                    or window.primary.width() < HOME_PICK_WIDTH
                ):
                    raise RuntimeError(
                        "The embedded Settings page or Home button size is wrong."
                    )
                window.navigate_home()
                home_size = [window.primary.width(), window.primary.height()]
                window._account()  # Render only. There is no session, credentials or worker request.
                app.processEvents()
                login = window.login_page
                if (
                    login is None
                    or login.isWindow()
                    or login.window() is not window
                    or window.pages.currentWidget() is not login
                    or login.stage != "credentials"
                    or login.secret.text()
                    or any(
                        w.isVisible() and w is not window
                        for w in app.topLevelWidgets()
                    )
                    or len(window.wifi_toggle.toolTip().splitlines()) != 3
                ):
                    raise RuntimeError(
                        "The embedded sign-in page or Wi-Fi hint didn't render."
                    )
                login_capture = login.sheet.grab()
                if login_capture.isNull():
                    raise RuntimeError(
                        "The native sign-in sheet didn't paint."
                    )
                login.cancel.click()
                if (
                    window.pages.currentWidget() is not window.home_page
                    or window.busy
                ):
                    raise RuntimeError(
                        "Rendering sign-in triggered an operation."
                    )
                report.update(
                    settings_embedded=True,
                    settings_render_size=[capture.width(), capture.height()],
                    home_button_height=home_size[1],
                    home_button_width=home_size[0],
                    login_embedded=True,
                    login_render_size=[
                        login_capture.width(),
                        login_capture.height(),
                    ],
                    wifi_hint_lines=3,
                )
                _write_exclusive_json(output, report)
            except Exception:
                app.exit(1)
                return
            QTimer.singleShot(50, window.close)

        try:
            window.ready.connect(
                lambda: QTimer.singleShot(100, finish),
                Qt.ConnectionType.SingleShotConnection,
            )
            timeout_timer.start(10000)
            window.show()
            return int(app.exec())
        finally:
            timeout_timer.stop()
            window.poll_timer.stop()
            window.wifi_deadline.stop()
            window.jobs.close()
            window.service.close()
            window.deleteLater()
            app.processEvents()


def self_check(output: Path) -> int:
    """Cold, offline check of the actual bundle; writes only an explicit new report."""
    prev_qpa = os.environ.get("QT_QPA_PLATFORM")
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    try:
        return _run_self_check(output)
    finally:
        if prev_qpa is None:
            os.environ.pop("QT_QPA_PLATFORM", None)
        else:
            os.environ["QT_QPA_PLATFORM"] = prev_qpa


def main(args: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if args is None else args)
    if argv and argv[0] == "--self-check":
        if len(argv) != 2 or not argv[1].strip():
            return 2
        return self_check(Path(argv[1]).resolve())
    app = make_app([sys.argv[0], *argv])
    try:
        # Keep the existing DPAPI/catalog location and Rust keyring identifiers.
        window = MainWindow(_local_appdata() / "IPA Desk")
    except Exception:
        QMessageBox.critical(
            None,
            "Signflow",
            "Не удалось запустить Signflow. Проверьте доступ к каталогу приложения.",
        )
        return 1
    window.show()
    return int(app.exec())


if __name__ == "__main__":
    sys.exit(main())
