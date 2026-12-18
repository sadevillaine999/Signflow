"""Signflow desktop launch; no browser, server, or web runtime is required."""

import ctypes
import json
import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from PySide6 import __version__ as pyside_version
from PySide6.QtCore import QTimer, qVersion
from PySide6.QtGui import QFont, QFontDatabase, QIcon
from PySide6.QtWidgets import QApplication, QMessageBox

from app.integrations import apple, usb
from app.ui.main_window import HOME_ACTION_HEIGHT, HOME_PICK_HEIGHT, HOME_PICK_WIDTH, MainWindow


def image_path():
    root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return root / "assets" / "Signflow.ico"


def make_app(args):
    if os.name == "nt":
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Signflow.Desktop")
    app = QApplication(args)
    app.setApplicationName("Signflow")
    app.setApplicationDisplayName("Signflow")
    app.setStyle("Fusion")
    if os.name == "nt" and app.platformName() == "offscreen":
        fonts = Path(os.environ["WINDIR"]) / "Fonts"
        for name in ("segoeui.ttf", "seguisb.ttf", "segoeuib.ttf", "arial.ttf", "arialbd.ttf", "georgia.ttf", "georgiai.ttf"):
            candidate = fonts / name
            if candidate.is_file():
                QFontDatabase.addApplicationFont(str(candidate))
    app.setFont(QFont("Segoe UI", 10))
    app.setWindowIcon(QIcon(str(image_path())))
    return app


def self_check(output: Path):
    """Cold, offline check of the actual bundle; writes only an explicit new report."""
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    app = make_app(["Signflow"])
    with TemporaryDirectory(prefix="SignflowSelfCheck-") as folder:
        window = MainWindow(Path(folder), monitor_device=False, restore_saved=False)

        def finish():
            try:
                # The check reads no user's catalog, token, or credentials.
                icon = sorted(s.width() for s in app.windowIcon().availableSizes())
                helper = apple.executable().is_file()
                usb.tool()  # Existing hash guard; does not launch a USB process.
                if sorted(set(icon)) != [16, 24, 32, 48, 64, 128, 256] or not helper:
                    raise RuntimeError("Bundled resources did not match the release.")
                window._history()
                app.processEvents()
                capture = window.library.grab()
                if (capture.isNull() or window.pages.currentWidget() is not window.library
                        or window.library.isWindow() or window.library.stack.currentWidget() is not window.library.empty):
                    raise RuntimeError("The embedded native library didn't paint.")
                window.navigate_home()
                report = {
                    "native": True, "application": app.applicationName(),
                    "title": window.windowTitle(), "qt": qVersion(), "pyside": pyside_version,
                    "icons": icon, "helpers_present": helper, "catalog_migrated": window.catalog_loaded,
                    "profile": "temporary", "usb_checked": False, "apple_login_checked": False,
                    "library_state": "empty", "history_embedded": True,
                    "render_size": [capture.width(), capture.height()],
                }
                window._settings()
                settings = window.settings
                if settings is None:
                    raise RuntimeError("The Settings page did not open.")
                if settings.busy:
                    settings.busy_changed.connect(
                        lambda busy: QTimer.singleShot(0, lambda: record_settings(report)) if not busy else None
                    )
                else:
                    record_settings(report)
            except Exception:
                window.jobs.close()
                app.exit(1)

        def record_settings(report):
            try:
                settings = window.settings
                capture = settings.sheet.grab()
                if (capture.isNull() or window.pages.currentWidget() is not settings
                        or settings.isWindow() or settings.window() is not window
                        or settings.tree.rowCount() != 0
                        or any(w.isVisible() and w is not window for w in app.topLevelWidgets())
                        or window.primary.height() != HOME_PICK_HEIGHT
                        or window.replace.height() != HOME_ACTION_HEIGHT
                        or window.primary.width() < HOME_PICK_WIDTH):
                    raise RuntimeError("The embedded Settings page or Home button size is wrong.")
                window.navigate_home()
                home_size = [window.primary.width(), window.primary.height()]
                window._account()  # Render only. There is no session, credentials or worker request.
                app.processEvents()
                login = window.login_page
                if (login is None or login.isWindow() or login.window() is not window
                        or window.pages.currentWidget() is not login or login.stage != "credentials"
                        or login.secret.text()
                        or any(w.isVisible() and w is not window for w in app.topLevelWidgets())
                        or len(window.wifi_toggle.toolTip().splitlines()) != 3):
                    raise RuntimeError("The embedded sign-in page or Wi-Fi hint didn't render.")
                login_capture = login.sheet.grab()
                if login_capture.isNull():
                    raise RuntimeError("The native sign-in sheet didn't paint.")
                login.cancel.click()
                if window.pages.currentWidget() is not window.home_page or window.busy:
                    raise RuntimeError("Rendering sign-in triggered an operation.")
                report.update(settings_embedded=True, settings_render_size=[capture.width(), capture.height()],
                              home_button_height=home_size[1], home_button_width=home_size[0],
                              login_embedded=True, login_render_size=[login_capture.width(), login_capture.height()],
                              wifi_hint_lines=3)
                with output.open("x", encoding="utf-8") as file:
                    json.dump(report, file, ensure_ascii=False, indent=2)
            except Exception:
                window.jobs.close()
                app.exit(1)
                return
            QTimer.singleShot(50, window.close)

        window.ready.connect(lambda: QTimer.singleShot(100, finish))
        QTimer.singleShot(10000, lambda: app.exit(2))
        window.show()
        result = app.exec()
        if result:
            window.jobs.close()
        return result


def main(args=None):
    args = list(sys.argv[1:] if args is None else args)
    if len(args) == 2 and args[0] == "--self-check":
        return self_check(Path(args[1]).resolve())
    app = make_app([sys.argv[0], *args])
    try:
        # Keep the existing DPAPI/catalog location and Rust keyring identifiers.
        window = MainWindow(Path(os.environ["LOCALAPPDATA"]) / "IPA Desk")
    except Exception:
        QMessageBox.critical(None, "Signflow", "Не удалось запустить Signflow. Проверьте доступ к каталогу приложения.")
        return 1
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
