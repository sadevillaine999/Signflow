import os
from pathlib import Path
from time import monotonic, sleep

import pytest

# Never open a native window, start USB utilities, or load a real profile in tests.
os.environ["QT_QPA_PLATFORM"] = "offscreen"
if os.name == "nt":
    os.environ.setdefault("QT_QPA_FONTDIR", str(Path(os.environ["WINDIR"]) / "Fonts"))

from PySide6.QtGui import QFontDatabase

from desktop import make_app
from app.ui.main_window import MainWindow


@pytest.fixture(scope="session")
def qapp():
    app = make_app(["Signflow tests"])
    app.setQuitOnLastWindowClosed(False)
    if os.name == "nt":
        fonts = Path(os.environ["WINDIR"]) / "Fonts"
        for name in ("segoeui.ttf", "seguisb.ttf", "segoeuib.ttf", "arial.ttf", "arialbd.ttf", "georgia.ttf", "georgiai.ttf"):
            if (fonts / name).is_file():
                QFontDatabase.addApplicationFont(str(fonts / name))
    return app


@pytest.fixture
def pump(qapp):
    def wait(predicate, timeout=7):
        until = monotonic() + timeout
        while not predicate() and monotonic() < until:
            qapp.processEvents()
            sleep(.011)
        assert predicate(), "Qt state did not settle within the timeout"
        qapp.processEvents()
    return wait


@pytest.fixture
def native(qapp, pump, tmp_path):
    windows = []

    def window(**kwargs):
        monitor = kwargs.pop("monitor_device", False)
        restore = kwargs.pop("restore_saved", False)
        result = MainWindow(tmp_path / ("profile-" + str(len(windows))), monitor_device=monitor, restore_saved=restore, **kwargs)
        windows.append(result)
        result.show()
        pump(lambda: result.catalog_loaded and not result.busy)
        return result

    yield window

    for window in windows:
        if window.library:
            window.library.reject()
        if window.settings:
            pump(lambda: not window.settings.busy)
            window.settings.reject()
        if window.cert_dialog:
            window.cert_dialog.reject()
        pump(lambda: not window.busy)
        window.close()
        pump(lambda: window._exit_ready)
        window.deleteLater()
        qapp.processEvents()
