"""Serial background jobs; completions are always called by the Qt GUI thread."""

from concurrent.futures import ThreadPoolExecutor

from PySide6.QtCore import QObject, QTimer


class Jobs(QObject):
    def __init__(self, parent):
        super().__init__(parent)
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="signflow")
        self.pending = {}
        self.timer = QTimer(self)
        self.timer.setInterval(22)
        self.timer.timeout.connect(self._receive)

    def run(self, work, done):
        future = self.executor.submit(work)
        self.pending[future] = done
        self.timer.start()

    def _receive(self):
        for future, done in tuple(self.pending.items()):
            if future.done():
                self.pending.pop(future)
                done(future)
        if not self.pending:
            self.timer.stop()

    def close(self):
        self.timer.stop()
        self.executor.shutdown(wait=True, cancel_futures=True)


def error_message(exc, fallback):
    # Internal exceptions (including SQL parameters) are not shown to users.
    if isinstance(exc, ValueError):
        return str(exc) or fallback
    if isinstance(exc, FileNotFoundError):
        return "Не удалось открыть файл. Проверьте, что он не перемещён, и выберите его заново."
    if isinstance(exc, PermissionError):
        return "Нет доступа к файлу. Проверьте его права и попробуйте снова."
    return fallback
