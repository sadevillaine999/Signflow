"""Serial background jobs; completions are always called by the Qt GUI thread."""

from __future__ import annotations

import json
import plistlib
import weakref
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from threading import Lock
from typing import Any, TypeVar

from PySide6.QtCore import QObject, Qt, Signal

T = TypeVar("T")


def _notify_done(
    jobs_ref: weakref.ref[Jobs], finished: Future[Any]
) -> None:
    try:
        target = jobs_ref()
        if target is None or target.is_closed():
            return
        target.completed.emit(finished)
    except (RuntimeError, AttributeError, TypeError):
        pass


def _close_on_destroy(jobs_ref: weakref.ref[Jobs]) -> None:
    target = jobs_ref()
    if target is not None:
        target.close(wait=False)


class Jobs(QObject):
    completed = Signal(object)

    def __init__(self, parent: QObject | None) -> None:
        super().__init__(parent)
        self._lock: Lock = Lock()
        self._closed: bool = False
        self.executor: ThreadPoolExecutor = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="signflow"
        )
        self.pending: dict[Future[Any], Callable[[Future[Any]], Any]] = {}
        self.completed.connect(self._receive, Qt.ConnectionType.QueuedConnection)
        jobs_ref = weakref.ref(self)
        self.destroyed.connect(lambda *_: _close_on_destroy(jobs_ref))
        if parent is not None:
            parent.destroyed.connect(lambda *_: _close_on_destroy(jobs_ref))

    def is_closed(self) -> bool:
        with self._lock:
            return self._closed

    def run(
        self,
        work: Callable[[], T],
        done: Callable[[Future[T]], Any],
    ) -> Future[T]:
        with self._lock:
            if self._closed:
                raise RuntimeError("Очередь фоновых задач уже остановлена.")
            future = self.executor.submit(work)
            self.pending[future] = done
        jobs_ref = weakref.ref(self)
        future.add_done_callback(
            lambda finished: _notify_done(jobs_ref, finished)
        )
        return future

    def _receive(self, future: Future[Any]) -> None:
        with self._lock:
            if self._closed:
                self.pending.pop(future, None)
                return
            done = self.pending.pop(future, None)
        if done is not None:
            done(future)

    def close(self, *, wait: bool = True) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self.pending.clear()
        self.executor.shutdown(wait=wait, cancel_futures=True)


def error_message(exc: BaseException, fallback: str) -> str:
    # Internal exceptions (including SQL parameters, parsers, and codecs) are not shown to users.
    if isinstance(exc, ValueError) and not isinstance(
        exc, (UnicodeError, json.JSONDecodeError, plistlib.InvalidFileException)
    ):
        return str(exc) or fallback
    if isinstance(exc, FileNotFoundError):
        return (
            "Не удалось открыть файл. Проверьте, что он не перемещён, и выберите его заново."
        )
    if isinstance(exc, PermissionError):
        text = str(exc).strip()
        if (
            exc.errno is None
            and text
            and "\\" not in text
            and "/" not in text
            and ":" not in text
        ):
            return text
        return "Нет доступа к файлу. Проверьте его права и попробуйте снова."
    return fallback
