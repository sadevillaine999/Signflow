"""Install events scoped to the current worker, including nested signing calls."""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from contextvars import ContextVar
from types import MappingProxyType
from typing import Any, Final, Literal, TypeAlias

_LOGGER: Final[logging.Logger] = logging.getLogger(__name__)

Stage: TypeAlias = Literal[
    "device",
    "unpack",
    "register",
    "sign",
    "pack",
    "services",
    "upload",
    "install",
    "verify",
    "local",
]
ProgressObserver: TypeAlias = Callable[[str, int | None], Any]

STAGES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "device": "Проверяем подключение к iPhone",
        "unpack": "Распаковываем IPA",
        "register": "Проверяем устройство в Apple",
        "sign": "Подписываем приложение",
        "pack": "Собираем подписанный IPA",
        "services": "Готовим передачу на iPhone",
        "upload": "Передаём на iPhone",
        "install": "iPhone устанавливает приложение",
        "verify": "Проверяем установленную версию",
        "local": "Передаём и устанавливаем приложение",
    }
)

observer: Final[ContextVar[ProgressObserver | None]] = ContextVar(
    "install_observer", default=None
)


def report(stage: str, percent: int | None = None) -> None:
    """Emit a validated install progress event to the active worker observer."""
    if not isinstance(stage, str) or stage not in STAGES:
        _LOGGER.warning("Ignoring unknown install progress stage: %r", stage)
        return
    if percent is not None and (type(percent) is not int or not 0 <= percent <= 100):
        _LOGGER.warning(
            "Ignoring invalid install progress percent %r for stage %r",
            percent,
            stage,
        )
        return
    callback = observer.get()
    if callback is None:
        return
    try:
        callback(stage, percent)
    except Exception:
        _LOGGER.exception("Progress observer callback failed for stage %r", stage)
