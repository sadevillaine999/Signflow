"""Install events scoped to the current worker, including nested signing calls."""
from contextvars import ContextVar

STAGES = {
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

observer = ContextVar("install_observer", default=None)


def report(stage, percent=None):
    callback = observer.get()
    if callback is not None:
        callback(stage, percent)
