import json
import subprocess
import sys
from pathlib import Path
from queue import Empty, Queue
from tempfile import TemporaryDirectory
from threading import Thread

from . import usb
from .history import expiration
from .ipa import Metadata, read_ipa
from .signing import unpack


def executable():
    if getattr(sys, "frozen", False):
        return Path(sys._MEIPASS) / "ipa-account.exe"
    return (
        Path(__file__).resolve().parents[1]
        / "apple"
        / "target"
        / "debug"
        / "ipa-account.exe"
    )


class Session:
    def __init__(self):
        self.events = Queue()
        self.process = subprocess.Popen(
            [str(executable())],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        Thread(target=self._read, daemon=True).start()
        self.team = None

    def _read(self):
        for line in self.process.stdout:
            try:
                self.events.put(json.loads(line))
            except ValueError:
                break
        self.events.put({"event": "closed"})

    def exchange(self, request, timeout=120):
        try:
            self.process.stdin.write(json.dumps(request).encode() + b"\n")
            self.process.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            self.close()
            raise ValueError("Сеанс прерван. Войдите снова.") from exc
        try:
            event = self.events.get(timeout=timeout)
        except Empty as exc:
            self.close()
            raise ValueError("Истекло время ожидания ответа Apple.") from exc
        if event["event"] in ("closed", "error"):
            signed_in = bool(self.team)
            self.close()
            raise ValueError(
                "Не удалось войти. Проверьте сеть, данные аккаунта и доступ к Apple Developer."
                if not signed_in
                else "Не удалось подписать или установить приложение. Проверьте подключение и лимиты команды."
            )
        if event["event"] == "ready":
            self.team = event["team"]
        return event

    def install(self, path, udid):
        if not self.team:
            raise ValueError("Сначала войдите в Apple ID.")
        phone = usb.device()
        if not phone or phone["Udid"] != udid:
            raise ValueError("iPhone отключён или заменён.")
        with TemporaryDirectory() as folder:
            meta = read_ipa(path)
            bundle = unpack(path, Path(folder), allow_nested=True)
            reply = self.exchange(
                {"action": "install", "path": str(bundle), "udid": udid}, 1800
            )
            if reply["event"] != "installed":
                raise ValueError("Установка не подтверждена.")
            expires = expiration(bundle)
        usb.confirm(
            udid,
            Metadata(
                meta.name, f"{meta.bundle_id}.{self.team}", meta.version, meta.build
            ),
        )
        return meta, expires

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()
        try:
            self.process.stdin.close()
        except BrokenPipeError:
            pass
        self.process.stdout.close()
        self.team = None
