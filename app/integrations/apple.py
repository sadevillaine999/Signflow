import json
import re
import subprocess
import sys
from time import monotonic
from app.progress import report, STAGES
from pathlib import Path
from queue import Empty, Queue
from tempfile import TemporaryDirectory
from threading import Thread

from app.integrations import usb
from app.storage.history import expiration
from app.packages.ipa import Metadata, read_ipa
from app.packages.signing import unpack


def executable():
    if getattr(sys, "frozen", False):
        return Path(sys._MEIPASS) / "ipa-account.exe"
    return (
        Path(__file__).resolve().parents[2]
        / "apple"
        / "target"
        / "debug"
        / "ipa-account.exe"
    )


def failure_message(event, signed_in):
    if event["event"] == "closed":
        return "Неожиданно завершился компонент подписи. Войдите снова."
    message = "Не удалось войти. Проверьте сеть и данные Apple ID."
    if signed_in:
        message = {
            **usb.TRANSFER_ERRORS,
            "certificate_limit": "Apple сообщила о лимите сертификатов. Откройте «Сертификаты» и проверьте список.",
            "changed": "Список изменился. Откройте «Сертификаты» ещё раз.",
            "revocation": "Отзыв не подтверждён. Проверьте список сертификатов.",
            "lookup": "Не удалось проверить сертификаты Apple. Запрос на выпуск не отправлен.",
            "pending": "Выпуск сертификата пока не подтверждён. Повторите проверку позже. Новый запрос заблокирован.",
            "submission": "Не удалось подтвердить выпуск сертификата. Проверьте список сертификатов.",
            "busy": "Подпись занята. Проверьте другие окна Signflow.",
            "certificate": "Не удалось получить сертификат разработчика.",
            "usb": "Нет связи с iPhone. Разблокируйте его и проверьте USB.",
            "profile": "Не удалось получить профиль установки от Apple.",
            "bundle": "Не удалось подготовить содержимое IPA для подписи.",
            "sign": "Ошибка подписи приложения. Передача на iPhone не началась.",
            "prepare": "Сбой при подготовке устройства или приложения к установке.",
        }.get(
            event.get("reason"),
            "Не удалось установить приложение. Компонент подписи не сообщил причину.",
        )
    code = event.get("code")
    if type(code) is int or (
        isinstance(code, str) and re.fullmatch(r"0xe8[0-9a-f]{6}", code)
    ):
        message += f" Код ошибки {code}."
    return message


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
        installing = request.get("action") == "install"
        try:
            self.process.stdin.write(json.dumps(request).encode() + b"\n")
            self.process.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            self.close()
            if installing:
                raise usb.InstallOutcomeUnknown() from exc
            raise ValueError("Сеанс прерван. Войдите снова.") from exc
        try:
            deadline = monotonic() + timeout
            while True:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise Empty
                event = self.events.get(timeout=remaining)
                if not installing or not isinstance(event, dict) or event.get("event") != "progress":
                    break
                stage = event.get("stage")
                percent = event.get("percent")
                if not isinstance(stage, str) or stage not in STAGES:
                    break
                if stage == "upload" and (type(percent) is not int or not 0 <= percent <= 100):
                    break
                report(stage, percent if stage == "upload" else None)
        except Empty as exc:
            self.close()
            if installing:
                raise usb.InstallOutcomeUnknown() from exc
            raise ValueError("Истекло время ожидания ответа Apple.") from exc
        if installing and (not isinstance(event, dict) or event.get("event") not in
                           ("installed", "install_failed", "closed", "error")):
            self.close()
            raise usb.InstallOutcomeUnknown()
        if event["event"] == "install_failed":
            if installing and event.get("install_state") == "rejected":
                raise ValueError(usb.rejection_message(event))
            if installing and event.get("install_state") != "not_dispatched":
                raise usb.InstallOutcomeUnknown()
            message = failure_message(event, bool(self.team))
            if installing:
                message += " " + usb.INSTALL_NOT_DISPATCHED
            raise ValueError(message)
        if event["event"] in ("closed", "error"):
            signed_in = bool(self.team)
            self.close()
            if installing:
                raise usb.InstallOutcomeUnknown()
            raise ValueError(failure_message(event, signed_in))
        if event["event"] == "ready":
            self.team = event["team"]
        return event

    def certificates(self):
        if not self.team:
            raise ValueError("Сначала войдите в Apple ID.")
        event = self.exchange({"action": "certificates"})
        if event.get("event") != "certificates":
            raise ValueError("Не удалось проверить сертификаты.")
        return event

    def clear_pending(self, pending):
        event = self.exchange({"action": "clear_pending", "pending": pending})
        if event["event"] != "cleared":
            raise ValueError("Не удалось сбросить ожидание выпуска.")

    def revoke_certificate(self, serial):
        event = self.exchange(
            {
                "action": "revoke_certificate",
                "serial": serial,
                "team": self.team,
                "confirmed": True,
            }
        )
        if event["event"] != "revoked":
            raise ValueError("Отзыв не подтверждён. Проверьте список сертификатов.")

    def install(self, path, udid, *, transport=None, device_id=None):
        if not self.team:
            raise ValueError("Сначала войдите в Apple ID.")
        route = "USB" if transport is None else transport
        report("device")
        phone = usb.routed_phone(udid, route, device_id=device_id)
        if not phone or phone["Udid"] != udid:
            raise ValueError("iPhone отключён или заменён.")
        connected_id = phone.get("MuxDeviceID", device_id)
        with TemporaryDirectory() as folder:
            report("unpack")
            meta = read_ipa(path)
            bundle = unpack(path, Path(folder), allow_nested=True)
            signed = Metadata(meta.name, f"{meta.bundle_id}.{self.team}", meta.version, meta.build)
            req = {"action": "install", "path": str(bundle),
                   **usb.transport_request(udid, route, signed, connected_id)}
            reply = self.exchange(req, 1800)
            usb.require_confirmed(reply, udid, route, connected_id, installing=True)
            expires = expiration(bundle)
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
