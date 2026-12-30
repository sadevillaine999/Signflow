"""Subprocess IPC session with ipa-account.exe."""

from __future__ import annotations

import ctypes
import json
import logging
import os
import re
import subprocess as _subprocess
import sys
import threading
from collections.abc import Mapping
from ctypes import wintypes
from pathlib import Path
from queue import Empty, Queue
from tempfile import TemporaryDirectory
from threading import RLock, Thread
from time import monotonic
from types import SimpleNamespace
from typing import Any, Final

subprocess: SimpleNamespace = SimpleNamespace(
    Popen=_subprocess.Popen,
    PIPE=_subprocess.PIPE,
    DEVNULL=_subprocess.DEVNULL,
    CREATE_NO_WINDOW=getattr(_subprocess, "CREATE_NO_WINDOW", 0),
    TimeoutExpired=_subprocess.TimeoutExpired,
)

from app.integrations import usb
from app.packages.ipa import Metadata, read_ipa
from app.packages.signing import unpack
from app.progress import STAGES, report
from app.storage.history import expiration

_LOGGER: Final[logging.Logger] = logging.getLogger(__name__)
MAX_LINE_BYTES: Final[int] = 1_048_576
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: Final[int] = 9
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: Final[int] = 0x2000


if os.name == "nt":
    class _JobBasicLimitInfo(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IoCounters(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JobExtendedLimitInfo(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JobBasicLimitInfo),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _kernel32: ctypes.WinDLL | None = ctypes.WinDLL("kernel32", use_last_error=True)
    _create_job_object: Any = _kernel32.CreateJobObjectW
    _create_job_object.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR)
    _create_job_object.restype = wintypes.HANDLE

    _set_job_info: Any = _kernel32.SetInformationJobObject
    _set_job_info.argtypes = (
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    )
    _set_job_info.restype = wintypes.BOOL

    _assign_job: Any = _kernel32.AssignProcessToJobObject
    _assign_job.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    _assign_job.restype = wintypes.BOOL

    _close_handle: Any = _kernel32.CloseHandle
    _close_handle.argtypes = (wintypes.HANDLE,)
    _close_handle.restype = wintypes.BOOL
else:
    _kernel32 = None
    _create_job_object = None
    _set_job_info = None
    _assign_job = None
    _close_handle = None


def _close_job_handle(handle: int | None) -> None:
    if handle and _close_handle is not None:
        try:
            _close_handle(wintypes.HANDLE(handle))
        except OSError:
            pass


def _assign_kill_on_close(process: object) -> int | None:
    if (
        _create_job_object is None
        or _set_job_info is None
        or _assign_job is None
    ):
        return None
    raw_proc_handle = getattr(process, "_handle", None)
    if type(raw_proc_handle) is not int or raw_proc_handle <= 0:
        return None
    job = _create_job_object(None, None)
    if not job:
        return None
    info = _JobExtendedLimitInfo()
    info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not _set_job_info(
        job,
        _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
        ctypes.byref(info),
        ctypes.sizeof(info),
    ):
        _close_job_handle(int(job))
        return None
    if not _assign_job(job, wintypes.HANDLE(raw_proc_handle)):
        _close_job_handle(int(job))
        return None
    return int(job)


def executable() -> Path:
    if getattr(sys, "frozen", False):
        base = getattr(sys, "_MEIPASS", None)
        root = Path(base) if base else Path(sys.executable).resolve().parent
        return root / "ipa-account.exe"
    target = Path(__file__).resolve().parents[2] / "apple" / "target"
    for profile in ("release", "debug"):
        candidate = target / profile / "ipa-account.exe"
        if candidate.is_file():
            return candidate
    return target / "release" / "ipa-account.exe"


def failure_message(event: Mapping[str, Any], signed_in: bool) -> str:
    if event.get("event") == "closed":
        return "Неожиданно завершился компонент подписи. Войдите снова."
    message = "Не удалось войти. Проверьте сеть и данные Apple ID."
    if signed_in:
        reason = event.get("reason")
        reason_key = reason if isinstance(reason, str) else ""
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
            reason_key,
            "Не удалось установить приложение. Компонент подписи не сообщил причину.",
        )
    code = event.get("code")
    if type(code) is int or (
        isinstance(code, str) and re.fullmatch(r"0xe8[0-9a-f]{6}", code)
    ):
        message += f" Код ошибки {code}."
    return message


class Session:
    def __init__(self) -> None:
        from app.integrations import usbmux_service

        self._lock: RLock = RLock()
        self._exchange_lock: RLock = RLock()
        self._closed: bool = False
        self._job_handle: int | None = None
        self.events: Queue[dict[str, Any]] = Queue()
        env = usbmux_service.subprocess_env()
        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.DEVNULL,
            "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0),
        }
        if env is not None:
            popen_kwargs["env"] = env
        self.process: subprocess.Popen[bytes] = subprocess.Popen(
            [str(executable())],
            **popen_kwargs,
        )
        self._job_handle = _assign_kill_on_close(self.process)
        self.team: str | None = None
        self._reader: Thread | None = Thread(target=self._read, daemon=True)
        try:
            self._reader.start()
        except Exception:
            self.close()
            raise

    def _ensure_rlock(self, attr: str) -> RLock:
        lock = self.__dict__.get(attr)
        if lock is None:
            lock = RLock()
            self.__dict__[attr] = lock
        return lock

    def _ensure_lock(self) -> RLock:
        return self._ensure_rlock("_lock")

    def _ensure_exchange_lock(self) -> RLock:
        return self._ensure_rlock("_exchange_lock")

    def _read(self) -> None:
        stdout = getattr(self.process, "stdout", None)
        try:
            if stdout is None:
                return
            while True:
                line = stdout.readline(MAX_LINE_BYTES + 1)
                if not line:
                    break
                if len(line) > MAX_LINE_BYTES and not line.endswith(b"\n"):
                    _LOGGER.warning("Skipping oversized stdout line (>%d bytes)", MAX_LINE_BYTES)
                    while True:
                        chunk = stdout.readline(MAX_LINE_BYTES)
                        if not chunk or chunk.endswith(b"\n"):
                            break
                    continue
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    parsed = json.loads(stripped)
                except (ValueError, UnicodeDecodeError):
                    _LOGGER.debug("Skipping non-JSON line from ipa-account stdout")
                    continue
                if isinstance(parsed, dict):
                    self.events.put(parsed)
        except (OSError, ValueError):
            pass
        finally:
            self.events.put({"event": "closed"})

    def exchange(
        self, request: Mapping[str, Any], timeout: float = 120
    ) -> dict[str, Any]:
        with self._ensure_exchange_lock():
            return self._exchange_serialized(request, timeout)

    def _exchange_serialized(
        self, request: Mapping[str, Any], timeout: float = 120
    ) -> dict[str, Any]:
        installing = request.get("action") == "install"
        payload = json.dumps(request).encode("utf-8") + b"\n"
        with self._ensure_lock():
            if self.__dict__.get("_closed", False):
                if installing:
                    raise usb.InstallOutcomeUnknown()
                raise ValueError("Сеанс прерван. Войдите снова.")
            process = getattr(self, "process", None)
            stdin = getattr(process, "stdin", None) if process is not None else None
            poll = getattr(process, "poll", None) if process is not None else None
            exited = callable(poll) and type(poll()) is int
            bad_pipe = (
                process is None
                or exited
                or stdin is None
                or getattr(stdin, "closed", False) is True
            )
        if bad_pipe:
            self.close()
            if installing:
                raise usb.InstallOutcomeUnknown()
            raise ValueError("Сеанс прерван. Войдите снова.")
        assert stdin is not None
        try:
            stdin.write(payload)
            stdin.flush()
        except (BrokenPipeError, OSError, ValueError) as exc:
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
                if not isinstance(event, dict) or not isinstance(
                    event.get("event"), str
                ):
                    self.close()
                    if installing:
                        raise usb.InstallOutcomeUnknown()
                    raise ValueError("Компонент подписи вернул неверный ответ.")
                if not installing or event.get("event") != "progress":
                    break
                stage = event.get("stage")
                percent = event.get("percent")
                if not isinstance(stage, str) or stage not in STAGES:
                    break
                if stage == "upload" and (
                    type(percent) is not int or not 0 <= percent <= 100
                ):
                    break
                report(stage, percent if stage == "upload" else None)
        except Empty as exc:
            self.close()
            if installing:
                raise usb.InstallOutcomeUnknown() from exc
            raise ValueError("Истекло время ожидания ответа Apple.") from exc

        if installing and event.get("event") not in (
            "installed",
            "install_failed",
            "closed",
            "error",
        ):
            self.close()
            raise usb.InstallOutcomeUnknown()
        if event["event"] == "install_failed":
            if installing and event.get("install_state") == "rejected":
                raise ValueError(usb.rejection_message(event))
            if installing and event.get("install_state") != "not_dispatched":
                raise usb.InstallOutcomeUnknown()
            with self._ensure_lock():
                signed_in = bool(self.team)
            message = failure_message(event, signed_in)
            if installing:
                message += " " + usb.INSTALL_NOT_DISPATCHED
            raise ValueError(message)
        if event["event"] in ("closed", "error"):
            with self._ensure_lock():
                signed_in = bool(self.team)
            self.close()
            if installing:
                raise usb.InstallOutcomeUnknown()
            raise ValueError(failure_message(event, signed_in))
        if event["event"] == "ready":
            team = event.get("team")
            if not isinstance(team, str) or not team:
                self.close()
                raise ValueError("Компонент подписи не сообщил команду Apple.")
            with self._ensure_lock():
                if self.__dict__.get("_closed", False):
                    raise ValueError("Сеанс прерван. Войдите снова.")
                self.team = team
        return event

    def certificates(self) -> dict[str, Any]:
        with self._ensure_lock():
            team = self.team
        if not team:
            raise ValueError("Сначала войдите в Apple ID.")
        event = self.exchange({"action": "certificates"})
        if event.get("event") != "certificates":
            raise ValueError("Не удалось проверить сертификаты.")
        return event

    def clear_pending(self, pending: str) -> dict[str, Any]:
        with self._ensure_lock():
            team = self.team
        if not team:
            raise ValueError("Сначала войдите в Apple ID.")
        event = self.exchange({"action": "clear_pending", "pending": pending})
        if event.get("event") != "cleared":
            raise ValueError("Не удалось сбросить ожидание выпуска.")
        return event

    def revoke_certificate(self, serial: str) -> dict[str, Any]:
        with self._ensure_lock():
            team = self.team
        if not team:
            raise ValueError("Сначала войдите в Apple ID.")
        event = self.exchange(
            {
                "action": "revoke_certificate",
                "serial": serial,
                "team": team,
                "confirmed": True,
            }
        )
        if event.get("event") != "revoked":
            raise ValueError("Отзыв не подтверждён. Проверьте список сертификатов.")
        return event

    def install(
        self,
        path: Path,
        udid: str,
        *,
        transport: str | None = None,
        device_id: int | None = None,
    ) -> tuple[Metadata, str | None]:
        with self._ensure_lock():
            team = self.team
        if not team:
            raise ValueError("Сначала войдите в Apple ID.")
        route = "USB" if transport is None else transport
        report("device")
        phone = usb.routed_phone(udid, route, device_id=device_id)
        if not phone or phone["Udid"] != udid:
            raise ValueError("iPhone отключён или заменён.")
        connected_id = phone.get("MuxDeviceID", device_id)
        exe_path = executable()
        if not exe_path.is_file() and getattr(sys, "frozen", False):
            raise usb.DeviceProbeError("helper", usb.TRANSFER_ERRORS["helper"])
        with TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            report("unpack")
            meta = read_ipa(path)
            bundle = unpack(path, Path(folder), allow_nested=True)
            signed = Metadata(
                meta.name, f"{meta.bundle_id}.{team}", meta.version, meta.build
            )
            req: dict[str, Any] = {
                "action": "install",
                "path": str(bundle),
                **usb.transport_request(udid, route, signed, connected_id),
            }
            reply = self.exchange(req, 1800)
            usb.require_confirmed(reply, udid, route, connected_id, installing=True)
            expires = expiration(bundle)
        return meta, expires

    def close(self) -> None:
        with self._ensure_lock():
            if self.__dict__.get("_closed", False):
                return
            self.__dict__["_closed"] = True
            self.team = None
            process = self.__dict__.get("process")
            reader = self.__dict__.get("_reader")
            job_handle = self.__dict__.get("_job_handle")
            self.__dict__["_job_handle"] = None

        if process is not None:
            poll = getattr(process, "poll", None)
            running = callable(poll) and poll() is None
            if running:
                try:
                    process.terminate()
                except OSError:
                    pass
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:
                        process.kill()
                    except OSError:
                        pass
                    _close_job_handle(job_handle if type(job_handle) is int else None)
                    job_handle = None
                    try:
                        process.wait(timeout=2)
                    except (OSError, subprocess.TimeoutExpired):
                        pass
                except OSError:
                    pass
            else:
                wait = getattr(process, "wait", None)
                if callable(wait):
                    try:
                        wait(timeout=2)
                    except (OSError, subprocess.TimeoutExpired):
                        pass

        _close_job_handle(job_handle if type(job_handle) is int else None)

        if (
            isinstance(reader, Thread)
            and reader is not threading.current_thread()
        ):
            reader.join(timeout=3)

        stdout = getattr(process, "stdout", None) if process is not None else None
        if stdout is not None and (
            not isinstance(reader, Thread) or not reader.is_alive()
        ):
            try:
                stdout.close()
            except (OSError, ValueError):
                pass

        stdin = getattr(process, "stdin", None) if process is not None else None
        if stdin is not None:
            try:
                stdin.close()
            except (OSError, ValueError, RuntimeError):
                pass
