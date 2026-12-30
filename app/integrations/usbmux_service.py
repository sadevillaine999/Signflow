"""Lifecycle manager for Signflow's embedded pure-Rust usbmuxd daemon."""

from __future__ import annotations

import atexit
import ipaddress
import json
import logging
import os
import plistlib
import socket
import struct
import subprocess as _subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path
from queue import Empty, Queue
from threading import RLock, Thread
from types import SimpleNamespace
from typing import Any, Final, Literal
from xml.parsers.expat import ExpatError

from app.integrations import apple

subprocess: SimpleNamespace = SimpleNamespace(
    Popen=_subprocess.Popen,
    PIPE=_subprocess.PIPE,
    DEVNULL=_subprocess.DEVNULL,
    CREATE_NO_WINDOW=getattr(_subprocess, "CREATE_NO_WINDOW", 0),
    TimeoutExpired=_subprocess.TimeoutExpired,
)

_LOGGER: Final[logging.Logger] = logging.getLogger(__name__)
_DEFAULT_USBMUX_HOST: Final[str] = "127.0.0.1"
_DEFAULT_USBMUX_PORT: Final[int] = 27015
_MAX_USBMUX_REPLY: Final[int] = 1_048_576
_READY_TIMEOUT_SECS: Final[float] = 5.0

DaemonMode = Literal["none", "external", "embedded"]


def _valid_loopback_addr(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if text.startswith("["):
        host, sep, port_str = text[1:].partition("]:")
    else:
        host, sep, port_str = text.rpartition(":")
        if ":" in host:
            return None
    if not sep or not host or not port_str.isascii() or not port_str.isdigit():
        return None
    port = int(port_str)
    if not 0 < port <= 65535:
        return None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if not ip.is_loopback:
        return None
    return f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"


def _recv_exact_until(sock: socket.socket, size: int, deadline: float) -> bytes | None:
    buf = bytearray()
    while len(buf) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        sock.settimeout(remaining)
        chunk = sock.recv(size - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def probe_usbmux_server(
    host: str = _DEFAULT_USBMUX_HOST,
    port: int = _DEFAULT_USBMUX_PORT,
    timeout: float = 0.35,
) -> bool:
    """Verify host:port actually speaks usbmuxd plist protocol via ReadBUID."""
    try:
        body = plistlib.dumps({"MessageType": "ReadBUID"}, fmt=plistlib.FMT_XML)
        packet = struct.pack("<IIII", 16 + len(body), 1, 8, 1) + body
        deadline = time.monotonic() + max(0.05, timeout)
        with socket.create_connection((host, port), timeout=timeout) as sock:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            sock.settimeout(remaining)
            sock.sendall(packet)
            hdr = _recv_exact_until(sock, 16, deadline)
            if hdr is None:
                return False
            total_len = struct.unpack("<I", hdr[:4])[0]
            if not 16 <= total_len <= _MAX_USBMUX_REPLY:
                return False
            reply = _recv_exact_until(sock, total_len - 16, deadline)
            if reply is None:
                return False
        parsed = plistlib.loads(reply)
        buid = parsed.get("BUID") if isinstance(parsed, dict) else None
        return isinstance(buid, str) and bool(buid.strip())
    except (
        OSError,
        plistlib.InvalidFileException,
        ExpatError,
        struct.error,
        ValueError,
        TypeError,
        RecursionError,
        OverflowError,
    ):
        return False


def _read_ready_event_with_thread(
    stdout: Any, timeout: float = _READY_TIMEOUT_SECS
) -> tuple[dict[str, Any] | None, Thread | None]:
    if stdout is None:
        return None, None
    out: Queue[dict[str, Any] | None] = Queue(maxsize=1)

    def _worker() -> None:
        sent = False
        try:
            while True:
                line = stdout.readline(apple.MAX_LINE_BYTES + 1)
                if not line:
                    return
                if len(line) > apple.MAX_LINE_BYTES and not line.endswith(b"\n"):
                    while True:
                        chunk = stdout.readline(apple.MAX_LINE_BYTES)
                        if not chunk:
                            return
                        if chunk.endswith(b"\n"):
                            break
                    continue
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    parsed = json.loads(stripped)
                except (ValueError, UnicodeDecodeError):
                    continue
                if isinstance(parsed, dict):
                    out.put(parsed)
                    sent = True
                    return
        except (OSError, ValueError, RuntimeError):
            pass
        finally:
            if not sent:
                try:
                    out.put_nowait(None)
                except Exception:
                    pass

    thread = Thread(target=_worker, daemon=True)
    thread.start()
    try:
        return out.get(timeout=timeout), thread
    except Empty:
        return None, thread


def _read_ready_event(stdout: Any, timeout: float = _READY_TIMEOUT_SECS) -> dict[str, Any] | None:
    event, _thread = _read_ready_event_with_thread(stdout, timeout=timeout)
    return event


def _drain_stdout(stdout: Any) -> None:
    if stdout is None:
        return

    def _drain() -> None:
        try:
            while stdout.readline(apple.MAX_LINE_BYTES):
                pass
        except (OSError, ValueError):
            pass

    Thread(target=_drain, daemon=True).start()


class EmbeddedUsbmux:
    """Supervises Signflow's embedded ipa-account.exe --usbmux-daemon process."""

    def __init__(
        self,
        *,
        executable_fn: Callable[[], Path] | None = None,
        bind_addr: str | None = None,
        lockdown_dir: Path | None = None,
        no_usb: bool = False,
        check_external: bool = True,
        probe_fn: Callable[[str, int], bool] | None = None,
    ) -> None:
        self._lock: RLock = RLock()
        self._start_lock: RLock = RLock()
        self._executable_fn: Callable[[], Path] | None = executable_fn
        self._bind_addr: str | None = bind_addr
        self._lockdown_dir: Path | None = lockdown_dir
        self._no_usb: bool = no_usb
        self._check_external: bool = check_external
        self._probe_fn: Callable[[str, int], bool] = probe_fn or probe_usbmux_server
        self.process: subprocess.Popen[bytes] | None = None
        self._job_handle: int | None = None
        self._addr: str | None = None
        self._mode: DaemonMode = "none"

    def _terminate(
        self,
        proc: Any,
        job_handle: int | None,
        reader_thread: Thread | None = None,
    ) -> None:
        stdin = getattr(proc, "stdin", None)
        if stdin is not None:
            try:
                stdin.close()
            except (OSError, ValueError):
                pass
        poll = getattr(proc, "poll", None)
        running = callable(poll) and poll() is None
        if running:
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                try:
                    proc.terminate()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=2)
                except (OSError, subprocess.TimeoutExpired):
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    try:
                        proc.wait(timeout=2)
                    except (OSError, subprocess.TimeoutExpired):
                        pass
            except OSError:
                pass
        apple._close_job_handle(job_handle)
        if isinstance(reader_thread, Thread) and reader_thread is not threading.current_thread():
            reader_thread.join(timeout=2)
        stdout = getattr(proc, "stdout", None)
        if stdout is not None and (
            not isinstance(reader_thread, Thread) or not reader_thread.is_alive()
        ):
            try:
                stdout.close()
            except (OSError, ValueError):
                pass

    def _clear_locked(self) -> None:
        proc = self.process
        job_handle = self._job_handle
        self.process = None
        self._job_handle = None
        self._addr = None
        self._mode = "none"
        if proc is not None:
            self._terminate(proc, job_handle)
        else:
            apple._close_job_handle(job_handle)

    def is_embedded_running(self) -> bool:
        with self._lock:
            return (
                self._mode == "embedded"
                and self.process is not None
                and self.process.poll() is None
            )

    def active_address(self) -> str | None:
        with self._lock:
            if self._mode == "embedded":
                if self.process is not None and self.process.poll() is not None:
                    self._clear_locked()
                    return None
                return self._addr
            return self._addr

    def subprocess_env(self) -> dict[str, str] | None:
        with self._lock:
            addr = self.active_address()
            use_custom_addr = (
                self._mode == "embedded"
                and addr is not None
                and addr != f"{_DEFAULT_USBMUX_HOST}:{_DEFAULT_USBMUX_PORT}"
            )
            has_lockdown = self._lockdown_dir is not None
            if not use_custom_addr and not has_lockdown:
                return None
            env = dict(os.environ)
            if use_custom_addr and addr is not None:
                env["SIGNFLOW_USBMUX_ADDR"] = addr
            if self._lockdown_dir is not None:
                env["SIGNFLOW_LOCKDOWN_DIR"] = str(self._lockdown_dir)
            return env

    def ensure_running(self) -> str | None:
        with self._start_lock:
            with self._lock:
                if (
                    self._mode == "embedded"
                    and self.process is not None
                    and self.process.poll() is None
                    and self._addr
                ):
                    return self._addr
                if self.process is not None:
                    self._clear_locked()
                check_external = self._check_external
                probe_fn = self._probe_fn
                executable_fn = self._executable_fn or apple.executable
                bind_addr = self._bind_addr
                lockdown_dir = self._lockdown_dir
                no_usb = self._no_usb

            if check_external and probe_fn(_DEFAULT_USBMUX_HOST, _DEFAULT_USBMUX_PORT):
                with self._lock:
                    self._mode = "external"
                    self._addr = f"{_DEFAULT_USBMUX_HOST}:{_DEFAULT_USBMUX_PORT}"
                    return self._addr

            exe = executable_fn()
            if not exe.is_file():
                _LOGGER.debug("ipa-account.exe not found at %s for embedded usbmuxd", exe)
                with self._lock:
                    self._mode = "none"
                    self._addr = None
                return None

            env: dict[str, str] | None = None
            if (
                bind_addr is not None
                or lockdown_dir is not None
                or no_usb
            ):
                env = dict(os.environ)
                if bind_addr is not None:
                    env["SIGNFLOW_USBMUX_BIND"] = bind_addr
                if lockdown_dir is not None:
                    env["SIGNFLOW_LOCKDOWN_DIR"] = str(lockdown_dir)
                if no_usb:
                    env["SIGNFLOW_USBMUX_NO_USB"] = "1"

            try:
                proc: subprocess.Popen[bytes] = subprocess.Popen(
                    [str(exe), "--usbmux-daemon"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    env=env,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except OSError:
                _LOGGER.warning("Failed to start embedded usbmuxd daemon")
                with self._lock:
                    self._mode = "none"
                    self._addr = None
                return None

            job_handle = apple._assign_kill_on_close(proc)
            event, ready_thread = _read_ready_event_with_thread(getattr(proc, "stdout", None))
            ready_addr = (
                _valid_loopback_addr(event.get("addr"))
                if isinstance(event, dict) and event.get("event") == "ready"
                else None
            )
            if ready_addr is None or proc.poll() is not None:
                self._terminate(proc, job_handle, ready_thread)
                with self._lock:
                    self._mode = "none"
                    self._addr = None
                return None

            _drain_stdout(getattr(proc, "stdout", None))
            with self._lock:
                self.process = proc
                self._job_handle = job_handle
                self._addr = ready_addr
                self._mode = "embedded"
                return self._addr

    def stop(self) -> None:
        with self._lock:
            self._clear_locked()


_DEFAULT_MANAGER: Final[EmbeddedUsbmux] = EmbeddedUsbmux()


def ensure_running() -> str | None:
    return _DEFAULT_MANAGER.ensure_running()


def stop() -> None:
    _DEFAULT_MANAGER.stop()


def active_address() -> str | None:
    return _DEFAULT_MANAGER.active_address()


def is_embedded_running() -> bool:
    return _DEFAULT_MANAGER.is_embedded_running()


def subprocess_env() -> dict[str, str] | None:
    return _DEFAULT_MANAGER.subprocess_env()


atexit.register(stop)
