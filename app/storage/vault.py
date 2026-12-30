from __future__ import annotations

import json
import os
import stat
from collections.abc import Mapping
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Final, TypedDict

import pywintypes
import win32crypt

from app.packages.archive import _win_long_path, is_reparse_point, reject_reparse_ancestors

_CRYPTPROTECT_UI_FORBIDDEN: Final[int] = 1
_DESCRIPTION: Final[str] = "IPA Desk"
_MAX_VAULT_BYTES: Final[int] = 64 * 1024
_MAX_UINT64: Final[int] = (1 << 64) - 1
_GENERIC_READ_ERROR: Final[str] = "Не удалось прочитать сохранённый сеанс Windows."
_CORRUPT_SESSION_ERROR: Final[str] = "Сохранённый сеанс недоступен. Войдите снова."


class ResumePayload(TypedDict):
    token: str
    adsid: str
    duration: int
    expiry: int


class VaultSession(TypedDict):
    email: str
    resume: ResumePayload
    team: str


def _validate_session(email: object, resume: object, team: object) -> VaultSession:
    if not isinstance(email, str) or not email.strip():
        raise ValueError("Некорректный адрес учётной записи.")
    if not isinstance(team, str) or not team.strip():
        raise ValueError("Некорректный идентификатор команды.")
    if not isinstance(resume, Mapping):
        raise ValueError("Некорректные данные возобновления сеанса.")

    token = resume.get("token")
    adsid = resume.get("adsid")
    duration = resume.get("duration")
    expiry = resume.get("expiry")

    if not isinstance(token, str) or not token.strip():
        raise ValueError("Некорректный токен сеанса.")
    if not isinstance(adsid, str) or not adsid.strip():
        raise ValueError("Некорректный идентификатор ADSID.")
    if type(duration) is not int or not 0 <= duration <= _MAX_UINT64:
        raise ValueError("Некорректная длительность сеанса.")
    if type(expiry) is not int or not 0 <= expiry <= _MAX_UINT64:
        raise ValueError("Некорректное время истечения сеанса.")

    return {
        "email": email,
        "resume": {
            "token": token,
            "adsid": adsid,
            "duration": duration,
            "expiry": expiry,
        },
        "team": team,
    }


def save(path: Path, email: str, resume: Mapping[str, object], team: str) -> None:
    reject_reparse_ancestors(path)
    validated = _validate_session(email, resume, team)
    data = json.dumps(validated).encode("utf-8")
    try:
        encrypted = win32crypt.CryptProtectData(
            data, _DESCRIPTION, None, None, None, _CRYPTPROTECT_UI_FORBIDDEN
        )
    except pywintypes.error as exc:
        raise OSError("Не удалось защитить сеанс Windows.") from exc

    if len(encrypted) > _MAX_VAULT_BYTES:
        raise ValueError("Превышен допустимый размер сохранённого сеанса Windows.")

    lp_parent = _win_long_path(path.parent)
    lp_parent.mkdir(parents=True, exist_ok=True)
    reject_reparse_ancestors(path)

    temp: Path | None = None
    try:
        with NamedTemporaryFile(dir=lp_parent, delete=False) as f:
            temp = Path(f.name)
            f.write(encrypted)
            f.flush()
            os.fsync(f.fileno())
        if is_reparse_point(path):
            raise ValueError("Недопустимый путь для сохранения сеанса Windows.")
        temp.replace(_win_long_path(path))
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def load(path: Path) -> VaultSession | None:
    reject_reparse_ancestors(path)
    lp = _win_long_path(path)
    if is_reparse_point(lp):
        raise ValueError(_CORRUPT_SESSION_ERROR)

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(os.fspath(lp), flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if is_reparse_point(lp) or lp.is_dir():
            raise ValueError(_CORRUPT_SESSION_ERROR) from exc
        raise OSError(_GENERIC_READ_ERROR) from exc

    try:
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(_CORRUPT_SESSION_ERROR)
            if st.st_size <= 0 or st.st_size > _MAX_VAULT_BYTES:
                raise ValueError(_CORRUPT_SESSION_ERROR)
            raw_blob = stream.read(_MAX_VAULT_BYTES + 1)
    except OSError as exc:
        raise OSError(_GENERIC_READ_ERROR) from exc

    if len(raw_blob) <= 0 or len(raw_blob) > _MAX_VAULT_BYTES:
        raise ValueError(_CORRUPT_SESSION_ERROR)

    try:
        description, plaintext = win32crypt.CryptUnprotectData(
            raw_blob, None, None, None, _CRYPTPROTECT_UI_FORBIDDEN
        )
        if description != _DESCRIPTION:
            raise ValueError(_CORRUPT_SESSION_ERROR)
        parsed = json.loads(plaintext.decode("utf-8"))
        if not isinstance(parsed, Mapping):
            raise ValueError(_CORRUPT_SESSION_ERROR)
        return _validate_session(
            parsed.get("email"), parsed.get("resume"), parsed.get("team")
        )
    except (
        pywintypes.error,
        UnicodeDecodeError,
        ValueError,
        TypeError,
        KeyError,
    ) as exc:
        raise ValueError(_CORRUPT_SESSION_ERROR) from exc
