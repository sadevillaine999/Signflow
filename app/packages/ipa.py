"""Read the main app's metadata without extracting the IPA."""

from __future__ import annotations

import plistlib
import re
import stat
import struct
import unicodedata
import zlib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from xml.parsers.expat import ExpatError
from zipfile import ZIP_DEFLATED, ZIP_STORED, BadZipFile, ZipFile

from app.packages import limits

MAX_PLIST: Final[int] = 1024 * 1024
MAX_CD_ENTRIES: Final[int] = 100_000
PLIST_PATH: Final[re.Pattern[str]] = re.compile(r"Payload/[^/\\]+\.app/Info\.plist")
_BUNDLE_ID_RE: Final[re.Pattern[str]] = re.compile(
    r"[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*"
)
_FORBIDDEN_CATEGORIES: Final[frozenset[str]] = frozenset(
    {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}
)


class InvalidIPA(ValueError):
    """The input cannot be used as an iOS application archive."""


@dataclass(frozen=True, slots=True)
class Metadata:
    name: str
    bundle_id: str
    version: str
    build: str


def _is_safe_text(value: str) -> bool:
    return all(unicodedata.category(ch) not in _FORBIDDEN_CATEGORIES for ch in value)


def _field(data: Mapping[str, object], key: str, *, allow_int: bool = False) -> str:
    value = data.get(key)
    if allow_int and type(value) is int:
        raw_text = str(value)
    elif isinstance(value, str):
        raw_text = value
    else:
        raise InvalidIPA(f"Отсутствует или неверно заполнено поле {key}.")
    stripped = raw_text.strip()
    if not stripped or len(raw_text) > 255:
        raise InvalidIPA(f"Отсутствует или неверно заполнено поле {key}.")
    if not _is_safe_text(raw_text):
        raise InvalidIPA(f"Недопустимые символы в поле {key}.")
    return stripped


def _pick_name(data: Mapping[str, object]) -> str:
    for key in ("CFBundleDisplayName", "CFBundleName", "CFBundleExecutable"):
        value = data.get(key)
        if isinstance(value, str) and value.strip():
            return _field(data, key)
    raise InvalidIPA("Отсутствует название приложения в Info.plist.")


def read_ipa(path: Path) -> Metadata:
    try:
        limits.check_ipa_size(path)
        with ZipFile(path) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_CD_ENTRIES:
                raise InvalidIPA("Архив содержит слишком много записей.")
            matches = [
                f for f in entries if PLIST_PATH.fullmatch(f.orig_filename)
            ]
            if len(matches) != 1:
                raise InvalidIPA("В IPA должен быть один основной файл Info.plist.")
            entry = matches[0]
            if entry.orig_filename != entry.filename or entry.is_dir():
                raise InvalidIPA("Некорректная запись Info.plist в IPA.")
            file_type = stat.S_IFMT(entry.external_attr >> 16)
            if file_type not in (0, stat.S_IFREG):
                raise InvalidIPA("Недопустимый тип файла Info.plist в IPA.")
            if entry.flag_bits & 1 or entry.compress_type not in (
                ZIP_STORED,
                ZIP_DEFLATED,
            ):
                raise InvalidIPA(
                    "Info.plist зашифрован или имеет неподдерживаемое сжатие."
                )
            if entry.file_size > MAX_PLIST or entry.compress_size > MAX_PLIST * 2:
                raise InvalidIPA("Размер Info.plist превышает допустимый предел.")
            with archive.open(entry) as stream:
                raw = stream.read(MAX_PLIST + 1)
            if len(raw) > MAX_PLIST or len(raw) != entry.file_size:
                raise InvalidIPA("Неверный размер Info.plist.")
        data = plistlib.loads(raw)
    except InvalidIPA:
        raise
    except (
        OSError,
        BadZipFile,
        ValueError,
        ExpatError,
        zlib.error,
        NotImplementedError,
        EOFError,
        OverflowError,
        RecursionError,
        struct.error,
        IndexError,
        TypeError,
    ) as exc:
        raise InvalidIPA("Повреждён IPA-архив или файл Info.plist.") from exc

    if not isinstance(data, dict):
        raise InvalidIPA("Info.plist должен содержать словарь.")
    bundle_id = _field(data, "CFBundleIdentifier")
    if not _BUNDLE_ID_RE.fullmatch(bundle_id):
        raise InvalidIPA("Некорректный идентификатор приложения.")
    return Metadata(
        name=_pick_name(data),
        bundle_id=bundle_id,
        version=_field(data, "CFBundleShortVersionString"),
        build=_field(data, "CFBundleVersion", allow_int=True),
    )
