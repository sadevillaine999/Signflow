"""Read the main app's metadata without extracting the IPA."""

import plistlib
import re
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path
from xml.parsers.expat import ExpatError
from zipfile import ZIP_DEFLATED, ZIP_STORED, BadZipFile, ZipFile

MAX_PLIST = 1024 * 1024
PLIST_PATH = re.compile(r"Payload/[^/\\]+\.app/Info\.plist")


class InvalidIPA(ValueError):
    """The input cannot be used as an iOS application archive."""


@dataclass(frozen=True, slots=True)
class Metadata:
    name: str
    bundle_id: str
    version: str
    build: str


def _field(data: dict, key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip() or len(value) > 255:
        raise InvalidIPA(f"Отсутствует или неверно заполнено поле {key}.")
    if not value.isprintable():
        raise InvalidIPA(f"Недопустимые символы в поле {key}.")
    return value.strip()


def read_ipa(path: Path) -> Metadata:
    try:
        with ZipFile(path) as archive:
            matches = [
                f for f in archive.infolist() if PLIST_PATH.fullmatch(f.orig_filename)
            ]
            if len(matches) != 1:
                raise InvalidIPA("В IPA должен быть один основной файл Info.plist.")
            entry = matches[0]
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
            if len(raw) != entry.file_size:
                raise InvalidIPA("Неверный размер Info.plist.")
        data = plistlib.loads(raw)
    except InvalidIPA:
        raise
    except (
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
    if not re.fullmatch(r"[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*", bundle_id):
        raise InvalidIPA("Некорректный идентификатор приложения.")
    name_key = (
        "CFBundleDisplayName" if data.get("CFBundleDisplayName") else "CFBundleName"
    )
    return Metadata(
        name=_field(data, name_key),
        bundle_id=bundle_id,
        version=_field(data, "CFBundleShortVersionString"),
        build=_field(data, "CFBundleVersion"),
    )
