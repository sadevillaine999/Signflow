from __future__ import annotations

import stat
from hashlib import sha256
from pathlib import Path
from shutil import disk_usage
from typing import Final
from zipfile import ZipFile

MAX_IPA_BYTES: Final[int] = 4 * 1024**3
MAX_PAYLOAD_BYTES: Final[int] = 12 * 1024**3
ZIP32_MAX: Final[int] = 0xFFFFFFFF
ZIP32_MAX_ENTRIES: Final[int] = 0xFFFF
MIN_FREE_HEADROOM: Final[int] = 32 * 1024 * 1024
_NTFS_CLUSTER_SLACK: Final[int] = 4096
_HASH_CHUNK_BYTES: Final[int] = 1024 * 1024


def _compute_sha256(path: Path) -> bytes:
    hasher = sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(_HASH_CHUNK_BYTES):
            hasher.update(chunk)
    return hasher.digest()


def file_sha256(path: Path) -> str:
    """Return the lowercase hex SHA-256 digest of ``path`` using 1 MiB streaming."""
    return _compute_sha256(path).hex()


def file_sha256_digest(path: Path) -> bytes:
    """Return the raw 32-byte SHA-256 digest of ``path`` using 1 MiB streaming."""
    return _compute_sha256(path)


def check_ipa_size(path: Path) -> int:
    st = path.stat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("Выберите один существующий файл IPA.")
    if st.st_size <= 0:
        raise ValueError("Файл IPA пуст.")
    if st.st_size > MAX_IPA_BYTES:
        raise ValueError("Размер IPA превышает 4 ГиБ.")
    return st.st_size


def check_space(folder: Path, size: int, *, entries: int = 0) -> None:
    if size < 0 or entries < 0:
        raise ValueError("Некорректный размер данных для записи на диск.")
    required = size + MIN_FREE_HEADROOM + entries * _NTFS_CLUSTER_SLACK
    if disk_usage(folder).free < required:
        raise ValueError("Недостаточно места на диске для обработки IPA.")


def check_usb_entries(archive: ZipFile) -> None:
    entries = archive.infolist()
    if len(entries) > ZIP32_MAX_ENTRIES:
        raise ValueError(
            "Для передачи по USB архив не должен содержать больше 65535 записей."
        )
    for entry in entries:
        if (
            entry.file_size > ZIP32_MAX
            or entry.compress_size > ZIP32_MAX
            or entry.header_offset > ZIP32_MAX
        ):
            raise ValueError(
                "Для передачи по USB каждый файл внутри IPA должен быть меньше 4 ГиБ."
            )
