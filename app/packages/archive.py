"""Safe bounded ZIP payload extraction with Windows path-collision defense."""

from __future__ import annotations

import os
import stat
import struct
import zlib
from collections.abc import Sequence
from pathlib import Path
from typing import IO, Final
from zipfile import ZIP_DEFLATED, ZIP_STORED, BadZipFile, ZipFile, ZipInfo

from app.packages import limits

MAX_ARCHIVE_ENTRIES: Final[int] = 50_000
_STREAM_CHUNK_BYTES: Final[int] = 64 * 1024
_WIN_FORBIDDEN_CHARS: Final[frozenset[str]] = frozenset('<>:"/\\|?*')
_NESTED_SUFFIXES: Final[tuple[str, ...]] = (".appex", ".framework", ".dylib")
_REPARSE_ERROR: Final[str] = "Символические ссылки и точки повторной обработки запрещены."


def _win_long_path(path: Path) -> Path:
    if os.name != "nt":
        return path
    abs_path = os.path.abspath(os.fspath(path))
    if abs_path.startswith("\\\\?\\"):
        return Path(abs_path)
    if abs_path.startswith("\\\\"):
        return Path("\\\\?\\UNC\\" + abs_path[2:])
    return Path("\\\\?\\" + abs_path)


def is_reparse_point(path: Path) -> bool:
    """Return True if ``path`` exists as a symlink or Windows NTFS junction."""
    lp = _win_long_path(path)
    try:
        if lp.is_symlink():
            return True
    except OSError:
        return True
    if os.name == "nt":
        isj = getattr(os.path, "isjunction", None)
        if callable(isj):
            try:
                if isj(lp):
                    return True
            except OSError:
                return True
    return False


def reject_reparse_ancestors(path: Path) -> None:
    """Raise ValueError if ``path`` or any existing ancestor is a symlink/junction."""
    abs_path = Path(os.path.abspath(os.fspath(path)))
    chain = list(reversed(abs_path.parents)) + [abs_path]
    for node in chain:
        if is_reparse_point(node):
            raise ValueError(_REPARSE_ERROR)


def _validate_component(part: str, idx: int, *, allow_nested: bool) -> None:
    if (
        not part
        or part in (".", "..")
        or part.startswith(" ")
        or part.endswith((" ", "."))
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in part)
        or any(ch in _WIN_FORBIDDEN_CHARS for ch in part)
        or Path(part).is_reserved()
    ):
        raise ValueError("Недопустимый путь в архиве.")
    low = part.casefold()
    if not allow_nested and (
        low.endswith(_NESTED_SUFFIXES)
        or (idx != 1 and low.endswith(".app"))
    ):
        raise ValueError("Вложенный код пока не поддерживается.")


def is_valid_dir_metadata(item: ZipInfo) -> bool:
    """Return True when a directory ZIP entry has safe empty metadata."""
    if not item.is_dir():
        return False
    file_type = stat.S_IFMT(item.external_attr >> 16)
    if file_type not in (0, stat.S_IFDIR, stat.S_IFREG):
        return False
    if item.file_size != 0:
        return False
    if item.compress_size == 0:
        return True
    return item.compress_type == ZIP_DEFLATED and item.compress_size <= 2


def _validate_entry_metadata(item: ZipInfo) -> None:
    if item.orig_filename != item.filename or "\x00" in item.orig_filename:
        raise ValueError("Недопустимый путь в архиве.")
    if item.flag_bits & 0x1:
        raise ValueError("Зашифрованные записи в архиве не поддерживаются.")
    if item.compress_type not in (ZIP_STORED, ZIP_DEFLATED):
        raise ValueError("Неподдерживаемый метод сжатия в архиве.")
    mode = item.external_attr >> 16
    file_type = stat.S_IFMT(mode)
    if file_type != 0 and file_type not in (stat.S_IFREG, stat.S_IFDIR):
        raise ValueError("Недопустимый тип записи в архиве.")
    if item.is_dir():
        if not is_valid_dir_metadata(item):
            raise ValueError("Некорректная запись каталога в архиве.")
    elif file_type == stat.S_IFDIR:
        raise ValueError("Некорректная запись файла в архиве.")


def _validate_and_collect(
    archive: ZipFile, *, allow_nested: bool
) -> tuple[list[tuple[ZipInfo, list[str]]], int]:
    infolist = archive.infolist()
    if len(infolist) > MAX_ARCHIVE_ENTRIES:
        raise ValueError("Слишком большой архив.")

    max_payload = limits.MAX_PAYLOAD_BYTES
    entries: list[tuple[ZipInfo, list[str]]] = []
    dir_paths: set[str] = set()
    explicit_dirs: set[str] = set()
    file_paths: set[str] = set()
    total_claimed = 0

    for item in infolist:
        _validate_entry_metadata(item)
        raw_name = item.orig_filename
        if raw_name.startswith("/") or "\\" in raw_name:
            raise ValueError("Недопустимый путь в архиве.")
        trimmed = raw_name[:-1] if item.is_dir() else raw_name
        parts = trimmed.split("/")
        if parts[0] != "Payload":
            continue
        if len(parts) == 1 and not item.is_dir():
            raise ValueError("Некорректная структура Payload в архиве.")

        for idx, part in enumerate(parts):
            _validate_component(part, idx, allow_nested=allow_nested)

        norm_parts = [part.rstrip(" .").casefold() for part in parts]
        for idx in range(1, len(norm_parts)):
            ancestor = "/".join(norm_parts[:idx])
            if ancestor in file_paths:
                raise ValueError("Конфликт файла и папки в архиве.")
            dir_paths.add(ancestor)

        norm = "/".join(norm_parts)
        if item.is_dir():
            if norm in file_paths:
                raise ValueError("Конфликт файла и папки в архиве.")
            if norm in explicit_dirs:
                raise ValueError("Дублирующаяся папка в архиве.")
            explicit_dirs.add(norm)
            dir_paths.add(norm)
        else:
            if norm in file_paths or norm in dir_paths:
                raise ValueError("Конфликт имён файлов в архиве.")
            file_paths.add(norm)
            total_claimed += item.file_size
            if total_claimed > max_payload:
                raise ValueError("Слишком большой архив.")

        entries.append((item, parts))

    return entries, total_claimed


def _reject_symlink_path(folder: Path, parts: Sequence[str]) -> None:
    if is_reparse_point(folder):
        raise ValueError("Недопустимая папка назначения.")
    current = folder
    for part in parts:
        current = current / part
        if is_reparse_point(current):
            raise ValueError("Символические ссылки в пути распаковки запрещены.")


def _open_exclusive_write(target: Path) -> IO[bytes]:
    lp = _win_long_path(target)
    if is_reparse_point(lp):
        raise ValueError("Символические ссылки в пути распаковки запрещены.")
    try:
        lp.lstat()
    except FileNotFoundError:
        pass
    else:
        raise ValueError("Конфликт имён или перезапись существующего файла в архиве.")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(os.fspath(lp), flags, 0o600)
    try:
        return os.fdopen(fd, "wb")
    except BaseException:
        os.close(fd)
        raise


def extract_payload(
    source: Path | IO[bytes], folder: Path, *, allow_nested: bool = False
) -> None:
    """Validate and safely stream-extract ``Payload/`` entries into ``folder``."""
    reject_reparse_ancestors(folder)
    lp_folder = _win_long_path(folder)
    max_payload = limits.MAX_PAYLOAD_BYTES
    try:
        with ZipFile(source) as archive:
            entries, total_claimed = _validate_and_collect(
                archive, allow_nested=allow_nested
            )
            lp_folder.mkdir(parents=True, exist_ok=True)
            reject_reparse_ancestors(folder)
            limits.check_space(lp_folder, total_claimed, entries=len(entries))
            resolved_folder = lp_folder.resolve()
            total_written = 0

            for item, parts in entries:
                _reject_symlink_path(folder, parts)
                target = folder.joinpath(*parts)
                lp_target = _win_long_path(target)
                if not lp_target.resolve().is_relative_to(resolved_folder):
                    raise ValueError("Недопустимый путь в архиве.")
                if item.is_dir():
                    lp_target.mkdir(parents=True, exist_ok=True)
                    if is_reparse_point(target):
                        raise ValueError("Символические ссылки в пути распаковки запрещены.")
                    continue

                _win_long_path(target.parent).mkdir(parents=True, exist_ok=True)
                _reject_symlink_path(folder, parts[:-1])
                entry_written = 0
                with (
                    archive.open(item) as src,
                    _open_exclusive_write(target) as dst,
                ):
                    while chunk := src.read(_STREAM_CHUNK_BYTES):
                        entry_written += len(chunk)
                        if entry_written > item.file_size:
                            raise ValueError(
                                "Размер файла в архиве превышает заявленный."
                            )
                        total_written += len(chunk)
                        if total_written > max_payload:
                            raise ValueError("Слишком большой архив.")
                        dst.write(chunk)
                if entry_written != item.file_size:
                    raise ValueError("Повреждённый файл в архиве.")
    except ValueError:
        raise
    except (
        OSError,
        BadZipFile,
        zlib.error,
        EOFError,
        NotImplementedError,
        struct.error,
    ) as exc:
        raise ValueError("Повреждённый IPA-архив.") from exc
