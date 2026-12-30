from __future__ import annotations

import os
from collections.abc import Sequence
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from types import TracebackType
from typing import Any, Final
from uuid import uuid4

from sqlalchemy import URL, Row, create_engine, text
from sqlalchemy.engine import Engine

from app.packages.archive import is_reparse_point, reject_reparse_ancestors
from app.packages.ipa import read_ipa
from app.packages.limits import (
    MAX_IPA_BYTES,
    check_ipa_size,
    check_space,
    file_sha256,
)
from app.storage.database import configure_sqlite_engine, migrate

_STREAM_CHUNK_BYTES: Final[int] = 1024 * 1024


def _stream_copy_and_hash(
    source: Path,
    folder: Path,
    *,
    max_bytes: int = MAX_IPA_BYTES,
) -> tuple[Path, int, str]:
    temp: Path | None = None
    hasher = sha256()
    total = 0
    try:
        with NamedTemporaryFile(
            dir=folder, prefix=".stage-", suffix=".ipa.tmp", delete=False
        ) as out:
            temp = Path(out.name)
            with source.open("rb") as src_stream:
                while chunk := src_stream.read(_STREAM_CHUNK_BYTES):
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError("Размер IPA превышает 4 ГиБ.")
                    hasher.update(chunk)
                    out.write(chunk)
            if total == 0:
                raise ValueError("Файл IPA пуст.")
            out.flush()
            os.fsync(out.fileno())
        return temp, total, hasher.hexdigest()
    except BaseException:
        if temp is not None:
            temp.unlink(missing_ok=True)
        raise


class Catalog:
    """Manages local IPA files, signing assets, and installation history."""

    def __init__(self, folder: Path) -> None:
        reject_reparse_ancestors(folder)
        folder.mkdir(parents=True, exist_ok=True)
        reject_reparse_ancestors(folder)
        self.folder: Path = folder
        self.engine: Engine = create_engine(
            URL.create("sqlite", database=str(folder / "catalog.db"))
        )
        configure_sqlite_engine(self.engine)
        try:
            migrate(self.engine)
        except BaseException:
            self.engine.dispose()
            raise

    def close(self) -> None:
        self.engine.dispose()

    def __enter__(self) -> Catalog:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def resolve_managed_path(
        self, file_name: str, *, must_exist: bool = False
    ) -> Path:
        """Resolve a single-component filename strictly inside ``self.folder``."""
        if (
            not isinstance(file_name, str)
            or not file_name
            or "\x00" in file_name
            or "/" in file_name
            or "\\" in file_name
            or ":" in file_name
            or file_name in (".", "..")
            or Path(file_name).name != file_name
            or Path(file_name).is_reserved()
        ):
            raise ValueError("Недопустимый путь к сохранённой сборке.")
        candidate = self.folder / file_name
        if is_reparse_point(candidate):
            raise ValueError("Недопустимый путь к сохранённой сборке.")
        resolved_folder = self.folder.resolve()
        resolved = candidate.resolve()
        if resolved.parent != resolved_folder or resolved == resolved_folder:
            raise ValueError("Недопустимый путь к сохранённой сборке.")
        if must_exist:
            if not candidate.is_file():
                raise ValueError("Недопустимый путь к сохранённой сборке.")
        elif candidate.exists() and not candidate.is_file():
            raise ValueError("Недопустимый путь к сохранённой сборке.")
        return candidate

    def builds(self) -> Sequence[Row[Any]]:
        with self.engine.connect() as conn:
            return conn.execute(
                text(
                    """SELECT b.id,b.name,b.bundle_id,b.version,b.build,
                EXISTS(SELECT 1 FROM signed_builds s WHERE s.build_id=b.id) AS signed
                FROM ipa_files b ORDER BY b.id DESC"""
                )
            ).all()

    def add(self, source: Path) -> int:
        expected_size = check_ipa_size(source)
        check_space(self.folder, expected_size)
        dest = self.folder / f"{uuid4().hex}.ipa"
        temp: Path | None = None
        try:
            temp, total, digest = _stream_copy_and_hash(source, self.folder)
            fields: dict[str, Any] = asdict(read_ipa(temp))
            fields.update(
                sha256=digest,
                file_name=dest.name,
                source_name=source.name,
                size=total,
            )
            moved_dest: Path | None = None
            new_build_id: int | None = None
            canonical_id: int | None = None
            canonical_file_name: str | None = None
            try:
                with self.engine.begin() as conn:
                    build_id = conn.scalar(
                        text(
                            """INSERT INTO ipa_files(name,bundle_id,version,build,file_name,source_name,size,sha256)
                    VALUES (:name,:bundle_id,:version,:build,:file_name,:source_name,:size,:sha256)
                    ON CONFLICT(sha256) DO NOTHING RETURNING id"""
                        ),
                        fields,
                    )
                    if build_id is not None:
                        temp.replace(dest)
                        moved_dest = dest
                        new_build_id = int(build_id)
                    else:
                        canonical = conn.execute(
                            text("SELECT id,file_name FROM ipa_files WHERE sha256=:sha256"),
                            {"sha256": digest},
                        ).one()
                        canonical_id = int(canonical.id)
                        canonical_file_name = str(canonical.file_name)
            except BaseException:
                if moved_dest is not None:
                    moved_dest.unlink(missing_ok=True)
                raise
            if new_build_id is not None:
                return new_build_id
            assert canonical_id is not None and canonical_file_name is not None
            canonical_path = self.resolve_managed_path(
                canonical_file_name, must_exist=True
            )
            if file_sha256(canonical_path) != digest:
                raise ValueError("Сохранённая сборка изменилась.")
            return canonical_id
        finally:
            if temp is not None:
                temp.unlink(missing_ok=True)

    def export(self, build_id: int, dest: Path) -> None:
        with self.engine.connect() as conn:
            row = conn.execute(
                text(
                    "SELECT file_name,sha256 FROM signed_builds WHERE build_id=:id ORDER BY id DESC LIMIT 1"
                ),
                {"id": build_id},
            ).first()
        if not row:
            raise ValueError("Сначала подпишите сборку.")
        reject_reparse_ancestors(dest)
        if (
            is_reparse_point(dest)
            or dest.is_dir()
            or dest.resolve().is_relative_to(self.folder.resolve())
        ):
            raise ValueError("Выберите папку вне каталога приложения.")
        src = self.resolve_managed_path(row.file_name, must_exist=True)
        src_size = check_ipa_size(src)
        check_space(dest.parent, src_size)
        temp: Path | None = None
        hasher = sha256()
        try:
            with NamedTemporaryFile(dir=dest.parent, delete=False) as out:
                temp = Path(out.name)
                with src.open("rb") as src_stream:
                    while chunk := src_stream.read(_STREAM_CHUNK_BYTES):
                        hasher.update(chunk)
                        out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
            if hasher.hexdigest() != row.sha256:
                raise ValueError("Контрольная сумма не совпадает.")
            temp.replace(dest)
        finally:
            if temp is not None:
                temp.unlink(missing_ok=True)
