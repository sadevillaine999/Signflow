from __future__ import annotations

import plistlib
import re
import struct
import zlib
from collections.abc import Sequence
from datetime import UTC, datetime
from hashlib import file_digest, sha256
from pathlib import Path
from typing import Any, Final
from xml.parsers.expat import ExpatError
from zipfile import ZIP_DEFLATED, ZIP_STORED, BadZipFile, ZipFile

from asn1crypto.cms import ContentInfo
from sqlalchemy import Row, text

from app.packages.ipa import Metadata, read_ipa
from app.packages.limits import check_ipa_size, file_sha256
from app.storage.catalog import Catalog

_MAX_PROVISION_BYTES: Final[int] = 4 * 1024 * 1024
_PROVISION_PATH: Final[re.Pattern[str]] = re.compile(
    r"Payload/[^/\\]+\.app/embedded\.mobileprovision"
)


def expiration(source: Path) -> str | None:
    """Return the UTC ISO-8601 expiration timestamp for an app bundle or IPA."""
    try:
        if source.is_dir():
            provision = source / "embedded.mobileprovision"
            if provision.is_symlink() or not provision.is_file():
                return None
            with provision.open("rb") as stream:
                data = stream.read(_MAX_PROVISION_BYTES + 1)
            if len(data) > _MAX_PROVISION_BYTES:
                return None
        else:
            with ZipFile(source) as ipa:
                matches = [
                    info
                    for info in ipa.infolist()
                    if _PROVISION_PATH.fullmatch(info.orig_filename)
                ]
                if len(matches) != 1:
                    return None
                info = matches[0]
                if info.flag_bits & 1 or info.compress_type not in (
                    ZIP_STORED,
                    ZIP_DEFLATED,
                ):
                    return None
                if info.file_size > _MAX_PROVISION_BYTES:
                    return None
                with ipa.open(info) as stream:
                    data = stream.read(_MAX_PROVISION_BYTES + 1)
                if len(data) > _MAX_PROVISION_BYTES:
                    return None

        content_info = ContentInfo.load(data, strict=True)
        if content_info["content_type"].native != "signed_data":
            return None
        raw = content_info["content"]["encap_content_info"]["content"].native
        if not isinstance(raw, bytes):
            return None
        parsed = plistlib.loads(raw)
        if not isinstance(parsed, dict):
            return None
        expiry = parsed.get("ExpirationDate")
        if not isinstance(expiry, datetime):
            return None
        utc_expiry = (
            expiry.replace(tzinfo=UTC)
            if expiry.tzinfo is None
            else expiry.astimezone(UTC)
        )
        return utc_expiry.isoformat()
    except (
        OSError,
        BadZipFile,
        zlib.error,
        ExpatError,
        plistlib.InvalidFileException,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        IndexError,
        EOFError,
        OverflowError,
        RecursionError,
        struct.error,
    ):
        return None


def fingerprint(udid: str) -> str:
    return sha256(udid.encode()).hexdigest()


def _require_catalog(catalog: Catalog | None) -> Catalog:
    if catalog is None:
        raise RuntimeError("Каталог приложения не открыт.")
    return catalog


def archive(
    catalog: Catalog | None, source: Path, expected: str | None = None
) -> tuple[int, Path, Metadata]:
    active_catalog = _require_catalog(catalog)
    check_ipa_size(source)
    if expected is not None:
        digest = file_sha256(source)
        if digest != expected:
            raise ValueError("Сохранённый оригинал изменился. Выберите IPA заново.")
        with active_catalog.engine.connect() as conn:
            row = conn.execute(
                text("SELECT id, file_name FROM ipa_files WHERE sha256=:d"),
                {"d": digest},
            ).first()
        if row is not None:
            bid = int(row.id)
            path = active_catalog.resolve_managed_path(row.file_name, must_exist=True)
            if source.resolve() != path.resolve() and file_sha256(path) != digest:
                raise ValueError("Файл изменился. Выберите его заново.")
        else:
            bid = active_catalog.add(source)
            with active_catalog.engine.connect() as conn:
                file_name = conn.scalar(
                    text("SELECT file_name FROM ipa_files WHERE id=:i"), {"i": bid}
                )
            if not isinstance(file_name, str):
                raise ValueError("Сохранённая сборка не найдена.")
            path = active_catalog.resolve_managed_path(file_name, must_exist=True)
        return bid, path, read_ipa(path)

    bid = int(active_catalog.add(source))
    with active_catalog.engine.connect() as conn:
        row = conn.execute(
            text("SELECT file_name, source_name FROM ipa_files WHERE id=:i"),
            {"i": bid},
        ).one()
    path = active_catalog.resolve_managed_path(row.file_name, must_exist=True)
    meta = read_ipa(path)
    if row.source_name is None and source.resolve() != path.resolve():
        with active_catalog.engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE ipa_files SET source_name=:n WHERE id=:i AND source_name IS NULL"
                ),
                {"n": source.name, "i": bid},
            )
    return bid, path, meta


def record(
    catalog: Catalog | None,
    bid: int,
    udid: str,
    team: str | None,
    expires: str | None,
) -> None:
    active_catalog = _require_catalog(catalog)
    with active_catalog.engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO installations(build_id,device,team,expires) VALUES (:b,:d,:t,:e)"
            ),
            {"b": bid, "d": fingerprint(udid), "t": team, "e": expires},
        )


def entries(catalog: Catalog | None) -> Sequence[Row[Any]]:
    active_catalog = _require_catalog(catalog)
    with active_catalog.engine.connect() as conn:
        return conn.execute(
            text(
                """SELECT i.*,b.name,b.version,b.build,b.file_name,b.sha256,b.bundle_id,
            b.source_name,b.size
        FROM installations i JOIN ipa_files b ON i.build_id=b.id ORDER BY i.id DESC"""
            )
        ).all()
