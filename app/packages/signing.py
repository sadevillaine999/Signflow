from __future__ import annotations

import os
import plistlib
import secrets
import shutil
import subprocess
import sys
import zlib
from collections.abc import Sequence
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import IO, Any, Final
from uuid import uuid4
from xml.parsers.expat import ExpatError
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo

from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.serialization import pkcs12
from sqlalchemy import Row, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError, NoResultFound

from app.packages.archive import extract_payload
from app.packages.limits import ZIP32_MAX, check_space, file_sha256
from app.packages.preflight import check
from app.packages.verify import cms_data, require, verify_bundle

_MAX_PLIST_BYTES: Final[int] = 1024 * 1024
_STREAM_CHUNK_BYTES: Final[int] = 1024 * 1024
_ZSIGN_SHA256: Final[str] = (
    "abc1087da5a410c42fdbb8e90049802c2cc6c03fcd0ebb6d5c315b17f6d26a87"
)
_THIN_MACHO_MAGICS: Final[frozenset[bytes]] = frozenset(
    {
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
    }
)
_FAT_MACHO_MAGICS: Final[frozenset[bytes]] = frozenset(
    {b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"}
)
_STORED_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".7z",
        ".aac",
        ".avif",
        ".bz2",
        ".car",
        ".db",
        ".flac",
        ".gif",
        ".gz",
        ".heic",
        ".heif",
        ".jpeg",
        ".jpg",
        ".lz4",
        ".m4a",
        ".m4v",
        ".mlmodelc",
        ".mov",
        ".mp3",
        ".mp4",
        ".ogg",
        ".opus",
        ".pak",
        ".pdf",
        ".png",
        ".rar",
        ".sqlite",
        ".wav",
        ".webp",
        ".woff",
        ".woff2",
        ".xz",
        ".zip",
        ".zst",
    }
)


class _HashingWriter:
    """Non-seekable binary writer computing SHA-256 while ZipFile writes."""

    def __init__(self, inner: IO[bytes]) -> None:
        self._inner = inner
        self._hasher = sha256()

    def write(self, data: bytes | bytearray | memoryview) -> int:
        view = memoryview(data)
        self._hasher.update(view)
        return self._inner.write(view)

    def tell(self) -> int:
        return self._inner.tell()

    def flush(self) -> None:
        self._inner.flush()

    def seekable(self) -> bool:
        return False

    def writable(self) -> bool:
        return True

    def hexdigest(self) -> str:
        return self._hasher.hexdigest()


def _is_macho_header(sample: bytes) -> bool:
    if len(sample) < 4:
        return False
    magic = sample[:4]
    if magic in _THIN_MACHO_MAGICS:
        return True
    if magic in _FAT_MACHO_MAGICS and len(sample) >= 8:
        nfat = int.from_bytes(sample[4:8], "big")
        return 1 <= nfat <= 32
    return False


def _choose_compression(path: Path, sample: bytes) -> int:
    if path.suffix.casefold() in _STORED_EXTENSIONS:
        return ZIP_STORED
    if len(sample) >= 512:
        compressed = zlib.compress(sample, level=1)
        if len(compressed) >= (len(sample) * 9) // 10:
            return ZIP_STORED
    return ZIP_DEFLATED


def _read_app_executable(app_dir: Path) -> str:
    info_path = app_dir / "Info.plist"
    require(not info_path.is_symlink() and info_path.is_file())
    with info_path.open("rb") as stream:
        raw = stream.read(_MAX_PLIST_BYTES + 1)
    require(len(raw) <= _MAX_PLIST_BYTES)
    try:
        info = plistlib.loads(raw)
    except (
        plistlib.InvalidFileException,
        ExpatError,
        ValueError,
        OverflowError,
        RecursionError,
    ) as exc:
        raise ValueError("Повреждён файл Info.plist.") from exc
    require(isinstance(info, dict))
    exe = info.get("CFBundleExecutable")
    require(
        isinstance(exe, str)
        and bool(exe)
        and Path(exe).name == exe
        and ":" not in exe
        and "\\" not in exe
        and "/" not in exe
        and exe not in (".", "..")
    )
    assert isinstance(exe, str)
    exe_path = app_dir / exe
    require(not exe_path.is_symlink() and exe_path.is_file())
    return exe


def _pack_signed_bundle(
    folder: Path, app_dir: Path, exe_name: str, result_path: Path
) -> str:
    exe_target = app_dir / exe_name
    with result_path.open("wb") as raw_out:
        writer = _HashingWriter(raw_out)
        with ZipFile(
            writer, "w", compression=ZIP_DEFLATED, compresslevel=1
        ) as archive:
            for path in sorted((folder / "Payload").rglob("*")):
                require(not path.is_symlink())
                if not path.is_file():
                    continue
                rel = path.relative_to(folder).as_posix()
                entry = ZipInfo.from_file(path, rel)
                entry.create_system = 3
                force_zip64 = entry.file_size > ZIP32_MAX
                with path.open("rb") as src_file:
                    sample = src_file.read(8192)
                    is_exec = path == exe_target or _is_macho_header(sample)
                    entry.external_attr = (
                        0o100755 if is_exec else 0o100644
                    ) << 16
                    entry.compress_type = _choose_compression(path, sample)
                    with archive.open(
                        entry, "w", force_zip64=force_zip64
                    ) as target:
                        if sample:
                            target.write(sample)
                        shutil.copyfileobj(
                            src_file, target, _STREAM_CHUNK_BYTES
                        )
        raw_out.flush()
        os.fsync(raw_out.fileno())
    return writer.hexdigest()


def identity(
    raw: bytes, password: bytes
) -> tuple[Any, x509.Certificate, list[x509.Certificate]]:
    if not password:
        raise ValueError("Нужен пароль PKCS#12.")
    try:
        key, cert, chain = pkcs12.load_key_and_certificates(raw, password)
    except (ValueError, TypeError) as exc:
        raise ValueError(
            "Не удалось прочитать сертификат PKCS#12 или неверный пароль."
        ) from exc
    if not key or not cert or key.public_key() != cert.public_key():
        raise ValueError("Нет ключа для сертификата.")
    now = datetime.now(UTC)
    if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
        raise ValueError("Срок действия сертификата истёк или ещё не наступил.")
    return key, cert, list(chain or ())


def store(
    engine: Engine, kind: str, raw: bytes, password: bytes | None = None
) -> int:
    if kind == "cert":
        key, cert, chain = identity(raw, password or b"")
        label = cert.subject.rfc4514_string()
        expires = cert.not_valid_after_utc
        digest = sha256(cert.public_bytes(ser.Encoding.DER)).hexdigest()
        assert password is not None
        raw = pkcs12.serialize_key_and_certificates(
            b"signing",
            key,
            cert,
            chain,
            ser.BestAvailableEncryption(password),
        )
    elif kind == "profile":
        try:
            data = plistlib.loads(cms_data(raw))
            if not isinstance(data, dict):
                raise TypeError
            app_id = data["Entitlements"]["application-identifier"]
            raw_expires = data["ExpirationDate"]
            if not isinstance(app_id, str) or not isinstance(
                raw_expires, datetime
            ):
                raise TypeError
        except (
            plistlib.InvalidFileException,
            ExpatError,
            KeyError,
            TypeError,
            AttributeError,
            OverflowError,
            RecursionError,
        ) as exc:
            raise ValueError("Не удалось прочитать профиль установки.") from exc
        label = app_id
        expires = (
            raw_expires.replace(tzinfo=UTC)
            if raw_expires.tzinfo is None
            else raw_expires.astimezone(UTC)
        )
        digest = sha256(raw).hexdigest()
    else:
        raise ValueError("Неверный тип.")

    if expires <= datetime.now(UTC):
        raise ValueError("Срок действия истёк.")

    try:
        with engine.begin() as conn:
            inserted_id = conn.scalar(
                text(
                    "INSERT INTO signing_assets(kind,label,expires,fingerprint,payload) "
                    "VALUES (:kind,:label,:expires,:digest,:raw) RETURNING id"
                ),
                {
                    "kind": kind,
                    "label": label,
                    "expires": expires.isoformat(),
                    "digest": digest,
                    "raw": raw,
                },
            )
    except IntegrityError as exc:
        raise ValueError("Такой сертификат или профиль уже добавлен.") from exc
    if inserted_id is None:
        raise ValueError("Не удалось сохранить материал подписи.")
    return int(inserted_id)


def inventory(engine: Engine) -> Sequence[Row[Any]]:
    with engine.connect() as conn:
        return conn.execute(
            text(
                "SELECT id,kind,label,expires,fingerprint FROM signing_assets ORDER BY id"
            )
        ).all()


def remove(engine: Engine, asset: int) -> None:
    with engine.begin() as conn:
        if not conn.execute(
            text("DELETE FROM signing_assets WHERE id=:id"), {"id": asset}
        ).rowcount:
            raise ValueError("Запись не найдена.")


def unpack(
    source: Path | IO[bytes], folder: Path, *, allow_nested: bool = False
) -> Path:
    extract_payload(source, folder, allow_nested=allow_nested)
    payload_dir = folder / "Payload"
    require(not payload_dir.is_symlink() and payload_dir.is_dir())
    apps = list(payload_dir.iterdir())
    require(
        len(apps) == 1
        and not apps[0].is_symlink()
        and apps[0].is_dir()
        and apps[0].suffix.casefold() == ".app"
    )
    _read_app_executable(apps[0])
    return apps[0]


def sign(
    engine: Engine,
    directory: Path,
    build_id: int,
    cid: int,
    pid: int,
    password: bytes,
) -> Path:
    try:
        with engine.connect() as conn:
            build = conn.execute(
                text("SELECT * FROM ipa_files WHERE id=:id"), {"id": build_id}
            ).one()
            c = conn.execute(
                text(
                    "SELECT * FROM signing_assets WHERE id=:id AND kind=:kind"
                ),
                {"id": cid, "kind": "cert"},
            ).one()
            p = conn.execute(
                text(
                    "SELECT * FROM signing_assets WHERE id=:id AND kind=:kind"
                ),
                {"id": pid, "kind": "profile"},
            ).one()
    except NoResultFound as exc:
        raise ValueError("Сборка, сертификат или профиль не найдены.") from exc

    key, cert, chain = identity(c.payload, password)
    der = cert.public_bytes(ser.Encoding.DER)
    cms_data(p.payload)
    check(build.bundle_id, der, p.payload)

    src = directory / build.file_name
    require(not src.is_symlink() and src.resolve().parent == directory.resolve())

    tool = (
        Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
        / "zsign.exe"
    )
    try:
        require(file_sha256(tool) == _ZSIGN_SHA256)
    except OSError as exc:
        raise ValueError("Не найден инструмент подписи zsign.exe.") from exc

    output = directory / f"{uuid4().hex}.ipa"
    with TemporaryDirectory(
        dir=directory, prefix=".sign-", ignore_cleanup_errors=True
    ) as tmp:
        folder = Path(tmp)
        require(file_sha256(src) == build.sha256)
        app_dir = unpack(src, folder)
        exe_name = _read_app_executable(app_dir)

        (folder / "profile.mobileprovision").write_bytes(p.payload)
        token = secrets.token_hex(24)
        key_file = folder / "key.p12"
        key_file.write_bytes(
            pkcs12.serialize_key_and_certificates(
                b"signing",
                key,
                cert,
                chain,
                ser.BestAvailableEncryption(token.encode()),
            )
        )
        try:
            run = subprocess.run(
                [
                    str(tool),
                    "-f",
                    "-k",
                    "key.p12",
                    "-p",
                    token,
                    "-m",
                    "profile.mobileprovision",
                    "Payload",
                ],
                cwd=folder,
                capture_output=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                check=False,
                timeout=300,
            )
            if run.returncode:
                raise ValueError("Ошибка подписи zsign.")
        except subprocess.TimeoutExpired as exc:
            raise ValueError("Превышено время ожидания подписи zsign.") from exc
        except FileNotFoundError as exc:
            raise ValueError("Не найден инструмент подписи zsign.exe.") from exc
        finally:
            key_file.unlink(missing_ok=True)

        verify_bundle(app_dir, der, p.payload)

        bundle_bytes = sum(
            item.stat().st_size
            for item in (folder / "Payload").rglob("*")
            if item.is_file()
        )
        check_space(directory, bundle_bytes)

        result = folder / "result.ipa"
        digest = _pack_signed_bundle(folder, app_dir, exe_name, result)
        try:
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO signed_builds(build_id,certificate,profile,file_name,sha256) "
                        "VALUES (:id,:c,:p,:file,:digest)"
                    ),
                    {
                        "id": build_id,
                        "c": c.fingerprint,
                        "p": p.fingerprint,
                        "file": output.name,
                        "digest": digest,
                    },
                )
                os.replace(result, output)
        except BaseException:
            output.unlink(missing_ok=True)
            raise
    return output
