from __future__ import annotations

import builtins
import io
import json
import plistlib
import shutil
import struct
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from types import TracebackType
from typing import IO, Any, Final
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile

import pytest
import win32crypt
from asn1crypto import cms, x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sqlalchemy import text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import IntegrityError

import app.storage.catalog as catalog_mod
import app.storage.database as database_mod
from app.storage import history, vault
from app.storage.catalog import Catalog


VALID_META_PLIST: Final[dict[str, str]] = {
    "CFBundleName": "Bench",
    "CFBundleExecutable": "Bench",
    "CFBundleIdentifier": "org.invalid.bench",
    "CFBundleVersion": "1",
    "CFBundleShortVersionString": "1.0",
}


def _make_valid_ipa(
    dest: Path,
    *,
    extra_files: Mapping[str, bytes] | None = None,
    compress_type: int = ZIP_STORED,
) -> Path:
    with ZipFile(dest, "w", compression=compress_type) as archive:
        archive.writestr("Payload/Bench.app/Info.plist", plistlib.dumps(VALID_META_PLIST))
        archive.writestr("Payload/Bench.app/Bench", b"\xcf\xfa\xed\xfe" + b"\x00" * 64)
        if extra_files:
            for name, content in extra_files.items():
                archive.writestr(name, content)
    return dest


def _build_signed_cms(payload: bytes) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic Audit Signer")]
    )
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    parsed_cert = asn1_x509.Certificate.load(cert_der)

    digest_algo = cms.DigestAlgorithm({"algorithm": "sha256"})
    digest_value = hashes.Hash(hashes.SHA256())
    digest_value.update(payload)
    signed_attrs = cms.CMSAttributes(
        [
            cms.CMSAttribute(
                {"type": "content_type", "values": ["data"]}
            ),
            cms.CMSAttribute(
                {"type": "message_digest", "values": [digest_value.finalize()]}
            ),
        ]
    )
    signed_bytes = b"\x31" + signed_attrs.dump()[1:]
    signature = key.sign(signed_bytes, ec.ECDSA(hashes.SHA256()))

    signer_info = cms.SignerInfo(
        {
            "version": "v1",
            "sid": cms.SignerIdentifier(
                {
                    "issuer_and_serial_number": cms.IssuerAndSerialNumber(
                        {
                            "issuer": parsed_cert.issuer,
                            "serial_number": parsed_cert.serial_number,
                        }
                    )
                }
            ),
            "digest_algorithm": digest_algo,
            "signed_attrs": signed_attrs,
            "signature_algorithm": cms.SignedDigestAlgorithm(
                {"algorithm": "sha256_ecdsa"}
            ),
            "signature": signature,
        }
    )

    content_info = cms.ContentInfo(
        {
            "content_type": "signed_data",
            "content": cms.SignedData(
                {
                    "version": "v1",
                    "digest_algorithms": [digest_algo],
                    "encap_content_info": cms.ContentInfo(
                        {
                            "content_type": "data",
                            "content": payload,
                        }
                    ),
                    "certificates": [
                        cms.CertificateChoices({"certificate": parsed_cert})
                    ],
                    "signer_infos": [signer_info],
                }
            ),
        }
    )
    return content_info.dump()


def _assert_no_path_leak(exc: BaseException, sensitive_root: Path) -> None:
    msg = str(exc).casefold()
    assert str(sensitive_root).casefold() not in msg
    assert sensitive_root.name.casefold() not in msg
    assert "c:\\" not in msg
    assert "e:\\" not in msg
    if sensitive_root.drive:
        assert (sensitive_root.drive.casefold() + "\\") not in msg


class _CountingReader:
    def __init__(self, inner: IO[bytes], on_read: Callable[[int], None]) -> None:
        self._inner = inner
        self._on_read = on_read

    def read(self, size: int = -1) -> bytes:
        data = self._inner.read(size)
        self._on_read(len(data))
        return data

    def read1(self, size: int = -1) -> bytes:
        read1_fn = getattr(self._inner, "read1", self._inner.read)
        data: bytes = read1_fn(size)
        self._on_read(len(data))
        return data

    def readinto(self, buffer: bytearray | memoryview) -> int:
        readinto_fn = getattr(self._inner, "readinto")
        count: int = readinto_fn(buffer)
        self._on_read(count)
        return count

    def readinto1(self, buffer: bytearray | memoryview) -> int:
        readinto1_fn = getattr(self._inner, "readinto1", self._inner.readinto)
        count: int = readinto1_fn(buffer)
        self._on_read(count)
        return count

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def __enter__(self) -> _CountingReader:
        self._inner.__enter__()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> bool | None:
        return self._inner.__exit__(exc_type, exc_val, exc_tb)


def test_s01_sqlite_transactional_ddl_rollback_inside_engine_begin(
    tmp_path: Path,
) -> None:
    catalog = Catalog(tmp_path / "db")
    try:
        with pytest.raises(RuntimeError, match="abort"):
            with catalog.engine.begin() as conn:
                conn.execute(text("CREATE TABLE _ddl_probe (id INTEGER PRIMARY KEY)"))
                raise RuntimeError("abort")

        with catalog.engine.connect() as conn:
            found = conn.execute(
                text(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='_ddl_probe'"
                )
            ).scalar_one_or_none()
        assert found is None
    finally:
        catalog.engine.dispose()


def test_s02_sqlite_engine_pragmas_enforced(tmp_path: Path) -> None:
    catalog = Catalog(tmp_path / "db")
    try:
        with catalog.engine.connect() as conn:
            fk = conn.execute(text("PRAGMA foreign_keys")).scalar_one()
            journal = str(conn.execute(text("PRAGMA journal_mode")).scalar_one()).lower()
            busy_timeout = int(conn.execute(text("PRAGMA busy_timeout")).scalar_one())

        assert fk == 1
        assert journal == "wal"
        assert busy_timeout >= 5000

        with pytest.raises(IntegrityError):
            with catalog.engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO signed_builds(build_id, certificate, profile, file_name, sha256) "
                        "VALUES (999999, 'c', 'p', 'missing.ipa', '0')"
                    )
                )
    finally:
        catalog.engine.dispose()


@pytest.mark.parametrize("mode", ["traversal", "symlink"])
def test_s03_catalog_export_rejects_path_traversal_and_symlink(
    tmp_path: Path, mode: str
) -> None:
    outside = tmp_path / "outside.ipa"
    outside_bytes = b"outside-secret-payload"
    outside.write_bytes(outside_bytes)
    outside_digest = sha256(outside_bytes).hexdigest()

    source = _make_valid_ipa(tmp_path / "valid.ipa")
    catalog = Catalog(tmp_path / "db")
    dest_dir = tmp_path / "exports"
    dest_dir.mkdir()
    dest = dest_dir / "exported.ipa"
    try:
        build_id = catalog.add(source)
        if mode == "traversal":
            stored_name = "../outside.ipa"
        else:
            link = catalog.folder / "linked.ipa"
            link.symlink_to(outside)
            stored_name = "linked.ipa"

        with catalog.engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO signed_builds(build_id, certificate, profile, file_name, sha256) "
                    "VALUES (:bid, 'cert', 'prof', :fname, :sha)"
                ),
                {"bid": build_id, "fname": stored_name, "sha": outside_digest},
            )

        with pytest.raises(ValueError):
            catalog.export(build_id, dest)
        assert not dest.exists()
    finally:
        catalog.engine.dispose()


def test_s04_catalog_init_failure_disposes_engine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_dir = tmp_path / "broken_db"

    def fail_mid_migrate(engine: Engine) -> None:
        with engine.begin() as conn:
            conn.execute(text("SELECT 1"))
        raise RuntimeError("boom")

    monkeypatch.setattr(catalog_mod, "migrate", fail_mid_migrate)

    with pytest.raises(RuntimeError, match="boom"):
        catalog_mod.Catalog(db_dir)

    shutil.rmtree(db_dir)
    assert not db_dir.exists()


def test_s05_database_migrate_succeeds_with_percent20_in_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    direct = Catalog(tmp_path / "user%20dir")
    try:
        assert direct.builds() == []
    finally:
        direct.engine.dispose()

    pkg_dir = tmp_path / "user%20dir" / "storage_pkg"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        Path(database_mod.__file__).with_name("migrations"),
        pkg_dir / "migrations",
    )
    monkeypatch.setattr(database_mod, "__file__", str(pkg_dir / "database.py"))

    migrated = Catalog(tmp_path / "user%20dir" / "catalog")
    try:
        assert migrated.builds() == []
        with migrated.engine.connect() as conn:
            tables = {
                row[0]
                for row in conn.execute(
                    text("SELECT name FROM sqlite_master WHERE type='table'")
                )
            }
        assert {"ipa_files", "signed_builds", "installations"} <= tables
    finally:
        migrated.engine.dispose()


def test_s06_vault_load_rejects_invalid_sources_and_hides_paths(
    tmp_path: Path,
) -> None:
    dir_case = tmp_path / "dir_case" / "session.bin"
    dir_case.mkdir(parents=True)
    with pytest.raises((ValueError, OSError)) as exc_dir:
        vault.load(dir_case)
    _assert_no_path_leak(exc_dir.value, tmp_path)

    external = tmp_path / "external_valid.bin"
    vault.save(
        external,
        "user@example.invalid",
        {"token": "tok", "adsid": "123", "duration": 3600, "expiry": 2_000_000_000},
        "TEAM1",
    )
    link_case = tmp_path / "link_case" / "session.bin"
    link_case.parent.mkdir(parents=True)
    link_case.symlink_to(external)
    with pytest.raises((ValueError, OSError)) as exc_link:
        vault.load(link_case)
    _assert_no_path_leak(exc_link.value, tmp_path)

    oversized_case = tmp_path / "oversized_case" / "session.bin"
    oversized_case.parent.mkdir(parents=True)
    big_json = json.dumps(
        {
            "email": "user@example.invalid",
            "team": "TEAM1",
            "resume": {
                "token": "x" * (70 * 1024),
                "adsid": "123",
                "duration": 3600,
                "expiry": 2_000_000_000,
            },
        }
    ).encode()
    oversized_blob = win32crypt.CryptProtectData(big_json, "IPA Desk", None, None, None, 1)
    assert len(oversized_blob) > 64 * 1024
    oversized_case.write_bytes(oversized_blob)
    with pytest.raises((ValueError, OSError)) as exc_size:
        vault.load(oversized_case)
    _assert_no_path_leak(exc_size.value, tmp_path)

    bad_schemas: tuple[dict[str, object], ...] = (
        {
            "email": "user@example.invalid",
            "team": "TEAM1",
            "resume": {"token": "tok", "duration": 3600, "expiry": 2_000_000_000},
        },
        {
            "email": "user@example.invalid",
            "team": "TEAM1",
            "resume": {
                "token": "tok",
                "adsid": "123",
                "duration": 3600,
                "expiry": "not-an-int",
            },
        },
    )
    for idx, payload in enumerate(bad_schemas):
        schema_path = tmp_path / f"bad_schema_{idx}.bin"
        blob = win32crypt.CryptProtectData(
            json.dumps(payload).encode(), "IPA Desk", None, None, None, 1
        )
        schema_path.write_bytes(blob)
        with pytest.raises((ValueError, OSError)) as exc_schema:
            vault.load(schema_path)
        _assert_no_path_leak(exc_schema.value, tmp_path)

    corrupt = tmp_path / "corrupt.bin"
    corrupt.write_bytes(b"corrupt-dpapi-data")
    with pytest.raises((ValueError, OSError)) as exc_corrupt:
        vault.load(corrupt)
    _assert_no_path_leak(exc_corrupt.value, tmp_path)


def test_s07_vault_save_atomic_cleanup_and_schema_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault_dir = tmp_path / "vault_dir"
    vault_dir.mkdir()
    target = vault_dir / "session.bin"

    real_ntf = NamedTemporaryFile

    class _FailingTempFile:
        def __init__(self, inner: IO[bytes]) -> None:
            self._inner = inner
            self.name = inner.name

        def write(self, data: bytes) -> int:
            self._inner.write(data[:4])
            raise OSError("simulated disk full")

        def __enter__(self) -> _FailingTempFile:
            self._inner.__enter__()
            return self

        def __exit__(
            self,
            exc_type: type[BaseException] | None,
            exc_val: BaseException | None,
            exc_tb: TracebackType | None,
        ) -> bool | None:
            return self._inner.__exit__(exc_type, exc_val, exc_tb)

    def failing_ntf(*args: Any, **kwargs: Any) -> _FailingTempFile:
        return _FailingTempFile(real_ntf(*args, **kwargs))

    monkeypatch.setattr(vault, "NamedTemporaryFile", failing_ntf, raising=False)

    with pytest.raises(OSError, match="simulated disk full"):
        vault.save(
            target,
            "user@example.invalid",
            {"token": "tok", "adsid": "123", "duration": 3600, "expiry": 2_000_000_000},
            "TEAM1",
        )
    assert list(vault_dir.iterdir()) == []

    monkeypatch.undo()

    invalid_cases: tuple[tuple[str, dict[str, Any], str], ...] = (
        (
            "user@example.invalid",
            {"token": "tok", "adsid": "", "duration": 3600, "expiry": 2_000_000_000},
            "TEAM1",
        ),
        (
            "user@example.invalid",
            {"token": "tok", "adsid": "123", "duration": 3600, "expiry": "bad"},
            "TEAM1",
        ),
        (
            "",
            {"token": "tok", "adsid": "123", "duration": 3600, "expiry": 2_000_000_000},
            "TEAM1",
        ),
        (
            "user@example.invalid",
            {"token": "", "adsid": "123", "duration": 3600, "expiry": 2_000_000_000},
            "TEAM1",
        ),
    )
    for email, resume, team in invalid_cases:
        with pytest.raises(ValueError):
            vault.save(target, email, resume, team)
        assert not target.exists()


def test_s08_history_expiration_resilience_and_timezone_conversion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad_zip = tmp_path / "bad.ipa"
    bad_zip.write_bytes(b"not-a-zip-archive")
    assert history.expiration(bad_zip) is None

    truncated_ipa = tmp_path / "truncated.ipa"
    payload = b"A" * 16384
    with ZipFile(truncated_ipa, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr("Payload/Demo.app/embedded.mobileprovision", payload)
    raw = bytearray(truncated_ipa.read_bytes())
    with ZipFile(truncated_ipa, "r") as archive:
        info = archive.getinfo("Payload/Demo.app/embedded.mobileprovision")
        data_offset = info.header_offset + 30 + len(info.filename.encode()) + len(info.extra)
        # Corrupt the compressed deflate bitstream inside the local entry payload.
        raw[data_offset : data_offset + 8] = b"\xff\xff\xff\xff\x00\x00\x00\x00"
    truncated_ipa.write_bytes(bytes(raw))
    assert history.expiration(truncated_ipa) is None

    corrupt_plist_ipa = tmp_path / "corrupt_plist.ipa"
    cms_bad_xml = _build_signed_cms(b"<<<not-valid-xml-plist>>>")
    with ZipFile(corrupt_plist_ipa, "w") as archive:
        archive.writestr("Payload/Demo.app/embedded.mobileprovision", cms_bad_xml)
    assert history.expiration(corrupt_plist_ipa) is None

    oversized_bundle = tmp_path / "Oversized.app"
    oversized_bundle.mkdir()
    big_plist = plistlib.dumps(
        {
            "ExpirationDate": datetime(2031, 6, 15, 12, 30, 0),
            "Padding": "X" * (4_194_304 + 4096),
        }
    )
    oversized_cms = _build_signed_cms(big_plist)
    assert len(oversized_cms) > 4_194_304
    (oversized_bundle / "embedded.mobileprovision").write_bytes(oversized_cms)
    assert history.expiration(oversized_bundle) is None

    tz_ipa = tmp_path / "tz_aware.ipa"
    tz_cms = _build_signed_cms(
        plistlib.dumps({"ExpirationDate": datetime(2031, 6, 15, 15, 30, 0)})
    )
    with ZipFile(tz_ipa, "w") as archive:
        archive.writestr("Payload/Demo.app/embedded.mobileprovision", tz_cms)

    orig_loads = plistlib.loads
    aware_expiry = datetime(2031, 6, 15, 15, 30, 0, tzinfo=timezone(timedelta(hours=3)))

    def loads_with_aware_tz(value: bytes, **kwargs: Any) -> Any:
        parsed = orig_loads(value, **kwargs)
        if isinstance(parsed, dict) and "ExpirationDate" in parsed:
            parsed["ExpirationDate"] = aware_expiry
        return parsed

    monkeypatch.setattr(plistlib, "loads", loads_with_aware_tz)
    assert history.expiration(tz_ipa) == "2031-06-15T12:30:00+00:00"


def test_s09_single_pass_archive_io_amplification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload_size: Final[int] = 4 * 1024 * 1024
    source = _make_valid_ipa(
        tmp_path / "bench_source.ipa",
        extra_files={"Payload/Bench.app/blob.bin": b"S" * payload_size},
        compress_type=ZIP_STORED,
    )
    file_size = source.stat().st_size
    assert file_size >= payload_size

    catalog = Catalog(tmp_path / "catalog")
    bytes_read = 0
    orig_builtin_open = builtins.open
    orig_io_open = io.open
    root_resolved = tmp_path.resolve()

    def counted_open(
        file: Any,
        mode: str = "r",
        buffering: int = -1,
        encoding: str | None = None,
        errors: str | None = None,
        newline: str | None = None,
        closefd: bool = True,
        opener: Any = None,
    ) -> Any:
        handle = orig_builtin_open(
            file, mode, buffering, encoding, errors, newline, closefd, opener
        )
        if (
            isinstance(file, (str, Path))
            and "r" in mode
            and "w" not in mode
            and "+" not in mode
            and "a" not in mode
            and str(file).casefold().endswith(".ipa")
        ):
            try:
                resolved = Path(file).resolve()
            except OSError:
                resolved = Path(file)
            if resolved.is_relative_to(root_resolved):
                def add_bytes(n: int) -> None:
                    nonlocal bytes_read
                    bytes_read += n

                return _CountingReader(handle, add_bytes)
        return handle

    try:
        monkeypatch.setattr(builtins, "open", counted_open)
        monkeypatch.setattr(io, "open", counted_open)

        bid, archived_path, meta = history.archive(catalog, source)
        assert meta.bundle_id == "org.invalid.bench"
        assert archived_path.is_file()
        assert bytes_read <= int(1.15 * file_size)

        monkeypatch.undo()
        digest = sha256(archived_path.read_bytes()).hexdigest()

        bytes_read = 0
        monkeypatch.setattr(builtins, "open", counted_open)
        monkeypatch.setattr(io, "open", counted_open)

        bid2, archived_path2, _ = history.archive(
            catalog, archived_path, expected=digest
        )
        assert bid2 == bid
        assert archived_path2 == archived_path
        assert bytes_read <= int(1.15 * file_size)
    finally:
        monkeypatch.undo()
        catalog.engine.dispose()
