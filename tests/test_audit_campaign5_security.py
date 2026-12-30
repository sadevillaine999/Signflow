"""Campaign 5 independent strictly-typed security audit tests (Suite N: Holes 1-11)."""

from __future__ import annotations

import os
import plistlib
import socket
import sqlite3
import stat
import struct
import threading
import time
import urllib.error
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

import pytest
from asn1crypto import cms, x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID
from sqlalchemy import text

from app.integrations import apple_driver
from app.packages import archive, limits, verify
from app.storage import vault
from app.storage.catalog import Catalog
from tools import setup_signer


def _make_junction(link: Path, target: Path) -> bool:
    """Create a directory junction on Windows without elevated privileges."""
    try:
        import _winapi  # type: ignore[import-not-found]
    except ImportError:
        return False
    link.parent.mkdir(parents=True, exist_ok=True)
    target.mkdir(parents=True, exist_ok=True)
    try:
        _winapi.CreateJunction(str(target), str(link))
    except OSError:
        return False
    return True


def _build_signed_app_files(
    *,
    info_overrides: dict[str, object] | None = None,
    rules2: dict[str, object] | None = None,
    extra_files: dict[str, bytes] | None = None,
) -> tuple[bytes, bytes, dict[str, bytes]]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Campaign5 Signer")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(subj)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    parsed_cert = asn1_x509.Certificate.load(cert_der)

    info_dict: dict[str, object] = {
        "CFBundleName": "App",
        "CFBundleExecutable": "App",
        "CFBundleIdentifier": "org.invalid.c5app",
        "CFBundleVersion": "1",
        "CFBundleShortVersionString": "1.0",
    }
    if info_overrides:
        info_dict.update(info_overrides)
    info = plistlib.dumps(info_dict)

    files2: dict[str, object] = {}
    extra = extra_files or {}
    for rel, raw in extra.items():
        files2[rel] = {"hash2": sha256(raw).digest()}

    resources = plistlib.dumps(
        {
            "files2": files2,
            "rules2": rules2 if rules2 is not None else {},
        }
    )

    limit = 4096
    page_shift = 12
    page_size = 1 << page_shift
    pages = (limit + page_size - 1) // page_size
    special = 5
    ident = b"org.invalid.c5app\x00"
    table = 40 + len(ident) + special * 32
    cd_len = table + pages * 32

    code_body = bytearray(limit)
    struct.pack_into("<8I", code_body, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 1, 16, 0, 0)
    ent_xml = b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict/></plist>'
    ent_blob = struct.pack(">II", 0xFADE7171, 8 + len(ent_xml)) + ent_xml

    cd = bytearray(cd_len)
    struct.pack_into(
        ">4I5I4B",
        cd,
        0,
        0xFADE0C02,
        cd_len,
        0x00020400,
        0,
        table,
        40,
        special,
        pages,
        limit,
        32,
        2,
        0,
        page_shift,
    )
    cd[40 : 40 + len(ident)] = ident
    special_digests = {
        -1: sha256(info).digest(),
        -3: sha256(resources).digest(),
        -5: sha256(ent_blob).digest(),
    }
    base_slots = 40 + len(ident)
    for idx in range(special):
        slot = idx - special
        if slot in special_digests:
            off = base_slots + idx * 32
            cd[off : off + 32] = special_digests[slot]

    def _sign_cms(digest: bytes, content: bytes | None = None) -> bytes:
        attrs = cms.CMSAttributes(
            [
                cms.CMSAttribute({"type": "content_type", "values": ["data"]}),
                cms.CMSAttribute({"type": "message_digest", "values": [digest]}),
            ]
        )
        sig = key.sign(attrs.dump(), padding.PKCS1v15(), hashes.SHA256())
        encap: dict[str, Any] = {"content_type": "data"}
        if content is not None:
            encap["content"] = content
        return cms.ContentInfo(
            {
                "content_type": "signed_data",
                "content": {
                    "version": "v1",
                    "digest_algorithms": [{"algorithm": "sha256", "parameters": None}],
                    "encap_content_info": encap,
                    "certificates": [parsed_cert],
                    "signer_infos": [
                        {
                            "version": "v1",
                            "sid": cms.SignerIdentifier(
                                {
                                    "issuer_and_serial_number": {
                                        "issuer": parsed_cert.issuer,
                                        "serial_number": parsed_cert.serial_number,
                                    }
                                }
                            ),
                            "digest_algorithm": {"algorithm": "sha256", "parameters": None},
                            "signed_attrs": attrs,
                            "signature_algorithm": {
                                "algorithm": "sha256_rsa",
                                "parameters": None,
                            },
                            "signature": sig,
                        }
                    ],
                },
            }
        ).dump()

    dummy_cms = _sign_cms(b"\x00" * 32)
    dummy_cms_wrapped = struct.pack(">II", 0xFADE0B01, 8 + len(dummy_cms)) + dummy_cms
    super_header = 12 + 3 * 8
    super_len = super_header + len(cd) + len(ent_blob) + len(dummy_cms_wrapped)

    lc_size = 16
    struct.pack_into("<4I", code_body, 32, 0x1D, lc_size, limit, super_len)
    for page_idx in range(pages):
        start = page_idx * page_size
        end = min(limit, start + page_size)
        off = table + page_idx * 32
        cd[off : off + 32] = sha256(code_body[start:end]).digest()

    cd_bytes = bytes(cd)
    cms_raw = _sign_cms(sha256(cd_bytes).digest())
    cms_wrapped = struct.pack(">II", 0xFADE0B01, 8 + len(cms_raw)) + cms_raw
    assert len(cms_wrapped) == len(dummy_cms_wrapped)

    blob_list: list[tuple[int, bytes]] = [
        (0, cd_bytes),
        (5, ent_blob),
        (0x10000, cms_wrapped),
    ]
    superblob = bytearray(super_len)
    struct.pack_into(">3I", superblob, 0, 0xFADE0CC0, super_len, len(blob_list))
    cursor = super_header
    for idx, (slot, raw) in enumerate(blob_list):
        struct.pack_into(">2I", superblob, 12 + idx * 8, slot, cursor)
        superblob[cursor : cursor + len(raw)] = raw
        cursor += len(raw)

    macho_bytes = bytes(code_body) + bytes(superblob)

    profile_dict = {
        "AppIDName": "C5App",
        "Entitlements": {"application-identifier": "TEAMID.org.invalid.c5app"},
        "DeveloperCertificates": [cert_der],
        "ProvisionedDevices": ["UDID-C5"],
    }
    profile_plist = plistlib.dumps(profile_dict)
    profile_cms = _sign_cms(sha256(profile_plist).digest(), content=profile_plist)

    bundle_files: dict[str, bytes] = {
        "Info.plist": info,
        "_CodeSignature/CodeResources": resources,
        "App": macho_bytes,
        "embedded.mobileprovision": profile_cms,
        **extra,
    }
    return cert_der, profile_cms, bundle_files


def test_n01_verify_omit_rules_and_redos_hardening() -> None:
    """Holes 1-2: rules2 '.*': True must not omit all assets; 5 ReDoS patterns rejected."""
    # Hole 1a: '.*': True is an include rule, NEVER omit=True!
    resources = plistlib.dumps({"files2": {}, "rules2": {".*": True}})
    with pytest.raises(ValueError):
        verify._verify_resources_manifest(
            resources,
            "App",
            {"App", "untracked_tamper.bin"},
            lambda _: b"\x00" * 32,
        )

    # Hole 1b: uncapped len(rules2) must be rejected.
    huge_rules: dict[str, object] = {
        f"^item_{idx}$": {"omit": True, "weight": 1} for idx in range(100)
    }
    with pytest.raises(ValueError):
        verify._compile_omit_rules(huge_rules)

    # Hole 2: 5 ReDoS bypass vectors must be flagged unsafe by _has_unsafe_regex_constructs.
    redos_vectors = (
        r"a+a+a+a+a+a+b",
        r".*.*.*.*a",
        r"((a|a))+b",
        r"(a?a)+b",
        r"(a{,2})+b",
        r"(?P<tag>a)(?P=tag)",
    )
    for pattern in redos_vectors:
        assert verify._has_unsafe_regex_constructs(pattern), (
            f"ReDoS pattern bypass was accepted: {pattern!r}"
        )


def test_n02_verify_bundle_and_ipa_resource_limits(tmp_path: Path) -> None:
    """Holes 3-4: verify_bundle junction/long-path guards & verify_ipa entry/S_IFMT limits."""
    cert_der, profile_cms, bundle_files = _build_signed_app_files()

    # Hole 3a: Windows >260-char app_dir path must succeed via _win_long_path.
    long_base = tmp_path / ("seg_" + "a" * 80) / ("seg_" + "b" * 80) / ("seg_" + "c" * 80)
    long_app = long_base / "Long.app"
    for rel, raw in bundle_files.items():
        target = long_app / rel
        target_os = Path("\\\\?\\" + os.path.abspath(os.fspath(target))) if os.name == "nt" else target
        target_os.parent.mkdir(parents=True, exist_ok=True)
        target_os.write_bytes(raw)
    verify.verify_bundle(long_app, cert_der, profile_cms)

    # Hole 3b: _CodeSignature directory junction/symlink must be rejected.
    junc_app = tmp_path / "Junc.app"
    outside_cs = tmp_path / "outside_codesig"
    outside_cs.mkdir(parents=True)
    (outside_cs / "CodeResources").write_bytes(bundle_files["_CodeSignature/CodeResources"])
    for rel, raw in bundle_files.items():
        if rel.startswith("_CodeSignature/"):
            continue
        dst = junc_app / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(raw)
    cs_link = junc_app / "_CodeSignature"
    if _make_junction(cs_link, outside_cs):
        with pytest.raises(ValueError):
            verify.verify_bundle(junc_app, cert_der, profile_cms)
    else:
        try:
            cs_link.symlink_to(outside_cs, target_is_directory=True)
        except OSError:
            pass
        else:
            with pytest.raises(ValueError):
                verify.verify_bundle(junc_app, cert_der, profile_cms)

    # Hole 4a: verify_ipa rejects >50,000 entries cleanly before hashing everything.
    many_ipa = tmp_path / "many.ipa"
    with ZipFile(many_ipa, "w", compression=ZIP_DEFLATED) as zf:
        for rel, raw in bundle_files.items():
            zf.writestr(f"Payload/App.app/{rel}", raw)
        for i in range(50_005):
            zf.writestr(ZipInfo(f"Payload/App.app/d/{i}/"), b"")
    with pytest.raises(ValueError):
        verify.verify_ipa(many_ipa, cert_der, profile_cms)

    # Hole 4b: verify_ipa rejects ZIP entries with S_IFLNK / S_IFIFO external_attr.
    fifo_ipa = tmp_path / "fifo.ipa"
    with ZipFile(fifo_ipa, "w", compression=ZIP_DEFLATED) as zf:
        for rel, raw in bundle_files.items():
            zi = ZipInfo(f"Payload/App.app/{rel}")
            if rel == "_CodeSignature/CodeResources":
                zi.external_attr = (stat.S_IFIFO | 0o600) << 16
            zf.writestr(zi, raw)
    with pytest.raises(ValueError):
        verify.verify_ipa(fifo_ipa, cert_der, profile_cms)


def test_n03_archive_vault_catalog_db_hardening(tmp_path: Path) -> None:
    """Holes 5-8: archive long-path/hardlink/junction, vault size/junction, catalog reserved/BaseException, WAL reader."""
    # Hole 5 & 6: archive.extract_payload supports >260 char destination paths and blocks junctions & hardlinks.
    _, _, bundle_files = _build_signed_app_files()
    ipa = tmp_path / "sample.ipa"
    with ZipFile(ipa, "w", compression=ZIP_DEFLATED) as zf:
        for rel, raw in bundle_files.items():
            zf.writestr(f"Payload/App.app/{rel}", raw)

    long_dest = tmp_path / ("p_" + "x" * 80) / ("p_" + "y" * 80) / ("p_" + "z" * 80)
    archive.extract_payload(ipa, long_dest)
    check_info = long_dest / "Payload" / "App.app" / "Info.plist"
    if os.name == "nt":
        assert Path("\\\\?\\" + os.path.abspath(os.fspath(check_info))).is_file()
    else:
        assert check_info.is_file()

    # Pre-existing hardlink inside target directory must NOT be overwritten in-place.
    victim = tmp_path / "victim.txt"
    victim.write_bytes(b"ORIGINAL_VICTIM")
    hard_dest = tmp_path / "hard_dest"
    hard_info = hard_dest / "Payload" / "App.app" / "Info.plist"
    hard_info.parent.mkdir(parents=True)
    os.link(victim, hard_info)
    try:
        archive.extract_payload(ipa, hard_dest)
    except ValueError:
        pass
    assert victim.read_bytes() == b"ORIGINAL_VICTIM"

    # Hole 7: vault.save enforces _MAX_VAULT_BYTES and rejects junction ancestors.
    oversized_path = tmp_path / "vault_dir" / "session.bin"
    with pytest.raises(ValueError):
        vault.save(
            oversized_path,
            "user@example.com",
            {"pad": "A" * 100_000},
            "TEAM123",
        )
    junc_vault_parent = tmp_path / "junc_vault" / "sub"
    outside_vault = tmp_path / "outside_vault"
    if _make_junction(tmp_path / "junc_vault", outside_vault):
        with pytest.raises(ValueError):
            vault.save(junc_vault_parent / "session.bin", "u@e.com", {"k": "v"}, "T1")

    # Hole 8a: Catalog.resolve_managed_path rejects DOS reserved names even when must_exist=False.
    cat = Catalog(tmp_path / "cat")
    try:
        with pytest.raises(ValueError):
            cat.resolve_managed_path("CON.ipa", must_exist=False)

        # Hole 8b: BaseException cleanup during stream copy inside Catalog.add.
        class _AbortBase(BaseException):
            pass

        src_bad = tmp_path / "abort.ipa"
        src_bad.write_bytes(b"PK\x03\x04dummy")
        original_file_open = Path.open

        def _raising_open(self: Path, mode: str = "r", *a: Any, **kw: Any) -> Any:
            if self == src_bad and "r" in mode:
                raise _AbortBase("simulated Ctrl-C")
            return original_file_open(self, mode, *a, **kw)

        cat_file = cat.folder
        before_tmp = set(cat_file.iterdir())
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(Path, "open", _raising_open)
            with pytest.raises(_AbortBase):
                cat.add(src_bad)
        after_tmp = set(cat_file.iterdir())
        assert {p.name for p in (after_tmp - before_tmp) if p.suffix == ".tmp"} == set()

        # Hole 8c: Read-only SELECT on catalog.engine.connect() must NOT emit BEGIN IMMEDIATE.
        db_file = cat.folder / "catalog.db"
        writer_conn = sqlite3.connect(str(db_file), isolation_level=None, timeout=0.05)
        writer_conn.execute("BEGIN IMMEDIATE")
        try:
            with cat.engine.connect() as reader_conn:
                reader_conn.exec_driver_sql("PRAGMA busy_timeout = 50")
                row = reader_conn.execute(text("SELECT 1")).scalar()
                assert row == 1
        finally:
            writer_conn.execute("ROLLBACK")
            writer_conn.close()
    finally:
        cat.close()


def test_n04_apple_driver_url_rdn_and_tar_hardening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Holes 9-11: tar entry checks, X.500 quote bypasses, URL userinfo/port & dest safety."""
    # Hole 9: _safe_tar_member / extract_msi_from_archive rejects glob metacharacters & tar symlinks.
    arc = tmp_path / "iTunes64Setup.exe"
    arc.write_bytes(b"MZ" + b"\x00" * 32)
    dest_dir = tmp_path / "driver_out"
    msi_target = apple_driver.DRIVER_MSI_NAME

    class _FakeCompleted:
        def __init__(self, stdout: str, returncode: int = 0) -> None:
            self.stdout = stdout
            self.stderr = ""
            self.returncode = returncode

    # Duplicate member inside tar listing must be rejected cleanly.
    def _dup_tar_runner(cmd: list[str], **_kw: Any) -> _FakeCompleted:
        if any(flag in cmd for flag in ("-tf", "-tvf", "-t")):
            if "dup_archive" in cmd[cmd.index("-C") if "-C" in cmd else 0] or any(
                "dup_msi" in str(part) for part in cmd
            ):
                return _FakeCompleted(
                    f"-rw-r--r--  0 0   0   1024 Jan  1 00:00 a/{msi_target}\n"
                    f"-rw-r--r--  0 0   0   1024 Jan  1 00:00 b/{msi_target}\n"
                )
            return _FakeCompleted(
                f"lrwxrwxrwx  0 0   0   1024 Jan  1 00:00 {msi_target} -> C:/evil.msi\n"
            )
        return _FakeCompleted("")

    fake_sys32 = tmp_path / "System32"
    fake_sys32.mkdir(parents=True)
    fake_tar = fake_sys32 / "tar.exe"
    fake_tar.write_bytes(b"MZ")
    monkeypatch.setenv("SystemRoot", str(tmp_path))
    with pytest.raises(ValueError):
        apple_driver.extract_msi_from_archive(arc, dest_dir, runner=_dup_tar_runner)

    dup_arc = tmp_path / "dup_msi.exe"
    dup_arc.write_bytes(b"MZ" + b"\x00" * 32)
    with pytest.raises(ValueError):
        apple_driver.extract_msi_from_archive(dup_arc, dest_dir, runner=_dup_tar_runner)

    with pytest.raises(ValueError):
        apple_driver.extract_msi_from_archive(
            arc, dest_dir, member_name="*Apple*.msi", runner=_dup_tar_runner
        )

    # Hole 10: X.500 RDN .NET "" and backslash bypasses and multi-O spoofs must be rejected.
    for spoof in (
        r'CN="Evil\" , O=Apple Inc.", O=Evil',
        'CN="Evil""O=Apple Inc.", O=Evil',
    ):
        rdns = apple_driver._parse_x500_rdns(spoof)
        o_vals = rdns.get("O", [])
        assert "Apple Inc." not in o_vals, f"RDN spoof parsed as Apple: {spoof!r} -> {rdns!r}"

    spoof_msi = tmp_path / "spoof.msi"
    spoof_msi.write_bytes(b"\xd0\xcf\x11\xe0")
    ps_ok = lambda *_a, **_kw: _FakeCompleted(
        '{"Status":"Valid","Subject":"CN=Apple Inc., O=Apple Inc., O=Evil"}'
    )
    with pytest.raises(ValueError):
        apple_driver.verify_apple_authenticode(spoof_msi, runner=ps_ok)

    # Hole 11a: URL userinfo, non-443 port, double trailing dot must be rejected.
    for bad_url in (
        "https://evil@updates.cdn-apple.com/pkg.exe",
        "https://updates.cdn-apple.com:8443/pkg.exe",
        "https://updates.cdn-apple.com../pkg.exe",
    ):
        with pytest.raises(ValueError):
            apple_driver._require_allowed_apple_url(bad_url)

    # Hole 11b: download_bounded_https must NOT truncate pre-existing dest on rejected final URL.
    dest = tmp_path / "existing.exe"
    dest.write_bytes(b"KEEP_EXISTING")

    class _BadRedirectResp:
        def __init__(self) -> None:
            self.closed = False

        def geturl(self) -> str:
            return "https://evil.example.com/payload.exe"

        def read(self, _n: int = -1) -> bytes:
            return b"EVIL"

        def close(self) -> None:
            self.closed = True

        def __enter__(self) -> _BadRedirectResp:
            return self

        def __exit__(self, *_a: Any) -> None:
            self.closed = True

    bad_resp = _BadRedirectResp()

    class _FakeOpener:
        def open(self, _req: Any, timeout: int = 120) -> _BadRedirectResp:
            return bad_resp

    with pytest.raises(ValueError):
        apple_driver.download_bounded_https(
            "https://updates.cdn-apple.com/ok.exe",
            dest,
            opener=_FakeOpener().open,
        )
    assert dest.read_bytes() == b"KEEP_EXISTING"
    assert bad_resp.closed

    # Hole 11c: setup_signer must block HTTP redirects via _HttpsOnlyRedirectHandler before body read.
    handler = setup_signer._HttpsOnlyRedirectHandler()
    req = setup_signer.urllib.request.Request(
        "https://github.com/zhlynn/zsign/releases/download/v1.1.3/zsign-windows-x64.zip"
    )
    resp_fp = _BadRedirectResp()
    with pytest.raises(ValueError):
        handler.redirect_request(req, resp_fp, 302, "Found", {}, "http://evil.example.com/a.zip")
    assert resp_fp.closed
