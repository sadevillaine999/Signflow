from __future__ import annotations

import os
import plistlib
import stat
import struct
import subprocess
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from time import monotonic
from typing import Any, Final
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo

import pytest
from asn1crypto import cms, x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from app.packages import limits, preflight, signing, verify
from app.packages.ipa import Metadata, read_ipa
from app.storage.catalog import Catalog


APP_PLIST: Final[dict[str, object]] = {
    "CFBundleName": "App",
    "CFBundleExecutable": "App",
    "CFBundleIdentifier": "org.invalid.app",
    "CFBundleVersion": "1",
    "CFBundleShortVersionString": "1.0",
}


def _make_signing_cert(
    algorithm: str = "ec",
    *,
    common_name: str = "Synthetic Signer",
    ca_key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey | None = None,
    ca_cert: x509.Certificate | None = None,
    is_ca: bool = False,
) -> tuple[Any, x509.Certificate, bytes]:
    if algorithm == "ec":
        key: Any = ec.generate_private_key(ec.SECP256R1())
    elif algorithm == "rsa":
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    elif algorithm == "ed25519":
        key = ed25519.Ed25519PrivateKey.generate()
    else:
        raise ValueError(f"Unsupported test key algorithm: {algorithm}")

    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    issuer = ca_cert.subject if ca_cert is not None else subject
    signing_key = ca_key if ca_key is not None else key
    now = datetime.now(UTC)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if algorithm == "ed25519" or isinstance(signing_key, ed25519.Ed25519PrivateKey):
        cert = builder.sign(signing_key, None)
    else:
        cert = builder.sign(signing_key, hashes.SHA256())
    return key, cert, cert.public_bytes(serialization.Encoding.DER)


def _build_cms_package(
    payload: bytes | None,
    key: Any,
    cert: x509.Certificate,
    *,
    detached_digest: bytes | None = None,
    content_type: str = "signed_data",
    extra_certs: Sequence[bytes] = (),
    extra_message_digests: Sequence[bytes] = (),
) -> bytes:
    if content_type != "signed_data":
        return cms.ContentInfo(
            {"content_type": content_type, "content": payload or b""}
        ).dump()

    cert_der = cert.public_bytes(serialization.Encoding.DER)
    parsed_cert = asn1_x509.Certificate.load(cert_der)

    if detached_digest is not None:
        digest_bytes = detached_digest
        encap = cms.ContentInfo({"content_type": "data"})
    else:
        assert payload is not None
        h = hashes.Hash(hashes.SHA256())
        h.update(payload)
        digest_bytes = h.finalize()
        encap = cms.ContentInfo({"content_type": "data", "content": payload})

    md_values: list[bytes] = [digest_bytes, *extra_message_digests]
    signed_attrs = cms.CMSAttributes(
        [
            cms.CMSAttribute({"type": "content_type", "values": ["data"]}),
            cms.CMSAttribute({"type": "message_digest", "values": md_values}),
        ]
    )
    to_sign = b"\x31" + signed_attrs.dump()[1:]

    if isinstance(key, ec.EllipticCurvePrivateKey):
        sig_algo = "sha256_ecdsa"
        signature = key.sign(to_sign, ec.ECDSA(hashes.SHA256()))
    elif isinstance(key, rsa.RSAPrivateKey):
        from cryptography.hazmat.primitives.asymmetric import padding

        sig_algo = "sha256_rsa"
        signature = key.sign(to_sign, padding.PKCS1v15(), hashes.SHA256())
    elif isinstance(key, ed25519.Ed25519PrivateKey):
        sig_algo = "ed25519"
        signature = key.sign(to_sign)
    else:
        raise TypeError("Unsupported test signing key")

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
            "digest_algorithm": cms.DigestAlgorithm({"algorithm": "sha256"}),
            "signed_attrs": signed_attrs,
            "signature_algorithm": cms.SignedDigestAlgorithm({"algorithm": sig_algo}),
            "signature": signature,
        }
    )

    certs = [cms.CertificateChoices({"certificate": parsed_cert})]
    for extra in extra_certs:
        certs.append(
            cms.CertificateChoices({"certificate": asn1_x509.Certificate.load(extra)})
        )

    return cms.ContentInfo(
        {
            "content_type": "signed_data",
            "content": cms.SignedData(
                {
                    "version": "v1",
                    "digest_algorithms": [
                        cms.DigestAlgorithm({"algorithm": "sha256"})
                    ],
                    "encap_content_info": encap,
                    "certificates": certs,
                    "signer_infos": [signer_info],
                }
            ),
        }
    ).dump()


def _build_mobileprovision(
    cert_der: bytes,
    *,
    bundle_pattern: str = "TEAM.org.invalid.app",
    prefix: str = "TEAM",
    platforms: Sequence[str] = ("iOS",),
    expires_utc: datetime | None = None,
    key: Any = None,
    cert: x509.Certificate | None = None,
) -> bytes:
    if key is None or cert is None:
        key, cert, _ = _make_signing_cert("ec", common_name="Profile Signer")
    if expires_utc is None:
        expires_utc = datetime.now(UTC) + timedelta(days=7)
    plist_bytes = plistlib.dumps(
        {
            "AppIDName": "Synthetic",
            "ApplicationIdentifierPrefix": [prefix],
            "DeveloperCertificates": [cert_der],
            "Entitlements": {"application-identifier": bundle_pattern},
            "ExpirationDate": expires_utc.astimezone(UTC).replace(tzinfo=None),
            "Platform": list(platforms),
            "ProvisionsAllDevices": True,
        }
    )
    return _build_cms_package(plist_bytes, key, cert)


def _build_signed_thin_macho(
    key: Any,
    cert: x509.Certificate,
    info: bytes,
    resources: bytes,
    *,
    page_shift: int = 12,
    special: int = 5,
    table_override: int | None = None,
    mutate_cd: Callable[[bytearray, bytes, bytes], None] | None = None,
    mutate_slots: Callable[[list[tuple[int, bytes]], int], None] | None = None,
) -> bytes:
    page_size = 1 << page_shift
    limit = 4096
    pages = (limit + page_size - 1) // page_size

    header = struct.pack(
        "<8I",
        0xFEEDFACF,  # MH_MAGIC_64
        0x0100000C,  # CPU_TYPE_ARM64
        0,
        2,  # MH_EXECUTE
        1,  # ncmds
        16,  # sizeofcmds
        0,
        0,
    )
    # Placeholder LC_CODE_SIGNATURE (filled once superblob length is known).
    code_body = bytearray(limit)
    code_body[:32] = header

    ent_xml = b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict/></plist>'
    ent_blob = struct.pack(">II", 0xFADE7171, 8 + len(ent_xml)) + ent_xml

    ident = b"org.invalid.synthetic\x00"
    table = table_override if table_override is not None else 40 + len(ident) + special * 32
    cd_len = table + pages * 32
    cd = bytearray(cd_len)
    struct.pack_into(">4I5I4B", cd, 0,
        0xFADE0C02,  # CSMAGIC_CODEDIRECTORY
        cd_len,
        0x00020400,
        0,
        table,
        40,
        special,
        pages,
        limit,
        32,  # hashSize
        2,   # hashType = SHA-256
        0,
        page_shift,
    )
    cd[40 : 40 + len(ident)] = ident

    # Fill LC_CODE_SIGNATURE before hashing page 0 of code_body.
    # Compute superblob size deterministically via a two-pass assembly.
    def assemble_superblob(cd_bytes: bytes) -> bytes:
        cms_der = _build_cms_package(None, key, cert, detached_digest=sha256(cd_bytes).digest())
        sig_blob = struct.pack(">II", 0xFADE0B01, 8 + len(cms_der)) + cms_der
        slots: list[tuple[int, bytes]] = [
            (0, cd_bytes),
            (5, ent_blob),
            (0x10000, sig_blob),
        ]
        if mutate_slots is not None:
            mutate_slots(slots, limit)
        index_size = 12 + 8 * len(slots)
        total_len = index_size + sum(len(blob) for _, blob in slots)
        sb = bytearray(struct.pack(">III", 0xFADE0CC0, total_len, len(slots)))
        offset = index_size
        for kind, blob in slots:
            sb.extend(struct.pack(">II", kind, offset))
            offset += len(blob)
        for _, blob in slots:
            sb.extend(blob)
        return bytes(sb)

    # First pass: populate special & initial page hashes, apply mutate_cd ONCE so cd size is final.
    if table >= 32 * 5 and special >= 5:
        cd[table - 32 : table] = sha256(info).digest()
        cd[table - 96 : table - 64] = sha256(resources).digest()
        cd[table - 160 : table - 128] = sha256(ent_blob).digest()
    for i in range(pages):
        chunk = bytes(code_body[i * page_size : min(limit, (i + 1) * page_size)])
        cd[table + i * 32 : table + (i + 1) * 32] = sha256(chunk).digest()

    if mutate_cd is not None:
        mutate_cd(cd, ent_blob, bytes(code_body))

    struct.pack_into(">I", cd, 4, len(cd))
    probe_sb = assemble_superblob(bytes(cd))
    struct.pack_into("<4I", code_body, 32, 29, 16, limit, len(probe_sb))

    # Recompute page hashes now that LC_CODE_SIGNATURE datasize is written in page 0.
    for i in range(pages):
        chunk = bytes(code_body[i * page_size : min(limit, (i + 1) * page_size)])
        cd[table + i * 32 : table + (i + 1) * 32] = sha256(chunk).digest()

    final_sb = assemble_superblob(bytes(cd))
    assert len(final_sb) == len(probe_sb)
    return bytes(code_body) + final_sb


def _build_fat_macho(slices: Sequence[bytes]) -> bytes:
    header = bytearray(struct.pack(">II", 0xCAFEBABE, len(slices)))
    data = bytearray()
    offset = 4096
    for s in slices:
        header.extend(struct.pack(">5I", 0x0100000C, 0, offset, len(s), 12))
        data.extend(b"\x00" * (offset - len(header) - len(data)))
        data.extend(s)
        offset = 4096 + len(data)
        pad = (-offset) % 4096
        data.extend(b"\x00" * pad)
        offset += pad
    return bytes(header) + bytes(data)


def test_p01_unpack_stops_zip_bomb_with_spoofed_header_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(limits, "MAX_PAYLOAD_BYTES", 64 * 1024)
    if hasattr(signing, "MAX_PAYLOAD_BYTES"):
        monkeypatch.setattr(signing, "MAX_PAYLOAD_BYTES", 64 * 1024)

    bomb_ipa = tmp_path / "bomb.ipa"
    with ZipFile(bomb_ipa, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr("Payload/Bomb.app/Info.plist", plistlib.dumps(APP_PLIST))
        archive.writestr("Payload/Bomb.app/App", b"bin")
        archive.writestr("Payload/Bomb.app/huge.bin", b"\x00" * (256 * 1024))

    raw = bytearray(bomb_ipa.read_bytes())
    with ZipFile(bomb_ipa, "r") as archive:
        info = archive.getinfo("Payload/Bomb.app/huge.bin")
        lfh_off = info.header_offset
        cd_off = raw.rfind(b"PK\x01\x02")
        assert struct.unpack_from("<I", raw, lfh_off + 22)[0] == 256 * 1024
        assert struct.unpack_from("<I", raw, cd_off + 24)[0] == 256 * 1024
        struct.pack_into("<I", raw, lfh_off + 22, 10)
        struct.pack_into("<I", raw, cd_off + 24, 10)
    bomb_ipa.write_bytes(bytes(raw))

    out_dir = tmp_path / "unpacked"
    with pytest.raises(ValueError):
        signing.unpack(bomb_ipa, out_dir)

    written = sum(p.stat().st_size for p in out_dir.rglob("*") if p.is_file()) if out_dir.exists() else 0
    assert written <= 128 * 1024


def test_p02_unpack_rejects_windows_sanitization_collision(tmp_path: Path) -> None:
    ipa_path = tmp_path / "collision.ipa"
    with ZipFile(ipa_path, "w") as archive:
        archive.writestr("Payload/App.app/Info.plist", plistlib.dumps(APP_PLIST))
        archive.writestr("Payload/App.app/App", b"bin")
        archive.writestr("Payload/App.app/file_a", b"legitimate")
        archive.writestr("Payload/App.app/file?a", b"overwrite-attempt")

    with pytest.raises(ValueError):
        signing.unpack(ipa_path, tmp_path / "out")


def test_p03_unpack_rejects_raw_orig_filename_nul_truncation(tmp_path: Path) -> None:
    ipa_path = tmp_path / "nul_truncation.ipa"
    with ZipFile(ipa_path, "w") as archive:
        archive.writestr("Payload/App.app/Info.plist", plistlib.dumps(APP_PLIST))
        archive.writestr("Payload/App.app/App", b"bin")
        archive.writestr("Payload/App.app/evilX.dylib", b"payload")

    raw = ipa_path.read_bytes().replace(
        b"Payload/App.app/evilX.dylib", b"Payload/App.app/evil\x00.dylib"
    )
    ipa_path.write_bytes(raw)

    with pytest.raises(ValueError):
        signing.unpack(ipa_path, tmp_path / "out")


@pytest.mark.parametrize(
    "extra_entries",
    [
        {"Payload/Demo.app/res": b"file", "Payload/Demo.app/res/item.txt": b"child"},
        {"Payload/Demo.app/Watch/Demo.app/Watch": b"nested-same-name"},
        {"Payload/Demo.app/Sub.APP/x": b"uppercase-app"},
    ],
)
def test_p04_unpack_rejects_file_dir_collision_nested_same_app_and_uppercase_app(
    tmp_path: Path, extra_entries: dict[str, bytes]
) -> None:
    ipa_path = tmp_path / "bad_structure.ipa"
    plist = {**APP_PLIST, "CFBundleName": "Demo", "CFBundleExecutable": "Demo"}
    with ZipFile(ipa_path, "w") as archive:
        archive.writestr("Payload/Demo.app/Info.plist", plistlib.dumps(plist))
        archive.writestr("Payload/Demo.app/Demo", b"bin")
        for name, content in extra_entries.items():
            archive.writestr(name, content)

    with pytest.raises(ValueError):
        signing.unpack(ipa_path, tmp_path / "out", allow_nested=False)


def test_p05_unpack_rejects_unix_fifo_entry(tmp_path: Path) -> None:
    ipa_path = tmp_path / "fifo.ipa"
    with ZipFile(ipa_path, "w") as archive:
        archive.writestr("Payload/App.app/Info.plist", plistlib.dumps(APP_PLIST))
        archive.writestr("Payload/App.app/App", b"bin")
        fifo_info = ZipInfo("Payload/App.app/pipe")
        fifo_info.create_system = 3
        fifo_info.external_attr = stat.S_IFIFO << 16
        archive.writestr(fifo_info, b"")

    with pytest.raises(ValueError):
        signing.unpack(ipa_path, tmp_path / "out")


def test_p06_read_ipa_accepts_nbsp_int_build_and_whitespace_display_fallback(
    tmp_path: Path,
) -> None:
    nbsp_ipa = tmp_path / "nbsp.ipa"
    with ZipFile(nbsp_ipa, "w") as archive:
        archive.writestr(
            "Payload/App.app/Info.plist",
            plistlib.dumps(
                {
                    "CFBundleDisplayName": "My\u00a0App",
                    "CFBundleName": "App",
                    "CFBundleIdentifier": "org.invalid.nbsp",
                    "CFBundleShortVersionString": "1.2",
                    "CFBundleVersion": "10",
                }
            ),
        )
    assert read_ipa(nbsp_ipa) == Metadata("My\u00a0App", "org.invalid.nbsp", "1.2", "10")

    int_build_ipa = tmp_path / "int_build.ipa"
    with ZipFile(int_build_ipa, "w") as archive:
        archive.writestr(
            "Payload/App.app/Info.plist",
            plistlib.dumps(
                {
                    "CFBundleName": "IntBuild",
                    "CFBundleIdentifier": "org.invalid.intbuild",
                    "CFBundleShortVersionString": "2.0",
                    "CFBundleVersion": 42,
                }
            ),
        )
    assert read_ipa(int_build_ipa) == Metadata("IntBuild", "org.invalid.intbuild", "2.0", "42")

    ws_display_ipa = tmp_path / "ws_display.ipa"
    with ZipFile(ws_display_ipa, "w") as archive:
        archive.writestr(
            "Payload/App.app/Info.plist",
            plistlib.dumps(
                {
                    "CFBundleDisplayName": "   ",
                    "CFBundleName": "FallbackName",
                    "CFBundleIdentifier": "org.invalid.fallback",
                    "CFBundleShortVersionString": "3.0",
                    "CFBundleVersion": "99",
                }
            ),
        )
    assert read_ipa(ws_display_ipa) == Metadata(
        "FallbackName", "org.invalid.fallback", "3.0", "99"
    )


def test_p07_preflight_check_rejects_empty_wildcard_non_ios_and_converts_tz(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, _, cert_der = _make_signing_cert("ec", common_name="Dev Cert")
    wildcard_profile = _build_mobileprovision(
        cert_der, bundle_pattern="TEAM.*", prefix="TEAM", platforms=("iOS",)
    )

    for bad_bundle in ("", "*"):
        with pytest.raises(ValueError):
            preflight.check(bad_bundle, cert_der, wildcard_profile)

    osx_profile = _build_mobileprovision(
        cert_der, bundle_pattern="TEAM.org.invalid.app", prefix="TEAM", platforms=("OSX",)
    )
    with pytest.raises(ValueError):
        preflight.check("org.invalid.app", cert_der, osx_profile)

    now = datetime.now(UTC)
    tz_plus5 = timezone(timedelta(hours=5))
    expired_profile = _build_mobileprovision(
        cert_der, bundle_pattern="TEAM.org.invalid.app", prefix="TEAM", platforms=("iOS",)
    )
    valid_profile = _build_mobileprovision(
        cert_der, bundle_pattern="TEAM.org.invalid.app", prefix="TEAM", platforms=("iOS",)
    )

    orig_loads = plistlib.loads
    aware_map = {
        "EXPIRED_PLUS5": (now - timedelta(minutes=30)).astimezone(tz_plus5),
        "FUTURE_PLUS5": (now + timedelta(minutes=30)).astimezone(tz_plus5),
    }
    active_key = ["EXPIRED_PLUS5"]

    def patched_loads(raw: bytes, **kwargs: Any) -> Any:
        parsed = orig_loads(raw, **kwargs)
        if isinstance(parsed, dict) and "ExpirationDate" in parsed:
            parsed["ExpirationDate"] = aware_map[active_key[0]]
        return parsed

    monkeypatch.setattr(plistlib, "loads", patched_loads)

    active_key[0] = "EXPIRED_PLUS5"
    with pytest.raises(ValueError):
        preflight.check("org.invalid.app", cert_der, expired_profile)

    active_key[0] = "FUTURE_PLUS5"
    digest = preflight.check("org.invalid.app", cert_der, valid_profile)
    assert len(digest) == 64


def test_p08_verify_code_adversarial_macho_and_fat_binary() -> None:
    key, cert, cert_der = _make_signing_cert("rsa", common_name="MachO Signer")
    info = plistlib.dumps(APP_PLIST)
    resources = plistlib.dumps({"files2": {}})

    # (a) Negative slot wrap-around: table=32 so index=-3 hits off=-64 (trailing bytes of cd).
    def forge_negative_wrap(cd: bytearray, ent_blob: bytes, _body: bytes) -> None:
        # Append trailing region so cd[-160:-128] == sha256(ent), cd[-64:-32] == sha256(res)
        tail = bytearray(160)
        tail[0:32] = sha256(ent_blob).digest()      # index -5 -> off = 32 - 160 = -128
        tail[96:128] = sha256(resources).digest()   # index -3 -> off = 32 - 96  = -64
        cd.extend(tail)

    wrap_code = _build_signed_thin_macho(
        key, cert, info, resources, special=5, table_override=32, mutate_cd=forge_negative_wrap
    )
    with pytest.raises(ValueError):
        verify.verify_code(wrap_code, cert_der, info, resources)

    # (b) cd[39] == 0 (1-byte page size DoS) rejected immediately.
    zero_shift_code = _build_signed_thin_macho(
        key, cert, info, resources, page_shift=0
    )
    started = monotonic()
    with pytest.raises(ValueError):
        verify.verify_code(zero_shift_code, cert_der, info, resources)
    assert monotonic() - started < 0.5

    # (c) Slot 7 present when special == 5 rejected.
    der_ent_blob = struct.pack(">II", 0xFADE7172, 12) + b"DER!"

    def inject_slot7_cd(cd: bytearray, _ent: bytes, _body: bytes) -> None:
        # table=264 leaves room at table - 224 = 40 without touching cd[0:40].
        cd[264 - 224 : 264 - 192] = sha256(der_ent_blob).digest()

    def add_slot7(slots: list[tuple[int, bytes]], _limit: int) -> None:
        slots.insert(2, (7, der_ent_blob))

    slot7_code = _build_signed_thin_macho(
        key,
        cert,
        info,
        resources,
        special=5,
        table_override=264,
        mutate_cd=inject_slot7_cd,
        mutate_slots=add_slot7,
    )
    with pytest.raises(ValueError):
        verify.verify_code(slot7_code, cert_der, info, resources)

    # (d) Bad blob magic and SuperBlob slot offset == 0 rejected.
    def corrupt_cd_magic(cd: bytearray, _ent: bytes, _body: bytes) -> None:
        cd[0:4] = b"\x00\x00\x00\x00"

    bad_magic_code = _build_signed_thin_macho(
        key, cert, info, resources, mutate_cd=corrupt_cd_magic
    )
    with pytest.raises(ValueError):
        verify.verify_code(bad_magic_code, cert_der, info, resources)

    # SuperBlob with extra slot pointing to offset 0 (SuperBlob header itself).
    base_code = _build_signed_thin_macho(key, cert, info, resources)
    limit = 4096
    sb_start = limit
    magic, length, count = struct.unpack_from(">III", base_code, sb_start)
    assert magic == 0xFADE0CC0
    # Shift existing slots +8 bytes to make room for an extra index entry pointing at offset 0.
    old_entries = [
        struct.unpack_from(">II", base_code, sb_start + 12 + i * 8) for i in range(count)
    ]
    old_blobs = base_code[sb_start + 12 + count * 8 :]
    new_count = count + 1
    new_sb = bytearray(struct.pack(">III", 0xFADE0CC0, length + 8, new_count))
    for kind, off in old_entries:
        new_sb.extend(struct.pack(">II", kind, off + 8))
    new_sb.extend(struct.pack(">II", 99, 0))
    new_sb.extend(old_blobs)
    zero_off_code = bytearray(base_code[:sb_start] + new_sb)
    struct.pack_into("<I", zero_off_code, 44, len(new_sb))
    with pytest.raises(ValueError):
        verify.verify_code(bytes(zero_off_code), cert_der, info, resources)

    # (e) Synthetic valid Fat/Universal Mach-O (0xCAFEBABE) accepted.
    valid_thin = _build_signed_thin_macho(key, cert, info, resources)
    fat_code = _build_fat_macho([valid_thin])
    verify.verify_code(fat_code, cert_der, info, resources)


def test_p09_cms_data_rfc5652_validation_and_trust_roots() -> None:
    key, cert, cert_der = _make_signing_cert("ec", common_name="CMS Test")
    payload = b"hello-cms-payload"

    non_signed = _build_cms_package(payload, key, cert, content_type="data")
    with pytest.raises(ValueError):
        verify.cms_data(non_signed)

    multi_digest = _build_cms_package(
        payload, key, cert, extra_message_digests=[b"\x00" * 32]
    )
    with pytest.raises(ValueError):
        verify.cms_data(multi_digest)

    ed_key, ed_cert, _ = _make_signing_cert("ed25519", common_name="Ed25519 Unsupported")
    ed_cms = _build_cms_package(payload, ed_key, ed_cert)
    with pytest.raises(ValueError):
        verify.cms_data(ed_cms)

    root_key, root_cert, root_der = _make_signing_cert(
        "ec", common_name="Synthetic Apple Root", is_ca=True
    )
    leaf_key, leaf_cert, _ = _make_signing_cert(
        "ec", common_name="Synthetic Trusted Leaf", ca_key=root_key, ca_cert=root_cert
    )
    rogue_key, rogue_cert, _ = _make_signing_cert("ec", common_name="Self-Signed Rogue")

    rogue_cms = _build_cms_package(payload, rogue_key, rogue_cert)
    with pytest.raises(ValueError):
        verify.cms_data(rogue_cms, trust_roots=[root_der])

    trusted_cms = _build_cms_package(payload, leaf_key, leaf_cert)
    assert verify.cms_data(trusted_cms, trust_roots=[root_der]) == payload


def test_p10_signing_sign_fat_macho_permissions_and_stored_media(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key, cert, cert_der = _make_signing_cert("rsa", common_name="Fat App Signer")
    p12_password = b"testpass"
    p12_bytes = pkcs12.serialize_key_and_certificates(
        b"signing",
        key,
        cert,
        None,
        serialization.BestAvailableEncryption(p12_password),
    )
    profile_bytes = _build_mobileprovision(
        cert_der,
        bundle_pattern="TEAM.org.invalid.fatapp",
        prefix="TEAM",
        platforms=("iOS",),
        key=key,
        cert=cert,
    )

    fat_plist = plistlib.dumps(
        {
            "CFBundleName": "FatApp",
            "CFBundleExecutable": "FatApp",
            "CFBundleIdentifier": "org.invalid.fatapp",
            "CFBundleVersion": "1",
            "CFBundleShortVersionString": "1.0",
        }
    )
    movie_bytes = os.urandom(256 * 1024)
    resources_bytes = plistlib.dumps(
        {"files2": {"movie.mp4": {"hash2": sha256(movie_bytes).digest()}}}
    )
    signed_fat_exe = _build_fat_macho(
        [_build_signed_thin_macho(key, cert, fat_plist, resources_bytes)]
    )

    input_ipa = tmp_path / "fat_input.ipa"
    with ZipFile(input_ipa, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr("Payload/FatApp.app/Info.plist", fat_plist)
        archive.writestr("Payload/FatApp.app/FatApp", signed_fat_exe)
        archive.writestr("Payload/FatApp.app/movie.mp4", movie_bytes)

    catalog = Catalog(tmp_path / "catalog")
    try:
        build_id = catalog.add(input_ipa)
        cid = signing.store(catalog.engine, "cert", p12_bytes, p12_password)
        pid = signing.store(catalog.engine, "profile", profile_bytes)

        def fake_zsign_run(
            argv: Sequence[str], *, cwd: Path, **kwargs: Any
        ) -> subprocess.CompletedProcess[bytes]:
            assert Path(argv[0]).name == "zsign.exe"
            app_dir = cwd / "Payload" / "FatApp.app"
            (app_dir / "embedded.mobileprovision").write_bytes(
                (cwd / "profile.mobileprovision").read_bytes()
            )
            sig_dir = app_dir / "_CodeSignature"
            sig_dir.mkdir(parents=True, exist_ok=True)
            (sig_dir / "CodeResources").write_bytes(resources_bytes)
            (app_dir / "FatApp").write_bytes(signed_fat_exe)
            return subprocess.CompletedProcess(list(argv), 0, b"", b"")

        monkeypatch.setattr(signing.subprocess, "run", fake_zsign_run)

        result = signing.sign(
            catalog.engine, catalog.folder, build_id, cid, pid, p12_password
        )
        assert result.is_file()

        with ZipFile(result, "r") as out_zip:
            exe_info = out_zip.getinfo("Payload/FatApp.app/FatApp")
            mp4_info = out_zip.getinfo("Payload/FatApp.app/movie.mp4")
            assert (exe_info.external_attr >> 16) == 0o100755
            assert mp4_info.compress_type == ZIP_STORED
    finally:
        catalog.engine.dispose()
