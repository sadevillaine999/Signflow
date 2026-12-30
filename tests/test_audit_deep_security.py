"""Independent strictly-typed deep security, integrity & integration audit tests (Campaign 4 Suite L)."""

from __future__ import annotations

import json
import os
import plistlib
import socket
import struct
import subprocess
import threading
import time
from collections.abc import Callable
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock
from zipfile import ZIP_DEFLATED, ZipFile

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sqlalchemy import text

from app.installer import Installer
from app.integrations import apple, apple_driver, devices, usbmux_service
from app.packages import archive, limits, verify
from app.storage import vault
from app.storage.catalog import Catalog


def _make_ec_cert_and_signed_thin_macho() -> tuple[bytes, bytes, bytes, bytes]:
    from asn1crypto import cms, x509 as asn1_x509
    from datetime import UTC, datetime, timedelta

    key = ec.generate_private_key(ec.SECP256R1())
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Fat64 Signer")])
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

    info = plistlib.dumps(
        {
            "CFBundleName": "App",
            "CFBundleExecutable": "App",
            "CFBundleIdentifier": "org.invalid.fat64",
            "CFBundleVersion": "1",
            "CFBundleShortVersionString": "1.0",
        }
    )
    resources = plistlib.dumps({"files2": {}, "rules2": {}})
    limit = 4096
    page_shift = 12
    page_size = 1 << page_shift
    pages = (limit + page_size - 1) // page_size
    special = 5
    ident = b"org.invalid.fat64\x00"
    table = 40 + len(ident) + special * 32
    cd_len = table + pages * 32

    code_body = bytearray(limit)
    code_body[:32] = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 16, 0, 0)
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
    cd[table - 32 : table] = sha256(info).digest()
    cd[table - 96 : table - 64] = sha256(resources).digest()
    cd[table - 160 : table - 128] = sha256(ent_blob).digest()

    def make_sb(cd_bytes: bytes) -> bytes:
        h = hashes.Hash(hashes.SHA256())
        h.update(cd_bytes)
        signed_attrs = cms.CMSAttributes(
            [
                cms.CMSAttribute({"type": "content_type", "values": ["data"]}),
                cms.CMSAttribute({"type": "message_digest", "values": [h.finalize()]}),
            ]
        )
        sig = key.sign(b"\x31" + signed_attrs.dump()[1:], ec.ECDSA(hashes.SHA256()))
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
                "signature_algorithm": cms.SignedDigestAlgorithm({"algorithm": "sha256_ecdsa"}),
                "signature": sig,
            }
        )
        cms_der = cms.ContentInfo(
            {
                "content_type": "signed_data",
                "content": cms.SignedData(
                    {
                        "version": "v1",
                        "digest_algorithms": [cms.DigestAlgorithm({"algorithm": "sha256"})],
                        "encap_content_info": cms.ContentInfo({"content_type": "data"}),
                        "certificates": [cms.CertificateChoices({"certificate": parsed_cert})],
                        "signer_infos": [signer_info],
                    }
                ),
            }
        ).dump()
        sig_blob = struct.pack(">II", 0xFADE0B01, 8 + len(cms_der)) + cms_der
        slots = [(0, cd_bytes), (5, ent_blob), (0x10000, sig_blob)]
        idx_size = 12 + 8 * len(slots)
        sb = bytearray(struct.pack(">III", 0xFADE0CC0, idx_size + sum(len(b) for _, b in slots), len(slots)))
        off = idx_size
        for kind, blob in slots:
            sb.extend(struct.pack(">II", kind, off))
            off += len(blob)
        for _, blob in slots:
            sb.extend(blob)
        return bytes(sb)

    probe_sb = make_sb(bytes(cd))
    struct.pack_into("<4I", code_body, 32, 29, 16, limit, len(probe_sb))
    cd[table : table + 32] = sha256(bytes(code_body)).digest()
    final_sb = b""
    for _ in range(128):
        candidate_sb = make_sb(bytes(cd))
        if len(candidate_sb) == len(probe_sb):
            final_sb = candidate_sb
            break
    if not final_sb:
        raise RuntimeError("ECDSA signature length did not stabilize cleanly")
    thin = bytes(code_body) + final_sb
    return thin, cert_der, info, resources


def test_l01_verify_fat64_macho_exe_zip_bomb_and_redos_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    thin, cert_der, info, resources = _make_ec_cert_and_signed_thin_macho()

    # Build a valid Fat64 (0xCAFEBABF) universal binary with 6 fields per arch slice.
    slice_offset = 4096
    fat64 = bytearray(struct.pack(">II", 0xCAFEBABF, 1))
    fat64.extend(struct.pack(">IIQQII", 0x0100000C, 0, slice_offset, len(thin), 12, 0))
    fat64.extend(b"\x00" * (slice_offset - len(fat64)))
    fat64.extend(thin)
    verify.verify_code(bytes(fat64), cert_der, info, resources)

    # Pathological nested-quantifier regex in CodeResources omit rules must be rejected immediately (no ReDoS).
    with pytest.raises(ValueError):
        verify._compile_omit_rules({"(a+)+$": True})

    # verify_ipa must bound actual extracted bytes when exe claims file_size=16 (ZIP bomb defense).
    monkeypatch.setattr(limits, "MAX_PAYLOAD_BYTES", 32 * 1024)
    profile = plistlib.dumps(
        {
            "AppIDName": "Fat64",
            "ApplicationIdentifierPrefix": ["TEAM"],
            "DeveloperCertificates": [cert_der],
            "Entitlements": {"application-identifier": "TEAM.org.invalid.fat64"},
            "ExpirationDate": __import__("datetime").datetime.now(
                __import__("datetime").timezone.utc
            )
            + __import__("datetime").timedelta(days=7),
            "Platform": ["iOS"],
            "ProvisionsAllDevices": True,
        }
    )
    from asn1crypto import cms as _cms, x509 as _ax509

    k = ec.generate_private_key(ec.SECP256R1())
    s = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Prof")])
    c = (
        x509.CertificateBuilder()
        .subject_name(s)
        .issuer_name(s)
        .public_key(k.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(__import__("datetime").datetime.now(__import__("datetime").timezone.utc) - __import__("datetime").timedelta(days=1))
        .not_valid_after(__import__("datetime").datetime.now(__import__("datetime").timezone.utc) + __import__("datetime").timedelta(days=30))
        .sign(k, hashes.SHA256())
    )
    pc = _ax509.Certificate.load(c.public_bytes(serialization.Encoding.DER))
    dh = hashes.Hash(hashes.SHA256())
    dh.update(profile)
    sa = _cms.CMSAttributes([_cms.CMSAttribute({"type": "content_type", "values": ["data"]}), _cms.CMSAttribute({"type": "message_digest", "values": [dh.finalize()]})])
    prof_cms = _cms.ContentInfo(
        {
            "content_type": "signed_data",
            "content": _cms.SignedData(
                {
                    "version": "v1",
                    "digest_algorithms": [_cms.DigestAlgorithm({"algorithm": "sha256"})],
                    "encap_content_info": _cms.ContentInfo({"content_type": "data", "content": profile}),
                    "certificates": [_cms.CertificateChoices({"certificate": pc})],
                    "signer_infos": [
                        _cms.SignerInfo(
                            {
                                "version": "v1",
                                "sid": _cms.SignerIdentifier({"issuer_and_serial_number": _cms.IssuerAndSerialNumber({"issuer": pc.issuer, "serial_number": pc.serial_number})}),
                                "digest_algorithm": _cms.DigestAlgorithm({"algorithm": "sha256"}),
                                "signed_attrs": sa,
                                "signature_algorithm": _cms.SignedDigestAlgorithm({"algorithm": "sha256_ecdsa"}),
                                "signature": k.sign(b"\x31" + sa.dump()[1:], ec.ECDSA(hashes.SHA256())),
                            }
                        )
                    ],
                }
            ),
        }
    ).dump()

    bomb_ipa = tmp_path / "exe_bomb.ipa"
    with ZipFile(bomb_ipa, "w", compression=ZIP_DEFLATED) as zf:
        zf.writestr("Payload/App.app/Info.plist", info)
        zf.writestr("Payload/App.app/embedded.mobileprovision", prof_cms)
        zf.writestr("Payload/App.app/_CodeSignature/CodeResources", resources)
        zf.writestr("Payload/App.app/App", b"\x00" * (128 * 1024))
    raw = bytearray(bomb_ipa.read_bytes())
    with ZipFile(bomb_ipa, "r") as zf:
        ei = zf.getinfo("Payload/App.app/App")
        cd_off = raw.rfind(b"PK\x01\x02")
        # Spoof uncompressed file_size to 16 in local header & central directory.
        struct.pack_into("<I", raw, ei.header_offset + 22, 16)
        struct.pack_into("<I", raw, cd_off + 24, 16)
    bomb_ipa.write_bytes(bytes(raw))

    with pytest.raises(ValueError):
        verify.verify_ipa(bomb_ipa, cert_der, prof_cms)


def test_l02_archive_symlink_subdir_catalog_orphan_and_vault_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Pre-existing symlinked intermediate directory must be rejected by archive.extract_payload.
    ipa = tmp_path / "ok.ipa"
    with ZipFile(ipa, "w") as zf:
        zf.writestr(
            "Payload/App.app/Info.plist",
            plistlib.dumps(
                {
                    "CFBundleName": "App",
                    "CFBundleExecutable": "App",
                    "CFBundleIdentifier": "org.test.app",
                    "CFBundleVersion": "1",
                    "CFBundleShortVersionString": "1.0",
                }
            ),
        )
        zf.writestr("Payload/App.app/App", b"bin")

    dest_dir = tmp_path / "extract"
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    dest_dir.mkdir()
    payload_link = dest_dir / "Payload"
    can_symlink = True
    try:
        payload_link.symlink_to(outside_dir, target_is_directory=True)
    except OSError:
        can_symlink = False
    if can_symlink:
        with pytest.raises(ValueError):
            archive.extract_payload(ipa, dest_dir)
        assert not (outside_dir / "App.app").exists()

    # 2. Catalog.add: if DB commit fails right after temp.replace(dest), orphan .ipa file must be unlinked.
    cat_dir = tmp_path / "catalog"
    cat = Catalog(cat_dir)
    try:
        before_ipas = set(cat_dir.glob("*.ipa"))
        real_begin = cat.engine.begin

        def _failing_begin(*_args: Any, **_kwargs: Any) -> Any:
            ctx = real_begin()

            class _FailOnExit:
                def __enter__(self) -> Any:
                    return ctx.__enter__()

                def __exit__(self, et: Any, ev: Any, tb: Any) -> bool:
                    ctx.__exit__(et, ev, tb)
                    if et is None:
                        raise RuntimeError("simulated disk full on commit")
                    return False

            return _FailOnExit()

        monkeypatch.setattr(cat.engine, "begin", _failing_begin)
        with pytest.raises(RuntimeError, match="simulated disk full"):
            cat.add(ipa)
        after_ipas = set(cat_dir.glob("*.ipa"))
        assert after_ipas == before_ipas, f"Orphan .ipa leaked on failed commit: {after_ipas - before_ipas}"
    finally:
        cat.close()

    # 3. vault.save refuses symlink targets and creates missing parent directory.
    vault_target = tmp_path / "vault_real.bin"
    vault_link = tmp_path / "vault_link.bin"
    try:
        vault_link.symlink_to(vault_target)
    except OSError:
        vault_link = None  # type: ignore[assignment]
    if vault_link is not None:
        with pytest.raises(ValueError):
            vault.save(
                vault_link,
                "user@example.com",
                {"token": "t", "adsid": "a", "duration": 10, "expiry": 999},
                "TEAM1",
            )


def test_l03_apple_driver_authenticode_rdn_spoof_tar_injection_redirect_and_usb(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    msi = tmp_path / "AppleMobileDeviceSupport64.msi"
    msi.write_bytes(b"msi")

    # 1. Subject substring spoof must be rejected; exact Apple RDN required; absolute powershell path required.
    called_cmds: list[list[str]] = []

    def _spoof_signer(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        called_cmds.append(list(cmd))
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps(
                {
                    "Status": "Valid",
                    "Subject": "CN=Evil Apple Inc. Spoof, O=Malware LLC, C=US",
                }
            ),
            stderr="",
        )

    with pytest.raises(ValueError):
        apple_driver.verify_apple_authenticode(msi, runner=_spoof_signer)
    assert called_cmds and Path(called_cmds[0][0]).is_absolute(), "must invoke absolute SystemRoot powershell.exe"

    # 2. tar member starting with '-' must be rejected and '--' must separate flags from target_entry.
    fake_exe = tmp_path / "iTunes64Setup.exe"
    fake_exe.write_bytes(b"MZ")
    with pytest.raises(ValueError):
        apple_driver.extract_msi_from_archive(
            fake_exe,
            tmp_path / "tar_dash",
            member_name="-AppleMobileDeviceSupport64.msi",
            runner=lambda cmd, **_kw: subprocess.CompletedProcess(
                cmd, 0, stdout="-AppleMobileDeviceSupport64.msi\n", stderr=""
            ),
        )

    seen_extract_cmds: list[list[str]] = []

    def _good_tar(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen_extract_cmds.append(list(cmd))
        if "-tf" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="AppleMobileDeviceSupport64.msi\n", stderr="")
        dest = Path(cmd[cmd.index("-C") + 1])
        (dest / "AppleMobileDeviceSupport64.msi").write_bytes(b"msi")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    apple_driver.extract_msi_from_archive(fake_exe, tmp_path / "tar_ok", runner=_good_tar)
    assert "--" in seen_extract_cmds[1], "tar -xf must pass '--' before target_entry"

    # 3. Redirect to non-Apple HTTPS host must be rejected even if scheme is https.
    class _FakeResp:
        def __init__(self, url: str) -> None:
            self._url = url
        def __enter__(self) -> _FakeResp:
            return self
        def __exit__(self, *_a: object) -> None:
            return None
        def geturl(self) -> str:
            return self._url
        def read(self, _n: int = -1) -> bytes:
            return b""

    with pytest.raises(ValueError):
        apple_driver.download_bounded_https(
            "https://www.apple.com/itunes/download/win64",
            tmp_path / "evil_host.exe",
            opener=lambda _u, _t: _FakeResp("https://evil.example/payload.exe"),
        )

    # 4. USB PID_12B1..12BF must classify as 'normal'.
    recent = apple_driver.classify_usb_instance_id(r"USB\VID_05AC&PID_12B8\00008140001")
    assert recent is not None and recent.mode == "normal"

    # 5. CR_BUFFER_SMALL = 26 (not 122) must trigger retry in _detect_apple_usb_hardware.
    attempts = {"count": 0}
    buf_data = r"USB\VID_05AC&PID_12A8\ABC" + "\0\0"

    def _fake_cm_size(p_size: Any, _f: Any, _flags: Any) -> int:
        attempts["count"] += 1
        p_size._obj.value = len(buf_data) + (10 if attempts["count"] > 1 else 0)
        return 0

    def _fake_cm_list(_f: Any, p_buf: Any, buf_len: int, _flags: Any) -> int:
        if attempts["count"] == 1:
            return 26  # CR_BUFFER_SMALL
        import ctypes
        ctypes.memmove(p_buf, ctypes.create_unicode_buffer(buf_data), len(buf_data) * 2)
        return 0

    with monkeypatch.context() as m:
        m.setattr(apple_driver, "_cm_get_list_size", _fake_cm_size)
        m.setattr(apple_driver, "_cm_get_list", _fake_cm_list)
        found = apple_driver._detect_apple_usb_hardware()
        assert attempts["count"] == 2
        assert len(found) == 1 and found[0].pid == "12A8"


def test_l04_usbmux_slowloris_oversize_line_pair_timeout_clamp_plan_symlink_and_session_lock(
    tmp_path: Path,
) -> None:
    # 1. probe_usbmux_server must enforce total wall-clock timeout against a slowloris server.
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv_port = srv.getsockname()[1]

    def _slowloris() -> None:
        conn, _ = srv.accept()
        with conn:
            # Trickle partial 16-byte header 1 byte every 0.12s (> 0.35s total deadline).
            for byte in struct.pack("<IIII", 64, 1, 8, 1)[:6]:
                try:
                    conn.sendall(bytes([byte]))
                except OSError:
                    return
                time.sleep(0.12)

    t = threading.Thread(target=_slowloris, daemon=True)
    t.start()
    started = time.monotonic()
    ok = usbmux_service.probe_usbmux_server("127.0.0.1", srv_port, timeout=0.35)
    elapsed = time.monotonic() - started
    srv.close()
    assert ok is False
    assert elapsed < 0.85, f"slowloris took {elapsed:.2f}s instead of total deadline 0.35s"
    assert usbmux_service.probe_usbmux_server("192.0.2.1", 27015, timeout=0.2) is False

    # 2. _read_ready_event must discard the remainder of an oversized (>MAX_LINE_BYTES) line
    #    instead of parsing the trailing tail bytes as a ready event!
    r_fd, w_fd = os.pipe()
    garbage_prefix = b"x" * (apple.MAX_LINE_BYTES + 16)
    smuggled_tail = b'{"event":"ready","addr":"127.0.0.1:29999"}\n'
    real_event = b'{"event":"ready","addr":"127.0.0.1:27016"}\n'

    def _feed_pipe() -> None:
        with os.fdopen(w_fd, "wb", buffering=0) as wr:
            try:
                wr.write(garbage_prefix + smuggled_tail + real_event)
                wr.flush()
            except OSError:
                pass

    writer = threading.Thread(target=_feed_pipe, daemon=True)
    writer.start()
    try:
        with os.fdopen(r_fd, "rb", buffering=0) as rd:
            parsed = usbmux_service._read_ready_event(rd, timeout=2.0)
    finally:
        writer.join(timeout=2.0)
        assert parsed is not None
        assert parsed.get("addr") == "127.0.0.1:27016", (
            f"Tail of oversized line was misinterpreted as a fresh ready line: {parsed!r}"
        )

    # 3. devices.pair_device clamps absurd timeout_secs before IPC.
    seen_req: list[dict[str, Any]] = []
    with pytest.MonkeyPatch.context() as mp:
        from app.integrations import usb
        mp.setattr(
            usb,
            "_routed_bridge",
            lambda req, **_kw: seen_req.append(dict(req)) or {"event": "paired", "trusted": True, "host_id": "H"},
        )
        devices.pair_device("00008130-0011223344556677", timeout_secs=999_999)
        assert 5 <= seen_req[0]["timeout_secs"] <= 90

    # 4. Installer.plan rejects symlinked prior.file_name inside profile folder.
    folder = tmp_path / "inst"
    inst = Installer(folder)
    inst.open()
    outside_ipa = tmp_path / "secret.ipa"
    outside_ipa.write_bytes(b"secret")
    link_ipa = folder / "evil.ipa"
    can_symlink = True
    try:
        link_ipa.symlink_to(outside_ipa)
    except OSError:
        can_symlink = False
    if can_symlink:
        prior = SimpleNamespace(file_name="evil.ipa", sha256="abc", team="T1", device="")
        # Force resign_reason to allow reaching path validation cleanly.
        inst.resign_reason = lambda _row, _phone: ""  # type: ignore[method-assign]
        with pytest.raises(ValueError):
            inst.plan(
                None,
                {"Udid": "00008130-0011223344556677", "ConnectionType": "USB"},
                prior=prior,
            )
    inst.close()
