"""Cryptographic CMS, Mach-O CodeSignature, and bundle resource verification."""

from __future__ import annotations

import os
import plistlib
import re
import stat
import struct
import zlib
from collections.abc import Callable, Mapping, Sequence
from hashlib import sha256
from mmap import ACCESS_READ, mmap
from pathlib import Path
from tempfile import TemporaryFile
from typing import Final, TypedDict
from xml.parsers.expat import ExpatError
from zipfile import ZIP_DEFLATED, ZIP_STORED, BadZipFile, ZipFile

from asn1crypto.cms import ContentInfo
from asn1crypto.core import Void
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509 import verification as x509_verification

from app.packages import limits
from app.packages.archive import (
    MAX_ARCHIVE_ENTRIES,
    _win_long_path,
    is_reparse_point,
    is_valid_dir_metadata,
    reject_reparse_ancestors,
)
from app.packages.limits import file_sha256_digest

_MAX_PLIST_BYTES: Final[int] = 1024 * 1024
_MAX_PROVISION_BYTES: Final[int] = 4 * 1024 * 1024
_MAX_RESOURCES_BYTES: Final[int] = 16 * 1024 * 1024
_MAX_EXECUTABLE_BYTES: Final[int] = 1024 * 1024 * 1024
_MAX_FAT_SLICES: Final[int] = 16
_MAX_LOAD_COMMANDS: Final[int] = 4096
_MAX_SUPERBLOB_SLOTS: Final[int] = 64
_MAX_RULE_COUNT: Final[int] = 64
_MAX_RULE_LENGTH: Final[int] = 256
_MAX_REGEX_QUANTIFIERS: Final[int] = 4
_STREAM_CHUNK_BYTES: Final[int] = 1024 * 1024
_MACHO_MAGICS: Final[frozenset[int]] = frozenset(
    {
        0xFEEDFACE,
        0xFEEDFACF,
        0xCEFAEDFE,
        0xCFFAEDFE,
        0xCAFEBABE,
        0xBEBAFECA,
        0xCAFEBABF,
        0xBFBAFECA,
    }
)

_PLIST_PATH: Final[re.Pattern[str]] = re.compile(r"Payload/[^/\\]+\.app/Info\.plist")
_SLOT_MAGICS: Final[dict[int, int]] = {
    0: 0xFADE0C02,
    1: 0xFADE0C01,
    2: 0xFADE0C01,
    5: 0xFADE7171,
    7: 0xFADE7172,
    0x1000: 0xFADE0C02,
    0x10000: 0xFADE0B01,
}
_DIGEST_ALGOS: Final[dict[str, type[hashes.HashAlgorithm]]] = {
    "sha256": hashes.SHA256,
    "sha384": hashes.SHA384,
    "sha512": hashes.SHA512,
}
_RSA_SIG_ALGOS: Final[frozenset[str]] = frozenset(
    {"rsassa_pkcs1v15", "sha256_rsa", "sha384_rsa", "sha512_rsa"}
)
_EC_SIG_ALGOS: Final[frozenset[str]] = frozenset(
    {"sha256_ecdsa", "sha384_ecdsa", "sha512_ecdsa"}
)


def require(condition: object) -> None:
    if not condition:
        raise ValueError("Нарушена целостность подписи или ресурсов.")


def _verify_trust_chain(
    signer_cert: x509.Certificate,
    all_certs_der: Sequence[bytes],
    signer_der: bytes,
    trust_roots: Sequence[bytes | x509.Certificate],
) -> None:
    if not trust_roots:
        raise ValueError("Не указаны доверенные корневые сертификаты.")
    try:
        roots = [
            root
            if isinstance(root, x509.Certificate)
            else x509.load_der_x509_certificate(root)
            for root in trust_roots
        ]
        intermediates = [
            x509.load_der_x509_certificate(der)
            for der in all_certs_der
            if der != signer_der
        ]
    except (ValueError, TypeError) as exc:
        raise ValueError("Некорректный сертификат в цепочке доверия CMS.") from exc

    ca_policy = x509_verification.ExtensionPolicy.permit_all().require_present(
        x509.BasicConstraints, x509_verification.Criticality.AGNOSTIC, None
    )
    ee_policy = x509_verification.ExtensionPolicy.permit_all()
    verifier = (
        x509_verification.PolicyBuilder()
        .store(x509_verification.Store(roots))
        .extension_policies(ca_policy=ca_policy, ee_policy=ee_policy)
        .build_client_verifier()
    )
    try:
        verifier.verify(signer_cert, intermediates)
    except x509_verification.VerificationError as exc:
        raise ValueError("Сертификат подписи CMS не проходит проверку доверия.") from exc


def cms_data(
    raw: bytes,
    detached: bytes | None = None,
    expected: bytes | None = None,
    *,
    trust_roots: Sequence[bytes | x509.Certificate] | None = None,
) -> bytes:
    try:
        content_info = ContentInfo.load(raw, strict=True)
        require(content_info["content_type"].native == "signed_data")
        cms = content_info["content"]
        require(not isinstance(cms, Void))

        encap_info = cms["encap_content_info"]
        encap_type = encap_info["content_type"].native
        encap_content = encap_info["content"]
        if detached is not None:
            require(isinstance(encap_content, Void) or encap_content.native is None)
            data = detached
        else:
            require(
                not isinstance(encap_content, Void)
                and isinstance(encap_content.native, bytes)
            )
            data = encap_content.native

        signer_infos = cms["signer_infos"]
        require(not isinstance(signer_infos, Void) and len(signer_infos) == 1)
        signer = signer_infos[0]
        require(signer["sid"].name == "issuer_and_serial_number")
        sid = signer["sid"].chosen

        certificates_field = cms["certificates"]
        require(not isinstance(certificates_field, Void))
        matched_certs: list[bytes] = []
        all_certs_der: list[bytes] = []
        for cert_choice in certificates_field:
            if cert_choice.name == "certificate":
                cert_der = cert_choice.chosen.dump()
                all_certs_der.append(cert_der)
                if (
                    cert_choice.chosen.serial_number == sid["serial_number"].native
                    and cert_choice.chosen.issuer == sid["issuer"]
                ):
                    matched_certs.append(cert_der)
        require(
            len(matched_certs) == 1
            and (expected is None or matched_certs[0] == expected)
        )

        signer_cert = x509.load_der_x509_certificate(matched_certs[0])
        if trust_roots is not None:
            _verify_trust_chain(
                signer_cert, all_certs_der, matched_certs[0], trust_roots
            )

        attrs = signer["signed_attrs"]
        require(not isinstance(attrs, Void))
        attrs_der = attrs.dump()
        require(attrs_der[:1] == b"\xa0")

        ct_attrs = [a for a in attrs if a["type"].native == "content_type"]
        require(len(ct_attrs) == 1 and len(ct_attrs[0]["values"]) == 1)
        require(ct_attrs[0]["values"][0].native == encap_type)

        digest_name = signer["digest_algorithm"]["algorithm"].native
        algorithm_cls = _DIGEST_ALGOS.get(digest_name)
        require(algorithm_cls is not None)
        assert algorithm_cls is not None
        algo = algorithm_cls()
        digest = hashes.Hash(algo)
        digest.update(data)

        md_attrs = [a for a in attrs if a["type"].native == "message_digest"]
        require(len(md_attrs) == 1 and len(md_attrs[0]["values"]) == 1)
        require(md_attrs[0]["values"][0].native == digest.finalize())

        sig_algo = signer["signature_algorithm"]["algorithm"].native
        signature = signer["signature"].native
        require(isinstance(signature, bytes))
        signed = b"\x31" + attrs_der[1:]
        key = signer_cert.public_key()
    except ValueError:
        raise
    except (
        TypeError,
        KeyError,
        AttributeError,
        IndexError,
        OverflowError,
        struct.error,
    ) as exc:
        raise ValueError("Нарушена структура CMS-подписи.") from exc

    try:
        if isinstance(key, rsa.RSAPublicKey):
            require(
                sig_algo in _RSA_SIG_ALGOS
                and (
                    sig_algo == "rsassa_pkcs1v15"
                    or sig_algo.startswith(f"{digest_name}_")
                )
            )
            key.verify(signature, signed, padding.PKCS1v15(), algo)
        elif isinstance(key, ec.EllipticCurvePublicKey):
            require(
                sig_algo in _EC_SIG_ALGOS
                and sig_algo.startswith(f"{digest_name}_")
            )
            key.verify(signature, signed, ec.ECDSA(algo))
        else:
            raise ValueError("Неподдерживаемый тип ключа подписи CMS.")
    except InvalidSignature as exc:
        raise ValueError("Недействительная подпись CMS.") from exc
    return data


def _verify_thin_macho(
    code: memoryview, cert: bytes, info: bytes, resources: bytes
) -> None:
    require(len(code) >= 32 and code[:4] == b"\xcf\xfa\xed\xfe")
    ncmds, sizeofcmds = struct.unpack_from("<II", code, 16)
    cmd_end = 32 + sizeofcmds
    require(ncmds <= _MAX_LOAD_COMMANDS and cmd_end <= len(code))

    pos = 32
    sig_regions: list[tuple[int, int]] = []
    for _ in range(ncmds):
        require(pos + 8 <= cmd_end)
        cmd, size = struct.unpack_from("<II", code, pos)
        require(size >= 8 and pos + size <= cmd_end)
        if cmd == 0x1D:  # LC_CODE_SIGNATURE
            require(size >= 16)
            dataoff, datasize = struct.unpack_from("<II", code, pos + 8)
            sig_regions.append((dataoff, datasize))
        pos += size
    require(pos == cmd_end and len(sig_regions) == 1)

    start, sig_size = sig_regions[0]
    require(start >= cmd_end and sig_size >= 12 and start + sig_size <= len(code))
    magic, length, count = struct.unpack_from(">III", code, start)
    require(
        magic == 0xFADE0CC0
        and 12 <= length <= sig_size
        and start + length <= len(code)
        and count <= _MAX_SUPERBLOB_SLOTS
    )
    index_end = 12 + count * 8
    require(index_end <= length)

    slots: dict[int, memoryview] = {}
    try:
        for i in range(count):
            kind, offset = struct.unpack_from(">II", code, start + 12 + i * 8)
            require(
                kind not in slots and index_end <= offset and offset + 8 <= length
            )
            blob_magic, blob_size = struct.unpack_from(">II", code, start + offset)
            require(blob_size >= 8 and offset + blob_size <= length)
            expected_magic = _SLOT_MAGICS.get(kind)
            if expected_magic is not None:
                require(blob_magic == expected_magic)
            slots[kind] = code[start + offset : start + offset + blob_size]

        require({0, 5, 0x10000} <= slots.keys())
        cd = slots[0]
        if (len(cd) < 40 or cd[36:38] != b"\x20\x02") and 0x1000 in slots:
            cd = slots[0x1000]
        require(len(cd) >= 44)
        cd_magic, cd_len = struct.unpack_from(">II", cd, 0)
        require(cd_magic == 0xFADE0C02 and cd_len == len(cd))

        cms_data(bytes(slots[0x10000][8:]), bytes(cd), cert)

        _ver, _flags, table, ident_off, special, pages, limit = struct.unpack_from(
            ">7I", cd, 8
        )
        hash_size = cd[36]
        hash_type = cd[37]
        page_shift = cd[39]
        require(hash_size == 32 and hash_type == 2 and 12 <= page_shift <= 16)
        page = 1 << page_shift
        require(limit == start and pages == (limit + page - 1) // page)
        require(40 <= ident_off <= table)
        require(table >= 40 + special * 32)
        require(table + pages * 32 <= len(cd))

        def validate(index: int, data: bytes | memoryview) -> None:
            if index < 0:
                require(special >= abs(index))
            off = table + 32 * index
            require(0 <= off and off + 32 <= len(cd))
            require(bytes(cd[off : off + 32]) == sha256(data).digest())

        for i in range(pages):
            slice_view = code[i * page : min(limit, (i + 1) * page)]
            try:
                validate(i, slice_view)
            finally:
                slice_view.release()
        require(special >= 5)
        validate(-1, info)
        validate(-3, resources)
        for slot_id in (1, 2, 5, 7):
            if slot_id in slots:
                validate(-slot_id, slots[slot_id])
    finally:
        for mv in slots.values():
            mv.release()
        slots.clear()


def verify_code(
    code: bytes | bytearray | memoryview,
    cert: bytes,
    info: bytes,
    resources: bytes,
) -> None:
    view = memoryview(code)
    try:
        require(len(view) >= 8)
        magic_be = struct.unpack_from(">I", view, 0)[0]
        if magic_be in (0xCAFEBABE, 0xCAFEBABF):
            nfat = struct.unpack_from(">I", view, 4)[0]
            require(1 <= nfat <= _MAX_FAT_SLICES)
            is_fat64 = magic_be == 0xCAFEBABF
            entry_fmt = ">IIQQII" if is_fat64 else ">5I"
            entry_size = struct.calcsize(entry_fmt)
            header_end = 8 + nfat * entry_size
            require(header_end <= len(view))
            ranges: list[tuple[int, int]] = []
            for idx in range(nfat):
                if is_fat64:
                    _cpu, _subcpu, offset, size, _align, _reserved = struct.unpack_from(
                        entry_fmt, view, 8 + idx * entry_size
                    )
                else:
                    _cpu, _subcpu, offset, size, _align = struct.unpack_from(
                        entry_fmt, view, 8 + idx * entry_size
                    )
                require(offset >= header_end and size >= 32 and offset + size <= len(view))
                for prev_start, prev_end in ranges:
                    require(offset + size <= prev_start or offset >= prev_end)
                ranges.append((offset, offset + size))
                slice_view = view[offset : offset + size]
                try:
                    _verify_thin_macho(slice_view, cert, info, resources)
                finally:
                    slice_view.release()
            return
        _verify_thin_macho(view, cert, info, resources)
    finally:
        view.release()


def _validate_exe_name(exe: object) -> str:
    require(
        isinstance(exe, str)
        and bool(exe)
        and "/" not in exe
        and "\\" not in exe
        and ":" not in exe
        and exe not in (".", "..")
        and Path(exe).name == exe
    )
    assert isinstance(exe, str)
    return exe


def _parse_quantifier_at(pattern: str, idx: int) -> tuple[bool, bool, int]:
    """Return ``(has_any_quantifier, is_repeatable, next_index)`` at ``idx``."""
    n = len(pattern)
    if idx >= n:
        return False, False, idx
    ch = pattern[idx]
    if ch in ("*", "+", "?"):
        pos = idx + 1
        if pos < n and pattern[pos] in ("?", "+"):
            pos += 1
        return True, True, pos
    if ch == "{":
        end = pattern.find("}", idx + 1)
        if end != -1:
            body = pattern[idx + 1 : end]
            low_s, sep, high_s = body.partition(",")
            valid = (low_s == "" or low_s.isdigit()) and (
                not sep or high_s == "" or high_s.isdigit()
            )
            if valid and (low_s.isdigit() or (sep and high_s.isdigit())):
                if sep and high_s == "":
                    repeatable = True
                elif sep:
                    low_val = int(low_s) if low_s else 0
                    high_val = int(high_s)
                    repeatable = high_val > 1 or (low_val == 0 and high_val == 1)
                else:
                    repeatable = int(low_s) > 1
                pos = end + 1
                if pos < n and pattern[pos] in ("?", "+"):
                    pos += 1
                return True, repeatable, pos
    return False, False, idx


class _RegexFrame(TypedDict):
    has_quant: bool
    has_alt: bool
    has_lookaround: bool
    prev_quant: bool


def _has_unsafe_regex_constructs(pattern: str) -> bool:
    """Reject ReDoS-prone nested/adjacent quantifiers, repeated alternations, and backrefs."""
    root: _RegexFrame = {
        "has_quant": False,
        "has_alt": False,
        "has_lookaround": False,
        "prev_quant": False,
    }
    stack: list[_RegexFrame] = [root]
    total_quantifiers = 0
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            if i + 1 < n and "1" <= pattern[i + 1] <= "9":
                return True
            i = min(i + 2, n)
            has_q, rep, next_i = _parse_quantifier_at(pattern, i)
            if has_q:
                total_quantifiers += 1
                if total_quantifiers > _MAX_REGEX_QUANTIFIERS:
                    return True
                if stack[-1]["prev_quant"] and rep:
                    return True
                if rep:
                    stack[-1]["has_quant"] = True
                stack[-1]["prev_quant"] = rep
            else:
                stack[-1]["prev_quant"] = False
            i = next_i
            continue
        if ch == "[":
            i += 1
            if i < n and pattern[i] == "^":
                i += 1
            if i < n and pattern[i] == "]":
                i += 1
            while i < n and pattern[i] != "]":
                if pattern[i] == "\\":
                    i += 2
                else:
                    i += 1
            if i < n and pattern[i] == "]":
                i += 1
            has_q, rep, next_i = _parse_quantifier_at(pattern, i)
            if has_q:
                total_quantifiers += 1
                if total_quantifiers > _MAX_REGEX_QUANTIFIERS:
                    return True
                if stack[-1]["prev_quant"] and rep:
                    return True
                if rep:
                    stack[-1]["has_quant"] = True
                stack[-1]["prev_quant"] = rep
            else:
                stack[-1]["prev_quant"] = False
            i = next_i
            continue
        if ch == "(":
            if pattern.startswith(("(?P=", "(?("), i):
                return True
            is_lookaround = pattern.startswith(("(?=", "(?!", "(?<=", "(?<!"), i)
            stack[-1]["prev_quant"] = False
            stack.append(
                {
                    "has_quant": False,
                    "has_alt": False,
                    "has_lookaround": is_lookaround,
                    "prev_quant": False,
                }
            )
            i += 1
            continue
        if ch == "|":
            stack[-1]["has_alt"] = True
            stack[-1]["prev_quant"] = False
            i += 1
            continue
        if ch == ")":
            if len(stack) <= 1:
                stack[-1]["prev_quant"] = False
                i += 1
                continue
            frame = stack.pop()
            has_q, outer_rep, next_i = _parse_quantifier_at(pattern, i + 1)
            if has_q:
                total_quantifiers += 1
                if total_quantifiers > _MAX_REGEX_QUANTIFIERS:
                    return True
            if outer_rep and (
                frame["has_quant"] or frame["has_alt"] or frame["has_lookaround"]
            ):
                return True
            if stack[-1]["prev_quant"] and outer_rep:
                return True
            if outer_rep or frame["has_quant"]:
                stack[-1]["has_quant"] = True
            if frame["has_alt"]:
                stack[-1]["has_alt"] = True
            if frame["has_lookaround"]:
                stack[-1]["has_lookaround"] = True
            stack[-1]["prev_quant"] = outer_rep
            i = next_i
            continue
        if ch in ("^", "$"):
            stack[-1]["prev_quant"] = False
            i += 1
            continue
        i += 1
        has_q, rep, next_i = _parse_quantifier_at(pattern, i)
        if has_q:
            total_quantifiers += 1
            if total_quantifiers > _MAX_REGEX_QUANTIFIERS:
                return True
            if stack[-1]["prev_quant"] and rep:
                return True
            if rep:
                stack[-1]["has_quant"] = True
            stack[-1]["prev_quant"] = rep
        else:
            stack[-1]["prev_quant"] = False
        i = next_i
    return False


def _compile_omit_rules(rules2: object) -> tuple[re.Pattern[str], ...]:
    if rules2 is None:
        return ()
    require(isinstance(rules2, Mapping))
    assert isinstance(rules2, Mapping)
    require(len(rules2) <= _MAX_RULE_COUNT)
    patterns: list[re.Pattern[str]] = []
    for raw_pattern, rule in rules2.items():
        require(
            isinstance(raw_pattern, str)
            and 0 < len(raw_pattern) <= _MAX_RULE_LENGTH
        )
        assert isinstance(raw_pattern, str)
        if _has_unsafe_regex_constructs(raw_pattern):
            raise ValueError("Небезопасное регулярное выражение в CodeResources.")
        require(isinstance(rule, (bool, Mapping)))
        if not isinstance(rule, Mapping) or rule.get("omit") is not True:
            continue
        try:
            compiled = re.compile(raw_pattern)
        except re.error as exc:
            raise ValueError("Некорректное регулярное выражение в CodeResources.") from exc
        if (
            compiled.search("__signflow_catchall_probe_1__") is not None
            and compiled.search("__signflow_catchall_probe_2__.dat") is not None
            and compiled.search("PkgInfo") is not None
        ):
            raise ValueError("Небезопасное универсальное правило omit в CodeResources.")
        patterns.append(compiled)
    return tuple(patterns)


def _entry_hash2_and_optional(item: object) -> tuple[bytes | None, bool]:
    if isinstance(item, bytes):
        return (item if len(item) == 32 else None), False
    if isinstance(item, Mapping):
        raw_hash2 = item.get("hash2")
        optional = bool(item.get("optional", False))
        if isinstance(raw_hash2, bytes):
            return raw_hash2, optional
        return None, optional
    raise ValueError("Некорректная запись в CodeResources.")


def _verify_resources_manifest(
    resources: bytes,
    exe: str,
    present_files: set[str],
    hash_file: Callable[[str], bytes],
) -> None:
    try:
        resources_plist = plistlib.loads(resources)
    except (
        plistlib.InvalidFileException,
        ExpatError,
        ValueError,
        RecursionError,
        OverflowError,
    ) as exc:
        raise ValueError("Повреждён файл CodeResources.") from exc
    require(isinstance(resources_plist, dict))
    manifest = resources_plist.get("files2")
    require(isinstance(manifest, dict))
    omit_rules = _compile_omit_rules(resources_plist.get("rules2"))

    for rel, item in manifest.items():
        require(isinstance(rel, str) and bool(rel))
        _expected_hash, optional = _entry_hash2_and_optional(item)
        if not optional:
            require(rel in present_files)

    exempt = {
        exe,
        "Info.plist",
        "PkgInfo",
        "_CodeSignature/CodeResources",
        "embedded.mobileprovision",
    }
    for rel in sorted(present_files):
        if rel in exempt or any(pattern.search(rel) for pattern in omit_rules):
            continue
        require(rel in manifest)
        expected_hash2, _optional = _entry_hash2_and_optional(manifest[rel])
        require(expected_hash2 is not None and hash_file(rel) == expected_hash2)


def _read_bounded_file(path: Path, max_bytes: int) -> bytes:
    lp = _win_long_path(path)
    require(not is_reparse_point(lp) and lp.is_file())
    with lp.open("rb") as stream:
        st = os.fstat(stream.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_size <= max_bytes)
        raw = stream.read(max_bytes + 1)
    require(len(raw) <= max_bytes)
    return raw


def _hash_bounded_file(path: Path, max_bytes: int = limits.MAX_PAYLOAD_BYTES) -> bytes:
    lp = _win_long_path(path)
    require(not is_reparse_point(lp))
    with lp.open("rb") as stream:
        st = os.fstat(stream.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_size <= max_bytes)
        hasher = sha256()
        total = 0
        while chunk := stream.read(_STREAM_CHUNK_BYTES):
            total += len(chunk)
            require(total <= max_bytes)
            hasher.update(chunk)
    return hasher.digest()


def verify_bundle(app_dir: Path, cert: bytes, profile: bytes) -> None:
    """Verify an extracted signed ``.app`` bundle directly on disk."""
    reject_reparse_ancestors(app_dir)
    lp_app = _win_long_path(app_dir)
    require(not is_reparse_point(lp_app) and lp_app.is_dir())
    info = _read_bounded_file(lp_app / "Info.plist", _MAX_PLIST_BYTES)
    try:
        info_plist = plistlib.loads(info)
    except (
        plistlib.InvalidFileException,
        ExpatError,
        ValueError,
        RecursionError,
        OverflowError,
    ) as exc:
        raise ValueError("Повреждён Info.plist.") from exc
    require(isinstance(info_plist, dict))
    exe = _validate_exe_name(info_plist.get("CFBundleExecutable"))

    provision = _read_bounded_file(
        lp_app / "embedded.mobileprovision", _MAX_PROVISION_BYTES
    )
    require(provision == profile)
    codesig_dir = lp_app / "_CodeSignature"
    require(not is_reparse_point(codesig_dir) and codesig_dir.is_dir())
    resources = _read_bounded_file(
        codesig_dir / "CodeResources", _MAX_RESOURCES_BYTES
    )

    exe_path = lp_app / exe
    require(not is_reparse_point(exe_path) and exe_path.is_file())
    with exe_path.open("rb") as stream:
        exe_stat = os.fstat(stream.fileno())
        require(
            stat.S_ISREG(exe_stat.st_mode)
            and 0 < exe_stat.st_size <= _MAX_EXECUTABLE_BYTES
        )
        with mmap(stream.fileno(), 0, access=ACCESS_READ) as code:
            verify_code(code, cert, info, resources)

    present_paths: dict[str, Path] = {}
    seen_lower: set[str] = set()
    walk_stack: list[Path] = [lp_app]
    visited_entries = 0
    while walk_stack:
        cur_dir = walk_stack.pop()
        with os.scandir(cur_dir) as it:
            for entry in it:
                visited_entries += 1
                require(visited_entries <= MAX_ARCHIVE_ENTRIES)
                child = Path(entry.path)
                require(not is_reparse_point(child))
                if entry.is_dir(follow_symlinks=False):
                    walk_stack.append(child)
                elif entry.is_file(follow_symlinks=False):
                    rel = child.relative_to(lp_app).as_posix()
                    low = rel.casefold()
                    require(low not in seen_lower)
                    seen_lower.add(low)
                    present_paths[rel] = child
                else:
                    raise ValueError("Недопустимый тип файла в пакете приложения.")

    _verify_resources_manifest(
        resources,
        exe,
        set(present_paths),
        lambda rel: _hash_bounded_file(present_paths[rel]),
    )


def _require_safe_zip_entry(info: Any, *, max_bytes: int, allow_empty: bool = True) -> None:
    file_type = stat.S_IFMT(info.external_attr >> 16)
    require(
        info.orig_filename == info.filename
        and not info.is_dir()
        and not (info.flag_bits & 1)
        and info.compress_type in (ZIP_STORED, ZIP_DEFLATED)
        and file_type in (0, stat.S_IFREG)
        and (0 if allow_empty else 1) <= info.file_size <= max_bytes
    )


def _read_bounded_zip_entry(
    archive: ZipFile, name: str, max_bytes: int
) -> bytes:
    info = archive.getinfo(name)
    _require_safe_zip_entry(info, max_bytes=max_bytes)
    with archive.open(info) as stream:
        raw = stream.read(max_bytes + 1)
    require(len(raw) <= max_bytes and len(raw) == info.file_size)
    return raw


def verify_ipa(path: Path, cert: bytes, profile: bytes) -> None:
    try:
        with ZipFile(_win_long_path(path)) as archive:
            infolist = archive.infolist()
            require(len(infolist) <= MAX_ARCHIVE_ENTRIES)
            for info in infolist:
                require(info.orig_filename == info.filename)
                file_type = stat.S_IFMT(info.external_attr >> 16)
                if info.is_dir():
                    require(is_valid_dir_metadata(info))
                else:
                    require(file_type in (0, stat.S_IFREG))
            names = [info.orig_filename for info in infolist]
            require(len(names) == len({name.casefold() for name in names}))

            matches = [name for name in names if _PLIST_PATH.fullmatch(name)]
            require(len(matches) == 1)
            main = matches[0]
            root = main[:-10]

            total_zip_read = 0
            max_payload = limits.MAX_PAYLOAD_BYTES

            def account_read(amount: int) -> None:
                nonlocal total_zip_read
                total_zip_read += amount
                require(total_zip_read <= max_payload)

            info = _read_bounded_zip_entry(archive, main, _MAX_PLIST_BYTES)
            account_read(len(info))
            info_plist = plistlib.loads(info)
            require(isinstance(info_plist, dict))
            exe = _validate_exe_name(info_plist.get("CFBundleExecutable"))

            provision = _read_bounded_zip_entry(
                archive, root + "embedded.mobileprovision", _MAX_PROVISION_BYTES
            )
            account_read(len(provision))
            require(provision == profile)
            resources = _read_bounded_zip_entry(
                archive, root + "_CodeSignature/CodeResources", _MAX_RESOURCES_BYTES
            )
            account_read(len(resources))

            exe_info = archive.getinfo(root + exe)
            _require_safe_zip_entry(
                exe_info,
                max_bytes=min(max_payload, _MAX_EXECUTABLE_BYTES),
                allow_empty=False,
            )
            limits.check_space(_win_long_path(path).parent, exe_info.file_size)
            exe_written = 0
            with (
                archive.open(exe_info) as src,
                TemporaryFile(dir=_win_long_path(path).parent) as tmp,
            ):
                magic_buf = src.read(4)
                require(
                    len(magic_buf) == 4
                    and struct.unpack("<I", magic_buf)[0] in _MACHO_MAGICS
                )
                tmp.write(magic_buf)
                exe_written = 4
                account_read(4)
                while True:
                    to_read = min(
                        _STREAM_CHUNK_BYTES,
                        max(1, exe_info.file_size - exe_written + 1),
                    )
                    chunk = src.read(to_read)
                    if not chunk:
                        break
                    exe_written += len(chunk)
                    account_read(len(chunk))
                    require(
                        exe_written <= exe_info.file_size
                        and exe_written <= _MAX_EXECUTABLE_BYTES
                    )
                    tmp.write(chunk)
                tmp.flush()
                require(
                    exe_written == exe_info.file_size
                    and tmp.tell() == exe_info.file_size
                )
                with mmap(tmp.fileno(), 0, access=ACCESS_READ) as code:
                    verify_code(code, cert, info, resources)

            present_files = {
                name[len(root) :]
                for name in names
                if name.startswith(root) and not name.endswith("/")
            }

            def hash_zip_entry(rel: str) -> bytes:
                entry_info = archive.getinfo(root + rel)
                _require_safe_zip_entry(entry_info, max_bytes=max_payload)
                hasher = sha256()
                entry_read = 0
                with archive.open(entry_info) as stream:
                    while True:
                        to_read = min(
                            _STREAM_CHUNK_BYTES,
                            max(1, entry_info.file_size - entry_read + 1),
                        )
                        chunk = stream.read(to_read)
                        if not chunk:
                            break
                        entry_read += len(chunk)
                        account_read(len(chunk))
                        require(entry_read <= entry_info.file_size)
                        hasher.update(chunk)
                require(entry_read == entry_info.file_size)
                return hasher.digest()

            _verify_resources_manifest(resources, exe, present_files, hash_zip_entry)
    except ValueError:
        raise
    except (
        OSError,
        BadZipFile,
        KeyError,
        TypeError,
        zlib.error,
        ExpatError,
        plistlib.InvalidFileException,
        EOFError,
        OverflowError,
        RecursionError,
        struct.error,
    ) as exc:
        raise ValueError("Нарушена целостность IPA-архива или подписи.") from exc
