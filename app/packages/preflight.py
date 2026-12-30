"""Offline metadata checks. No trust-chain or signing claims."""

from __future__ import annotations

import argparse
import plistlib
import re
import struct
from datetime import UTC, datetime
from pathlib import Path
from typing import Final
from xml.parsers.expat import ExpatError

from asn1crypto.cms import ContentInfo
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from app.packages.ipa import read_ipa

_MAX_DOC_BYTES: Final[int] = 4 * 1024 * 1024
_BUNDLE_ID_RE: Final[re.Pattern[str]] = re.compile(
    r"[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*"
)


def limited(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Выберите обычный файл документа.")
    with path.open("rb") as stream:
        raw = stream.read(_MAX_DOC_BYTES + 1)
    if len(raw) > _MAX_DOC_BYTES:
        raise ValueError("Размер документа превышает 4 МиБ.")
    return raw


def check(bundle: str, certificate: bytes, profile: bytes) -> str:
    if not isinstance(bundle, str) or not _BUNDLE_ID_RE.fullmatch(bundle):
        raise ValueError("Некорректный идентификатор приложения.")
    if len(certificate) > _MAX_DOC_BYTES or len(profile) > _MAX_DOC_BYTES:
        raise ValueError("Размер документа превышает 4 МиБ.")
    try:
        cert = x509.load_der_x509_certificate(certificate)
    except (ValueError, TypeError) as exc:
        raise ValueError("Некорректный формат сертификата DER.") from exc

    now = datetime.now(UTC)
    if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
        raise ValueError("Сертификат вне срока действия.")

    try:
        cms = ContentInfo.load(profile, strict=True)
        if cms["content_type"].native != "signed_data":
            raise ValueError
        payload = cms["content"]["encap_content_info"]["content"].native
        if not isinstance(payload, bytes):
            raise TypeError
        data = plistlib.loads(payload)
        if not isinstance(data, dict):
            raise TypeError
        platforms = data.get("Platform")
        if not isinstance(platforms, list) or "iOS" not in platforms:
            raise ValueError("Профиль не предназначен для iOS.")
        raw_expires = data["ExpirationDate"]
        if not isinstance(raw_expires, datetime):
            raise TypeError
        expires = (
            raw_expires.replace(tzinfo=UTC)
            if raw_expires.tzinfo is None
            else raw_expires.astimezone(UTC)
        )
        allowed = data["DeveloperCertificates"]
        app_id = data["Entitlements"]["application-identifier"]
        prefixes = data["ApplicationIdentifierPrefix"]
        if not isinstance(prefixes, list) or not prefixes or not all(
            isinstance(p, str) and p for p in prefixes
        ):
            raise ValueError
        if (
            not isinstance(allowed, list)
            or not all(isinstance(item, bytes) for item in allowed)
            or not isinstance(app_id, str)
        ):
            raise TypeError
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        IndexError,
        ExpatError,
        plistlib.InvalidFileException,
        OverflowError,
        RecursionError,
        struct.error,
    ) as exc:
        raise ValueError("Не удалось прочитать профиль установки.") from exc

    if expires <= now:
        raise ValueError("Срок действия профиля истёк.")
    if certificate not in allowed:
        raise ValueError("Сертификат отсутствует в профиле.")
    for prefix in prefixes:
        target = f"{prefix}.{bundle}"
        if app_id == target or (
            app_id.startswith(prefix + ".")
            and app_id.endswith(".*")
            and target.startswith(app_id[:-1])
        ):
            return cert.fingerprint(hashes.SHA256()).hex()
    raise ValueError("Bundle ID не соответствует профилю.")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Сверка метаданных IPA, сертификата DER и профиля"
    )
    for field in ("ipa", "certificate", "profile"):
        parser.add_argument(field, type=Path)
    args = parser.parse_args()
    try:
        digest = check(
            read_ipa(args.ipa).bundle_id,
            limited(args.certificate),
            limited(args.profile),
        )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print("Метаданные совместимы. SHA-256 сертификата", digest)
    print("Подлинность профиля и цепочка доверия не проверялись.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
