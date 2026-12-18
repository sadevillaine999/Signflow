"""Offline metadata checks. No trust-chain or signing claims."""

import argparse
import plistlib
from datetime import UTC, datetime
from pathlib import Path
from xml.parsers.expat import ExpatError

from asn1crypto.cms import ContentInfo
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from app.packages.ipa import read_ipa


def limited(path: Path):
    with path.open("rb") as stream:
        raw = stream.read(4_194_305)
    if len(raw) > 4_194_304:
        raise ValueError("Размер документа превышает 4 МиБ.")
    return raw


def check(bundle: str, certificate: bytes, profile: bytes):
    cert = x509.load_der_x509_certificate(certificate)
    now = datetime.now(UTC)
    if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
        raise ValueError("Сертификат вне срока действия.")
    try:
        cms = ContentInfo.load(profile, strict=True)
        if cms["content_type"].native != "signed_data":
            raise ValueError
        payload = cms["content"]["encap_content_info"]["content"].native
        data = plistlib.loads(payload)
        expires = data["ExpirationDate"].replace(tzinfo=UTC)
        allowed = data["DeveloperCertificates"]
        app_id = data["Entitlements"]["application-identifier"]
        prefixes = data["ApplicationIdentifierPrefix"]
        if not isinstance(prefixes, list) or not all(
            isinstance(p, str) and p for p in prefixes
        ):
            raise ValueError
        if not isinstance(allowed, list) or not isinstance(app_id, str):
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


if __name__ == "__main__":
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
