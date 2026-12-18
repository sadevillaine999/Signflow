import plistlib
from datetime import UTC, datetime
from hashlib import file_digest, sha256
from zipfile import ZipFile

from asn1crypto.cms import ContentInfo
from sqlalchemy import text

from app.packages.ipa import read_ipa
from app.packages.limits import check_ipa_size


def expiration(source):
    try:
        if source.is_dir():
            data = (source / "embedded.mobileprovision").read_bytes()
        else:
            with ZipFile(source) as ipa:
                (name,) = [
                    n
                    for n in ipa.namelist()
                    if n.count("/") == 2 and n.endswith(".app/embedded.mobileprovision")
                ]
                if ipa.getinfo(name).file_size > 4194304:
                    return None
                data = ipa.read(name)
        raw = ContentInfo.load(data)["content"]["encap_content_info"]["content"].native
        return plistlib.loads(raw)["ExpirationDate"].replace(tzinfo=UTC).isoformat()
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        IndexError,
        plistlib.InvalidFileException,
    ):
        return None


def fingerprint(udid):
    return sha256(udid.encode()).hexdigest()


def archive(catalog, source, expected=None):
    check_ipa_size(source)
    with source.open("rb") as f:
        digest = file_digest(f, "sha256").hexdigest()
    if expected and expected != digest:
        raise ValueError("Сохранённый оригинал изменился. Выберите IPA заново.")
    with catalog.engine.connect() as conn:
        bid = conn.scalar(
            text("SELECT id FROM ipa_files WHERE sha256=:d"), {"d": digest}
        )
    if bid is None:
        bid = catalog.add(source)
    with catalog.engine.connect() as conn:
        name = conn.scalar(
            text("SELECT file_name FROM ipa_files WHERE id=:i"), {"i": bid}
        )
    path = catalog.folder / name
    if path.resolve().parent != catalog.folder.resolve():
        raise ValueError("Недопустимый путь к сборке.")
    with path.open("rb") as f:
        if file_digest(f, "sha256").hexdigest() != digest:
            raise ValueError("Файл изменился. Выберите его заново.")
    meta = read_ipa(path)
    if expected is None and source.resolve() != path.resolve():
        with catalog.engine.begin() as conn:
            conn.execute(
                text("UPDATE ipa_files SET source_name=:n WHERE id=:i AND source_name IS NULL"),
                {"n": source.name, "i": bid},
            )
    return bid, path, meta


def record(catalog, bid, udid, team, expires):
    with catalog.engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO installations(build_id,device,team,expires) VALUES (:b,:d,:t,:e)"
            ),
            {"b": bid, "d": fingerprint(udid), "t": team, "e": expires},
        )


def entries(catalog):
    with catalog.engine.connect() as conn:
        return conn.execute(
            text("""SELECT i.*,b.name,b.version,b.build,b.file_name,b.sha256,b.bundle_id,
            b.source_name,b.size
        FROM installations i JOIN ipa_files b ON i.build_id=b.id ORDER BY i.id DESC""")
        ).all()


def date_label(value):
    return (
        datetime.fromisoformat(value).astimezone().strftime("%d.%m.%Y %H:%M")
        if value
        else "Нет данных"
    )
