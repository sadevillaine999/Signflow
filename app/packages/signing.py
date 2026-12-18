import plistlib
import secrets
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from hashlib import file_digest, sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.serialization import pkcs12
from sqlalchemy import text

from app.packages.limits import MAX_PAYLOAD_BYTES, check_space
from app.packages.preflight import check
from app.packages.verify import cms_data, require, verify_ipa


def identity(raw, password):
    if not password:
        raise ValueError("Нужен пароль PKCS#12.")
    key, cert, chain = pkcs12.load_key_and_certificates(raw, password)
    if not key or not cert or key.public_key() != cert.public_key():
        raise ValueError("Нет ключа для сертификата.")
    return key, cert, chain


def store(engine, kind, raw, password=None):
    if kind == "cert":
        key, cert, chain = identity(raw, password)
        label = cert.subject.rfc4514_string()
        expires = cert.not_valid_after_utc
        digest = sha256(cert.public_bytes(ser.Encoding.DER)).hexdigest()
        raw = pkcs12.serialize_key_and_certificates(
            b"signing", key, cert, chain, ser.BestAvailableEncryption(password)
        )
    elif kind == "profile":
        data = plistlib.loads(cms_data(raw))
        label = data["Entitlements"]["application-identifier"]
        expires = data["ExpirationDate"].replace(tzinfo=UTC)
        digest = sha256(raw).hexdigest()
    else:
        raise ValueError("Неверный тип.")
    if expires <= datetime.now(UTC):
        raise ValueError("Срок действия истёк.")
    with engine.begin() as conn:
        return conn.scalar(
            text(
                "INSERT INTO signing_assets(kind,label,expires,fingerprint,payload) VALUES (:kind,:label,:expires,:digest,:raw) RETURNING id"
            ),
            {
                "kind": kind,
                "label": label,
                "expires": expires.isoformat(),
                "digest": digest,
                "raw": raw,
            },
        )


def inventory(engine):
    with engine.connect() as conn:
        return conn.execute(
            text(
                "SELECT id,kind,label,expires,fingerprint FROM signing_assets ORDER BY id"
            )
        ).all()


def remove(engine, asset):
    with engine.begin() as conn:
        if not conn.execute(
            text("DELETE FROM signing_assets WHERE id=:id"), {"id": asset}
        ).rowcount:
            raise ValueError("Запись не найдена.")


def unpack(source, folder, *, allow_nested=False):
    with ZipFile(source) as z:
        seen = set()
        entries = []
        total = 0
        for item in z.infolist():
            parts = item.filename.rstrip("/").split("/")
            if parts[0] != "Payload":
                continue
            total += item.file_size
            if total > MAX_PAYLOAD_BYTES or len(seen) >= 50000:
                raise ValueError("Слишком большой архив.")
            for part in parts:
                if (
                    not part
                    or part in (".", "..")
                    or part.endswith((" ", "."))
                    or "\\" in part
                    or ":" in part
                    or Path(part).is_reserved()
                ):
                    raise ValueError("Недопустимый путь в архиве.")
                if not allow_nested and (
                    part.lower().endswith((".appex", ".framework", ".dylib"))
                    or (part.endswith(".app") and part != parts[1])
                ):
                    raise ValueError("Вложенный код пока не поддерживается.")
            name = item.filename.casefold()
            require(name not in seen and (item.external_attr >> 28) != 10)
            seen.add(name)
            entries.append(item)
        folder.mkdir(parents=True, exist_ok=True)
        check_space(folder, total)
        for item in entries:
            z.extract(item, folder)
    apps = list((folder / "Payload").iterdir())
    require(len(apps) == 1 and apps[0].suffix == ".app")
    info = plistlib.loads((apps[0] / "Info.plist").read_bytes())
    exe = info["CFBundleExecutable"]
    require(
        isinstance(exe, str)
        and Path(exe).name == exe
        and ":" not in exe
        and "\\" not in exe
        and (apps[0] / exe).is_file()
    )
    return apps[0]


def sign(engine, directory, build_id, cid, pid, password):
    with engine.connect() as conn:
        build = conn.execute(
            text("SELECT * FROM ipa_files WHERE id=:id"), {"id": build_id}
        ).one()

        def asset(i, kind):
            return conn.execute(
                text("SELECT * FROM signing_assets WHERE id=:id AND kind=:kind"),
                {"id": i, "kind": kind},
            ).one()

        c = asset(cid, "cert")
        p = asset(pid, "profile")
    key, cert, chain = identity(c.payload, password)
    der = cert.public_bytes(ser.Encoding.DER)
    cms_data(p.payload)
    check(build.bundle_id, der, p.payload)
    src = directory / build.file_name
    require(src.resolve().parent == directory.resolve())
    tool = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent)) / "zsign.exe"
    require(
        sha256(tool.read_bytes()).hexdigest()
        == "abc1087da5a410c42fdbb8e90049802c2cc6c03fcd0ebb6d5c315b17f6d26a87"
    )
    output = directory / f"{uuid4().hex}.ipa"
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        with src.open("rb") as stream:
            require(file_digest(stream, "sha256").hexdigest() == build.sha256)
            stream.seek(0)
            unpack(stream, folder)
        (folder / "profile.mobileprovision").write_bytes(p.payload)
        token = secrets.token_hex(24)
        (folder / "key.p12").write_bytes(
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
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                check=False,
                timeout=300,
            )
            if run.returncode:
                raise ValueError("Ошибка подписи zsign.")
        finally:
            (folder / "key.p12").unlink(missing_ok=True)
        result = folder / "result.ipa"
        with ZipFile(result, "w") as archive:
            for path in (folder / "Payload").rglob("*"):
                if path.is_file():
                    entry = ZipInfo.from_file(path, path.relative_to(folder).as_posix())
                    entry.create_system = 3
                    entry.compress_type = ZIP_DEFLATED
                    with path.open("rb") as src_file:
                        entry.external_attr = (
                            0o100755
                            if src_file.read(4) == b"\xcf\xfa\xed\xfe"
                            else 0o100644
                        ) << 16
                        src_file.seek(0)
                        with archive.open(entry, "w") as target:
                            shutil.copyfileobj(src_file, target)
        verify_ipa(result, der, p.payload)
        with result.open("rb") as f:
            digest = file_digest(f, "sha256").hexdigest()
        try:
            check_space(output.parent, result.stat().st_size)
            shutil.copyfile(result, output)
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO signed_builds(build_id,certificate,profile,file_name,sha256) VALUES (:id,:c,:p,:file,:digest)"
                    ),
                    {
                        "id": build_id,
                        "c": c.fingerprint,
                        "p": p.fingerprint,
                        "file": output.name,
                        "digest": digest,
                    },
                )
        except Exception:
            output.unlink(missing_ok=True)
            raise
    return output
