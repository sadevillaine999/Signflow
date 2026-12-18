import shutil
from dataclasses import asdict
from hashlib import file_digest
from pathlib import Path
from tempfile import NamedTemporaryFile
from uuid import uuid4

from sqlalchemy import URL, create_engine, text

from app.storage.database import migrate
from app.packages.ipa import read_ipa
from app.packages.limits import check_ipa_size, check_space


class Catalog:
    def __init__(self, folder: Path):
        folder.mkdir(parents=True, exist_ok=True)
        self.folder = folder
        self.engine = create_engine(
            URL.create("sqlite", database=str(folder / "catalog.db"))
        )
        migrate(self.engine)

    def builds(self):
        with self.engine.connect() as conn:
            return conn.execute(
                text("""SELECT b.id,b.name,b.bundle_id,b.version,b.build,
                EXISTS(SELECT 1 FROM signed_builds s WHERE s.build_id=b.id) AS signed
                FROM ipa_files b ORDER BY b.id DESC""")
            ).all()

    def add(self, source):
        dest = self.folder / f"{uuid4().hex}.ipa"
        try:
            check_space(self.folder, check_ipa_size(source))
            shutil.copyfile(source, dest)
            fields = asdict(read_ipa(dest))
            with dest.open("rb") as stream:
                fields.update(
                    sha256=file_digest(stream, "sha256").hexdigest(),
                    file_name=dest.name,
                    source_name=source.name,
                    size=dest.stat().st_size,
                )
            with self.engine.begin() as conn:
                build_id = conn.scalar(
                    text("""INSERT INTO ipa_files(name,bundle_id,version,build,file_name,source_name,size,sha256)
                VALUES (:name,:bundle_id,:version,:build,:file_name,:source_name,:size,:sha256)
                ON CONFLICT(sha256) DO NOTHING RETURNING id"""),
                    fields,
                )
                if build_id is None:
                    canonical = conn.execute(
                        text("SELECT id,file_name FROM ipa_files WHERE sha256=:sha256"),
                        {"sha256": fields["sha256"]},
                    ).one()
            if build_id is not None:
                return build_id
            path = self.folder / canonical.file_name
            if path.resolve().parent != self.folder.resolve():
                raise ValueError("Недопустимый путь к сохранённой сборке.")
            with path.open("rb") as stream:
                if file_digest(stream, "sha256").hexdigest() != fields["sha256"]:
                    raise ValueError("Сохранённая сборка изменилась.")
            dest.unlink()
            return canonical.id
        except Exception:
            dest.unlink(missing_ok=True)
            raise

    def export(self, build_id, dest):
        with self.engine.connect() as conn:
            row = conn.execute(
                text(
                    "SELECT file_name,sha256 FROM signed_builds WHERE build_id=:id ORDER BY id DESC LIMIT 1"
                ),
                {"id": build_id},
            ).first()
        if not row:
            raise ValueError("Сначала подпишите сборку.")
        if dest.resolve().is_relative_to(self.folder.resolve()):
            raise ValueError("Выберите папку вне каталога приложения.")
        src = self.folder / row.file_name
        check_space(dest.parent, src.stat().st_size)
        with NamedTemporaryFile(dir=dest.parent, delete=False) as out:
            temp = Path(out.name)
        try:
            shutil.copyfile(src, temp)
            with temp.open("rb") as f:
                if file_digest(f, "sha256").hexdigest() != row.sha256:
                    raise ValueError("Контрольная сумма не совпадает.")
            temp.replace(dest)
        finally:
            temp.unlink(missing_ok=True)
