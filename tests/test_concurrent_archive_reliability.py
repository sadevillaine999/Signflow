import plistlib
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from zipfile import ZipFile

import pytest

from app.storage import history
from app.storage.catalog import Catalog


def test_concurrent_archive_reuses_canonical_file(tmp_path, monkeypatch):
    source = tmp_path / "example.ipa"
    with ZipFile(source, "w") as archive:
        archive.writestr("Payload/Example.app/Info.plist", plistlib.dumps({
            "CFBundleName": "Example",
            "CFBundleIdentifier": "example.app",
            "CFBundleVersion": "1",
            "CFBundleShortVersionString": "1.0",
        }))
    original = source.read_bytes()
    catalog = Catalog(tmp_path / "catalog")
    add = catalog.add
    barrier = Barrier(2)

    def collision(path):
        barrier.wait(timeout=5)
        return add(path)

    monkeypatch.setattr(catalog, "add", collision)
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            a = pool.submit(history.archive, catalog, source)
            b = pool.submit(history.archive, catalog, source)
            first, second = a.result(timeout=10), b.result(timeout=10)
        assert first == second
        assert len(catalog.builds()) == 1
        assert list(catalog.folder.glob("*.ipa")) == [first[1]]
        assert source.read_bytes() == first[1].read_bytes() == original

        first[1].write_bytes(b"synthetic-disk-corruption")
        with pytest.raises(ValueError):
            add(source)
        assert source.read_bytes() == original
        assert first[1].read_bytes() == b"synthetic-disk-corruption"
        assert list(catalog.folder.glob("*.ipa")) == [first[1]]
    finally:
        catalog.engine.dispose()
