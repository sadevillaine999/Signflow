from __future__ import annotations

import plistlib
import stat
from pathlib import Path
from typing import Final
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo

import pytest

from app.packages import archive, signing

_APP_PLIST: Final[dict[str, str]] = {
    "CFBundleDisplayName": "Demo",
    "CFBundleName": "Demo",
    "CFBundleExecutable": "Demo",
    "CFBundleIdentifier": "com.example.demo",
    "CFBundleShortVersionString": "1.0",
    "CFBundleVersion": "1",
}


def _write_minimal_app(zip_file: ZipFile) -> None:
    zip_file.writestr("Payload/Demo.app/Info.plist", plistlib.dumps(_APP_PLIST))
    zip_file.writestr("Payload/Demo.app/Demo", b"\xcf\xfa\xed\xfe")


def test_unpack_accepts_macos_empty_dir_with_reg_mode(tmp_path: Path) -> None:
    ipa_path = tmp_path / "macos_dir.ipa"
    dir_info = ZipInfo("Payload/Demo.app/PlugIns/")
    dir_info.create_system = 19
    dir_info.external_attr = (stat.S_IFREG | 0o755) << 16

    with ZipFile(ipa_path, "w") as zip_file:
        _write_minimal_app(zip_file)
        zip_file.writestr(dir_info, b"")

    assert archive.is_valid_dir_metadata(dir_info)
    app_dir = signing.unpack(ipa_path, tmp_path / "out", allow_nested=True)
    assert (app_dir / "PlugIns").is_dir()


def test_extract_payload_accepts_deflated_empty_dir(tmp_path: Path) -> None:
    ipa_path = tmp_path / "deflated_dir.ipa"
    dir_info = ZipInfo("Payload/Demo.app/SC_Info/")
    dir_info.create_system = 19
    dir_info.compress_type = ZIP_DEFLATED
    dir_info.external_attr = (stat.S_IFREG | 0o755) << 16

    with ZipFile(ipa_path, "w") as zip_file:
        _write_minimal_app(zip_file)
        zip_file.writestr(dir_info, b"", compress_type=ZIP_DEFLATED)

    with ZipFile(ipa_path, "r") as zip_file:
        stored_dir = zip_file.getinfo("Payload/Demo.app/SC_Info/")
        assert stored_dir.compress_type == ZIP_DEFLATED
        assert stored_dir.file_size == 0
        assert stored_dir.compress_size <= 2
        assert archive.is_valid_dir_metadata(stored_dir)

    out_dir = tmp_path / "out"
    archive.extract_payload(ipa_path, out_dir, allow_nested=True)
    assert (out_dir / "Payload" / "Demo.app" / "SC_Info").is_dir()


@pytest.mark.parametrize(
    ("entry_name", "external_attr", "payload"),
    [
        ("Payload/Demo.app/BadDir/", (stat.S_IFREG | 0o755) << 16, b"not-empty"),
        ("Payload/Demo.app/SymlinkDir/", (stat.S_IFLNK | 0o777) << 16, b""),
        ("Payload/Demo.app/FifoDir/", (stat.S_IFIFO | 0o600) << 16, b""),
        ("Payload/Demo.app/FakeFile", (stat.S_IFDIR | 0o755) << 16, b""),
    ],
)
def test_extract_payload_rejects_unsafe_dir_and_file_metadata(
    tmp_path: Path,
    entry_name: str,
    external_attr: int,
    payload: bytes,
) -> None:
    ipa_path = tmp_path / "unsafe.ipa"
    info = ZipInfo(entry_name)
    info.create_system = 3
    info.external_attr = external_attr

    with ZipFile(ipa_path, "w") as zip_file:
        _write_minimal_app(zip_file)
        zip_file.writestr(info, payload)

    with pytest.raises(ValueError):
        archive.extract_payload(ipa_path, tmp_path / "out", allow_nested=True)


def test_is_valid_dir_metadata_rejects_unexpected_compressed_sizes() -> None:
    stored_nonzero = ZipInfo("Payload/Demo.app/BadStored/")
    stored_nonzero.external_attr = (stat.S_IFREG | 0o755) << 16
    stored_nonzero.compress_type = ZIP_STORED
    stored_nonzero.file_size = 0
    stored_nonzero.compress_size = 1
    assert not archive.is_valid_dir_metadata(stored_nonzero)

    deflated_oversize = ZipInfo("Payload/Demo.app/BadDeflate/")
    deflated_oversize.external_attr = (stat.S_IFREG | 0o755) << 16
    deflated_oversize.compress_type = ZIP_DEFLATED
    deflated_oversize.file_size = 0
    deflated_oversize.compress_size = 3
    assert not archive.is_valid_dir_metadata(deflated_oversize)

    deflated_empty = ZipInfo("Payload/Demo.app/OkDeflate/")
    deflated_empty.external_attr = (stat.S_IFREG | 0o755) << 16
    deflated_empty.compress_type = ZIP_DEFLATED
    deflated_empty.file_size = 0
    deflated_empty.compress_size = 2
    assert archive.is_valid_dir_metadata(deflated_empty)
