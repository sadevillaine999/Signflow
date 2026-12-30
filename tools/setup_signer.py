from __future__ import annotations

import hashlib
import io
import os
import urllib.parse
import urllib.request
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Final, TypedDict
from zipfile import ZipFile
import sys

_CHUNK_BYTES: Final[int] = 1024 * 1024
_MAX_ARCHIVE_BYTES: Final[int] = 64 * 1024 * 1024


class ToolSpec(TypedDict):
    name: str
    url: str
    timeout: int
    zip_sha256: str
    bin_sha256: str


_TOOLS: Final[tuple[ToolSpec, ...]] = (
    {
        "name": "zsign.exe",
        "url": "https://github.com/zhlynn/zsign/releases/download/v1.1.3/zsign-windows-x64.zip",
        "timeout": 60,
        "zip_sha256": "6fb5e12a5b7179cfe7e729aa471b35ccf86474eba33d8203df119bf62bad77f7",
        "bin_sha256": "abc1087da5a410c42fdbb8e90049802c2cc6c03fcd0ebb6d5c315b17f6d26a87",
    },
    {
        "name": "ios.exe",
        "url": "https://github.com/danielpaulus/go-ios/releases/download/v1.3.2/go-ios-win.zip",
        "timeout": 90,
        "zip_sha256": "939c6bcaafed183a92afb9f79cc11b1f935fa6389bfc94d3902e3f52c4dff3fe",
        "bin_sha256": "c99b04f1d615fa716637efae457d5c554f32259f9d249375de0086e3cc1a1df5",
    },
)


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(_CHUNK_BYTES):
            hasher.update(chunk)
    return hasher.hexdigest()


def _require_safe_https_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"Разрешены только HTTPS-ссылки: {url}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Учётные данные в URL загрузки запрещены.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Некорректный порт в URL загрузки.") from exc
    if port not in (None, 443) or not parsed.hostname:
        raise ValueError("Некорректный хост или порт в URL загрузки.")


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: object,
        newurl: str,
    ) -> urllib.request.Request | None:
        try:
            _require_safe_https_url(newurl)
        except Exception:
            close = getattr(fp, "close", None)
            if callable(close):
                close()
            raise
        return super().redirect_request(req, fp, code, msg, headers, newurl)  # type: ignore[arg-type]


def _download_bounded_https(url: str, *, timeout: int, max_bytes: int) -> bytes:
    _require_safe_https_url(url)
    buf = io.BytesIO()
    total = 0
    opener = urllib.request.build_opener(_HttpsOnlyRedirectHandler())
    with opener.open(url, timeout=timeout) as response:
        _require_safe_https_url(response.geturl())
        while chunk := response.read(_CHUNK_BYTES):
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"Превышен допустимый размер загрузки для {url}.")
            buf.write(chunk)
    return buf.getvalue()


def _atomic_write_verified(target: Path, data: bytes, expected_sha256: str) -> None:
    if hashlib.sha256(data).hexdigest() != expected_sha256:
        raise ValueError(f"Неверная сумма {target.name}.")
    target.parent.mkdir(parents=True, exist_ok=True)
    temp: Path | None = None
    try:
        with NamedTemporaryFile(
            dir=target.parent,
            prefix=f".{target.name}-",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temp = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        temp.replace(target)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def _ensure_tool(base_dir: Path, spec: ToolSpec) -> None:
    target = base_dir / spec["name"]
    if target.exists():
        if target.is_symlink() or not target.is_file():
            raise ValueError(f"Некорректный файл инструмента: {target.name}.")
        if _sha256_file(target) != spec["bin_sha256"]:
            raise ValueError(f"Неверная сумма {spec['name']}.")
        return

    archive_bytes = _download_bounded_https(
        spec["url"], timeout=spec["timeout"], max_bytes=_MAX_ARCHIVE_BYTES
    )
    if hashlib.sha256(archive_bytes).hexdigest() != spec["zip_sha256"]:
        raise ValueError(f"Неверная сумма архива {spec['name']}.")

    with ZipFile(io.BytesIO(archive_bytes)) as archive:
        info = archive.getinfo(spec["name"])
        if info.file_size > _MAX_ARCHIVE_BYTES:
            raise ValueError(f"Размер {spec['name']} в архиве превышает лимит.")
        with archive.open(info) as member:
            binary = member.read(_MAX_ARCHIVE_BYTES + 1)
        if len(binary) > _MAX_ARCHIVE_BYTES or len(binary) != info.file_size:
            raise ValueError(f"Повреждённый архив {spec['name']}.")

    _atomic_write_verified(target, binary, spec["bin_sha256"])


def main() -> int:
    base_dir = Path(sys.executable).parent
    for spec in _TOOLS:
        _ensure_tool(base_dir, spec)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
