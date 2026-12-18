import json
from pathlib import Path
from tempfile import NamedTemporaryFile

import pywintypes
import win32crypt


def save(path: Path, email, resume, team):
    fields = {k: resume[k] for k in ("token", "adsid", "duration", "expiry")}
    data = json.dumps({"email": email, "resume": fields, "team": team}).encode()
    try:
        encrypted = win32crypt.CryptProtectData(data, "IPA Desk", None, None, None, 1)
    except pywintypes.error as exc:
        raise OSError("Не удалось защитить сеанс Windows.") from exc
    with NamedTemporaryFile(dir=path.parent, delete=False) as f:
        temp = Path(f.name)
        f.write(encrypted)
    try:
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def load(path):
    if not path.exists():
        return None
    try:
        raw = win32crypt.CryptUnprotectData(path.read_bytes(), None, None, None, 1)[1]
        data = json.loads(raw)
        if not data["email"] or not data["resume"]["token"] or not data["team"]:
            raise ValueError
        return data
    except (pywintypes.error, ValueError, TypeError, KeyError) as exc:
        raise ValueError("Сохранённый сеанс недоступен. Войдите снова.") from exc
