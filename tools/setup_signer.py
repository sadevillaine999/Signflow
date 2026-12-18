
import hashlib
import io
import sys
import urllib.request
from pathlib import Path
from zipfile import ZipFile

url = "https://github.com/zhlynn/zsign/releases/download/v1.1.3/zsign-windows-x64.zip"
target = Path(sys.executable).with_name("zsign.exe")
if not target.exists():
    with urllib.request.urlopen(url, timeout=60) as response:
        raw = response.read()
    if (
        hashlib.sha256(raw).hexdigest()
        != "6fb5e12a5b7179cfe7e729aa471b35ccf86474eba33d8203df119bf62bad77f7"
    ):
        raise ValueError("Неверная сумма архива.")
    with ZipFile(io.BytesIO(raw)) as z:
        target.write_bytes(z.read("zsign.exe"))
if (
    hashlib.sha256(target.read_bytes()).hexdigest()
    != "abc1087da5a410c42fdbb8e90049802c2cc6c03fcd0ebb6d5c315b17f6d26a87"
):
    raise ValueError("Неверная сумма zsign.exe.")
usb = target.with_name("ios.exe")
if not usb.exists():
    with urllib.request.urlopen(
        "https://github.com/danielpaulus/go-ios/releases/download/v1.3.2/go-ios-win.zip",
        timeout=90,
    ) as response:
        raw = response.read()
    if (
        hashlib.sha256(raw).hexdigest()
        != "939c6bcaafed183a92afb9f79cc11b1f935fa6389bfc94d3902e3f52c4dff3fe"
    ):
        raise ValueError("Неверная сумма архива go-ios.")
    with ZipFile(io.BytesIO(raw)) as z:
        usb.write_bytes(z.read("ios.exe"))
if hashlib.sha256(usb.read_bytes()).hexdigest() != "c99b04f1d615fa716637efae457d5c554f32259f9d249375de0086e3cc1a1df5":
    raise ValueError("Неверная сумма ios.exe.")
