import plistlib
from hashlib import file_digest, sha256
from mmap import ACCESS_READ, mmap
from shutil import copyfileobj
from struct import unpack_from
from tempfile import TemporaryFile
from zipfile import ZipFile

from asn1crypto.cms import ContentInfo
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


def require(condition):
    if not condition:
        raise ValueError("Нарушена целостность подписи или ресурсов.")


def cms_data(raw, detached=None, expected=None):
    cms = ContentInfo.load(raw, strict=True)["content"]
    data = cms["encap_content_info"]["content"].native
    if detached is not None:
        require(data is None)
        data = detached
    require(isinstance(data, bytes) and len(cms["signer_infos"]) == 1)
    signer = cms["signer_infos"][0]
    sid = signer["sid"].chosen
    certs = [
        c.chosen.dump()
        for c in cms["certificates"]
        if c.name == "certificate"
        and c.chosen.serial_number == sid["serial_number"].native
        and c.chosen.issuer == sid["issuer"]
    ]
    require(len(certs) == 1 and (expected is None or certs[0] == expected))
    key = x509.load_der_x509_certificate(certs[0]).public_key()
    attrs = signer["signed_attrs"]
    algorithm = {
        "sha256": hashes.SHA256,
        "sha384": hashes.SHA384,
        "sha512": hashes.SHA512,
    }.get(signer["digest_algorithm"]["algorithm"].native)
    require(algorithm is not None)
    algo = algorithm()
    digest = hashes.Hash(algo)
    digest.update(data)
    require(
        [a["values"][0].native for a in attrs if a["type"].native == "message_digest"]
        == [digest.finalize()]
    )
    signed = b"\x31" + attrs.dump()[1:]
    signature = signer["signature"].native
    try:
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, signed, padding.PKCS1v15(), algo)
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, signed, ec.ECDSA(algo))
        else:
            raise TypeError("Неизвестный тип ключа.")
    except InvalidSignature as exc:
        raise ValueError("Недействительная подпись CMS.") from exc
    return data


def verify_code(code, cert, info, resources):
    require(code[:4] == b"\xcf\xfa\xed\xfe")
    pos = 32
    offsets = []
    for _ in range(unpack_from("<I", code, 16)[0]):
        cmd, size = unpack_from("<II", code, pos)
        require(size >= 8 and pos + size <= len(code))
        if cmd == 29:
            offsets.append(unpack_from("<I", code, pos + 8)[0])
        pos += size
    require(len(offsets) == 1)
    start = offsets[0]
    magic, length, count = unpack_from(">III", code, start)
    require(magic == 0xFADE0CC0 and start + length <= len(code) and count <= 64)
    slots = {}
    for i in range(count):
        kind, offset = unpack_from(">II", code, start + 12 + i * 8)
        size = unpack_from(">I", code, start + offset + 4)[0]
        require(kind not in slots and offset + size <= length)
        slots[kind] = code[start + offset : start + offset + size]
    require({0, 5, 0x10000} <= slots.keys())
    cd = slots[0]
    cms_data(slots[0x10000][8:], cd, cert)
    table, _, special, pages, limit = unpack_from(">5I", cd, 16)
    page = 1 << cd[39]
    require(
        cd[36:38] == bytes([32, 2])
        and limit == start
        and pages == (limit + page - 1) // page
    )

    def validate(index, data):
        off = table + 32 * index
        require(cd[off : off + 32] == sha256(data).digest())

    for i in range(pages):
        validate(i, code[i * page : min(limit, (i + 1) * page)])
    require(special >= 5)
    validate(-1, info)
    validate(-3, resources)
    for n in (2, 5, 7):
        if n in slots:
            validate(-n, slots[n])


def verify_ipa(path, cert, profile):
    with ZipFile(path) as z:
        names = z.namelist()
        require(len(names) == len(set(names)))
        (main,) = [
            n for n in names if n.count("/") == 2 and n.endswith(".app/Info.plist")
        ]
        root = main[:-10]
        info = z.read(main)
        exe = plistlib.loads(info)["CFBundleExecutable"]
        require(z.read(root + "embedded.mobileprovision") == profile)
        resources = z.read(root + "_CodeSignature/CodeResources")
        with z.open(root + exe) as src, TemporaryFile(dir=path.parent) as tmp:
            copyfileobj(src, tmp)
            tmp.flush()
            with mmap(tmp.fileno(), 0, access=ACCESS_READ) as code:
                verify_code(code, cert, info, resources)
        manifest = plistlib.loads(resources)["files2"]
        present = set(names)
        for rel, item in manifest.items():
            if not item.get("optional", False):
                require(root + rel in present)
        for n in names:
            if not n.startswith(root) or n.endswith("/"):
                continue
            rel = n[len(root) :]
            if rel in (
                exe,
                "Info.plist",
                "PkgInfo",
                "_CodeSignature/CodeResources",
                "embedded.mobileprovision",
            ):
                continue
            with z.open(n) as stream:
                digest = file_digest(stream, "sha256").digest()
            require(rel in manifest and manifest[rel].get("hash2") == digest)
