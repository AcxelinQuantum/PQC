"""Acxelin's release signature: an ML-DSA-87 signature on each wheelhouse archive, which `acxelin-<product> update` checks with
the public key that ships in acxelin-core (core/src/acxelin_core/assets/release-key.pem) before it installs anything.

    python tools/sign_release.py keygen PRIVATE.pem     once, by the owner: keep PRIVATE.pem offline and put its text in the
                                                         repository secret RELEASE_SIGNING_KEY; the public half goes into core
    python tools/sign_release.py sign ARCHIVE           in the release workflow: writes ARCHIVE.sig (the key from RELEASE_SIGNING_KEY)
    python tools/sign_release.py verify ARCHIVE         checks ARCHIVE.sig with core's public key, as `update` does
"""
import base64
import hashlib
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core" / "src"))
from acxelin_core import update  # noqa: E402

PUBLIC = ROOT / "core/src/acxelin_core/assets/release-key.pem"


def digest(archive):
    h = hashlib.sha512()
    with open(archive, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def keygen(private, public=PUBLIC):
    key = mldsa.MLDSA87PrivateKey.generate()
    Path(private).write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    Path(public).write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return public


def sign(archive, pem):
    key = serialization.load_pem_private_key(pem, None)
    if not isinstance(key, mldsa.MLDSA87PrivateKey):
        raise SystemExit("RELEASE_SIGNING_KEY is not an ML-DSA-87 key")
    archive = Path(archive)
    sig = archive.with_name(archive.name + ".sig")
    sig.write_bytes(base64.b64encode(key.sign(update.statement(archive.name, digest(archive)))) + b"\n")
    return sig


def verify(archive, public=PUBLIC):
    archive = Path(archive)
    key = update.release_key(public)
    key.verify(base64.b64decode(archive.with_name(archive.name + ".sig").read_bytes()), update.statement(archive.name, digest(archive)))
    return True


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("keygen", "sign", "verify"):
        sys.exit(__doc__)
    if sys.argv[1] == "keygen":
        print(f"public key: {keygen(sys.argv[2])}; put the text of {sys.argv[2]} in the RELEASE_SIGNING_KEY secret, then delete it here")
    elif sys.argv[1] == "sign":
        if not os.environ.get("RELEASE_SIGNING_KEY"):
            sys.exit("RELEASE_SIGNING_KEY is not set")
        print(sign(sys.argv[2], os.environ["RELEASE_SIGNING_KEY"].encode()))
    else:
        print("signed by Acxelin's release key" if verify(sys.argv[2]) else "")
