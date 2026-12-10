"""Checks for `acxelin-qcertificate doctor`: each check is (level, message) with level ok, warn or fail."""
import datetime as dt
import os
from pathlib import Path

from acxelin_core.pki import CA, CAError, encrypted, now, signed_by
from cryptography import x509

def _private(path):
    """A key file readable by everyone fails, by its group warns (Kubernetes mounts secrets group-readable for fsGroup). POSIX
    permissions only; Windows ACLs are not checked."""
    if os.name == "nt":
        return []
    mode = os.stat(path).st_mode
    if mode & 0o004:
        return [("fail", f"{path} can be read by every user (chmod 600 it)")]
    return [("warn", f"{path} can be read by its group (chmod 600 it unless the group is this service's)")] if mode & 0o040 else []


def ca(root):
    root, out = Path(root), []
    try:
        c = CA(root)
    except (CAError, OSError, ValueError) as e:
        return [("fail", f"CA at {root}: {e}")]
    left = (c.cert.not_valid_after_utc - now()).days
    valid_now = c.cert.not_valid_before_utc <= now() < c.cert.not_valid_after_utc
    out.append(("fail" if not valid_now else "ok" if left > 365 else "warn",
                f"CA {c.cert.subject.rfc4514_string()} ({c.algorithm}) " +
                (f"valid for {left} more days" if valid_now else "is expired or not yet valid; restore a valid CA before serving certificates")))
    if (root / "signer.json").exists():
        out.append(("ok", "CA key is held by an external signer (KMS or HSM)"))
    else:
        out += _private(root / "ca.key")
        out.append(("ok", "CA key is encrypted") if encrypted(root / "ca.key") else
                   ("warn", "CA key is not encrypted (created with --no-encrypt): anyone who copies ca.key can issue certificates; use KMS, an HSM or an encrypted key"))
    try:
        records = c.records()
    except (OSError, ValueError, TypeError) as e:
        return out + [("fail", f"{root / 'index.json'} cannot be read ({e}): restore it from a backup")]
    crl = root / "crl.pem"
    try:
        listed = x509.load_pem_x509_crl(crl.read_bytes()) if crl.exists() else None
    except ValueError:
        listed = False
    if listed is None:
        out.append(("fail", f"no {crl}: mutual-TLS services cannot start (acxelin-qcertificate crl)"))
    elif listed is False or not signed_by(c.cert, listed.tbs_certlist_bytes, listed.signature):
        out.append(("fail", f"{crl} is damaged or not signed by this CA; every client would be refused (acxelin-qcertificate crl)"))
    else:
        missing = [r.common_name for r in records if r.status == "revoked" and listed.get_revoked_certificate_by_serial_number(int(r.serial, 16)) is None]
        if missing:
            out.append(("fail", f"{len(missing)} revoked certificate(s) not in crl.pem ({', '.join(missing[:5])}): run acxelin-qcertificate crl"))
        nxt = listed.next_update_utc
        days = (nxt - now()) / dt.timedelta(days=1)
        out.append(("fail" if days < 0 else "warn" if days < 2 else "ok",
                    f"CRL {'expired' if days < 0 else 'valid for'} {abs(days):.1f} days{'' if days >= 2 else ': run acxelin-qcertificate maintain'}"))
    newest = {}
    for r in records:
        if r.status == "valid" and r.kind != "ca" and r.path and dt.datetime.fromisoformat(r.not_after) > now():
            newest[r.path] = max(newest.get(r.path, r), r, key=lambda x: x.not_after)
    gone = [r for r in newest.values() if not all((Path(r.path) / f).exists() for f in ("cert.pem", "key.pem", "chain.pem"))]
    if gone:
        out.append(("warn", f"{len(gone)} valid certificate(s) recorded without their files ({', '.join(r.common_name for r in gone[:5])}): "
                            "moved elsewhere, or a crash while issuing; revoke any whose files are gone for good"))
    latest = {}
    for r in records:
        if r.status == "valid" and r.kind != "ca":
            key = r.path or r.serial
            latest[key] = max(latest.get(key, r), r, key=lambda x: x.not_after)
    # one signed from a request has no folder here: core's lifetime() would read cert.pem in the current folder instead
    soon = [r for r in latest.values() if (c.due(r) if r.path else c.remaining(r) < dt.timedelta(days=30))]
    out.append(("warn", f"{len(soon)} certificate(s) are due for renewal: {', '.join(r.common_name for r in soon[:5])} "
                        "(acxelin-qcertificate maintain renews them)") if soon else ("ok", "no certificate is due for renewal"))
    shortest = min((c.lifetime(r) for r in latest.values() if r.path), default=None)
    if shortest is not None and shortest < dt.timedelta(days=30):
        hours = shortest.total_seconds() / 3600 / 3
        out.append(("ok", f"the shortest-lived certificate lasts {shortest.total_seconds() / 3600:g} hours: run `acxelin-qcertificate maintain` at least every {hours:g} hours or it expires"))
    return out


def prerequisites():
    """What this machine needs to run Acxelin QCertificate, as rows with product, level (ok, warn or fail), message and action."""
    import cryptography
    from acxelin_core import openssl
    rows = [{"product": "ca", "level": "ok", "message": f"cryptography {cryptography.__version__} issues ML-DSA certificates", "action": ""}]
    reason = openssl.available()
    if reason:
        rows.append({"product": "ca", "level": "fail", "message": reason,
                     "action": "Once that is done, run `acxelin-qcertificate doctor` again"})
    else:
        rows.append({"product": "ca", "level": "ok", "message": f"{openssl.lib().version} can serve EST and check connections over post-quantum TLS 1.3", "action": ""})
    return rows
