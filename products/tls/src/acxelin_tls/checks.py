"""Deployment checks for `acxelin-qguard doctor --config FILE`: each check is (level, message) with level ok, warn or fail."""
import datetime as dt
import math
import os
from pathlib import Path

from acxelin_core import tls
from acxelin_core.config import read_toml
from acxelin_core.pki import CAError, now
from cryptography import x509

from . import policies


def _private(path):
    """A key file readable by everyone fails, by its group warns (Kubernetes mounts secrets group-readable for fsGroup). POSIX
    permissions only; Windows ACLs are not checked."""
    if os.name == "nt":
        return []
    mode = os.stat(path).st_mode
    if mode & 0o004:
        return [("fail", f"{path} can be read by every user (chmod 600 it)")]
    return [("warn", f"{path} can be read by its group (chmod 600 it unless the group is this service's)")] if mode & 0o040 else []


def expiry(path, what="certificate"):
    """(level, message) when the first certificate in `path` is expired, not yet valid or ends within 14 days; None otherwise."""
    try:
        cert = x509.load_pem_x509_certificates(Path(path).read_bytes())[0]
    except (OSError, ValueError, IndexError):
        return None
    t, end = now(), cert.not_valid_after_utc
    if t < cert.not_valid_before_utc:
        return ("fail", f"the {what} {path} is not valid until {cert.not_valid_before_utc:%Y-%m-%d %H:%M} UTC: every client will refuse it "
                        "until then; check this machine's clock")
    if end <= t:
        return ("fail", f"the {what} {path} expired on {end:%Y-%m-%d}: every client will refuse it; renew it "
                        "(QCertificate console: Renew; or `acxelin-qcertificate renew`)")
    days = math.ceil((end - t) / dt.timedelta(days=1))
    if days <= 14:
        return ("warn", f"the {what} {path} ends in {days} days, on {end:%Y-%m-%d}: renew it soon "
                        "(`acxelin-qcertificate maintain` renews what QCertificate issued)")
    return None


def cannot_enforce(r):
    """Why a route in shadow mode would not start once enforced, or None."""
    try:
        tls._check_certificate(policies.policy(r.policy), r.cert)
    except tls.TLSError as e:
        return f"shadow mode serves it now, but enforcing {r.policy} would stop it: {e}"
    return None


def browser_setup(policy, fallback_cert, shadow=False):
    """(level, message) about how browsers will see a route with this policy; None when there is nothing to say."""
    if policy != "transition" or shadow:
        return None
    if fallback_cert:
        return ("ok", "policy transition with a public certificate: browsers get the public certificate and a post-quantum key exchange; "
                      "use strict for clients you control")
    return ("warn", "policy transition without a public certificate (fallback_cert): browsers cannot verify ML-DSA certificates, so "
                    "visitors will see \"Your connection is not private\". For a public website add fallback_cert and fallback_key (an "
                    "ordinary public certificate, such as Let's Encrypt); for clients you control use strict")


def _files(where, d, names, base=None):
    """Each named file must exist; relative paths are read from `base`, the configuration file's folder, as the edge reads them."""
    out = []
    for k in [n for n in names if not (n == "crl" and d.get("crl_url"))]:  # with crl_url the copy appears at the first fetch
        p = d.get(k)
        if not p:
            continue
        if base is not None and not Path(p).is_absolute():
            p = str(Path(base) / p)
        if not Path(p).exists():
            out.append(("fail", f"{where}: {k} = {p} does not exist"))
        elif k in ("key", "private_key"):
            out += _private(p)
    return out


def config(path):
    """Load an edge configuration, then look for settings that work but weaken the deployment."""
    from .edge import load_config
    try:
        doc = read_toml(path)
    except OSError as e:
        return [("fail", f"{path}: {e.strerror or e}")]
    except ValueError as e:
        return [("fail", str(e))]
    if "edge" not in doc:
        return [("fail", f"{path}: no [[edge]] section")]
    try:
        routes, _ = load_config(path)
    except (OSError, ValueError, CAError) as e:
        return [("fail", f"{path}: {e}")]
    out = []
    for r in routes:
        if r.mode == "terminate" and r.cert:
            try:
                tls._check_certificate(policies.policy("transition" if r.shadow else r.policy), r.cert)
            except tls.TLSError as e:
                out.append(("fail", f"{path} edge {r.name}: {e}"))
            if r.shadow and (found := cannot_enforce(r)):
                out.append(("warn", f"{path} edge {r.name}: {found}"))
        if r.ocsp_staple:
            out += _staple(f"{path} edge {r.name}", r)
        for what, cert in (("certificate", r.cert), ("public certificate (fallback_cert)", r.fallback_cert)):
            found = expiry(cert, what) if r.mode == "terminate" and cert else None
            if found:
                out.append((found[0], f"{path} edge {r.name}: {found[1]}"))
        found = browser_setup(r.policy, r.fallback_cert, r.shadow)
        if found:
            out.append(("warn" if found[0] == "warn" else "ok", f"{path} edge {r.name}: {found[1]}"))
    keys = ("cert", "key", "ca", "crl", "fallback_cert", "fallback_key")
    for i, r in enumerate(doc["edge"]):
        where = f"{path} edge {r.get('name', i + 1)}"
        out += _files(where, r, keys, Path(path).parent)
        if r.get("require_client_cert") and not r.get("crl"):
            out.append(("fail", f"{where}: mutual TLS without a CRL accepts revoked clients"))
        if r.get("crl") and not r.get("crl_url"):
            out.append(("warn", f"{where}: the CRL is a local file; unless this machine is the CA, set crl_url so revocations arrive"))
    if not any(level == "fail" for level, _ in out):
        out.insert(0, ("ok", f"{path}: edge configuration loads"))
    return out


def _staple(where, r):
    """The OCSP answer an edge staples: present, for its certificate, and not ending within a day (a long weekend)."""
    from acxelin_core.pki.ocsp import StapleFile
    try:
        chain = x509.load_pem_x509_certificates(Path(r.cert).read_bytes())
    except (OSError, ValueError):
        return []
    if len(chain) < 2:
        return []
    follow = StapleFile(r.ocsp_staple, chain[1], chain[0])
    if follow() is None:
        return [("warn", f"{where}: no OCSP answer is stapled: {follow.problem}. Run `acxelin-qcertificate ocsp` (daily)")]
    left = follow.kept[1].next_update_utc - dt.datetime.now(dt.timezone.utc)
    if left < dt.timedelta(days=1):
        return [("warn", f"{where}: the stapled OCSP answer ends in {max(0, int(left.total_seconds() // 3600))} hours; run `acxelin-qcertificate ocsp` again")]
    return [("ok", f"{where}: the stapled OCSP answer is valid for {left.days} more days" if left.days else f"{where}: the stapled OCSP answer is valid for {int(left.total_seconds() // 3600)} more hours")]


def prerequisites():
    """What this machine needs to run Acxelin QGuard, as rows with product, level (ok, warn or fail), message and action."""
    import cryptography
    from acxelin_core import openssl
    rows = [{"product": "ca", "level": "ok", "message": f"cryptography {cryptography.__version__} reads ML-DSA certificates", "action": ""}]
    reason = openssl.available()
    if reason:
        rows.append({"product": "tls", "level": "fail", "message": reason,
                     "action": "Once that is done, run `acxelin-qguard doctor` again"})
    else:
        rows.append({"product": "tls", "level": "ok", "message": f"{openssl.lib().version} can do post-quantum TLS 1.3", "action": ""})
    return rows
