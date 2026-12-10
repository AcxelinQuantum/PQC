"""The Acxelin QCertificate console: create the authority, issue, renew, download and revoke certificates, keep the revocation
list fresh, and let devices enrol (EST tokens, ACME account keys).

Runs on acxelin-core's console mechanism; this module is only the product's pages, routes and state. A CA passphrase is held in
memory for the life of the console and is never written anywhere, so a restart locks an encrypted CA again.
"""
import datetime as dt
import functools
import hashlib
import io
import json
import os
import re
import secrets
import shlex
import threading
import time
import zipfile
from collections import deque
from pathlib import Path

from acxelin_core import console as core
from acxelin_core import shell, tls, update
from acxelin_core.files import append
from acxelin_core.firstrun import FirstRun, Step
from acxelin_core.http import explain
from acxelin_core.pki import CA, CAError, encrypted, est, locked
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

from . import __version__, acme, checks

NAME = re.compile(r"[A-Za-z0-9*._-]{1,253}")
QGUARD_CA = Path.home() / ".acxelin-tls" / "ca"  # where QGuard 2.x kept the authority it created


def task(fn):
    """Routes raise ValueError for a refused request; CA, TLS and file errors become the same, in words."""
    @functools.wraps(fn)
    def run(self, body):
        try:
            return fn(self, body)
        except (CAError, tls.TLSError, OSError) as e:
            raise ValueError(explain(e)) from None
    return run


def _text(body, key, what, limit=253):
    v = body.get(key)
    if not isinstance(v, str) or not v.strip():
        raise ValueError(f"Enter {what}")
    if len(v.strip()) > limit:
        raise ValueError(f"{what[0].upper() + what[1:]} is too long")
    return v.strip()


class CertificateConsole:
    def __init__(self, home, ca_dir=None):
        self.home = Path(home).absolute()
        self.ca_dir = Path(ca_dir).absolute() if ca_dir else self.home / "ca"
        self.passphrase = None
        self.lock = threading.Lock()
        self.first_run = FirstRun(self.home, "qcertificate", [
            Step("ca", "Create your certificate authority", self._exists),
            Step("issue", "Issue your first certificate", lambda: self._exists() and any(r.kind != "ca" for r in CA(self.ca_dir).records()))])
        given = os.environ.pop("ACXELIN_TLS_CA_PASSPHRASE", None)  # read once and removed: the browser this opens inherits the environment
        if given and self._exists() and encrypted(self.ca_dir / "ca.key"):
            try:
                CA(self.ca_dir, given.encode()).signer
                self.passphrase = given.encode()
            except CAError:
                pass

    # --- audit

    def audit(self, action, detail):
        line = json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "action": action, **detail})
        with self.lock:
            self.home.mkdir(parents=True, exist_ok=True)
            append(self.home / "audit.jsonl", line)

    def activity(self, n=12):
        try:
            with open(self.home / "audit.jsonl", encoding="utf-8", errors="replace") as f:
                lines = deque(f, n)
        except FileNotFoundError:
            return []
        out = []
        for line in reversed(lines):
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
        return out

    # --- the certificate authority

    def _exists(self):
        return (self.ca_dir / "ca.crt").exists()

    def _ca(self):
        if not self._exists():
            raise ValueError("There is no certificate authority yet: create one first")
        if encrypted(self.ca_dir / "ca.key") and not self.passphrase:
            raise ValueError("The CA key is locked: unlock it with its passphrase")
        return CA(self.ca_dir, self.passphrase)

    def _external_signer(self):
        return (self.ca_dir / "signer.json").exists()

    def _crl(self):
        f = self.ca_dir / "crl.pem"
        if not f.exists():
            return None, False
        try:
            crl = x509.load_pem_x509_crl(f.read_bytes())
        except (OSError, ValueError):
            return None, True
        left = (crl.next_update_utc - dt.datetime.now(dt.timezone.utc)).total_seconds() / 86400
        return {"next_update": crl.next_update_utc.isoformat(), "days_left": round(left, 1)}, False

    @task
    def status(self, body):
        if not self._exists():
            return 200, {"configured": False}
        ca = CA(self.ca_dir)
        rows = ca.records()
        current = dt.datetime.now(dt.timezone.utc)
        ext = self._external_signer()
        enc = False if ext else encrypted(self.ca_dir / "ca.key")
        crl, crl_damaged = self._crl()
        return 200, {"configured": True, "home": str(self.home), "name": next((str(a.value) for a in ca.cert.subject if a.oid == NameOID.COMMON_NAME), ""), "algorithm": ca.algorithm,
                     "external_signer": ext, "encrypted": enc, "unlocked": bool(self.passphrase) or not enc, "crl": crl, "crl_damaged": crl_damaged,
                     "counts": {"valid": sum(r.status == "valid" and dt.datetime.fromisoformat(r.not_after) > current for r in rows), "revoked": sum(r.status == "revoked" for r in rows),
                                "expiring": len(ca.expiring(30, current=True))}, "activity": self.activity()}

    @task
    def create(self, body):
        name = _text(body, "name", "a name for the certificate authority", 120)
        if self._exists():
            raise ValueError("A certificate authority already exists here")
        pw = body.get("passphrase")
        if pw is not None and not isinstance(pw, str):
            raise ValueError("The passphrase must be text")
        key = pw.encode() if pw else None
        CA.init(self.ca_dir, name, passphrase=key)
        ca = CA(self.ca_dir, key)
        ca.crl(7)
        with self.lock:
            self.passphrase = key
        return 200, {"name": name, "algorithm": ca.algorithm}

    @task
    def unlock(self, body):
        pw = body.get("passphrase")
        if not isinstance(pw, str) or not pw:
            raise ValueError("Enter the CA passphrase")
        if not self._exists():
            raise ValueError("There is no certificate authority yet: create one first")
        CA(self.ca_dir, pw.encode()).signer  # raises "wrong passphrase" without echoing it
        with self.lock:
            self.passphrase = pw.encode()
        return 200, {"unlocked": True}

    # --- certificates

    @task
    def certificates(self, body):
        if not self._exists():
            return 200, {"certificates": []}
        records = CA(self.ca_dir).records()
        current = {r.path: r.serial for r in records if r.path}
        rows = []
        for r in sorted(records, key=lambda r: r.not_after):
            row = {k: v for k, v in vars(r).items() if k != "path"}
            rows.append(row | {"has_files": bool(r.path) and current.get(r.path) == r.serial, "renewed": bool(r.path) and current[r.path] != r.serial})
        return 200, {"certificates": rows}

    @task
    def issue(self, body):
        ca = self._ca()
        kind = body.get("kind")
        if kind not in ("server", "client"):
            raise ValueError("Choose server or client")
        cn = _text(body, "common_name", "the name the certificate is for")
        names = body.get("names") or []
        names = [n.strip() for n in (re.split(r"[,\n]", names) if isinstance(names, str) else names) if isinstance(n, str) and n.strip()]
        for n in [cn, *names]:
            if not NAME.fullmatch(n) and not _is_ip(n):
                raise ValueError(f"{n!r} is not a valid name: use letters, digits, dots, dashes and underscores")
        days = body.get("days", 397)
        if type(days) is not int or not 1 <= days <= 3650:
            raise ValueError("Days must be a whole number from 1 to 3650")
        folder = Path("issued") / f"{re.sub(r'[^A-Za-z0-9.-]', '_', cn)}-{secrets.token_hex(3)}"
        _, rec = ca.issue(cn, kind, names, days, out=self.home / folder)
        self.audit("issue", {"serial": rec.serial, "common_name": cn, "kind": kind})
        where = self.home / folder
        return 200, {"serial": rec.serial, "common_name": cn, "kind": kind, "folder": folder.as_posix(), "files": ["chain.pem", "key.pem"],
                     "chain": str(where / "chain.pem"), "key": str(where / "key.pem")}

    @task
    def revoke(self, body):
        ca = self._ca()
        serial = _text(body, "serial", "the serial from the certificate list", 80)
        reason = body.get("reason") or "unspecified"
        if not isinstance(reason, str):
            raise ValueError("The reason must be text")
        try:
            ca.revoke(serial, reason)
            r = ca.find(serial)
        except CAError as e:
            raise ValueError(str(e) if "serial" in str(e).lower() else f"serial {serial}: {e}") from None
        self.audit("revoke", {"serial": r.serial, "common_name": r.common_name, "reason": reason})
        return 200, {"revoked": r.serial, "crl": self._crl()[0]}

    @staticmethod
    def _files(r):
        """The serial of the certificate now in the record's folder, and the folder."""
        folder = Path(r.path)
        try:
            cert = x509.load_pem_x509_certificate((folder / "cert.pem").read_bytes())
        except (OSError, ValueError):
            raise ValueError(f"the files for {r.common_name} are no longer in {folder}") from None
        return format(cert.serial_number, "x"), folder

    def _record(self, ca, body):
        try:
            return ca.find(_text(body, "serial", "the serial from the certificate list", 80))
        except CAError as e:
            raise ValueError(str(e)) from None

    @task
    def renew(self, body):
        ca = self._ca()
        with locked(ca.root):  # checked and renewed in one step: a second click or `maintain` cannot renew the folder twice
            r = self._record(ca, body)
            if not r.path:
                raise ValueError("this certificate was signed from a request (CSR, EST or ACME); its key is with whoever asked for it, so renew it there")
            current = self._files(r)[0]
            if current != r.serial:
                raise ValueError(f"{r.common_name}'s folder already holds a newer certificate ({current}); renew that one")
            if encrypted(Path(r.path) / "key.pem"):
                raise ValueError(f"{r.common_name}'s key is encrypted with a passphrase the console does not hold: renew it with "
                                 "`acxelin-qcertificate renew --key-passphrase-env`, so the new key is encrypted too")
            _, new = ca.renew(r.serial, out=r.path)
        self.audit("renew", {"serial": r.serial, "new_serial": new.serial, "common_name": r.common_name})
        return 200, {"renewed": r.serial, "serial": new.serial, "not_after": new.not_after}

    @task
    def maintain(self, body):
        renewed, skipped = self._ca().maintain()
        self.audit("maintain", {"renewed": [r.serial for r in renewed]})
        return 200, {"renewed": [r.common_name for r in renewed], "skipped": [r.common_name for r in skipped], "crl": self._crl()[0]}

    @task
    def download(self, body):
        """A zip with the certificate, its chain and the CA certificate; the private key only when asked for with a JSON true,
        never for a revoked certificate or an encrypted key, and every download is audited."""
        ca = CA(self.ca_dir) if self._exists() else self._ca()
        r = self._record(ca, body)
        with_key = body.get("key") is True
        fmt = body.get("format") or "zip"
        if fmt not in ("zip", "pem"):
            raise ValueError("The format must be zip (certificate, chain and CA in separate files) or pem (one file: the full chain, "
                             "then the key if asked for). PFX is not offered: no tool can write an ML-DSA key into one yet")
        if not r.path:
            raise ValueError("this certificate was signed from a request (CSR, EST or ACME); the console has no files for it")
        current, folder = self._files(r)
        if current != r.serial:
            raise ValueError(f"this certificate was renewed; its folder now holds {current}, download that one")
        if with_key and r.status == "revoked":
            raise ValueError("this certificate is revoked; its key is not handed out")
        if with_key and encrypted(folder / "key.pem"):
            raise ValueError("this key is encrypted with a passphrase; copy it from the CA machine")
        if fmt == "pem":
            data = (folder / "chain.pem").read_bytes() + ((folder / "key.pem").read_bytes() if with_key else b"")
            self.audit("download", {"serial": r.serial, "common_name": r.common_name, "key": with_key, "format": "pem"})
            return 200, core.Download(f"{r.common_name}-{r.serial[:8]}-fullchain{'-and-key' if with_key else ''}.pem", data, "application/x-pem-file")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for name in ("cert.pem", "chain.pem") + (("key.pem",) if with_key else ()):
                z.writestr(name, (folder / name).read_bytes())
            z.writestr("ca.crt", ca.anchor.read_bytes())
        self.audit("download", {"serial": r.serial, "common_name": r.common_name, "key": with_key})
        return 200, core.Download(f"{r.common_name}-{r.serial[:8]}.zip", buf.getvalue(), "application/zip")

    @task
    def refresh(self, body):
        self._ca().crl(7)
        return 200, self._crl()[0]

    # --- enrollment: one-time EST tokens and ACME account keys, each shown once

    @task
    def enrollment(self, body):
        if not self._exists():
            return 200, {"tokens": [], "eab": []}
        t = dt.datetime.now(dt.timezone.utc).isoformat()
        tokens = [x | {"state": "used" if x.get("used") else "expired" if x["expires"] < t else "unused"} for x in est.list_tokens(self.ca_dir)]
        eab = [{"kid": k, "note": v.get("note", ""), "created": v.get("created"), "used": bool(v.get("used"))} for k, v in acme.eab_keys(self.ca_dir).items()]
        return 200, {"tokens": tokens[::-1], "eab": eab[::-1]}

    @task
    def create_token(self, body):
        if not self._exists():
            raise ValueError("There is no certificate authority yet: create one first")
        kind = body.get("kind")
        if kind not in ("server", "client"):
            raise ValueError("Choose a service (server) or a person, device or partner (client)")
        cn = _text(body, "common_name", "the name the certificate will be for", 64)
        names = body.get("names") or []
        names = [n.strip() for n in (re.split(r"[,\n]", names) if isinstance(names, str) else names) if isinstance(n, str) and n.strip()]
        hours = body.get("hours", 24)
        if type(hours) is not int or not 1 <= hours <= 720:
            raise ValueError("A token lasts 1 to 720 hours")
        token = est.create_token(CA(self.ca_dir), cn, kind, names, hours)
        self.audit("token", {"common_name": cn, "kind": kind, "id": token.split(".")[0]})
        q = shlex.quote(cn)  # 'Alice Smith' stays one argument in sh and PowerShell
        return 200, {"token": token, "expires_hours": hours, "common_name": cn,
                     "command": f"set ACXELIN_TLS_ENROLL_TOKEN to the token, then: acxelin-qcertificate enroll https://CA-ADDRESS:9443 --cn {q} --out {q} --ca ca.crt"}

    @task
    def create_eab(self, body):
        if not self._exists():
            raise ValueError("There is no certificate authority yet: create one first")
        note = body.get("note") or ""
        if not isinstance(note, str) or len(note) > 120:
            raise ValueError("The note must be text of at most 120 characters")
        kid, key = acme.create_eab(self.ca_dir, note)
        self.audit("eab", {"kid": kid, "note": note})
        return 200, {"kid": kid, "hmac": key, "command": f"certbot certonly --server https://ACME-ADDRESS/directory --eab-kid {kid} --eab-hmac-key {key} --csr request.der"}

    # --- the authority itself

    @task
    def authority(self, body):
        if not self._exists():
            return 200, {"configured": False}
        ca = CA(self.ca_dir)
        ext = self._external_signer()
        enc = False if ext else encrypted(self.ca_dir / "ca.key")
        crl, crl_damaged = self._crl()
        return 200, {"configured": True, "name": next((str(a.value) for a in ca.cert.subject if a.oid == NameOID.COMMON_NAME), ""),
                     "algorithm": ca.algorithm, "fingerprint": hashlib.sha256(ca.cert.public_bytes(serialization.Encoding.DER)).hexdigest(),
                     "fingerprint_sha384": est.fingerprint(ca.cert),
                     "not_before": ca.cert.not_valid_before_utc.isoformat(), "not_after": ca.cert.not_valid_after_utc.isoformat(),
                     "folder": str(self.ca_dir), "external_signer": ext, "encrypted": enc, "unlocked": bool(self.passphrase) or not enc, "crl": crl, "crl_damaged": crl_damaged}

    @task
    def download_ca(self, body):
        if not self._exists():
            raise ValueError("There is no certificate authority yet: create one first")
        return 200, core.Download("ca.crt", CA(self.ca_dir).anchor.read_bytes(), "application/x-pem-file")

    @task
    def lock_ca(self, body):
        with self.lock:
            self.passphrase = None
        return 200, {"locked": True}

    # --- health

    @task
    def health(self, body):
        rows = [{k: r[k] for k in ("level", "message", "action")} for r in checks.prerequisites()]
        if self._exists():
            rows += [{"level": level, "message": message, "action": ""} for level, message in checks.ca(self.ca_dir)]
        return 200, {"checks": rows, "version": __version__}


def _is_ip(s):
    import ipaddress
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def page():
    return shell.render((Path(__file__).parent / "console.html").read_text(encoding="utf-8"))


def build(home, ca_dir=None):
    t = CertificateConsole(home, ca_dir)
    routes = {("GET", "/api/status"): t.status, ("POST", "/api/ca/create"): t.create, ("POST", "/api/ca/unlock"): t.unlock,
              ("GET", "/api/certificates"): t.certificates, ("POST", "/api/certificates/issue"): t.issue, ("POST", "/api/certificates/revoke"): t.revoke,
              ("POST", "/api/crl/refresh"): t.refresh, ("POST", "/api/certificates/renew"): t.renew,
              ("POST", "/api/certificates/maintain"): t.maintain, ("POST", "/api/certificates/download"): t.download, ("GET", "/api/health"): t.health,
              ("GET", "/api/enrollment"): t.enrollment, ("POST", "/api/enrollment/token"): t.create_token, ("POST", "/api/enrollment/eab"): t.create_eab,
              ("GET", "/api/authority"): t.authority, ("POST", "/api/ca/download"): t.download_ca, ("POST", "/api/ca/lock"): t.lock_ca}
    return core.App(page(), routes | t.first_run.routes())


def default_ca(home):
    """HOME/ca; or, when that has no authority yet and QGuard 2.x created one, that one, so it keeps issuing and revoking."""
    own = Path(home) / "ca"
    return QGUARD_CA if not (own / "ca.crt").exists() and (QGUARD_CA / "ca.crt").exists() else own


def run(home, port=8903, open_browser=True, ca_dir=None, host="127.0.0.1"):
    """Start the console and sign this browser in: the launch address carries a single-use ticket in its fragment."""
    app = build(home, ca_dir or default_ca(home))
    app.offer(update.Notice(home, "qcertificate", __version__, "acxelin-qcertificate", "acxelin_certificate", "certificate"))
    try:
        server = core.start(app, home, port, host)
    except core.AlreadyRunning as running:
        return core.reopen(running.port, home, open_browser)
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/#{app.sessions.ticket()}"
    if open_browser and core.open_in_browser(url, home):
        print(f"Acxelin QCertificate console is open in your browser (http://127.0.0.1:{port}). Press Ctrl+C to stop.")
    elif core.link_running(port, home) is None:  # not a terminal: the address without its ticket, which never goes into a log
        print(f"Acxelin QCertificate console is running on http://127.0.0.1:{port}. For a sign-in address, run "
              f"`acxelin-qcertificate console link --port {port} --home {home}` in an interactive terminal. Press Ctrl+C to stop.", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        server.shutdown()
    return 0


def cmd_console(a):
    import sys
    home = Path(a.home or os.environ.get("ACXELIN_QCERTIFICATE_HOME") or Path.home() / ".acxelin-qcertificate")
    if a.action == "link":
        try:
            url = core.link_running(a.port, home)
        except (OSError, ValueError) as e:
            sys.exit(f"acxelin-qcertificate: no console is running on port {a.port} ({e}); start one with `acxelin-qcertificate console`")
        if url is None:
            sys.exit("acxelin-qcertificate: console link prints only to a terminal (a sign-in address must never go into a log); "
                     "run it in an interactive session")
        return 0
    return run(home, a.port, open_browser=not a.no_browser and not a.container, ca_dir=a.ca, host="0.0.0.0" if a.container else "127.0.0.1")


def add(sub):
    p = sub.add_parser("console", help="open the console in your browser; `console link` prints a fresh launch address for a console already running")
    p.set_defaults(func=cmd_console)
    p.add_argument("action", nargs="?", choices=["link"])
    p.add_argument("--port", type=int, default=8903)
    p.add_argument("--home", metavar="DIR", help="where the console keeps its data and the certificates it issues (default: ~/.acxelin-qcertificate)")
    p.add_argument("--ca", metavar="DIR", help="manage this CA folder (default: HOME/ca, or the one QGuard 2.x created in ~/.acxelin-tls/ca)")
    p.add_argument("--container", action="store_true", help="inside a container: listen on every interface so a published port reaches it (publish it to 127.0.0.1 only)")
    p.add_argument("--no-browser", action="store_true", help="do not open a browser; print the launch address instead")
