"""The Acxelin QGuard console: the services QGuard protects, the servers on this computer it can upgrade in place, connection
checks, other edges and health. Certificates come from the customer: QCertificate (its own product and console) or any CA.

Runs on acxelin-core's console mechanism; this module is only the product's pages, routes and state.
"""
import dataclasses
import functools
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from acxelin_core import console as core
from acxelin_core import update
from acxelin_core import shell, tls
from acxelin_core.files import append, locked, write
from acxelin_core.firstrun import FirstRun, Step
from acxelin_core.http import explain, hostport
from acxelin_core.pki import CAError

from . import __version__, checks, policies, shadow
from .checks import browser_setup, expiry
from . import upgrade
from .connection import KEYS, PQ_GROUPS, cnsa2, key_name, verdict, why_failed
from .edge import Route, load_config, render_config

HOST = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*")
MAX_EDGES = 50
METRICS = "127.0.0.1:9100"  # where the QGuard service reports; the console reads it to show what each service sees
NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))
KINDS = {"website": "Public website", "app": "Internal app or API", "partner": "Partner API", "tcp": "Database or other service"}
REASONS = {shadow.slug(t): t for p in ("strict", "cnsa2") for t in shadow.reasons(p, {"groups": [], "sigalgs": [], "suites": []})}


def _kind(r):
    """Which kind of service a route is, from its settings (the settings file has no field for it)."""
    if r.policy == "transition":
        return "website"
    if r.require_client_cert and r.forwarded_headers:
        return "partner"
    return "app" if r.forwarded_headers else "tcp"


def task(fn):
    """Routes raise ValueError for a refused request; CA, TLS and file errors become the same, in words."""
    @functools.wraps(fn)
    def run(self, body):
        try:
            return fn(self, body)
        except (CAError, tls.TLSError, OSError) as e:
            raise ValueError(explain(e)) from None
    return run


def settings_edit(fn):
    @functools.wraps(fn)
    def run(self, body):
        self.settings.parent.mkdir(parents=True, exist_ok=True)
        with locked(self.settings.parent, f".{self.settings.name}.lock"):
            return fn(self, body)
    return run


def _revision(route):
    return hashlib.sha384(render_config([route], None).encode()).hexdigest()


def _check_revision(body, route):
    if "revision" in body and body["revision"] != _revision(route):
        raise ValueError("This service changed while you were working. Reopen the service and try again.")


def _text(body, key, what, limit=253):
    v = body.get(key)
    if not isinstance(v, str) or not v.strip():
        raise ValueError(f"Enter {what}")
    if len(v.strip()) > limit:
        raise ValueError(f"{what[0].upper() + what[1:]} is too long")
    return v.strip()


class TLSConsole:
    def __init__(self, home, settings=None):
        self.home = Path(home).absolute()
        self.settings = Path(settings).absolute() if settings else self.home / "edge.toml"
        self.guard = None  # QGuard started from this console (until it runs as a system service)
        self.guard_metrics = None  # the loopback status address it was given when the settings name none
        self.lock = threading.Lock()
        self.first_run = FirstRun(self.home, "qguard", [
            Step("service", "Protect your first service", lambda: any(r.mode == "terminate" for r in self._settings()[0])),
            Step("check", "Start QGuard and check it")])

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

    @task
    def status(self, body):
        return 200, {"home": str(self.home), "activity": self.activity()}

    # --- edges

    def _edges(self):
        f = self.home / "edges.json"
        if not f.exists():
            return []
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        return [u for u in data if isinstance(u, str)] if isinstance(data, list) else []

    @task
    def add_edge(self, body):
        url = _text(body, "url", "the edge's metrics address, such as http://127.0.0.1:9100", 300).rstrip("/")
        p = urllib.parse.urlparse(url)
        if p.scheme not in ("http", "https") or not p.hostname:
            raise ValueError("Enter an http or https address, such as http://127.0.0.1:9100")
        with self.lock:
            edges = self._edges()
            if url not in edges:
                if len(edges) >= MAX_EDGES:
                    raise ValueError(f"At most {MAX_EDGES} edges")
                write(self.home / "edges.json", json.dumps(edges + [url]).encode())
        return 200, {"url": url}

    @task
    def remove_edge(self, body):
        url = _text(body, "url", "the edge to remove", 300)
        with self.lock:
            write(self.home / "edges.json", json.dumps([u for u in self._edges() if u != url]).encode())
        return 200, {"removed": url}

    @staticmethod
    def _fetch(url):
        """One edge's /status as routes with their quantum-safe handshake counts, or one error in words."""
        try:
            with NO_PROXY.open(url + "/status", timeout=3) as r:
                status = json.loads(r.read(1 << 20))
            if not isinstance(status, dict) or not all(isinstance(v, dict) for v in status.values()):
                raise ValueError("this address does not answer like an edge's /status")
            routes = []
            for name, v in status.items():
                groups = v.get("groups") if isinstance(v.get("groups"), dict) else {}
                routes.append({"name": name, **v, "quantum_safe": sum(c for g, c in groups.items() if g in PQ_GROUPS and isinstance(c, int))})
            return {"url": url, "routes": routes, "error": None}
        except (OSError, ValueError) as e:
            why = explain(e) if isinstance(e, OSError) else str(e)
            return {"url": url, "routes": [], "error": f"cannot read {url}/status: {why}; start the edge with --metrics HOST:PORT"}

    @task
    def edges(self, body):
        urls = self._edges()
        with ThreadPoolExecutor(max_workers=8) as pool:
            return 200, {"edges": list(pool.map(self._fetch, urls))}

    @staticmethod
    def _accepted(conn):
        """In TLS 1.3 the server checks a client certificate after the client's side of the handshake is done, so a refusal
        arrives on the first read: an alert, or the connection closing. Silence means the server is waiting for a request.
        An edge only dials its service after the handshake, and Windows takes about two seconds to report a refused connect."""
        try:
            data = conn.recv(timeout=3.0)
        except tls.TLSError as e:
            return None if "timed out" in str(e) else str(e)
        if data == b"":
            return ("the server closed the connection right after the handshake: either it refused the client certificate "
                    "(missing, untrusted or revoked), or the service behind it is down")
        return None

    @staticmethod
    def _named(info):
        return info | {"peer_key": KEYS.get(info.get("peer_key"), info.get("peer_key"))}

    @staticmethod
    def _probe(host, port, name):
        """What the server negotiates with an unverified, anything-goes client: tells 'classical only' from 'wrong CA'."""
        ctx = tls.client_context(policies.policy("transition"), verify=False)
        try:
            with tls.connect(host, port, ctx, name, 3.0) as c:
                return TLSConsole._named(c.info())
        except (tls.TLSError, OSError):
            return None
        finally:
            ctx.close()

    # --- protected services: the settings file the QGuard service reads (the console writes it; the service applies it live)

    def _settings(self):
        return load_config(self.settings) if self.settings.exists() else ([], None)

    def _save_settings(self, routes, metrics):
        if not routes:
            self.settings.unlink(missing_ok=True)
            return
        text = render_config(routes, metrics)
        self.settings.parent.mkdir(parents=True, exist_ok=True)
        trial = self.settings.with_name(self.settings.name + ".check")
        trial.write_text(text, encoding="utf-8")
        try:
            load_config(trial)  # what the service would refuse is never written
        finally:
            trial.unlink(missing_ok=True)
        write(self.settings, text.encode())

    def _live(self, metrics):
        """The running QGuard service's /status, or None when nothing answers at the settings' metrics address."""
        metrics = metrics or (self.guard_metrics if self._guard_alive() else None)
        if not metrics:
            return None
        host, port = hostport(metrics, "127.0.0.1")
        host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
        try:
            with NO_PROXY.open(f"http://{'[' + host + ']' if ':' in host else host}:{port}/status", timeout=1) as r:  # Windows takes ~2 s to report a refused loopback port
                data = json.loads(r.read(1 << 20))
            return data if isinstance(data, dict) else None
        except (OSError, ValueError):
            return None

    def _row(self, r, live):
        problems = []
        if r.mode == "terminate":
            for what, path in (("certificate", r.cert), ("public certificate (fallback_cert)", r.fallback_cert)):
                if path and not Path(path).exists():
                    problems.append(f"the {what} file {path} is missing: the service cannot start")
                elif path and (found := expiry(path, what)):
                    problems.append(found[1])
            if (found := browser_setup(r.policy, r.fallback_cert, r.shadow)) and found[0] == "warn":
                problems.append("Visitors' browsers will show \"Your connection is not private\": browsers cannot check quantum-safe "
                                "certificates yet. Add the site's ordinary public certificate (such as Let's Encrypt) with Edit; "
                                "post-quantum key exchange is preferred when the browser supports it.")
        s, status = live.get(r.name), None
        if isinstance(s, dict):
            n = lambda k: s[k] if isinstance(s.get(k), int) else 0
            groups = s.get("groups") if isinstance(s.get("groups"), dict) else {}
            status = {"active": n("active"), "handshakes": n("handshakes"), "refused": n("handshake_failed"),
                      "quantum_safe": sum(c for g, c in groups.items() if g in PQ_GROUPS and isinstance(c, int)),
                      "distrusts": n("client_distrusts_certificate"), "would_refuse": n("shadow_would_refuse"),
                      "bad_requests": n("forwarded_refused"), "upstream_failed": n("upstream_failed"),
                      "reasons": {REASONS.get(k[20:], k[20:].replace("_", " ")): v for k, v in s.items()
                                  if k.startswith("shadow_would_refuse_") and isinstance(v, int)}}
        listen = hostport(r.listen, "127.0.0.1" if r.mode == "originate" else "0.0.0.0")
        return {"name": r.name, "kind": _kind(r), "label": KINDS[_kind(r)], "managed": r.mode == "terminate" and len(r.sni) == 1,
                "revision": _revision(r),
                "host": r.sni[0] if r.sni else "", "port": listen[1], "listen": r.listen, "target": r.target, "mode": r.mode,
                "policy": r.policy, "shadow": r.shadow, "forwarded": r.forwarded_headers, "public_cert": r.fallback_cert,
                "public_key": r.fallback_key, "cert": r.cert, "key": r.key, "mtls": r.require_client_cert, "client_ca": r.ca, "client_crl": r.crl,
                "problems": problems, "status": status}

    @task
    def services(self, body):
        routes, metrics = self._settings()
        live = self._live(metrics)
        return 200, {"settings": str(self.settings), "metrics": metrics, "running": live is not None, "started_here": self._guard_alive(),
                     "log": str(self.home / "qguard-service.log"), "services": [self._row(r, live or {}) for r in routes]}

    @task
    @settings_edit
    def save_service(self, body):
        kind = body.get("kind")
        if not isinstance(kind, str) or kind not in KINDS:
            raise ValueError("Choose what kind of service this is: a public website, an internal app or API, a partner API, or a database or other service")
        host = _text(body, "host", "the name people use to reach the service, such as shop.example.com").lower()
        if not HOST.fullmatch(host):
            raise ValueError(f"{host!r} is not a valid host name: use letters, digits, dots and dashes, such as shop.example.com")
        port = body.get("port", 443)
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("The port must be a whole number from 1 to 65535 (443 for a website)")
        target = _text(body, "target", "where the service runs now, as host:port, such as 127.0.0.1:8080", 300)
        try:
            th, tp = hostport(target, "")
        except ValueError:
            th = tp = None
        if not th or not tp:
            raise ValueError("Where the service runs now must be host:port, such as 127.0.0.1:8080")
        for flag in ("watch", "cnsa2", "mtls"):
            if flag in body and not isinstance(body[flag], bool):
                raise ValueError(f"{flag} must be true or false")
        original = body.get("original")
        if original is not None and not isinstance(original, str):
            raise ValueError("original must be the name of the service being edited")
        routes, metrics = self._settings()
        old = next((r for r in routes if r.name == original), None)
        if original and not old:
            raise ValueError(f"There is no service named {original}")
        if old:
            _check_revision(body, old)
            if old.mode != "terminate" or len(old.sni) != 1:
                raise ValueError("Edit this service in the settings file")
        watch = body.get("watch", old.shadow if old else False)
        keep_fallback = old and (kind == "website" or watch)
        pub = _unquote(body.get("public_cert", old.fallback_cert if keep_fallback else ""))
        pubkey = _unquote(body.get("public_key", old.fallback_key if keep_fallback else ""))
        if not (isinstance(pub, str) and isinstance(pubkey, str)) or bool(pub) != bool(pubkey):
            raise ValueError("Give both the server certificate (full chain) and its key, or neither")
        for p in (pub, pubkey):
            if p and not Path(p).is_file():
                raise ValueError(f"{p} does not exist on this computer: give the path of the file, such as /etc/letsencrypt/live/{host}/fullchain.pem")
        if pub and kind != "website" and not watch:
            raise ValueError("An existing conventional certificate can be used in watch mode, not while enforcing a post-quantum policy")
        if watch and kind == "website":
            raise ValueError("A public website uses the transition policy and cannot use watch mode")
        if old and kind == "website" and old.policy != "transition" and not old.shadow:
            raise ValueError("Changing the service type would relax its enforced policy. Choose Watch only explicitly first, or keep the service type.")
        wants = body.get("cnsa2")
        policy = ("transition" if kind == "website" else "cnsa2" if wants or (wants is None and old and old.policy == "cnsa2")
                  else "strict")
        partner = body.get("mtls", old.require_client_cert if old else kind == "partner")
        for r in routes:
            if r is not old and r.mode == "terminate" and hostport(r.listen)[1] == port and host in (n.lower() for n in r.sni):
                raise ValueError(f"{r.name} already protects {host} on port {port}: edit that one instead")
            if r is not old and r.name == host:
                raise ValueError(f"A service named {host} already exists: edit that one instead")
        existing_mtls = old and old.require_client_cert
        cert = _path(body, "cert", old.cert if old else "")
        key = _path(body, "key", old.key if old else "")
        if not cert or not key:
            raise ValueError("Give the service's post-quantum certificate (its full chain) and its key: issue them in QCertificate "
                             "(acxelin-qcertificate console), or with any certificate authority that signs with ML-DSA")
        _check_cert_key(cert, key, allow_encrypted=bool(old and old.key_passphrase_env))
        client_ca = _path(body, "client_ca", old.ca if existing_mtls else "") if partner else ""
        client_crl = _path(body, "client_crl", old.crl if existing_mtls else "") if partner else ""
        if partner and not (client_ca and (client_crl or (existing_mtls and old.crl_url))):
            raise ValueError("Requiring a client certificate needs the certificate of the authority that issues them (its ca.crt) "
                             "and its revocation list (crl.pem), so revoked clients are refused")
        if partner:
            _check_mtls_files(client_ca, client_crl)
        listen = old.listen.rpartition(":")[0] if old else "0.0.0.0"
        changes = dict(name=host, mode="terminate", listen=f"{listen}:{port}", target=target, policy=policy, cert=cert, key=key, sni=[host],
                       forwarded_headers=kind != "tcp", shadow=watch and policy != "transition", fallback_cert=pub, fallback_key=pubkey,
                       require_client_cert=partner, ca=client_ca, crl=client_crl,
                       crl_url=old.crl_url if existing_mtls and partner else "")
        new = dataclasses.replace(old, **changes) if old else Route(**changes)
        new.validate()
        self._save_settings([new if r is old else r for r in routes] if old else routes + [new], metrics or METRICS)
        self.audit("service", {"name": new.name, "kind": kind, "change": "edited" if old else "added"})
        return self.services({})

    def _service(self, body):
        routes, metrics = self._settings()
        name = _text(body, "name", "the service", 253)
        r = next((r for r in routes if r.name == name), None)
        if not r:
            raise ValueError(f"There is no service named {name}")
        _check_revision(body, r)
        return routes, metrics, r

    def _replace(self, routes, metrics, old, new, action):
        self._save_settings([new if r is old else r for r in routes], metrics)
        self.audit("service", {"name": old.name, "change": action})
        return self.services({})

    @task
    @settings_edit
    def enforce(self, body):
        routes, metrics, r = self._service(body)
        if not r.shadow:
            raise ValueError(f"{r.name} is not in watch mode: it already refuses what its policy does not allow")
        tls._check_certificate(policies.policy(r.policy), r.cert)  # refused here, not by the service keeping its old settings
        keep = r.policy == "transition"  # a public certificate only works under transition; under strict the service would not start
        return self._replace(routes, metrics, r, dataclasses.replace(r, shadow=False, fallback_cert=r.fallback_cert if keep else "",
                                                                     fallback_key=r.fallback_key if keep else ""), "enforced")

    @task
    @settings_edit
    def watch(self, body):
        routes, metrics, r = self._service(body)
        if r.policy == "transition" or r.mode != "terminate":
            raise ValueError(f"{r.name} is a public website (or a tunnel): watch mode is for services that refuse classical clients")
        return self._replace(routes, metrics, r, dataclasses.replace(r, shadow=True), "watching")

    @task
    @settings_edit
    def remove_service(self, body):
        routes, metrics, r = self._service(body)
        self._save_settings([x for x in routes if x is not r], metrics)
        self.audit("service", {"name": r.name, "change": "removed"})
        return self.services({})

    # --- running QGuard on this computer (until it is set up as a system service)

    def _guard_alive(self):
        return self.guard is not None and self.guard.poll() is None

    @task
    @settings_edit
    def start_guard(self, body):
        routes, metrics = self._settings()
        if not routes:
            raise ValueError("Protect a service first: QGuard has nothing to run yet")
        if self._live(metrics) is not None or self._guard_alive():
            raise ValueError("QGuard is already running (as a service, or from another console or terminal)")
        command = [sys.executable, "-m", "acxelin_tls", "edge", "--config", str(self.settings)]
        if not metrics:  # the console needs a status address to see QGuard running: a free loopback port
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                self.guard_metrics = f"127.0.0.1:{s.getsockname()[1]}"
            command += ["--metrics", self.guard_metrics]
        log_file = self.home / "qguard-service.log"
        with open(log_file, "ab") as log:
            flags = (subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP) if os.name == "nt" else 0
            self.guard = subprocess.Popen(command, cwd=self.home,
                                          stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, creationflags=flags,
                                          start_new_session=os.name != "nt")
        deadline = time.monotonic() + 20
        while self._live(metrics) is None:
            if self.guard.poll() is not None or time.monotonic() > deadline:
                why = next((line for line in reversed(log_file.read_text(encoding="utf-8", errors="replace").splitlines())
                            if line.startswith("error:") or " ERROR " in line), "")
                self._stop()
                raise ValueError(f"QGuard did not start{': ' + why if why else ''} (its log: {log_file})")
            time.sleep(0.25)
        self.audit("guard", {"change": "started here"})
        return self.services({})

    def _stop(self):
        if self.guard is not None and self.guard.poll() is None:
            self.guard.terminate()
            try:
                self.guard.wait(10)
            except subprocess.TimeoutExpired:
                self.guard.kill()
        self.guard = None

    @task
    @settings_edit
    def stop_guard(self, body):
        if not self._guard_alive():
            raise ValueError("QGuard was not started from this console: stop it where it runs (its system service, or the terminal it runs in)")
        self._stop()
        self.audit("guard", {"change": "stopped here"})
        return self.services({})

    # --- your servers: upgrade the ones already running, in place (upgrade.py)

    @task
    def upgrade_scan(self, body):
        try:
            rows = [r for r in upgrade.scan() if not ((r["process"] or "").startswith("acxelin") and r["verdict"] == "no-tls")]  # this console
            problem = None
        except (ValueError, OSError, tls.TLSError) as e:  # no `ss`, an OpenSSL older than 3.5: the page says why, and the rest works
            rows, problem = [], explain(e) if isinstance(e, OSError) else str(e)
        return 200, {"rows": rows, "fixable": sorted({r["server"] for r in rows if r["server"]}), "admin": upgrade.is_admin(),
                     "undo": upgrade.undoable(), "problem": problem}

    def _server(self, body):
        name = body.get("server")
        if not isinstance(name, str) or name not in upgrade.SERVERS:
            raise ValueError("Choose a server QGuard can upgrade in place: nginx, apache, haproxy or postgresql")
        return name

    @task
    def upgrade_apply(self, body):
        name = self._server(body)
        if not upgrade.is_admin():  # its settings are the system's: say the one command instead of failing halfway
            return 200, {"server": name, "needs_admin": True, "command": upgrade.admin_command(name)}
        report = upgrade.apply_server(name)
        self.audit("upgrade", {"server": name, "change": "applied"})
        return 200, {"server": name, "report": report}

    @task
    def upgrade_rollback(self, body):
        name = self._server(body)
        if not upgrade.is_admin():
            return 200, {"server": name, "needs_admin": True, "command": upgrade.admin_command(name).replace("--apply", "--rollback")}
        report = upgrade.rollback_server(name)
        self.audit("upgrade", {"server": name, "change": "rolled back"})
        return 200, {"server": name, "report": report}

    @task
    def upgrade_check(self, body):
        address = _text(body, "address", "the address to check, such as db.example.com:5432", 300)
        m = re.fullmatch(r"\[?([A-Za-z0-9.:-]+?)\]?:(\d{1,5})", address)
        if not m or not 0 < int(m[2]) < 65536:
            raise ValueError("Enter host:port, such as db.example.com:5432 or api.example.com:443")
        kind = body.get("kind") or "tls"
        if kind not in ("tls", "postgres", "mysql"):
            raise ValueError("Choose what it is: a website or API (tls), PostgreSQL (postgres) or MySQL/MariaDB (mysql)")
        return 200, upgrade.check_address(m[1], int(m[2]), kind)

    # --- check any connection: trusting the public authorities this computer trusts, or a CA certificate file

    @task
    def check(self, body):
        target = _text(body, "target", "the address to check, such as www.example.com:443", 300)
        if not re.search(r":\d+$", target):
            target += ":443"
        host, port = hostport(target, "")
        if not host:
            raise ValueError("Enter an address such as www.example.com or shop.example.com:8443")
        trust = body.get("trust") or "public"
        if trust not in ("public", "file"):
            raise ValueError("Choose whom to trust: public authorities (like a browser) or a certificate authority file")
        name = body.get("server_name") or None
        if name is not None and not isinstance(name, str):
            raise ValueError("The certificate name must be text")
        cert, key = _path(body, "client_cert", ""), _path(body, "client_key", "")
        if bool(cert) != bool(key):
            raise ValueError("Give both the client certificate and its key, or neither")
        ca_file = _path(body, "ca_file", "")
        if trust == "file" and not ca_file:
            raise ValueError("Give the certificate authority file to trust, such as QCertificate's ca.crt, or the service's chain.pem")
        with tempfile.TemporaryDirectory() as tmp:
            anchor = tls.public_roots(Path(tmp) / "public-roots.pem") if trust == "public" else ca_file
            ctx = tls.client_context(policies.policy("transition"), anchor, cert or None, key or None)
        out = {"target": target, "trust": trust, "client": Path(cert).name if cert else None}
        started = time.monotonic()
        try:
            with tls.connect(host, port, ctx, name, 5.0) as conn:
                info = conn.info()
                out |= {"ok": True, **info, "peer_key": key_name(info.get("peer_key")), "verdict": verdict(info)}
                if cnsa2(out):
                    chain = conn.peer_chain()
                    out["cnsa2"] = bool(chain) and not tls._weak_link(policies.policy("cnsa2"), chain)
                if refused := self._accepted(conn):
                    out |= {"ok": False, "refused_after_handshake": True, "error": refused}
        except (tls.TLSError, OSError) as e:
            out |= {"ok": False, "error": explain(e) if isinstance(e, OSError) else why_failed(host, port, name, "transition", e, trust == "public")}
        finally:
            ctx.close()
        out["ms"] = round((time.monotonic() - started) * 1000)
        out["quantum_safe"] = out.get("group") in PQ_GROUPS
        out["cnsa2"] = out["ok"] and out.get("cnsa2", False)
        self.audit("test", {"target": target, "ok": out["ok"], "client": out["client"]})
        if out["ok"] and out["quantum_safe"] and any(hostport(r.listen)[1] == port for r in self._settings()[0] if r.mode == "terminate"):
            self.first_run.mark("check")
        return 200, out

    # --- health

    @task
    def health(self, body):
        rows = [{k: r[k] for k in ("level", "message", "action")} for r in checks.prerequisites()]
        return 200, {"checks": rows, "version": __version__}


def _unquote(v):
    if not isinstance(v, str):
        return v
    s = v.strip()
    return s[1:-1].strip() if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'") else s


def _path(body, key, default):
    """A file path from the form: empty for none, otherwise a file that exists on this computer."""
    p = body.get(key, default)
    if p is None:
        return ""
    if not isinstance(p, str) or len(p) > 4096:
        raise ValueError(f"{key} must be the path of a file on this computer")
    p = _unquote(p)
    if p and not Path(p).is_file():
        raise ValueError(f"{p} does not exist on this computer: give the path of the file")
    return p


def _check_cert_key(cert_path, key_path, allow_encrypted=False):
    """Validate that cert_path is a PEM certificate, key_path is its private key, and it can be opened."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from acxelin_core.pki import encrypted
    try:
        leaf = x509.load_pem_x509_certificates(Path(cert_path).read_bytes())[0]
    except (OSError, ValueError, IndexError):
        raise ValueError(f"{cert_path} is not a PEM certificate file (give chain.pem, not key.pem)") from None
    if encrypted(key_path):
        if allow_encrypted:
            return
        raise ValueError(f"{key_path} is encrypted with a passphrase, which the console cannot hold: use an unencrypted key "
                         "(QCertificate issues one unless asked otherwise), or set key_passphrase_env in the settings file")
    try:
        priv = serialization.load_pem_private_key(Path(key_path).read_bytes(), password=None)
    except (OSError, ValueError, TypeError):
        raise ValueError(f"{key_path} is not a PEM private key file (give key.pem, not chain.pem)") from None
    pub = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if pub(priv.public_key()) != pub(leaf.public_key()):
        raise ValueError(f"{key_path} does not match the certificate in {cert_path}: give the key.pem issued alongside that chain.pem")


def _check_mtls_files(ca_path, crl_path):
    from cryptography import x509
    try:
        x509.load_pem_x509_certificates(Path(ca_path).read_bytes())
    except (OSError, ValueError):
        raise ValueError(f"{ca_path} is not a PEM certificate authority file (give QCertificate's ca.crt)") from None
    if crl_path:
        try:
            x509.load_pem_x509_crl(Path(crl_path).read_bytes())
        except (OSError, ValueError):
            raise ValueError(f"{crl_path} is not a PEM revocation list file (give QCertificate's crl.pem)") from None


def page():
    return shell.render((Path(__file__).parent / "console.html").read_text(encoding="utf-8"))


def build(home, settings=None):
    t = TLSConsole(home, settings)
    routes = {("GET", "/api/status"): t.status, ("GET", "/api/edges"): t.edges, ("POST", "/api/edges/add"): t.add_edge,
              ("POST", "/api/edges/remove"): t.remove_edge, ("GET", "/api/health"): t.health,
              ("GET", "/api/services"): t.services, ("POST", "/api/services/save"): t.save_service, ("POST", "/api/services/remove"): t.remove_service,
              ("POST", "/api/services/enforce"): t.enforce, ("POST", "/api/services/watch"): t.watch,
              ("POST", "/api/guard/start"): t.start_guard, ("POST", "/api/guard/stop"): t.stop_guard, ("POST", "/api/check"): t.check,
              ("GET", "/api/upgrade/scan"): t.upgrade_scan, ("POST", "/api/upgrade/apply"): t.upgrade_apply,
              ("POST", "/api/upgrade/rollback"): t.upgrade_rollback, ("POST", "/api/upgrade/check"): t.upgrade_check}
    return core.App(page(), routes | t.first_run.routes())


def run(home, port=8902, open_browser=True, host="127.0.0.1", settings=None):
    """Start the console and sign this browser in: the launch address carries a single-use ticket in its fragment."""
    app = build(home, settings)
    app.offer(update.Notice(home, "qguard", __version__, "acxelin-qguard", "acxelin_tls", "tls"))
    try:
        server = core.start(app, home, port, host)
    except core.AlreadyRunning as running:
        return core.reopen(running.port, home, open_browser)
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/#{app.sessions.ticket()}"
    if open_browser and core.open_in_browser(url, home):
        print(f"Acxelin QGuard console is open in your browser (http://127.0.0.1:{port}). Press Ctrl+C to stop.")
    elif core.link_running(port, home) is None:  # not a terminal: the address without its ticket, which never goes into a log
        print(f"Acxelin QGuard console is running on http://127.0.0.1:{port}. For a sign-in address, run "
              f"`acxelin-qguard console link --port {port} --home {home}` in an interactive terminal. Press Ctrl+C to stop.", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        server.shutdown()
    return 0


def cmd_console(a):
    import os
    import sys
    home = Path(a.home or os.environ.get("ACXELIN_TLS_HOME") or Path.home() / ".acxelin-tls")
    if a.action == "link":
        try:
            url = core.link_running(a.port, home)
        except (OSError, ValueError) as e:
            sys.exit(f"acxelin-qguard: no console is running on port {a.port} ({e}); start one with `acxelin-qguard console`")
        if url is None:
            sys.exit("acxelin-qguard: console link prints only to a terminal (a sign-in address must never go into a log); "
                     "run it in an interactive session")
        return 0
    return run(home, a.port, open_browser=not a.no_browser and not a.container, host="0.0.0.0" if a.container else "127.0.0.1",
               settings=a.settings)


def add(sub):
    p = sub.add_parser("console", help="open the console in your browser; `console link` prints a fresh launch address for a console already running")
    p.set_defaults(func=cmd_console)
    p.add_argument("action", nargs="?", choices=["link"])
    p.add_argument("--port", type=int, default=8902)
    p.add_argument("--home", metavar="DIR", help="where the console keeps its data (default: ~/.acxelin-tls)")
    p.add_argument("--settings", metavar="FILE", help="the settings file the QGuard service reads, which the console edits "
                                                      "(default: HOME/edge.toml; on a Linux server, /etc/acxelin-tls/edge.toml)")
    p.add_argument("--container", action="store_true", help="inside a container: listen on every interface so a published port reaches it (publish it to 127.0.0.1 only)")
    p.add_argument("--no-browser", action="store_true", help="do not open a browser; print the launch address instead")
