"""The Acxelin QIPVPN administrator console: Sites (each IPsec tunnel, its algorithms, its last key rotation and the peer's
certificate), People (invite someone, who is connected and since when, revoke someone) and Health.

Runs on acxelin-core's console mechanism; this module is only the product's page, routes and state. Sites and gateways are read
from the /status address they serve with `metrics = "HOST:PORT"`. A CA passphrase is held in memory for the life of the console
and never written anywhere; invitations go to the browser and are never written to disk, since they hold a one-time token.
"""
import datetime as dt
import functools
import io
import ipaddress
import json
import os
import platform
import re
import threading
import time
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

from acxelin_core import console as core
from acxelin_core import update
from acxelin_core import shell
from acxelin_core.files import locked, write
from acxelin_core.firstrun import FirstRun, Step
from acxelin_core.http import explain
from acxelin_core.pki import CA, CAError, encrypted, est

from . import __version__, audit, checks, join
from .ca_commands import CA_PASS_ENV, REVOCATION, console_home, keep_owner

NAME = re.compile(r"[A-Za-z0-9@._-]{1,128}")
from .setup import NAME as HOST  # noqa: E402  a gateway host name, as `setup` accepts it
NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))
KINDS = ("site", "gateway")
MAX_SERVICES = 50


def task(fn):
    """Routes raise ValueError for a refused request; CA and file errors become the same, in words."""
    @functools.wraps(fn)
    def run(self, body):
        try:
            return fn(self, body)
        except (CAError, OSError) as e:
            raise ValueError(explain(e)) from None
    return run


def _text(body, key, what, pattern=None):
    v = body.get(key)
    if not isinstance(v, str) or not v.strip():
        raise ValueError(f"Enter {what}")
    v = v.strip()
    if len(v) > 253 or pattern and not pattern.fullmatch(v):
        raise ValueError(f"{what[0].upper() + what[1:]} is not valid")
    return v


def _url(v):
    u = urllib.parse.urlsplit(v if isinstance(v, str) else "")
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("Enter the status address as http://HOST:PORT (the metrics setting of the site or gateway)")
    return v.rstrip("/")


class VPNConsole:
    def __init__(self, home, ca_dir=None):
        self.home = Path(home)
        self.ca_dir = Path(ca_dir) if ca_dir else self.home / "ca"
        self.passphrase = None
        self.lock = threading.Lock()
        given = os.environ.pop(CA_PASS_ENV, None)  # read once and removed: the browser this opens inherits the environment
        if given and self._exists() and encrypted(self.ca_dir / "ca.key"):
            try:
                CA(self.ca_dir, given.encode()).signer
                self.passphrase = given.encode()
            except CAError:
                pass
        self.seen = (0.0, False)
        self.first_run = FirstRun(self.home, "qvpn", [
            Step("gateway", "Set up your gateway", self._gateway_ready),
            Step("invite", "Invite the first person", self._invited),
            Step("connect", "See them connect", self._connected)])
        if not (self.home / "first-run.json").exists() and self._people():  # a VPN already in use: no getting started
            self.first_run.close()

    # --- the guided first run: each step is done when its result can be seen

    def _people(self):
        try:
            return self._exists() and any(r.kind == "client" for r in CA(self.ca_dir).records())
        except (CAError, OSError, ValueError):
            return False

    def _gateway_ready(self):
        return self._exists() and (self._detected() is not None or self._load("settings.json", {}).get("transport") == "openvpn")

    def _invited(self):
        return self._people() or bool(self._exists() and audit.invitations(self.ca_dir))

    def _connected(self):
        """Someone is connected now, or was, by a gateway this console reads; asked at most every 5 seconds."""
        when, found = self.seen
        if found or time.time() - when < 5:
            return found
        found = False
        for g in self._services("gateway"):
            data, _ = self._fetch(g["url"])
            gw = (data or {}).get("_gateway") if isinstance((data or {}).get("_gateway"), dict) else {}
            if any(not k.startswith("_") and isinstance(v, dict) for k, v in (data or {}).items()) or                     any(isinstance(e, dict) and e.get("action") == "connected" for e in gw.get("history", [])):
                found = True
                break
        self.seen = (time.time(), found)
        return found

    @task
    def gateway_setup(self, body):
        """The first step: `acxelin-qipvpn setup` into the console's folder, with the console's CA (created here when there is none),
        so the People tab knows the gateway. Starting it as a service needs root, which the page shows as a command."""
        from . import setup
        name, routes, address = body.get("name"), body.get("routes") or [], body.get("address") or None
        if not (isinstance(name, str) and len(name) <= 253 and HOST.match(name)):
            raise ValueError("Give the name laptops reach the gateway by, such as vpn.acme.example")
        if not isinstance(routes, list) or len(routes) > 64 or not all(isinstance(r, str) for r in routes):
            raise ValueError("Networks behind the gateway are a list such as 192.168.10.0/24")
        try:
            [ipaddress.ip_network(r) for r in routes]
            address and ipaddress.ip_address(address)
        except ValueError as e:
            raise ValueError(f"Not a network or address: {e}") from None
        conf = self.ca_dir.parent / "gateway.toml"
        if conf.exists():
            raise ValueError(f"A gateway is already set up in {conf}; nothing was changed")
        if not self._exists():
            pw = body.get("passphrase")
            if pw is not None and not isinstance(pw, str):
                raise ValueError("The passphrase must be text")
            key = pw.encode() if pw else None
            CA.init(self.ca_dir, f"{name} VPN Root", passphrase=key)
            CA(self.ca_dir, key).crl(7)
            with self.lock:
                self.passphrase = key
            self.audit("create", {"name": f"{name} VPN Root"})
        self._ca()  # a locked CA is unlocked first
        conf = setup.gateway(self.ca_dir.parent, name, address, routes=routes, passphrase=self.passphrase, ca_dir=self.ca_dir)
        self.audit("gateway set up", {"name": name})
        return 200, {"gateway": name, "config": str(conf), "next": setup.next_steps(conf, name, self.ca_dir, routes)}

    # --- files the console keeps: its settings and the services it reads

    def _load(self, name, default):
        try:
            return json.loads((self.home / name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return default

    def _save(self, name, data):
        self.home.mkdir(parents=True, exist_ok=True)
        write(self.home / name, json.dumps(data, indent=1).encode())

    def audit(self, action, detail):
        """Every change to the CA ends here: as root on `setup --gateway`'s CA, give what was written back to its service user."""
        audit.record(self.ca_dir, action, **detail)
        keep_owner(self.ca_dir)

    def activity(self, n=15):
        return audit.recent(self.ca_dir, n)

    # --- the certificate authority

    def _exists(self):
        return (self.ca_dir / "ca.crt").exists()

    def _ca(self, sign=True):
        if not self._exists():
            raise ValueError(f"There is no certificate authority in {self.ca_dir} yet: create it with `acxelin-qipvpn ca init --dir {self.ca_dir}`")
        if sign and encrypted(self.ca_dir / "ca.key") and not self.passphrase:
            raise ValueError("The CA key is locked: unlock it with its passphrase")
        return CA(self.ca_dir, self.passphrase if sign else None)

    @task
    def status(self, body):
        if not self._exists():
            return 200, {"configured": False, "ca_dir": str(self.ca_dir), "system": platform.system()}
        ca = CA(self.ca_dir)
        return 200, {"configured": True, "name": ca.cert.subject.rfc4514_string().removeprefix("CN="), "algorithm": ca.algorithm,
                     "encrypted": encrypted(self.ca_dir / "ca.key"), "unlocked": self.passphrase is not None or not encrypted(self.ca_dir / "ca.key"),
                     "settings": self._settings(), "version": __version__, "ca_dir": str(self.ca_dir), "system": platform.system()}

    @task
    def create(self, body):
        name = _text(body, "name", "a name for the certificate authority")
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
        self.audit("create", {"name": name})
        return 200, {"name": name, "algorithm": ca.algorithm}

    @task
    def unlock(self, body):
        pw = body.get("passphrase")
        if not isinstance(pw, str) or not pw:
            raise ValueError("Enter the CA passphrase")
        try:
            CA(self.ca_dir, pw.encode()).signer
        except CAError:
            raise ValueError("That passphrase does not open the CA key") from None
        self.passphrase = pw.encode()
        return 200, {"unlocked": True}

    def _certificate(self, records, serial, peer=None):
        """The certificate a site reports, or, once it reports none (a revoked peer's tunnel is gone), the newest one issued to
        that peer's name, so a revoked site shows as revoked."""
        r = next((r for r in records if serial and r.serial == serial), None)
        if not r and peer:
            r = max((r for r in records if r.kind == "site" and r.common_name == peer), key=lambda r: r.status == "valid", default=None)
        return {"serial": r.serial, "common_name": r.common_name, "status": r.status, "not_after": r.not_after} if r else None

    def _revoke(self, name, kind):
        ca = self._ca()
        with locked(ca.root):  # renewals take the same lock, so none can slip a fresh certificate in between
            valid = [r for r in ca.records() if r.kind == kind and r.common_name == name and r.status == "valid"]
            if not valid:
                raise ValueError(f"{name} has no valid certificate to revoke")
            for r in valid:
                if ca.find(r.serial).status == "valid":  # an earlier one may have taken its renewals with it
                    ca.revoke(r.serial)
        return valid

    # --- sites and gateways the console reads

    @task
    def add_service(self, body):
        kind = body.get("kind")
        if kind not in KINDS:
            raise ValueError("Choose site or gateway")
        name, url = _text(body, "name", "a name"), _url(body.get("url"))
        services = [s for s in self._load("services.json", []) if s["name"] != name]
        if len(services) >= MAX_SERVICES:
            raise ValueError(f"The console reads at most {MAX_SERVICES} sites and gateways")
        self._save("services.json", services + [{"kind": kind, "name": name, "url": url}])
        self.seen = (0.0, False)  # the first run asks the new gateway at once
        return 200, {"added": name}

    @task
    def remove_service(self, body):
        name = _text(body, "name", "a name")
        self._save("services.json", [s for s in self._load("services.json", []) if s["name"] != name])
        return 200, {"removed": name}

    @staticmethod
    def _fetch(url):
        try:
            with NO_PROXY.open(url + "/status", timeout=5) as r:
                data = json.loads(r.read(1 << 20))
            if not isinstance(data, dict):
                raise ValueError("not a status object")
            return data, None
        except (OSError, ValueError) as e:
            return None, f"Cannot read {url}/status: {explain(e) if isinstance(e, OSError) else e}."


    @task
    def sites(self, body):
        records = CA(self.ca_dir).records() if self._exists() else []
        out = []
        for s in self._services("site"):
            data, error = self._fetch(s["url"])
            tunnels = []
            for peer, p in sorted((data or {}).items()):
                if peer.startswith("_") or not isinstance(p, dict):
                    continue
                t = p.get("tunnel") or {}
                children = t.get("children", [])
                cert = self._certificate(records, p.get("certificate"), peer)
                tunnels.append({"peer": peer, "state": t.get("state", "no tunnel") if t else "no tunnel", "initiates": p.get("initiate"),
                                "revoked": bool(cert and cert["status"] == "revoked"),
                                "protected": bool(t and t.get("state") == "ESTABLISHED" and t.get("ppk") and "ML_KEM" in t.get("key_exchange", "")
                                                  and any(c.get("state") == "INSTALLED" for c in children)),
                                "key_exchange": t.get("key_exchange"), "encryption": t.get("encryption"), "ppk": t.get("ppk"),
                                "classical_fallback": p.get("classical_fallback", False), "tier": p.get("tier"), "quantum_safe": p.get("quantum_safe"),
                                "last_rotation_s": p.get("keys_age_s"), "up_s": t.get("established_s"),
                                "bytes_in": sum(c.get("bytes_in", 0) for c in children), "bytes_out": sum(c.get("bytes_out", 0) for c in children),
                                "certificate": cert})
            out.append({"name": s["name"], "url": s["url"], "error": error, "tunnels": tunnels})
        issued = [{"name": r.common_name, "status": r.status, "not_after": r.not_after} for r in records if r.kind == "site"]
        return 200, {"sites": out, "certificates": issued}

    @task
    def kit(self, body):
        """Connect two sites: a certificate for each gateway and a folder it starts from (its site.toml, certificate, key, the CA
        and its CRL), in one zip. The first waits for the second, which starts the key agreement; CNSA 2.0 unless asked otherwise."""
        ends = [self._end(body.get(k), who) for k, who in (("site", "this site's"), ("peer", "the other site's"))]
        if ends[0]["name"] == ends[1]["name"]:
            raise ValueError("Give the two sites different names")
        profile = body.get("profile", "cnsa2-rfc9370")
        if profile not in ("cnsa2-rfc9370", "standard"):
            raise ValueError("Choose the profile cnsa2-rfc9370 (CNSA 2.0) or standard")
        ca = self._ca()
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for me, other in (ends, ends[::-1]):
                out, r = ca.issue(me["name"], "site", [me["address"]])
                self.audit("issue", {"name": me["name"], "kind": "site", "serial": r.serial})
                for f in ("chain.pem", "key.pem"):
                    z.write(out / f, f"{me['name']}/{f}")
                z.write(ca.anchor, f"{me['name']}/ca.crt")
                if (self.ca_dir / "crl.pem").exists():
                    z.write(self.ca_dir / "crl.pem", f"{me['name']}/crl.pem")
                z.writestr(f"{me['name']}/site.toml", _site_toml(me, other, profile, waits=me is ends[0]))
        return 200, core.Download(f"{ends[0]['name']}-{ends[1]['name']}.zip", buf.getvalue(), "application/zip")

    @staticmethod
    def _end(v, who):
        v = v if isinstance(v, dict) else {}
        name, address = v.get("name"), v.get("address")
        if not (isinstance(name, str) and 0 < len(name) <= 253 and HOST.match(name)):
            raise ValueError(f"Give {who} name as a host name, such as hq.acme.example: its certificate carries it")
        if not isinstance(address, str):
            address = ""
        try:
            address = str(ipaddress.ip_address(address))
        except ValueError:
            if not (0 < len(address) <= 253 and HOST.match(address)):
                raise ValueError(f"Give {who} public address: the IP address or host name the other site reaches it at, without a port") from None
        try:
            nets = [str(ipaddress.ip_network(n.strip())) for n in str(v.get("subnets") or "").replace("\n", ",").split(",") if n.strip()]
        except ValueError as e:
            raise ValueError(f"{who[0].upper() + who[1:]} network is not valid ({e}): write it as 10.1.0.0/16") from None
        if not nets:
            raise ValueError(f"Give {who} network: the addresses behind it, such as 10.1.0.0/16")
        return {"name": name, "address": address, "subnets": nets}

    @task
    def revoke_site(self, body):
        name = _text(body, "name", "the site's certificate name", NAME)
        valid = self._revoke(name, "site")
        self.audit("revoke", {"name": name, "kind": "site", "certificates": len(valid)})
        return 200, {"revoked": len(valid), "crl": str(self.ca_dir / "crl.pem"), "when": REVOCATION}

    # --- people

    @task
    def people(self, body):
        records = [r for r in (CA(self.ca_dir).records() if self._exists() else []) if r.kind == "client"]
        seen, gateways, history = {}, [], []
        for g in self._services("gateway"):
            data, error = self._fetch(g["url"])
            gw = (data or {}).get("_gateway") if isinstance((data or {}).get("_gateway"), dict) else {}
            gateways.append({"name": g["name"], "error": error, "up_s": int(time.time() - gw["started"]) if isinstance(gw.get("started"), (int, float)) else None})
            history += [e | {"gateway": g["name"]} for e in gw.get("history", []) if isinstance(e, dict)]
            for cn, c in (data or {}).items():
                if not cn.startswith("_") and isinstance(c, dict):
                    seen[cn] = c | {"gateway": g["name"]}
        now, out = time.time(), []
        for name in sorted({r.common_name for r in records} | set(seen)):
            mine = [r for r in records if r.common_name == name]
            c = seen.get(name)
            out.append({"name": name, "certificate": "valid" if any(r.status == "valid" for r in mine) else "revoked" if mine else "unknown",
                        "connected": bool(c), "since": int(now - c["connected_s"]) if c and isinstance(c.get("connected_s"), (int, float)) else None,
                        "address": c.get("address") if c else None, "gateway": c.get("gateway") if c else None,
                        "key_exchange": c.get("key_exchange") if c else None, "cnsa2": c.get("cnsa2") if c else None})
        activity = sorted(self.activity(30) + history, key=lambda e: str(e.get("time", "")), reverse=True)[:30]
        return 200, {"people": out, "gateways": gateways, "activity": activity, "pending": self._pending()}

    def _tokens(self):
        try:
            return est.list_tokens(self.ca_dir)
        except (OSError, ValueError):
            return []

    def _pending(self):
        """Invitations for people not used, cancelled or expired yet: the CA's one-time tokens (their public ids only), with when
        each was made from the audit log."""
        now = dt.datetime.now(dt.timezone.utc)
        made = {e.get("token"): e.get("time") for e in audit.invitations(self.ca_dir)}
        return [{"id": t["id"], "name": t["common_name"], "expires": t["expires"], "invited": made.get(t["id"])}
                for t in self._tokens() if t.get("kind") == "client" and not t.get("used") and dt.datetime.fromisoformat(t["expires"]) > now]

    @task
    def cancel(self, body):
        """Use up an invitation's one-time token without enrolling, so the file stops working; the enrollment service then refuses it."""
        tid = _text(body, "id", "the invitation", re.compile(r"[0-9a-f]{1,64}"))
        if not self._exists():
            raise ValueError("There is no certificate authority yet")
        t = est.cancel_token(self.ca_dir, tid, kind="client")
        if not t:
            raise ValueError("That invitation is not pending any more: it was used, cancelled or has expired")
        self.audit("cancel invitation", {"name": t["common_name"]})
        return 200, {"cancelled": t["common_name"]}

    def _detected(self):
        """The gateway `acxelin-qipvpn setup` made next to this CA (its gateway.toml), so nothing has to be typed."""
        import tomllib
        where = self.ca_dir.parent / "gateway.toml"
        if self.ca_dir.as_posix().endswith("/var/lib/acxelin-vpn/ca") and not where.exists():  # `setup --gateway`'s layout
            where = Path(self.ca_dir.as_posix()[:-len("var/lib/acxelin-vpn/ca")]) / "etc/acxelin-vpn/gateway.toml"
        try:
            o = tomllib.loads(where.read_text(encoding="utf-8")).get("openvpn") or {}
            name, port = o["name"], int(str(o.get("endpoint", "")).rpartition(":")[2] or 1194)
        except (OSError, ValueError, KeyError, TypeError):
            return None
        if not (isinstance(name, str) and HOST.match(name)):
            return None
        return {"transport": "openvpn", "gateway_name": name, "gateway": f"{name}:{port}", "enroll": f"https://{name}:9443",
                "detected": True, "metrics": o.get("metrics")}

    def _settings(self):
        """Where invitations point. Settings saved by 1.x (enroll and gateway only, a WireGuard gateway) no longer count."""
        saved = self._load("settings.json", {})
        if saved.get("transport") == "openvpn":
            return saved
        found = self._detected()
        return {k: v for k, v in found.items() if k != "metrics"} if found else {}

    def _services(self, kind):
        services = [s for s in self._load("services.json", []) if s["kind"] == kind]
        found = self._detected() if kind == "gateway" else None
        if found and found.get("metrics") and not any(s["name"] == found["gateway_name"] for s in services):
            services.append({"kind": "gateway", "name": found["gateway_name"], "url": "http://" + str(found["metrics"])})
        return services

    @task
    def settings(self, body):
        """The one name people's computers reach the OpenVPN gateway by; the rest follows from it."""
        name, port = body.get("gateway_name"), body.get("port", 1194)
        if not (isinstance(name, str) and len(name) <= 253 and HOST.match(name)):
            raise ValueError("Give the OpenVPN gateway's host name, such as vpn.acme.example")
        if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
            raise ValueError("The gateway's port is a number from 1 to 65535 (OpenVPN uses 1194)")
        enroll = body.get("enroll") or f"https://{name}:9443"
        if not isinstance(enroll, str) or not enroll.startswith("https://"):
            raise ValueError("The enrollment service is the https:// address of `acxelin-qipvpn ca serve`")
        self._save("settings.json", {"transport": "openvpn", "gateway_name": name, "gateway": f"{name}:{port}", "enroll": enroll})
        return 200, {"saved": True}

    @task
    def invite(self, body):
        raw = body.get("names") if isinstance(body.get("names"), list) else body.get("name")
        if isinstance(raw, list):
            parts = [str(x).strip() for x in raw if str(x).strip()]
        elif isinstance(raw, str):
            parts = [x.strip() for x in re.split(r"[,\r\n]+", raw) if x.strip()]
        else:
            parts = []
        if not parts:
            raise ValueError("Enter the person's name")
        if len(parts) > 50:
            raise ValueError("Invite at most 50 people at a time")
        if len(set(parts)) != len(parts):
            raise ValueError("Remove duplicate names before inviting")
        for n in parts:  # all checked before any invitation is made, so one bad name never leaves the others half-issued
            if not join.GATEWAY_NAME.fullmatch(n):
                raise ValueError(f"{n!r} is not a certificate name the gateway admits: up to 64 letters, digits, dot, dash, underscore and @, "
                                 "starting with a letter or digit, such as alice@acme.example")
        hours = body.get("hours", 24)
        if isinstance(hours, bool) or not isinstance(hours, (int, float)) or not 0 < hours <= 24 * 30:
            raise ValueError("An invitation lasts between a few minutes and 30 days (hours)")
        ca, s = self._ca(), self._settings()
        if not s.get("enroll") or not s.get("gateway"):
            raise ValueError("Invitations still point to a QVPN 1.x WireGuard gateway, which QIPVPN no longer connects to: set the OpenVPN "
                             "gateway's name first" if self._load("settings.json", {}) else
                             "Say where invitations point first: the name people's computers reach your VPN gateway by "
                             "(its enrollment service and port follow from it)")
        if len(parts) == 1:
            data, expires = join.make(ca, parts[0], s["enroll"], s["gateway"], s["gateway_name"], hours)
            self.audit("invite", {"name": parts[0], "expires": expires, "token": join.token_id(data)})
            return 200, core.Download(f"{parts[0]}.acxinvite", data, "application/json")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for n in parts:
                data, expires = join.make(ca, n, s["enroll"], s["gateway"], s["gateway_name"], hours)
                self.audit("invite", {"name": n, "expires": expires, "token": join.token_id(data)})
                z.writestr(f"{n}.acxinvite", data)
        return 200, core.Download("acxelin-invitations.zip", buf.getvalue(), "application/zip")

    @task
    def revoke(self, body):
        name = _text(body, "name", "the person's name", NAME)
        valid = self._revoke(name, "client")
        self.audit("revoke", {"name": name, "certificates": len(valid)})
        return 200, {"revoked": len(valid), "crl": str(self.ca_dir / "crl.pem"), "when": REVOCATION}

    # --- health

    @task
    def health(self, body):
        rows = [{k: r[k] for k in ("level", "message", "action")} for r in checks.prerequisites("admin")]  # the administrator's machine
        if self._exists():
            rows += [{"level": c[0], "message": c[1], "action": c.action} for c in checks.ca(self.ca_dir)]
        for s in self._load("services.json", []):
            _, error = self._fetch(s["url"])
            section = "[site]" if s["kind"] == "site" else "[openvpn]"
            rows.append({"level": "fail" if error else "ok", "message": error or f"{s['kind']} {s['name']} answers at {s['url']}",
                         "action": f'Start it, and check that its {section} has metrics = "HOST:PORT" with this address and that this computer can reach it'
                         if error else ""})
        return 200, {"checks": rows, "version": __version__, "ca_dir": str(self.ca_dir)}


def _site_toml(me, other, profile, waits):
    """A gateway's configuration, as in config/site-hq.toml and site-branch.toml, for the folder /etc/acxelin-vpn."""
    nets = lambda n: "[" + ", ".join(f'"{x}"' for x in n) + "]"  # noqa: E731
    lines = [f"# {me['name']}: made by the Acxelin QIPVPN console. Start with: acxelin-qipvpn up --config /etc/acxelin-vpn/site.toml",
             "[site]", f'name = "{me["name"]}"', f'address = "{me["address"]}"',
             'cert = "/etc/acxelin-vpn/chain.pem"', 'key = "/etc/acxelin-vpn/key.pem"', 'ca = "/etc/acxelin-vpn/ca.crt"',
             'crl = "/etc/acxelin-vpn/crl.pem"                # replace it after a revocation, or set crl_url to fetch it',
             'vici = "unix:///var/run/charon.vici"']
    if waits:
        lines.append('keyring_listen = "0.0.0.0:7443"   # the other site agrees keys here (TCP 7443)')
    lines += ['metrics = "127.0.0.1:9101"        # /status for the console; it has no password, so never an internet-facing address',
              "", "[[peer]]", f'name = "{other["name"]}"', f'address = "{other["address"]}"',
              f"local_subnets = {nets(me['subnets'])}", f"remote_subnets = {nets(other['subnets'])}"]
    if not waits:
        host = f"[{other['address']}]" if ":" in other["address"] else other["address"]
        lines += ["initiate = true", f'keyring = "{host}:7443"']
    lines += [f'profile = "{profile}"', "rotate_minutes = 60", ""]
    return "\n".join(lines)


def page():
    return shell.render((Path(__file__).parent / "console.html").read_text(encoding="utf-8"))


def build(home, ca_dir=None):
    c = VPNConsole(home, ca_dir)
    routes = {("GET", "/api/status"): c.status, ("POST", "/api/ca/create"): c.create, ("POST", "/api/ca/unlock"): c.unlock, ("GET", "/api/sites"): c.sites,
              ("POST", "/api/services/add"): c.add_service, ("POST", "/api/services/remove"): c.remove_service, ("POST", "/api/sites/revoke"): c.revoke_site,
              ("POST", "/api/sites/kit"): c.kit,
              ("GET", "/api/people"): c.people, ("POST", "/api/people/settings"): c.settings, ("POST", "/api/people/invite"): c.invite,
              ("POST", "/api/people/revoke"): c.revoke, ("POST", "/api/people/cancel"): c.cancel, ("GET", "/api/health"): c.health,
              ("POST", "/api/gateway/setup"): c.gateway_setup}
    return core.App(page(), routes | c.first_run.routes())


def run(home, port=8901, open_browser=True, ca_dir=None, host="127.0.0.1"):
    """Start the console and sign this browser in: the launch address carries a single-use ticket in its fragment."""
    app = build(home, ca_dir)
    app.offer(update.Notice(home, "qipvpn", __version__, "acxelin-qipvpn", "acxelin_vpn", "vpn"))
    try:
        server = core.start(app, home, port, host)
    except core.AlreadyRunning as running:
        return core.reopen(running.port, home, open_browser)
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/#{app.sessions.ticket()}"
    if open_browser and core.open_in_browser(url, home):
        print(f"Acxelin QIPVPN console is open in your browser (http://127.0.0.1:{port}). Press Ctrl+C to stop.")
    elif core.link_running(port, home) is None:  # not a terminal: the address without its ticket, which never goes into a log
        print(f"Acxelin QIPVPN console is running on http://127.0.0.1:{port}. For a sign-in address, run "
              f"`acxelin-qipvpn console link --port {port} --home {home}` in an interactive terminal. Press Ctrl+C to stop.", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        server.shutdown()
    return 0


def find_ca(cwd=None):
    """Auto-detect a gateway CA created by `setup` (./acxelin-vpn/pki), `ca init` (./pki), or `setup --gateway` (/var/lib/acxelin-vpn/ca)."""
    base = Path(cwd or Path.cwd())
    if (base / "pki" / "ca.crt").is_file() and os.access(base / "pki", os.R_OK):
        return "pki" if cwd is None else (base / "pki").resolve()
    for d in (base / "acxelin-vpn" / "pki", Path("/var/lib/acxelin-vpn/ca")):
        try:
            if (d / "ca.crt").is_file() and os.access(d, os.R_OK):
                return d.resolve()
        except OSError:
            continue
    return None


def cmd_console(a):
    import sys
    home = Path(a.home) if a.home else console_home()
    if a.action == "link":
        try:
            url = core.link_running(a.port, home)
        except (OSError, ValueError) as e:
            sys.exit(f"acxelin-qipvpn: no console is running on port {a.port} ({e}); start one with `acxelin-qipvpn console`")
        if url is None:
            sys.exit("acxelin-qipvpn: console link prints only to a terminal (a sign-in address must never go into a log); "
                     "run it in an interactive session")
        return 0
    ca = a.ca or find_ca()
    return run(home, a.port, open_browser=not a.no_browser and not a.container, ca_dir=ca, host="0.0.0.0" if a.container else "127.0.0.1")


def add(sub):
    p = sub.add_parser("console", help="the administrator console in your browser: sites, people and health; `console link` prints a fresh address")
    p.set_defaults(func=cmd_console)
    p.add_argument("action", nargs="?", choices=["link"])
    p.add_argument("--port", type=int, default=8901, help="default: 8901")
    p.add_argument("--home", metavar="DIR", help="where the console keeps its settings, audit log and token (default: ~/.acxelin-vpn/console)")
    p.add_argument("--ca", metavar="DIR", help="the VPN's CA folder (default: HOME/ca)")
    p.add_argument("--container", action="store_true", help="inside a container: listen on every interface so a published port reaches it (publish it to 127.0.0.1 only)")
    p.add_argument("--no-browser", action="store_true", help="do not open a browser; print the launch address instead")
