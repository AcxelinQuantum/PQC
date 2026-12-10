"""OpenVPN remote access, the only remote access QIPVPN has (site-to-site stays IPsec).

OpenVPN proves each computer and the gateway with their ML-DSA certificates from the VPN's CA inside TLS 1.3, and takes the
data-channel keys from that session (tls-ekm), so there is no pre-shared key to rotate. CNSA 2.0 comes first: ML-KEM-1024,
ML-DSA-87, TLS_AES_256_GCM_SHA384 and AES-256-GCM. A computer enrolled by QVPN 1.x (ML-DSA-65), or an OpenVPN build that offers
a hybrid ML-KEM group, still connects and is reported as not CNSA 2.0, unless `cnsa2_only`.

The gateway runs OpenVPN with its management interface on loopback and decides every connection there: who may connect, a
stable address for each person, the networks they reach, and cutting off a revoked certificate within `crl_every` seconds."""
import ipaddress
import secrets
import json
import logging
import re
import socket
import subprocess
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509

from acxelin_core.config import build, read_toml
from acxelin_core.files import write
from acxelin_core.http import hostport
from acxelin_core.pki import CAError, follow_crl
from acxelin_core.server import Revocation

from . import access, audit
from .agreement import common_name
from .grace import crl_verdict

log = logging.getLogger(__name__)
GROUPS = "MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768:SecP256r1MLKEM768"
CNSA_GROUPS = "MLKEM1024"
SUITE = "TLS_AES_256_GCM_SHA384"
DATA = "AES-256-GCM"
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$")
INTERFACE = re.compile(r"^(tun[0-9]{1,3}|null)$")
# A peer OpenVPN already knows is prefixed with its certificate name (alice/203.0.113.5:50000); 2.7 logs ML-KEM as "key agreement"
HANDSHAKE = re.compile(r"(?:^|\s)(?:[A-Za-z0-9._@-]+/)?(?:[a-z]+[46]?(?:-server)?:)?(?:\[(?P<ip6>[0-9a-fA-F:]+)\]|(?P<ip>[0-9.]+)):(?P<port>\d+) "
                       r"Control Channel: .*peer certificate: \d+ bits (?P<cert>[A-Za-z0-9-]+), signature: (?P<sig>[A-Za-z0-9-]+).*"
                       r"(?:key agreement|peer temporary key: \d+ bits)[: ]+(?P<kex>[A-Za-z0-9-]+)")
KEM = {"MLKEM1024": "ML-KEM-1024", "MLKEM768": "ML-KEM-768", "MLKEM512": "ML-KEM-512"}  # OpenSSL logs both spellings
LIVE = {"users", "routes", "dns", "access", "full_tunnel"}  # sites also change kernel routes: restart
SHARED = ("another device connected with the same certificate name and replaced this one; two devices sharing one identity keep "
          "replacing each other: give each device its own invitation with its own name")


def posix(path):
    """OpenVPN reads backslashes in a quoted path as escapes; forward slashes work on every platform."""
    return Path(path).as_posix() if isinstance(path, str) and path else path


def plain(value, what):
    """A value that goes into an OpenVPN configuration line: no line breaks, quotes or backslashes, which would add a directive."""
    if not isinstance(value, str) or not value or any(c in value for c in '\r\n"\\\0'):
        raise ValueError(f"{what} must be plain text on one line, without quotes or backslashes")
    return value


@dataclass
class GatewayConfig:
    name: str
    endpoint: str
    pool: str
    cert: str
    key: str
    ca: str
    listen: str = "0.0.0.0:1194"
    crl: str = ""
    crl_url: str = ""
    crl_every: float = 60.0
    state: str = "openvpn-state.json"
    interface: str = "tun0"
    management: str = "127.0.0.1:7505"
    routes: list = field(default_factory=list)
    dns: list = field(default_factory=list)
    users: list = field(default_factory=list)
    sites: dict = field(default_factory=dict)
    access: dict = field(default_factory=dict)
    full_tunnel: bool = False
    cnsa2_only: bool = False
    metrics: str = ""
    manage_interface: bool = True
    openvpn: str = "openvpn"

    @property
    def network(self):
        return ipaddress.ip_network(self.pool)

    @property
    def address(self):
        return next(self.network.hosts())

    def validate(self):
        if not NAME.match(self.name):
            raise ValueError("name must be the gateway certificate's name: letters, digits, dot, dash, underscore and @")
        for what in ("cert", "key", "ca", "state") + (("crl",) if self.crl else ()):
            plain(posix(getattr(self, what)), what)
        if not isinstance(self.openvpn, str) or not self.openvpn or any(c in self.openvpn for c in "\r\n\x00"):
            raise ValueError("openvpn must be the OpenVPN program's path or name")  # started directly, never written into a configuration
        net = self.network
        if net.version != 4 or net.num_addresses < 4:
            raise ValueError("pool must be an IPv4 network with room for clients, such as 10.8.0.0/24")
        for r in self.routes + [n for v in self.sites.values() for n in v]:
            if ipaddress.ip_network(r).version != 4:
                raise ValueError(f"{r}: routes and sites take IPv4 networks only")
            if ipaddress.ip_network(r).prefixlen == 0:
                raise ValueError("list the networks behind the gateway in routes; for all traffic set full_tunnel = true")
        for d in self.dns:
            ipaddress.ip_address(d)
        for who in list(self.users) + list(self.sites) + list(self.access):
            if not isinstance(who, str) or not NAME.match(who):
                raise ValueError(f"{who!r} is not a certificate name: letters, digits, dot, dash, underscore and @")
        if not INTERFACE.match(self.interface):
            raise ValueError("interface must be tun0 to tun999")
        hostport(self.endpoint)
        hostport(self.listen)
        host, _ = hostport(self.management)
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("management must stay on loopback (127.0.0.1:PORT): it decides who gets in")
        if self.crl_url and not self.crl:
            raise ValueError("crl_url needs crl = \"PATH\", where the copy is kept")
        if self.crl_every < 5:
            raise ValueError("crl_every must be at least 5 seconds")
        access.validate(self)
        return self


def load_gateway(path):
    doc = read_toml(path)
    d = doc.get("openvpn")
    if d is None and "wireguard" in doc:
        raise ValueError(f"{path} is a QVPN 1.x WireGuard gateway, which QIPVPN no longer runs: run `acxelin-qipvpn setup` for an "
                         "OpenVPN gateway and send everyone a new invitation (the CHANGELOG's upgrade steps)")
    if d is None:
        raise ValueError(f"{path}: missing [openvpn]")
    return build(GatewayConfig, d, "[openvpn]").validate()


def server_config(cfg, password_file):
    """The OpenVPN server configuration. Who gets which address and routes is decided per connection, over management, which
    answers only to the password in `password_file` (another local process must not decide who gets in)."""
    host, port = hostport(cfg.listen)
    mhost, mport = hostport(cfg.management)
    net, gw = cfg.network, cfg.address
    hosts = list(net.hosts())
    lines = ["# written by acxelin-qipvpn; edit the [openvpn] configuration instead", "mode server", "tls-server",
             f"dev {cfg.interface}", "proto udp", f"port {port}", "topology subnet", 'push "topology subnet"', f'push "route-gateway {gw}"',
             f"ifconfig {gw} {net.netmask}",
             f"ifconfig-pool {hosts[len(hosts) // 2]} {hosts[-1]} {net.netmask}",
             "tls-version-min 1.3", f"tls-groups {CNSA_GROUPS if cfg.cnsa2_only else GROUPS}", f"tls-ciphersuites {SUITE}",
             f"data-ciphers {DATA}", "tls-cert-profile preferred", f'ca "{posix(cfg.ca)}"', f'cert "{posix(cfg.cert)}"', f'key "{posix(cfg.key)}"',
             "dh none", "remote-cert-tls client", f'management {mhost} {mport} "{posix(str(password_file))}"', "management-client-auth",
             "auth-user-pass-optional", "keepalive 10 60", "verb 3"]  # 2.7 always keeps the key; persist-key only logs a deprecation
    if host not in ("0.0.0.0", "::"):
        lines.append(f"local {host}")
    lines += [f"route {n.network_address} {n.netmask}" for n in (ipaddress.ip_network(s) for v in cfg.sites.values() for s in v)]
    return "\n".join(lines) + "\n"


def environment(cfg, folder):
    """With cnsa2_only, OpenSSL itself admits only ML-DSA-87 signatures and ML-KEM-1024 (OpenVPN has no option for signatures)."""
    if not cfg.cnsa2_only:
        return {}
    conf = Path(folder) / "openssl-cnsa2.cnf"
    write(conf, b"openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = cnsa2\n[cnsa2]\n"
                b"SignatureAlgorithms = mldsa87\nGroups = MLKEM1024\nCiphersuites = TLS_AES_256_GCM_SHA384\n")
    return {"OPENSSL_CONF": str(conf)}


def client_profile(gateway_name, endpoint, folder, addresses=None):
    """A profile OpenVPN, OpenVPN GUI (Windows) or Tunnelblick (macOS) can import, with this computer's certificate inline.
    With `addresses` (the gateway's, resolved before the kill switch blocked DNS) it connects to those, so a restart needs no
    name lookup; verify-x509-name still pins the gateway's certificate name."""
    if not NAME.match(gateway_name or ""):
        raise ValueError("the gateway name must be its certificate's name")
    host, port = hostport(plain(endpoint, "endpoint"))
    remotes = [f"remote {ipaddress.ip_address(a)} {port}" for a in addresses] if addresses else [f"remote {host} {port}"]
    folder = Path(folder)
    block = lambda tag, path: f"<{tag}>\n{Path(path).read_text(encoding='utf-8').strip()}\n</{tag}>"
    return "\n".join(["client", "dev tun", "proto udp", *remotes, "nobind", "auth-nocache", "resolv-retry infinite",
                      "remote-cert-tls server", f"verify-x509-name {gateway_name} name", "tls-version-min 1.3",
                      f"tls-groups {GROUPS}", f"tls-ciphersuites {SUITE}", f"data-ciphers {DATA}", "tls-cert-profile preferred",
                      "verb 3", block("ca", folder / "ca.crt"), block("cert", folder / "chain.pem"), block("key", folder / "key.pem")]) + "\n"


def mask(net):
    n = ipaddress.ip_network(net)
    return f"{n.network_address} {n.netmask}"


class Gateway:
    def __init__(self, cfg, send=None, firewall=None):
        self.cfg = cfg
        self.send = send
        self.firewall = firewall if firewall is not None else (access.Nft() if cfg.access and cfg.manage_interface else None)
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.clients, self.pending, self.handshakes = {}, None, {}
        self.counts = Counter()
        self.leases = json.loads(Path(cfg.state).read_text()) if Path(cfg.state).exists() else {}
        self.process = self.mgmt = self.crl_follow = self.revocation = None
        self.started = time.time()
        self.password = secrets.token_urlsafe(32)
        self.own_chain = self.chain_algorithms()
        self.label_wait = 5.0  # how long a connection waits for OpenVPN's log to say what it negotiated before it is labelled
        self.issued, self.index_seen, self.replaced = {}, None, {}

    def chain_algorithms(self):
        """True when the gateway's own certificate chain and CA are ML-DSA-87, without which no connection is CNSA 2.0."""
        from acxelin_core.pki import algorithm_of
        try:
            certs = x509.load_pem_x509_certificates(Path(self.cfg.cert).read_bytes()) + x509.load_pem_x509_certificates(Path(self.cfg.ca).read_bytes())
        except (OSError, ValueError):
            return False
        return all(algorithm_of(c.public_key()) == "ML-DSA-87" for c in certs)

    def password_file(self, folder):
        path = Path(folder) / "management.pw"
        write(path, (self.password + "\n").encode(), secret=True)
        return path

    def event(self, action, cn, **detail):
        try:
            audit.record(Path(self.cfg.state).parent, action, name=cn, **detail)
        except OSError as e:
            log.debug("access history not written: %s", e)

    def lease(self, cn):
        if cn not in self.leases:
            taken = set(self.leases.values()) | {str(self.cfg.address)}
            free = next((str(h) for h in self.cfg.network.hosts() if str(h) not in taken), None)
            if not free:
                online = {c["name"] for c in self.clients.values()}
                gone = next((name for name in self.leases if name not in online), None)
                if gone is None:
                    raise CAError("the address pool is full")
                free = self.leases.pop(gone)
            self.leases[cn] = free
            write(Path(self.cfg.state), json.dumps(self.leases, indent=1).encode())
        return self.leases[cn]

    def log_line(self, line):
        """OpenVPN's own log: which certificate and key exchange each handshake used, keyed by the peer's address."""
        m = HANDSHAKE.search(line)
        if m:
            source = f"{m['ip'] or m['ip6']}:{m['port']}"
            seen = (m["cert"] if m["sig"] == "id-ml-dsa-87" or m["cert"] != "ML-DSA-87" else f"{m['cert']} (signed {m['sig']})",
                    KEM.get(m["kex"], m["kex"]))
            with self.lock:
                self.handshakes[source] = seen
                while len(self.handshakes) > 4096:
                    self.handshakes.pop(next(iter(self.handshakes)))
                late = [cid for cid, c in self.clients.items() if c["source"] == source]
                for cid in late:  # the log line can arrive after the connection was decided
                    self.clients[cid].update(certificate_algorithm=seen[0], key_exchange=seen[1], cnsa2=self.cnsa2(*seen))
            for cid in late:
                self.label(cid)

    def cnsa2(self, cert, kex):
        """True, False, or None while OpenVPN has not logged the handshake yet. With cnsa2_only, OpenSSL itself admits nothing
        else (environment()), so a connection is CNSA 2.0 whatever the log says."""
        if not self.own_chain:
            return False
        if cert is None and kex is None:
            return True if self.cfg.cnsa2_only else None
        return (cert, kex) == ("ML-DSA-87", "ML-KEM-1024")

    def label(self, cid, final=False):
        """Say once whether a connection is CNSA 2.0, as soon as it is known; `final` (label_wait after it was admitted) settles
        one OpenVPN never logged as not reported."""
        with self.lock:
            c = self.clients.get(cid)
            if not c or c.get("labelled") or (c["cnsa2"] is None and not final):
                return
            c["labelled"] = True
            if c["cnsa2"] is None:
                c["cnsa2"] = False
            cnsa2, cert, kex = c["cnsa2"], c["certificate_algorithm"], c["key_exchange"]
            if not cnsa2:
                self.counts["not_cnsa2"] += 1
        if cnsa2:
            log.info("%s: connected at %s, CNSA 2.0 (%s)", c["name"], c["address"],
                     f"{cert}, {kex}" if cert else "cnsa2_only: OpenSSL admits only ML-DSA-87 and ML-KEM-1024")
        else:
            log.warning("%s: connected at %s with %s and %s: quantum-safe but not CNSA 2.0", c["name"], c["address"],
                        cert or "an unreported certificate", kex or "an unreported key exchange")

    def superseded(self, cn, serial):
        """True when the CA next to this gateway's ca.crt has since issued `cn` a newer certificate: a new invitation was
        redeemed for that name, so the older certificate no longer gets in. Without that CA folder, only the CRL decides."""
        index = Path(self.cfg.ca).parent / "index.json"
        try:
            seen = index.stat().st_mtime_ns
            if seen != self.index_seen:
                newest = {}
                for r in json.loads(index.read_text(encoding="utf-8")):
                    if r.get("kind") == "client" and r.get("status") == "valid":
                        newest.setdefault(r["common_name"], []).append(int(r["serial"], 16))
                self.issued, self.index_seen = newest, seen
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return False
        mine = self.issued.get(cn, [])
        return serial in mine and serial != mine[-1]

    def handle(self, line):
        """One line from the management interface."""
        if line.startswith((">CLIENT:CONNECT,", ">CLIENT:REAUTH,")):
            kind, cid, kid = line[8:].split(",")[:3]
            self.pending = (kind, cid, kid, {})
        elif line.startswith(">CLIENT:DISCONNECT,"):
            self.pending = ("DISCONNECT", line.split(",")[1], None, {})
        elif line.startswith(">CLIENT:ESTABLISHED,"):
            self.pending = ("ESTABLISHED", line.split(",")[1], None, {})
        elif line == ">CLIENT:ENV,END" and self.pending:
            pending, self.pending = self.pending, None
            self.decide(*pending)
        elif line.startswith(">CLIENT:ENV,") and self.pending:
            key, _, value = line[12:].partition("=")
            self.pending[3][key] = value

    def deny(self, cid, kid, cn, source, why):
        self.counts["refused"] += 1
        log.warning("refused %s from %s: %s", cn or "unknown", source, why)
        self.event("refused", cn or "unknown", source=source, reason=why)
        self.send(f'client-deny {cid} {kid} "{why}" "{why}"')  # the second copy is what the computer sees (AUTH_FAILED,why)

    def decide(self, kind, cid, kid, env):
        try:
            self.verdict(kind, cid, kid, env)
        except Exception:  # noqa: BLE001  a computer must hear no rather than wait out its handshake
            log.exception("deciding a connection failed; refusing it")
            if kind in ("CONNECT", "REAUTH"):
                self.send(f'client-deny {cid} {kid} "gateway error"')

    def verdict(self, kind, cid, kid, env):
        if kind == "DISCONNECT":
            with self.lock:
                gone = self.clients.pop(cid, None)
            if gone:
                self.event("disconnected", gone["name"])
            return
        if kind == "ESTABLISHED":
            return
        cn, source = env.get("common_name", ""), f"{env.get('untrusted_ip', '')}:{env.get('untrusted_port', '')}"
        try:
            serial = int(env.get("tls_serial_0", ""))
        except ValueError:
            serial = None
        if not NAME.match(cn) or (self.cfg.users and cn not in self.cfg.users):
            return self.deny(cid, kid, cn, source, "not allowed")
        if self.revocation:
            verdict, why = crl_verdict(self.revocation, serial, None)
            if verdict != "ok":
                self.counts["revoked_refused" if verdict == "revoked" else "refused"] += 1
                return self.deny(cid, kid, cn, source, "revoked" if verdict == "revoked" else "revocation list unusable")
        if serial is not None and self.superseded(cn, serial):
            self.counts["replaced_refused"] += 1
            log.warning("%s: refused an older certificate (%x) for this name: a newer invitation for %s was redeemed, so only the "
                        "device that redeemed it gets in", cn, serial, cn)
            return self.deny(cid, kid, cn, source, "replaced")
        cert, kex = self.handshakes.get(source, (None, None))
        with self.lock:
            before = self.clients.get(cid)
            if cert is None and before:  # a renegotiation keeps what the first handshake was seen to use
                cert, kex = before["certificate_algorithm"], before["key_exchange"]
            cnsa2 = self.cnsa2(cert, kex)
            try:
                ip = self.lease(cn)
            except CAError as e:
                return self.deny(cid, kid, cn, source, str(e))
            if cn in self.cfg.access:
                try:
                    self.enforce(self.cfg)
                except (access.AccessError, OSError) as e:
                    log.error("%s: %s", cn, e)
                    return self.deny(cid, kid, cn, source, "access rules could not be applied")
            for other, c in list(self.clients.items()):
                if c["name"] == cn and other != cid:
                    self.clients.pop(other)
                    self.send(f"client-kill {other}")
                    self.counts["replaced_devices"] += 1
                    self.replaced[cn] = {"by": source, "replaced": c["source"], "time": int(time.time()),
                                         "times": self.replaced.get(cn, {}).get("times", 0) + 1}
                    log.warning("%s: the device at %s was disconnected because another device (%s) connected with the same "
                                "certificate name; two devices sharing one identity keep replacing each other. Give each device "
                                "its own invitation with its own name", cn, c["source"], source)
                    self.event("replaced", cn, source=source, replaced=c["source"])
            self.clients[cid] = {"name": cn, "serial": serial, "address": ip, "since": time.time(), "source": source,
                                 "certificate_algorithm": cert, "key_exchange": kex, "cnsa2": cnsa2,
                                 "labelled": bool(before and before.get("labelled"))}
        lines = [f"ifconfig-push {ip} {self.cfg.network.netmask}"]
        if self.cfg.full_tunnel:
            lines.append('push "redirect-gateway def1"')
        else:
            nets = self.cfg.access[cn] if cn in self.cfg.access else self.cfg.routes
            lines += [f'push "route {mask(n)}"' for n in nets]
        lines += [f'push "dhcp-option DNS {d}"' for d in self.cfg.dns]
        lines += [f"iroute {mask(n)}" for n in self.cfg.sites.get(cn, [])]
        if kind == "REAUTH":
            self.send(f"client-auth-nt {cid} {kid}")
            return
        self.send(f"client-auth {cid} {kid}\n" + "\n".join(lines) + "\nEND")
        self.counts["connections"] += 1
        self.event("connected", cn, address=ip, source=source, **({} if cnsa2 is None else {"cnsa2": cnsa2}))
        if cnsa2 is None:  # OpenVPN's log line about this handshake has not been read yet: label it when it is
            t = threading.Timer(self.label_wait, self.label, (cid, True))
            t.daemon = True
            t.start()
        else:
            self.label(cid)

    def restricted(self, cfg):
        return {cn: (self.leases[cn], list(nets), cfg.sites.get(cn, [])) for cn, nets in cfg.access.items() if cn in self.leases}

    def enforce(self, cfg):
        if self.firewall is not None:
            self.firewall.apply(access.ruleset(cfg.interface if cfg.interface != "null" else "tun0", self.restricted(cfg)))

    def expire(self, revocation):
        """Cut off connected computers whose certificate the CRL now lists."""
        for cid, c in list(self.clients.items()):
            verdict, why = crl_verdict(revocation, c["serial"], None)
            if verdict == "revoked":
                with self.lock:
                    if self.clients.pop(cid, None) is None:
                        continue
                self.send(f"client-kill {cid}")
                self.counts["revoked"] += 1
                self.event("revoked, removed", c["name"], reason=why)
                log.warning("%s: %s; cut off", c["name"], why)

    def start_revocation(self):
        if self.cfg.crl_url:
            self.crl_follow = follow_crl(self.cfg.crl_url, self.cfg.crl, self.cfg.ca, self.cfg.crl_every)
        self.revocation = Revocation(self.cfg.crl, self.cfg.ca) if self.cfg.crl else None

    def start(self):
        c = self.cfg
        held = common_name(x509.load_pem_x509_certificates(Path(c.cert).read_bytes())[0])
        if held != c.name:
            raise ValueError(f"the gateway's name is {c.name!r} but its certificate is for {held!r}: computers check the gateway by "
                             "that name, so set name to it (or issue a certificate for the name)")
        access.require(c)
        folder = Path(c.state).resolve().parent
        folder.mkdir(parents=True, exist_ok=True)
        conf = folder / "openvpn-server.conf"
        write(conf, server_config(c, self.password_file(folder)).encode(), secret=True)
        if self.firewall is not None:
            self.enforce(c)
        self.start_revocation()
        import os
        self.process = subprocess.Popen([c.openvpn, "--config", str(conf)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                        env=os.environ | environment(c, folder))
        threading.Thread(target=self.read_log, daemon=True, name="openvpn-log").start()
        host, port = hostport(c.management)
        deadline = time.time() + 15
        while self.mgmt is None:
            try:
                self.mgmt = socket.create_connection((host, port), timeout=2)
            except OSError:
                if self.process.poll() is not None or time.time() > deadline:
                    raise RuntimeError(f"OpenVPN did not start ({c.openvpn}); its log is above") from None
                time.sleep(0.2)
        self.login()
        self.send = lambda text: self.mgmt.sendall((text + "\n").encode())
        threading.Thread(target=self.read_management, daemon=True, name="openvpn-management").start()

        def watch():
            while not self.stop.wait(min(15, c.crl_every)):
                if self.revocation:
                    try:
                        self.expire(self.revocation)
                    except OSError as e:
                        log.error("revocation check failed: %s", e)
        threading.Thread(target=watch, daemon=True, name="revocation").start()
        return self

    def login(self):
        """Answer OpenVPN's password prompt; anything else means another process holds the interface, so refuse to run."""
        self.mgmt.settimeout(10)
        seen = b""
        try:
            while b"ENTER PASSWORD:" not in seen:
                seen += self.mgmt.recv(4096) or b"\0"
                if seen.endswith(b"\0") or len(seen) > 4096:
                    raise OSError("closed")
            self.mgmt.sendall((self.password + "\n").encode())
            while b"SUCCESS: password is correct" not in seen:
                data = self.mgmt.recv(4096)
                if not data:
                    raise OSError("closed")
                seen += data
        except OSError:
            self.shutdown()
            raise RuntimeError("could not take OpenVPN's management interface: another process may hold its port; stop it and start again") from None
        self.mgmt.settimeout(None)

    def read_log(self):
        for line in self.process.stdout:
            self.log_line(line)
            log.info("openvpn: %s", line.rstrip())

    def read_management(self):
        buf = b""
        while not self.stop.is_set():
            try:
                data = self.mgmt.recv(65536)
            except OSError:
                data = b""
            if not data:
                if not self.stop.is_set():
                    log.error("OpenVPN's management interface closed: stopping, so the service restarts the gateway")
                    self.shutdown()
                return
            buf += data
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                try:
                    self.handle(line.decode("utf-8", "replace").rstrip("\r"))
                except Exception:  # noqa: BLE001  one malformed event must not stop the gateway deciding the next
                    log.exception("management event failed")

    def shutdown(self):
        self.stop.set()
        if self.crl_follow:
            self.crl_follow.set()
        if self.mgmt:
            try:
                self.mgmt.close()
            except OSError:
                pass
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(10)
            except subprocess.TimeoutExpired:
                self.process.kill()

    def reconfigure(self, new):
        """Apply users, routes, dns, sites, access or full_tunnel while running; people get them at their next connection."""
        if any(getattr(self.cfg, k) != v for k, v in vars(new).items() if k not in LIVE):
            return False
        if new.access != self.cfg.access:
            if self.firewall is None and new.access and new.manage_interface:
                return False  # no packet filter was set up at start: restart so access rules are enforced, not just advised
            try:
                self.enforce(new)
            except (access.AccessError, OSError) as e:
                log.error("the new access rules could not be applied (%s); keeping the old configuration", e)
                return False
        self.cfg = new
        for cid, c in list(self.clients.items()):
            if new.users and c["name"] not in new.users:
                with self.lock:
                    self.clients.pop(cid, None)
                self.send(f"client-kill {cid}")
                self.counts["removed"] += 1
        return True

    def status(self):
        now = time.time()
        with self.lock:  # the management thread adds and removes connections meanwhile
            clients, replaced = [dict(c) for c in self.clients.values()], {k: dict(v) for k, v in self.replaced.items()}
        out = {c["name"]: {"name": c["name"], "address": c["address"], "connected_s": int(now - c["since"]),
                           "certificate": format(c["serial"], "x") if c["serial"] is not None else None,
                           "certificate_algorithm": c["certificate_algorithm"], "key_exchange": c["key_exchange"], "cnsa2": c["cnsa2"]}
               | ({"replaced_another_device": replaced[c["name"]] | {"why": SHARED}} if c["name"] in replaced else {})
               for c in clients}
        return out | {"_events": dict(self.counts), "_gateway": {"started": int(self.started), "transport": "openvpn",
                                                                 "cnsa2_only": self.cfg.cnsa2_only, "replaced": replaced,
                                                                 "history": audit.recent(Path(self.cfg.state).parent, 50)}}

    def metrics(self):
        clients = list(self.clients.values())
        lines = ["# TYPE acxelin_vpn_openvpn_clients gauge", "# TYPE acxelin_vpn_openvpn_events_total counter",
                 f'acxelin_vpn_openvpn_clients{{cnsa2="true"}} {sum(c["cnsa2"] is True for c in clients)}',
                 f'acxelin_vpn_openvpn_clients{{cnsa2="false"}} {sum(c["cnsa2"] is False for c in clients)}']
        lines += [f'acxelin_vpn_openvpn_events_total{{event="{k}"}} {v}' for k, v in self.counts.items()]
        return "\n".join(lines) + "\n"


DOWNLOAD = "https://openvpn.net/community-downloads/"


def install_hint(system):
    """The one step that gets OpenVPN 2.7 on this kind of computer."""
    return {"Windows": "OpenVPN 2.7 is included with the Acxelin QIPVPN Setup for Windows: run the Setup again, which installs it "
                       f"when it is missing, or install it from {DOWNLOAD}, then try again",
            "Darwin": "Install OpenVPN 2.7: `brew install openvpn`, or Tunnelblick, then try again"}.get(
        system, "Install OpenVPN 2.7: `sudo apt install openvpn` (or your distribution's package; Ubuntu 26.04 has 2.7, while "
                "Debian 13 and Ubuntu 24.04 need OpenVPN's own repository first, https://community.openvpn.net/openvpn/wiki/OpenvpnSoftwareRepos), "
                "then try again")


def version(path):
    """OpenVPN's (major, minor) from its banner, or None when it can't be run."""
    try:
        out = subprocess.run([str(path), "--version"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"OpenVPN (\d+)\.(\d+)", out or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def find_openvpn():
    """OpenVPN on this computer: ACXELIN_OPENVPN, then PATH, then where the official installers and Tunnelblick put it."""
    import os
    import shutil
    if os.environ.get("ACXELIN_OPENVPN"):
        return os.environ["ACXELIN_OPENVPN"]
    found = shutil.which("openvpn")
    if found:
        return found
    places = [Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "OpenVPN" / "bin" / "openvpn.exe",
              Path("/opt/homebrew/sbin/openvpn"), Path("/usr/local/sbin/openvpn"),
              Path("/Applications/Tunnelblick.app/Contents/Resources/openvpn/default")]
    return next((str(p) for p in places if p.is_file()), None)


CHANNEL = re.compile(r"Control Channel: .*peer certificate: \d+ bits (?P<cert>[A-Za-z0-9-]+), signature: (?P<sig>[A-Za-z0-9-]+).*"
                     r"(?:key agreement|peer temporary key: \d+ bits)[: ]+(?P<kex>[A-Za-z0-9-]+)")
PUSHED = re.compile(r"PUSH_REPLY,(?P<options>[^']*)")
DEVICE = re.compile(r"(?:TUN/TAP device|Opened utun device) (?P<dev>[A-Za-z0-9]+)")
REFUSED = {"revoked": "this computer's certificate has been revoked: ask your administrator for a new invitation",
           "not allowed": "the gateway does not admit this certificate: ask your administrator to add you",
           "revocation list unusable": "the gateway cannot read its revocation list, so it lets no one in: tell your administrator",
           "replaced": "a newer invitation for this name was used on another device, so this computer's older certificate no longer "
                       "gets in: open the newest invitation here, or ask your administrator for one with its own name"}


class Client:
    """This computer's OpenVPN tunnel for the VPN window and tray: runs OpenVPN, follows its log, restarts it when it stops, and
    reports connecting, protected, not_protected or disconnected. A refusal from the
    gateway (revoked, not allowed) stops it until the person acts."""

    def __init__(self, gateway_name, endpoint, folder, apply=True, key_passphrase=None, on_status=None, status_file=None, kill_switch=None):
        self.gateway_name, self.endpoint, self.folder = gateway_name, plain(endpoint, "endpoint"), Path(folder)
        self.host, self.port = hostport(endpoint)
        self.name = common_name(x509.load_pem_x509_certificate((self.folder / "cert.pem").read_bytes()))
        self.apply, self.passphrase, self.on_status, self.status_file = apply, key_passphrase, on_status, status_file
        if apply and kill_switch is None:
            from . import platforms
            kill_switch = platforms.kill_switch()
        self.kill_switch = kill_switch
        self.stop, self.process, self.lock = threading.Event(), None, threading.Lock()
        self.management = self.password = None
        self.blocking, self.pinned, self.ks_changed = False, None, None
        self.state, self.error, self.refused, self.since = "connecting", None, False, None
        self.address = self.device = None
        self.routes, self.full_tunnel, self.details, self.reported = [], False, {}, None
        self.renewed_at = 0.0

    def command(self, profile, askpass=None, management=None):
        command = [find_openvpn() or "openvpn", "--config", str(profile), "--auth-nocache"]
        if not self.apply:
            command += ["--dev", "null"]
        if askpass:
            command += ["--askpass", str(askpass)]
        if management:  # how close() asks OpenVPN to stop, so it removes its routes and address itself
            command += ["--management", "127.0.0.1", str(management[0]), str(management[1])]
        return command

    def adapter(self):
        """The tunnel's network interface: from OpenVPN's log on Linux and macOS; on Windows, the adapter holding our address."""
        if self.device or not self.address:
            return self.device
        from . import platforms
        if platforms.system() == "Windows":
            r = subprocess.run(["powershell", "-NoProfile", "-Command",
                                f"(Get-NetIPAddress -IPAddress {ipaddress.ip_interface(self.address).ip} -ErrorAction SilentlyContinue).InterfaceAlias"],
                               capture_output=True, text=True, timeout=30)
            self.device = r.stdout.strip().splitlines()[0] if r.stdout.strip() else None
        return self.device

    def profile(self):
        """The profile for the next OpenVPN start: under the kill switch, the addresses it lets through, never a name to look up."""
        return client_profile(self.gateway_name, self.endpoint, self.folder, self.pinned if self.blocking else None)

    def ask_to_stop(self, port, password):
        """Ask the running OpenVPN to stop cleanly over its management interface; False when it could not be asked."""
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
                seen = b""
                while b"ENTER PASSWORD:" not in seen:
                    data = conn.recv(4096)
                    if not data:
                        return False
                    seen += data
                conn.sendall(password.encode() + b"\n")
                while b"SUCCESS: password is correct" not in seen:
                    data = conn.recv(4096)
                    if not data:
                        return False
                    seen += data
                conn.sendall(b"signal SIGTERM\n")
                return True
        except OSError:
            return False

    def feed(self, line):
        """One line of OpenVPN's log."""
        with self.lock:
            if m := CHANNEL.search(line):
                cert = m["cert"] if m["sig"] == "id-ml-dsa-87" or m["cert"] != "ML-DSA-87" else f"{m['cert']} (signed {m['sig']})"
                kex = KEM.get(m["kex"], m["kex"])
                self.details = {"transport": "openvpn", "tls_group": kex, "gateway_certificate": cert, "gateway": self.gateway_name,
                                "post_quantum": "MLKEM" in kex.upper().replace("-", ""),
                                "cnsa2": (cert, kex) == ("ML-DSA-87", "ML-KEM-1024")}
            elif m := PUSHED.search(line):
                self.pushed([o.strip().split(" ") for o in m["options"].split(",")])
            elif m := DEVICE.search(line):
                self.device = m["dev"]
            elif "Initialization Sequence Completed" in line:
                self.state, self.error, self.since = "protected", None, self.since or time.time()
            elif "AUTH_FAILED" in line:
                reason = line.split("AUTH_FAILED", 1)[1].lstrip(",: ").strip()
                self.state, self.refused, self.since = "not_protected", True, None
                self.error = REFUSED.get(reason, "the gateway refused this computer: ask your administrator")
            elif "process restarting" in line or "Inactivity timeout" in line:
                self.state, self.since = ("not_protected" if self.refused else "connecting"), None
            elif "TLS Error: TLS handshake failed" in line or "VERIFY ERROR" in line:
                self.error = "the gateway could not be verified, or it refused this computer's certificate"
        if self.state == "protected" and self.kill_switch:
            device = self.adapter() if self.full_tunnel else None
            if self.full_tunnel and device:
                if self.pinned is None:  # resolved once, before the kill switch can block name lookups
                    self.pinned = tuple(sorted({a[4][0] for a in socket.getaddrinfo(self.host, self.port)}))
                self.kill_switch.on(device, (self.pinned, self.port))
                self.switched(True)
            elif not self.full_tunnel and self.blocking:  # the gateway moved this computer to a split tunnel
                self.kill_switch.off()
                self.switched(False)
        self.report()

    def switched(self, on):
        """Record a kill-switch change (not every log line) in this computer's audit log, next to the kill switch's state."""
        if self.blocking != on:
            try:
                self.ks_changed = audit.record(self.kill_switch.folder, f"kill switch {'on' if on else 'off'}", device=self.name)
            except (OSError, AttributeError, TypeError) as e:
                log.debug("kill switch change not recorded: %s", e)
        self.blocking = on

    def pushed(self, options):
        """What the gateway pushed, as this computer reports it: an address or route that is not one is ignored, never trusted."""
        def net(make, o):
            try:
                return str(make(f"{o[1]}/{o[2]}"))
            except ValueError:
                return None
        for o in options:
            if o[0] == "ifconfig" and len(o) == 3:
                self.address = net(ipaddress.ip_interface, o) or self.address
        self.routes = [r for r in (net(ipaddress.ip_network, o) for o in options if o[0] == "route" and len(o) >= 3) if r]
        self.full_tunnel = any(o[0] == "redirect-gateway" for o in options)

    def renew(self):
        """Renew this computer's certificate within 30 days of its end, checked at most twice a day, so a laptop keeps working past a year."""
        url = self.folder / "enroll.url"
        if not url.exists() or time.time() - self.renewed_at < 43200:
            return
        self.renewed_at = time.time()
        from acxelin_core import tls
        from acxelin_core.http import explain
        from acxelin_core.pki import est
        try:
            if est.renew(url.read_text().strip(), self.folder, within_days=30, passphrase=self.passphrase):
                log.info("this computer's certificate was renewed")
        except (CAError, tls.TLSError, OSError, ValueError) as e:
            log.warning("certificate renewal failed (%s); trying again later", explain(e))

    def run(self):
        import os
        import tempfile
        backoff = 2
        if self.status_file:  # `acxelin-qipvpn status` counts a file older than 30 s as a client that stopped
            threading.Thread(target=lambda: [self.report() for _ in iter(lambda: self.stop.wait(10), True)], daemon=True,
                             name="status").start()
        with tempfile.TemporaryDirectory(prefix="qvpn-") as temp:
            profile, askpass = Path(temp) / "qvpn.ovpn", None
            if self.passphrase:
                askpass = Path(temp) / "askpass"
                write(askpass, self.passphrase if isinstance(self.passphrase, bytes) else self.passphrase.encode(), secret=True)
            self.password = secrets.token_urlsafe(24)
            secret = Path(temp) / "management.pw"
            write(secret, (self.password + "\n").encode(), secret=True)
            while not self.stop.is_set() and not self.refused:
                self.renew()
                write(profile, self.profile().encode(), secret=True)
                with socket.socket() as probe:
                    probe.bind(("127.0.0.1", 0))
                    self.management = probe.getsockname()[1]
                self.process = subprocess.Popen(self.command(profile, askpass, (self.management, secret)), stdout=subprocess.PIPE,
                                                stderr=subprocess.STDOUT, text=True, errors="replace", env=os.environ.copy())
                for line in self.process.stdout:
                    log.debug("openvpn: %s", line.rstrip())
                    self.feed(line)
                    if self.stop.is_set():
                        break
                if self.stop.is_set():  # close() may have come while this OpenVPN was starting
                    self.halt()
                self.process.wait()
                if not self.stop.is_set() and not self.refused:
                    with self.lock:
                        self.state, self.since = "connecting", None
                        self.error = self.error or "OpenVPN stopped; starting it again"
                    self.report()
                    self.stop.wait(backoff)
                    backoff = min(backoff * 2, 60)
            self.stop.wait()

    def close(self):
        self.stop.set()
        self.halt()
        if self.kill_switch and self.blocking:
            self.kill_switch.off()
            self.switched(False)
        with self.lock:
            self.state, self.since = "disconnected", None
        self.report()

    def halt(self):
        if self.process and self.process.poll() is None:
            if self.management and self.ask_to_stop(self.management, self.password):
                try:
                    self.process.wait(15)
                except subprocess.TimeoutExpired:
                    pass
            if self.process.poll() is None:  # a hard kill leaves OpenVPN's routes behind on Windows: only when asking failed
                self.process.terminate()
                try:
                    self.process.wait(10)
                except subprocess.TimeoutExpired:
                    self.process.kill()

    def status(self):
        with self.lock:
            s = {"state": self.state, "gateway": self.endpoint, "device": self.name, "error": self.error, "updated": time.time(),
                 "full_tunnel": self.full_tunnel, "routes": self.routes, "address": self.address}
            if self.refused:
                s["revoked"] = "revoked" in (self.error or "")
            if self.since:
                s["connected_since"] = self.since
            if self.details:
                s["key_agreement"] = dict(self.details)
            if self.ks_changed:
                s["kill_switch_changed"] = {k: self.ks_changed[k] for k in ("time", "action")}
            return s

    def report(self):
        s = self.status()
        if self.status_file:
            try:
                write(Path(self.status_file), json.dumps(s).encode())
            except OSError as e:
                log.debug("status file not written: %s", e)
        key = (s["state"], s.get("error"), s.get("address"))
        if key != self.reported:
            self.reported = key
            if self.on_status:
                self.on_status(s)
