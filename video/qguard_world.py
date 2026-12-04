"""Acme's world for the QGuard 3.0 film: two local HTTP apps (shop, intranet), one legacy classical TLS server
for the Your servers tab check, an Acme private ML-DSA-87 CA (in C:\\acme\\ca, made with acxelin_core.pki.CA),
and the real QGuard 3.0 console (which has no built-in CA)."""
import datetime as dt
import os
import shutil
import socket
import socketserver
import threading
import time
from pathlib import Path

os.environ.setdefault("ACXELIN_OPENSSL", r"C:\Program Files\OpenSSL-Win64\bin")

ACME = Path("C:/acme")
HOME = ACME / "qguard"
CA_DIR = ACME / "ca"
DEMO = ACME / "demo"
CERTS = ACME / "certs"
SHOP, INTRANET = "shop.acme.example", "intranet.acme.example"
PAGES = {8080: "Acme shop", 3000: "Acme intranet"}


def free(port):
    with socket.socket() as s:
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class App(socketserver.ThreadingTCPServer):
    daemon_threads = allow_reuse_address = True

    def __init__(self, port, text):
        body = (text + "\n").encode()
        reply = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body)

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                data = b""
                self.request.settimeout(10)
                try:
                    while b"\r\n\r\n" not in data and len(data) < 65536:
                        chunk = self.request.recv(4096)
                        if not chunk:
                            return
                        data += chunk
                    self.request.sendall(reply)
                except OSError:
                    pass

        super().__init__(("127.0.0.1", port), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()


class LegacyTLS:
    """A real local classical-only (X25519) TLS 1.3 server for the Your servers tab check."""

    def __init__(self, cert, key):
        from acxelin_core import tls
        self.ctx = tls.Context(True, "X25519", None, "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256",
                               cert=str(cert), key=str(key))
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.4)
        self.alive = True
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        from acxelin_core import tls
        while self.alive:
            try:
                raw, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with self.ctx.wrap(raw, timeout=4.0) as c:
                    c.recv(timeout=1.0)
            except (tls.TLSError, OSError):
                pass

    def close(self):
        self.alive = False
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2)
        self.ctx.close()


def public_certificate(folder, name):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key, t = ec.generate_private_key(ec.SECP256R1()), dt.datetime.now(dt.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(t - dt.timedelta(days=1)).not_valid_after(t + dt.timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False).sign(key, hashes.SHA256()))
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "fullchain.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder / "privkey.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


class World:
    def __init__(self):
        self.apps, self.server, self.state, self.legacy = [], None, None, None

    def start(self):
        from acxelin_core import console as core
        from acxelin_core.pki import CA
        from acxelin_tls import console as tc
        for port in (443, *PAGES):
            if not free(port):
                raise SystemExit(f"port {port} is in use: QGuard film needs ports 443, 8080 and 3000")
        for d in (HOME, CA_DIR, DEMO, CERTS):
            shutil.rmtree(d, ignore_errors=True)
            d.mkdir(parents=True)
        self.apps = [App(p, t) for p, t in PAGES.items()]
        public_certificate(CERTS, SHOP)
        self.legacy = LegacyTLS(CERTS / "fullchain.pem", CERTS / "privkey.pem")

        # Issue Acme's ML-DSA-87 server certificates outside QGuard (QGuard 3.0 has no built-in CA)
        CA.init(CA_DIR, "Acme Corp Root CA")
        ca = CA(CA_DIR)
        ca.issue(SHOP, "server", [SHOP], out=CERTS / "shop")
        ca.issue(INTRANET, "server", [INTRANET], out=CERTS / "intranet")

        self.app = tc.build(HOME)
        self.state = self.app.routes[("GET", "/api/status")].__self__
        # Pre-register intranet in watch mode so Watch -> Enforce has a clean service ready
        self.call("/api/services/save", {
            "kind": "app", "host": INTRANET, "port": 443, "target": "127.0.0.1:3000",
            "watch": True, "cert": str(CERTS / "intranet" / "chain.pem"), "key": str(CERTS / "intranet" / "key.pem"),
        })
        self.call("/api/first-run", {"action": "close"})
        settings = HOME / "edge.toml"
        self.metrics = free_port()
        settings.write_text(settings.read_text(encoding="utf-8").replace("127.0.0.1:9100", f"127.0.0.1:{self.metrics}"), encoding="utf-8")
        shutil.copy(CA_DIR / "ca.crt", DEMO / "ca.crt")
        self.server = core.start(self.app, HOME, port=0)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        return self

    def stop(self):
        try:
            if self.state:
                self.state._stop()
        finally:
            if self.legacy:
                self.legacy.close()
            if self.server:
                self.server.shutdown()
            for a in self.apps:
                a.shutdown()
                a.server_close()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    def call(self, path, body=None):
        return self.app.routes[("POST" if body is not None else "GET", path)](body or {})[1]

    def ticket(self):
        return self.app.sessions.ticket()

    def secrets(self):
        token = (HOME / "console.token").read_text().strip()
        return [token]

    def hello(self, name, classical=False):
        from acxelin_core import tls
        from acxelin_tls import policies
        ca = str(CA_DIR / "ca.crt")
        ctx = (tls.Context(False, "X25519", None, policies.CIPHERSUITES, ca=ca) if classical
               else tls.client_context(policies.policy("strict"), ca))
        try:
            with tls.connect("127.0.0.1", 443, ctx, name, 5) as c:
                info = c.info()
                c.sendall(f"GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
                raw = c.recv(timeout=5)
                return True, info, raw.decode("utf-8", "replace")
        except (tls.TLSError, OSError) as e:
            return False, {}, str(e)
        finally:
            ctx.close()

    def probe_lines(self, name, classical=False):
        """One request from video/probe.py's client to QGuard, as the terminal shows it."""
        import probe
        ok, lines = probe.request("127.0.0.1", 443, name, CA_DIR / "ca.crt", "X25519" if classical else probe.PQ)
        return {"code": 0 if ok else 1, "lines": lines}

    def wait_for(self, test, seconds=20):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if test():
                return True
            time.sleep(0.25)
        raise RuntimeError("QGuard did not reach the expected state in time")
