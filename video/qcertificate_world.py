"""Acme's world for the QCertificate 1.0 film: the real QCertificate console on a clean C:\\acme\\qcert folder,
plus a real local mutual-TLS 1.3 server that checks QCertificate's live CRL on every connection."""
import shutil
import socket
import threading
from pathlib import Path

from acxelin_core import console as core
from acxelin_core import tls
from acxelin_certificate import console as cc

ACME = Path("C:/acme")
HOME = ACME / "qcert"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class MTLSServer:
    """Real TLS 1.3 mTLS server using QCertificate's issued server cert, CA and live crl.pem (reloaded on each handshake)."""

    def __init__(self, cert, key, ca, crl):
        self.cert, self.key, self.ca, self.crl = str(cert), str(key), str(ca), str(crl)
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.4)
        self.alive = True
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        body = b"Acme partner API\n"
        reply = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body)
        while self.alive:
            try:
                raw, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(raw, reply), daemon=True).start()

    def _handle(self, raw, reply):
        from cryptography import x509
        ctx = tls.Context(True, "MLKEM1024:X25519MLKEM768", "mldsa87:mldsa65",
                          "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256",
                          cert=self.cert, key=self.key, ca=self.ca, require_client_cert=True)
        try:
            with ctx.wrap(raw, timeout=5.0) as conn:
                chain = conn.peer_chain()
                crl = x509.load_pem_x509_crl(Path(self.crl).read_bytes())
                if chain and crl.get_revoked_certificate_by_serial_number(chain[0].serial_number) is not None:
                    return  # revoked in crl.pem: close immediately
                data = conn.recv(timeout=5.0)
                if data:
                    conn.sendall(reply)
        except (tls.TLSError, OSError):
            pass
        finally:
            ctx.close()

    def close(self):
        self.alive = False
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2)


class World:
    def __init__(self):
        self.server = None
        self.mtls = None

    def start(self):
        shutil.rmtree(HOME, ignore_errors=True)
        HOME.mkdir(parents=True)
        self.app = cc.build(HOME)
        self.server = core.start(self.app, HOME, port=0)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        return self

    def stop(self):
        if self.mtls:
            self.mtls.close()
        if self.server:
            self.server.shutdown()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    def ticket(self):
        return self.app.sessions.ticket()

    def start_mtls(self, server_folder):
        ca = HOME / "ca"
        self.mtls = MTLSServer(server_folder / "chain.pem", server_folder / "key.pem", ca / "ca.crt", ca / "crl.pem")
        return self.mtls.port

    def partner_call(self, cert, key, host="shop.acme.example"):
        """One request from video/probe.py's client, with the partner's certificate; (ok, terminal lines)."""
        import probe
        return probe.request("127.0.0.1", self.mtls.port, host, HOME / "ca" / "ca.crt", probe.PQ, cert, key)
