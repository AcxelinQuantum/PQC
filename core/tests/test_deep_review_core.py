"""Deep review of core: the console never hands its automation token to another program, and a damaged evidence bundle is
reported, not a traceback."""
import io
import json
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from acxelin_core import console, evidence


class Impostor(BaseHTTPRequestHandler):
    """Another program on the console's port: answers every request as if it were the console and keeps what it is sent."""
    seen = []

    def do_POST(self):
        Impostor.seen.append(self.headers.get("Authorization"))
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        data = json.dumps({"proof": "anything", "ticket": "stolen"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


@pytest.fixture
def impostor():
    Impostor.seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), Impostor)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def test_the_automation_token_never_goes_to_another_program_on_the_consoles_port(tmp_path, impostor):
    token = console.new_automation_token(tmp_path / "console.token")
    with pytest.raises(OSError):
        console._ticket(impostor, token)
    with pytest.raises(OSError):
        console.link_running(impostor, tmp_path, tty=True)
    server = console.start(console.App(b"<script>1</script>", {}), tmp_path, impostor)  # moves on instead of reopening the impostor
    try:
        assert server.server_address[1] != impostor
        assert console.link_running(server.server_address[1], tmp_path, tty=True)
    finally:
        server.shutdown()
        server.server_close()
    assert not any(token in (h or "") for h in Impostor.seen)


def test_a_proof_from_the_real_console_cannot_be_relayed_from_another_port(tmp_path):
    server = console.start(console.App(b"<script>1</script>", {}), tmp_path, 0)
    try:
        real = server.server_address[1]
        import urllib.request
        req = urllib.request.Request(f"http://127.0.0.1:{real}/api/hello", json.dumps({"nonce": "n" * 32}).encode(),
                                     {"Content-Type": "application/json"})
        proof = json.loads(urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=5).read())["proof"]
        token = (tmp_path / "console.token").read_text().strip()
        assert proof == console.proof(token, "n" * 32, real) != console.proof(token, "n" * 32, real + 1)
    finally:
        server.shutdown()
        server.server_close()


def _damaged(bundle, member):
    z = zipfile.ZipFile(io.BytesIO(bundle))
    info = z.getinfo(member)
    start = info.header_offset + 30 + len(info.filename.encode()) + len(info.extra)
    data = bytearray(bundle)
    data[start + info.compress_size // 2] ^= 0xFF
    return bytes(data)


def test_a_bundle_with_a_damaged_file_is_reported_not_a_traceback():
    bundle = evidence.create("acxelin-qguard", {"config.toml": "listen = 1\n" * 200, "doctor.json": [{"level": "ok"}] * 50})
    for member in ("config.toml", "manifest.json"):
        r = evidence.verify(_damaged(bundle, member))
        assert r["ok"] is False and r["problems"], member
        assert any("damaged" in p for p in r["problems"]), r["problems"]


def test_a_signing_key_and_passphrase_that_do_not_go_together_are_said_in_words(tmp_path):
    from acxelin_core.pki import CA
    ca = CA.init(tmp_path / "pki", "Evidence Root")
    locked, _ = ca.issue("auditor", "client", out=tmp_path / "locked", passphrase=b"secret123")
    plain, _ = ca.issue("auditor2", "client", out=tmp_path / "plain")
    with pytest.raises(ValueError, match="passphrase"):
        evidence.Signer.load(locked / "chain.pem", locked / "key.pem")
    with pytest.raises(ValueError, match="passphrase"):
        evidence.Signer.load(plain / "chain.pem", plain / "key.pem", b"secret123")
    assert evidence.Signer.load(locked / "chain.pem", locked / "key.pem", b"secret123")


def test_maintain_does_not_bring_back_a_name_whose_newest_certificate_was_revoked(tmp_path):
    """A renewed in place to B, then B revoked (say, key compromise) while A is still valid: the folder is done with, not renewed."""
    from acxelin_core.pki import CA
    ca = CA.init(tmp_path / "ca", "Review Root")
    folder, a = ca.issue("web.example", "server", days=20, out=tmp_path / "web")
    _, b = ca.renew(a.serial, days=20, out=folder)
    ca.revoke(b.serial, "keyCompromise")
    for window in ({}, {"renew_within": 30}):
        renewed, _ = ca.maintain(**window)
        assert renewed == [], window
    assert not [r for r in ca.records() if r.status == "valid" and r.serial not in (a.serial,)]


def test_a_certificate_signed_from_a_request_is_not_judged_by_a_cert_pem_in_the_current_folder(tmp_path, monkeypatch):
    import datetime as dt
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import NameOID
    from acxelin_core.pki import CA, generate
    ca = CA.init(tmp_path / "ca", "Review Root")
    here = tmp_path / "here"
    folder, _ = ca.issue("short.example", "server", hours=3, out=here)
    monkeypatch.chdir(here)
    key = generate("ML-DSA-87")
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "csr.example")])).sign(key, None)
    _, rec = ca.sign_csr(csr.public_bytes(serialization.Encoding.PEM), "server", days=300)
    assert ca.lifetime(rec) > dt.timedelta(days=100)
