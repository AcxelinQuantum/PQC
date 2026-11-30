import time
import datetime as dt
import json
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

pytest.importorskip("mcp")

from starlette.testclient import TestClient  # noqa: E402

from acxelin_core.mcp_remote import Settings, build, token_claims  # noqa: E402

RESOURCE = "https://verify.example/mcp"
ISSUER = "https://idp.example"
HEADERS = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28",
           "Mcp-Method": "tools/call", "Mcp-Name": "result"}
META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}


def call_body(name="result"):
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": {}, "_meta": META}}


def test_tokens_require_issuer_audience_subject_and_expiry(tmp_path):
    settings = Settings(RESOURCE, ISSUER, ISSUER + "/introspect", "resource", "secret", {"alice": tmp_path}, 8040)
    good = {"active": True, "iss": ISSUER, "aud": RESOURCE, "exp": int(time.time()) + 60,
            "sub": "alice", "client_id": "connector", "scope": "mcp:read"}
    assert token_claims(settings, good, "some-token").subject == "alice"
    for invalid in ({"active": False}, {"iss": "https://elsewhere.example"}, {"aud": "https://other.example/mcp"},
                    {"exp": int(time.time()) - 1}, {"sub": "unknown"}, {"client_id": None}):
        assert token_claims(settings, good | invalid, "some-token") is None


def test_http_boundary_rechecks_tokens_and_isolates_workspaces(tmp_path):
    paths = {key: tmp_path / key for key in ("alice", "bob")}
    settings = Settings(RESOURCE, ISSUER, ISSUER + "/introspect", "resource", "secret", paths, 8040)
    tokens = {key: {"active": True, "iss": ISSUER, "aud": RESOURCE, "exp": int(time.time()) + 60,
                    "sub": key, "client_id": "connector", "scope": "mcp:read"} for key in paths}
    tokens["other-scope"] = tokens["alice"] | {"scope": "other"}
    specs = {"result": {"description": "Read a result.", "input_schema": {"type": "object", "additionalProperties": False}}}

    def invoke(home, tool, args):
        return {"verdict": "OK", "summary": "OK: Result read.", "owner": home.name}

    app = build(settings, "Fixtures", specs, invoke, lambda token: tokens.get(token))
    with TestClient(app, base_url="https://verify.example") as http:
        body = call_body()
        def call(token=None, **headers):
            auth = {"Authorization": f"Bearer {token}"} if token else {}
            return http.post("/mcp", json=body, headers=HEADERS | auth | headers)

        assert call().status_code == 401
        assert call("console-session-token").status_code == 401
        assert call("other-scope").status_code == 403
        assert call("alice", Host="elsewhere.example").status_code == 421
        assert call("alice", Origin="https://elsewhere.example").status_code == 403
        assert http.get("/.well-known/oauth-protected-resource/mcp").json()["resource"] == RESOURCE
        for user in ("alice", "bob"):
            response = call(user)
            assert response.status_code == 200, response.text
            assert response.json()["result"]["structuredContent"]["owner"] == user
        tokens["alice"]["active"] = False
        assert call("alice").status_code == 401
        closed = http.post("/mcp", json=call_body("challenge_import"),
                           headers=HEADERS | {"Authorization": "Bearer bob", "Mcp-Name": "challenge_import"})
        assert closed.json()["result"]["structuredContent"]["verdict"] == "DENIED"


def test_real_https_requires_oauth_before_dispatch(tmp_path, monkeypatch):
    import uvicorn
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=1))
                   .not_valid_after(now + dt.timedelta(days=1))
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False).sign(key, hashes.SHA256()))
    crt, pem = tmp_path / "local.pem", tmp_path / "key.pem"
    crt.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    context = ssl.create_default_context(cafile=str(crt))
    monkeypatch.setenv("SSL_CERT_FILE", str(crt))
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
        resource = f"https://localhost:{port}/mcp"
        checks = []

        class AuthFixture(BaseHTTPRequestHandler):
            def do_POST(self):
                data = self.rfile.read(int(self.headers["Content-Length"]))
                active = (self.path == "/introspect" and self.headers.get("Authorization") == "Basic bG9jYWw6Zml4dHVyZQ=="
                          and b"token=fixture-token&" in data)
                checks.append(active)
                claims = {"active": active, "iss": issuer, "aud": resource, "exp": int(time.time()) + 60,
                          "sub": "alice", "client_id": "connector", "scope": "mcp:read"}
                payload = json.dumps(claims).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, fmt, *args):
                pass

        authority = ThreadingHTTPServer(("127.0.0.1", 0), AuthFixture)
        issuer = f"https://localhost:{authority.server_address[1]}"
        authority_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        authority_tls.load_cert_chain(crt, pem)
        authority.socket = authority_tls.wrap_socket(authority.socket, server_side=True)
        auth_thread = threading.Thread(target=authority.serve_forever, daemon=True)
        auth_thread.start()
        settings = Settings(resource, issuer, issuer + "/introspect", "local", "fixture", {"alice": tmp_path}, port)
        specs = {"result": {"description": "Read a result.", "input_schema": {"type": "object"}}}
        calls = []

        def invoke(home, tool, args):
            calls.append((home, tool))
            return {"verdict": "OK", "summary": "OK: Tool called over TLS."}

        app = build(settings, "Fixture", specs, invoke)
        server = uvicorn.Server(uvicorn.Config(app, ssl_certfile=str(crt), ssl_keyfile=str(pem), access_log=False, log_level="warning"))
        thread = threading.Thread(target=server.run, args=([listener],), daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started and time.monotonic() < deadline:
                time.sleep(0.02)
            assert server.started
            body = json.dumps(call_body()).encode()
            headers = HEADERS | {"Content-Type": "application/json"}
            with pytest.raises(HTTPError) as denied:
                urlopen(Request(resource, body, headers), context=context, timeout=5)
            assert denied.value.code == 401 and calls == []
            with urlopen(Request(resource, body, headers | {"Authorization": "Bearer fixture-token"}), context=context, timeout=5) as response:
                assert json.load(response)["result"]["structuredContent"]["verdict"] == "OK"
            assert checks == [True] and calls == [(tmp_path, "result")]
        finally:
            server.should_exit = True
            thread.join(10)
            authority.shutdown()
            authority.server_close()
