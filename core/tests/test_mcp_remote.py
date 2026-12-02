import time
import datetime as dt
import json
import os
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

pytest.importorskip("mcp")

from starlette.testclient import TestClient  # noqa: E402

from acxelin_core.mcp_remote import Settings, build, load, token_claims  # noqa: E402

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


SPECS = {"result": {"description": "Read a result.", "input_schema": {"type": "object"}}}


def active(subject="alice", **extra):
    return {"active": True, "iss": ISSUER, "aud": RESOURCE, "exp": int(time.time()) + 60,
            "sub": subject, "client_id": "connector", "scope": "mcp:read"} | extra


def test_tokens_not_yet_valid_are_refused(tmp_path):
    settings = Settings(RESOURCE, ISSUER, ISSUER + "/introspect", "resource", "secret", {"alice": tmp_path}, 8040)
    now = int(time.time())
    assert token_claims(settings, active(nbf=now + 30, iat=now + 30), "t").subject == "alice"
    for early in ({"nbf": now + 600}, {"iat": now + 600}, {"nbf": "soon"}, {"iat": 1.5}):
        assert token_claims(settings, active(**early), "t") is None


def peer_app(app):
    async def wrapped(scope, receive, send):
        if scope["type"] == "http":
            peer = dict(scope["headers"]).get(b"x-test-peer")
            scope = scope | {"client": (peer.decode() if peer else "testclient", 1)}
        await app(scope, receive, send)
    return wrapped


def poster(http):
    def call(token, peer="198.51.100.7"):
        return http.post("/mcp", json=call_body(), headers=HEADERS | {"Authorization": f"Bearer {token}", "X-Test-Peer": peer})
    return call


def test_token_flood_from_one_address_cannot_lock_out_valid_users(tmp_path):
    settings = Settings(RESOURCE, ISSUER, ISSUER + "/introspect", "resource", "secret", {"alice": tmp_path}, 8040)
    seen = []

    def lookup(token):
        seen.append(token)
        return active() if token == "alice-token" else {"active": False}

    app = build(settings, "Fixtures", SPECS, lambda home, tool, args: {"verdict": "OK", "summary": "OK."}, lookup)
    with TestClient(peer_app(app), base_url="https://verify.example") as http:
        call = poster(http)
        assert call("alice-token").status_code == 200 and seen == ["alice-token"]
        for n in range(30):
            assert call(f"random-{n}", "203.0.113.9").status_code == 401
        assert len(seen) == 31
        assert call("random-30", "203.0.113.9").status_code == 401 and len(seen) == 31, "the address is over its budget"
        assert call("alice-token", "203.0.113.9").status_code == 200 and len(seen) == 31, "a cached valid token still works"
        assert call("random-0", "192.0.2.5").status_code == 401 and len(seen) == 31, "a refused token is remembered"
        assert call("alice-token").status_code == 200 and len(seen) == 32, "within budget, every request is rechecked"


def test_saturated_introspection_serves_only_cached_valid_tokens(tmp_path, monkeypatch):
    from acxelin_core import mcp_remote

    monkeypatch.setattr(mcp_remote, "INTROSPECTIONS", 1)
    settings = Settings(RESOURCE, ISSUER, ISSUER + "/introspect", "resource", "secret", {"alice": tmp_path}, 8040)
    seen, started, release = [], threading.Event(), threading.Event()

    def lookup(token):
        seen.append(token)
        if token == "slow":
            started.set()
            release.wait(10)
        return active() if token == "alice-token" else {"active": False}

    app = build(settings, "Fixtures", SPECS, lambda home, tool, args: {"verdict": "OK", "summary": "OK."}, lookup)
    with TestClient(peer_app(app), base_url="https://verify.example") as http:
        call = poster(http)
        assert call("alice-token").status_code == 200
        slow = threading.Thread(target=call, args=("slow", "203.0.113.9"))
        slow.start()
        try:
            assert started.wait(10)
            assert call("alice-token").status_code == 200
            assert call("unknown").status_code == 401
            assert seen == ["alice-token", "slow"]
        finally:
            release.set()
            slow.join(10)


def test_tool_calls_share_one_global_cap(tmp_path, monkeypatch):
    from acxelin_core import mcp_remote

    monkeypatch.setattr(mcp_remote, "CALLS", 1)
    paths = {key: tmp_path / key for key in ("alice", "bob")}
    settings = Settings(RESOURCE, ISSUER, ISSUER + "/introspect", "resource", "secret", paths, 8040)
    started, release = threading.Event(), threading.Event()

    def invoke(home, tool, args):
        started.set()
        release.wait(10)
        return {"verdict": "OK", "summary": "OK."}

    app = build(settings, "Fixtures", SPECS, invoke, lambda token: active(token))
    with TestClient(peer_app(app), base_url="https://verify.example") as http:
        call = poster(http)
        first = threading.Thread(target=call, args=("alice",))
        first.start()
        try:
            assert started.wait(10)
            assert call("bob").json()["result"]["structuredContent"]["verdict"] == "RATE_LIMITED"
        finally:
            release.set()
            first.join(10)


def remote_config(tmp_path):
    (tmp_path / "workspaces" / "alice").mkdir(parents=True)
    for name in ("secret.txt", "key.pem", "cert.pem"):
        (tmp_path / name).write_text("fixture-secret\n", encoding="utf-8")
        os.chmod(tmp_path / name, 0o600)
    config = tmp_path / "remote.toml"
    config.write_text(f'resource = "{RESOURCE}"\nissuer = "{ISSUER}"\nintrospection = "{ISSUER}/introspect"\n'
                      'client_id = "resource"\nsecret_file = "secret.txt"\nport = 8040\ncertificate = "cert.pem"\n'
                      'key = "key.pem"\n[workspaces]\n"alice-subject" = "alice"\n', encoding="utf-8")
    return config


def test_load_reads_the_owner_only_secret(tmp_path):
    settings = load(remote_config(tmp_path))
    assert settings.secret == "fixture-secret" and settings.workspaces == {"alice-subject": tmp_path.resolve() / "workspaces" / "alice"}


@pytest.mark.skipif(os.name == "nt", reason="Windows has no group or world mode bits to read")
def test_load_refuses_a_secret_or_key_others_can_read(tmp_path):
    config = remote_config(tmp_path)
    for name in ("secret.txt", "key.pem"):
        for mode in (0o640, 0o604):
            os.chmod(tmp_path / name, mode)
            with pytest.raises(ValueError, match="owner"):
                load(config)
        os.chmod(tmp_path / name, 0o600)
    assert load(config).secret == "fixture-secret"


def test_a_user_known_before_a_token_flood_keeps_working_after_its_cache_lapses(tmp_path, monkeypatch):
    """Junk tokens spend the budget for unknown tokens; a token that was valid before is rechecked anyway, so a flood cannot
    lock signed-in users out once their 60-second cache lapses. A brand-new token waits for the next minute."""
    clock = [time.time()]
    monkeypatch.setattr(time, "time", lambda: clock[0])
    settings = Settings(RESOURCE, ISSUER, ISSUER + "/introspect", "resource", "secret", {"alice": tmp_path, "bob": tmp_path}, 8040)
    seen = []

    def lookup(token):
        seen.append(token)
        hour = int(time.time()) + 3600  # tokens that outlive the clock jump below
        return (active("alice", exp=hour) if token == "alice-token" else active("bob", exp=hour) if token == "bob-token"
                else {"active": False})

    app = build(settings, "Fixtures", SPECS, lambda home, tool, args: {"verdict": "OK", "summary": "OK."}, lookup)
    with TestClient(peer_app(app), base_url="https://verify.example") as http:
        call = poster(http)
        assert call("alice-token", "127.0.0.1").status_code == 200
        clock[0] += 61
        for n in range(30):
            call(f"junk-{n}", "127.0.0.1")
        assert call("alice-token", "127.0.0.1").status_code == 200 and seen[-1] == "alice-token", "rechecked, not locked out"
        assert call("bob-token", "127.0.0.1").status_code == 401 and "bob-token" not in seen


def test_a_broken_identity_provider_reply_is_refused_not_an_error(tmp_path):
    from acxelin_core import mcp_remote

    replies = {"garbage": b"NOT-HTTP\r\n\r\n", "trickle": None}
    for kind, reply in replies.items():
        listener = socket.create_server(("127.0.0.1", 0))

        def serve():
            conn, _ = listener.accept()
            with conn:
                conn.recv(65536)
                if reply:
                    conn.sendall(reply)
                else:
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
                    for _ in range(30):
                        try:
                            conn.sendall(b" ")
                        except OSError:
                            return
                        time.sleep(0.5)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        settings = Settings(RESOURCE, ISSUER, f"http://127.0.0.1:{listener.getsockname()[1]}/introspect", "resource", "secret",
                            {"alice": tmp_path}, 8040)
        started = time.monotonic()
        assert mcp_remote.introspect(settings, "token") is None, kind
        assert time.monotonic() - started < mcp_remote.DEADLINE + 2, f"{kind}: the whole exchange has a deadline"
        listener.close()


def test_metadata_is_served_without_checking_a_token(tmp_path):
    settings = Settings(RESOURCE, ISSUER, ISSUER + "/introspect", "resource", "secret", {"alice": tmp_path}, 8040)
    seen = []
    app = build(settings, "Fixtures", SPECS, lambda home, tool, args: {"verdict": "OK", "summary": "OK."},
                lambda token: seen.append(token) or {"active": False})
    with TestClient(peer_app(app), base_url="https://verify.example") as http:
        response = http.get("/.well-known/oauth-protected-resource/mcp", headers={"Authorization": "Bearer junk"})
        assert response.status_code == 200 and seen == []


def test_a_resource_url_that_names_the_default_port_accepts_the_usual_host(tmp_path):
    config = remote_config(tmp_path)
    config.write_text(config.read_text(encoding="utf-8").replace(RESOURCE, "https://verify.example:443/mcp"), encoding="utf-8")
    settings = load(config)
    assert settings.resource == RESOURCE, "the resource is kept in the form clients and tokens use"
    app = build(settings, "Fixtures", SPECS, lambda home, tool, args: {"verdict": "OK", "summary": "OK."},
                lambda token: active("alice-subject"))
    with TestClient(peer_app(app), base_url="https://verify.example") as http:
        assert poster(http)("alice-token").status_code == 200
