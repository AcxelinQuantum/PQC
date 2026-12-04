"""Acxelin QGuard console journeys at the API, on the shared console mechanism. QGuard 3.0 has no certificate authority: the
certificates here come from core's CA, standing in for QCertificate or the customer's own ML-DSA CA."""
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from acxelin_core import console as core
from acxelin_core import openssl
from acxelin_core.pki import CA

sys.path.insert(0, str(Path(__file__).parent))
from acxelin_tls import console as tc  # noqa: E402

needs_openssl = pytest.mark.skipif(openssl.available() is not None, reason="needs OpenSSL 3.5+ (set ACXELIN_OPENSSL)")


@pytest.fixture
def home(tmp_path):
    return tmp_path / "state"


@pytest.fixture
def app(home):
    return tc.build(home)


@pytest.fixture
def ca(tmp_path):
    authority = CA.init(tmp_path / "ca", "Example Root CA")
    authority.crl(7)
    return authority


def call(app, method, path, body=None):
    return app.routes[(method, path)](body or {})


def test_the_console_opens_on_protecting_a_service_with_no_authority_to_create(app, home):
    status = call(app, "GET", "/api/status")[1]
    assert status["home"] == str(home.absolute()) and status["activity"] == []
    run = call(app, "GET", "/api/first-run")[1]
    assert [s["id"] for s in run["steps"]] == ["service", "check"] and run["current"] == "service"


@needs_openssl
def test_edges_report_their_policy_and_a_connection_check_names_the_negotiated_group(app, ca, tmp_path):
    from acxelin_tls.edge import Edge, Route, serve_metrics
    out, _ = ca.issue("localhost", "server", ["127.0.0.1"], out=tmp_path / "web")
    edge = Edge(Route("shop", "terminate", "127.0.0.1:0", "127.0.0.1:9", cert=str(out / "chain.pem"), key=str(out / "key.pem"))).start()
    metrics = serve_metrics("127.0.0.1:0", [edge], None)
    try:
        url = f"http://127.0.0.1:{metrics.server_address[1]}"
        call(app, "POST", "/api/edges/add", {"url": url})
        shown = call(app, "GET", "/api/edges")[1]["edges"]
        assert shown[0]["url"] == url and shown[0]["routes"][0]["name"] == "shop" and shown[0]["routes"][0]["policy"] == "strict" and shown[0]["error"] is None
        test = call(app, "POST", "/api/check", {"target": f"127.0.0.1:{edge.port}", "server_name": "localhost", "trust": "file", "ca_file": str(ca.anchor)})[1]
        # the edge forwards to a dead port, so the handshake succeeds and the connection then closes: both are reported
        assert test["ok"] is False and test["refused_after_handshake"] and "service behind it is down" in test["error"]
        assert test["quantum_safe"] and test["group"] in ("X25519MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM768") and test["peer_key"].startswith("ML-DSA")
    finally:
        edge.stop(0)
        metrics.shutdown()


@needs_openssl
def test_an_unreachable_edge_and_a_refused_connection_are_explained_in_words(app):
    call(app, "POST", "/api/edges/add", {"url": "http://127.0.0.1:1"})
    shown = call(app, "GET", "/api/edges")[1]["edges"][0]
    assert shown["error"] and "Traceback" not in shown["error"]
    out = call(app, "POST", "/api/check", {"target": "127.0.0.1:1"})[1]
    assert out["ok"] is False and "connection refused" in out["error"]


@pytest.mark.parametrize("url", ["ftp://x", "not a url", "http://", "javascript:alert(1)"])
def test_edge_addresses_must_be_http_urls(app, url):
    with pytest.raises(ValueError, match="http"):
        call(app, "POST", "/api/edges/add", {"url": url})


@needs_openssl
def test_health_lists_each_check_with_its_level_and_what_to_do(app):
    rows = call(app, "GET", "/api/health")[1]["checks"]
    assert rows and all(set(r) >= {"level", "message"} and r["level"] in ("ok", "warn", "fail") for r in rows)
    assert any("OpenSSL" in r["message"] and r["level"] == "ok" for r in rows)


def test_the_console_signs_in_over_http_and_loads_no_other_product(app, home):
    server = core.start(app, home, port=0)
    port = server.server_address[1]
    try:
        page = urllib.request.urlopen(f"http://127.0.0.1:{port}/").read()
        assert b"Acxelin QGuard" in page and page.count(b"<script>") == 1
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status")
        assert e.value.code == 401
    finally:
        server.shutdown()
    import subprocess
    code = "import sys, acxelin_tls.console;" \
           "bad=[m for m in sys.modules if m.split('.')[0] in ('acxelin_readiness','acxelin_vpn','acxelin_certificate','acxelin_verify')]; assert not bad, bad"
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0


def test_edge_status_counts_quantum_safe_handshakes(app):
    from acxelin_core.http import JSON, serve_http
    status = {"web": {"mode": "terminate", "policy": "transition", "active": 2, "handshakes": 5, "handshake_failed": 1, "groups": {"X25519MLKEM768": 3, "X25519": 2}}}
    httpd = serve_http("127.0.0.1:0", {"/status": (JSON, lambda: json.dumps(status))})
    try:
        call(app, "POST", "/api/edges/add", {"url": f"http://127.0.0.1:{httpd.server_address[1]}"})
        e = call(app, "GET", "/api/edges")[1]["edges"][0]
        assert e["routes"][0]["name"] == "web" and e["routes"][0]["quantum_safe"] == 3 and e["routes"][0]["active"] == 2
        bogus = serve_http("127.0.0.1:0", {"/status": (JSON, lambda: "[1, 2]")})
        call(app, "POST", "/api/edges/add", {"url": f"http://127.0.0.1:{bogus.server_address[1]}"})
        assert "does not answer like an edge" in call(app, "GET", "/api/edges")[1]["edges"][1]["error"]
        bogus.shutdown()
    finally:
        httpd.shutdown()


@pytest.fixture
def servers(ca, tmp_path):
    """An mTLS server trusting the CA (with its CRL), and a server from another CA."""
    import support_tls
    from acxelin_core.server import Server
    folder, _ = ca.issue("localhost", "server", ["127.0.0.1"], out=tmp_path / "srv")
    mtls = Server(("127.0.0.1", 0), lambda: support_tls.server_context(folder / "chain.pem", folder / "key.pem", ca.anchor, True),
                  lambda c, a: c.sendall(b"ok"), crl=str(ca.root / "crl.pem"), ca=str(ca.anchor))
    mtls.start()
    other = CA.init(tmp_path / "other", "Stranger Root")
    out, _ = other.issue("localhost", "server", ["127.0.0.1"], out=tmp_path / "stranger")
    stranger = Server(("127.0.0.1", 0), lambda: support_tls.server_context(out / "chain.pem", out / "key.pem"), lambda c, a: c.sendall(b"ok"))
    stranger.start()
    yield mtls, stranger
    mtls.stop(0)
    stranger.stop(0)


@needs_openssl
def test_mutual_tls_passes_with_a_client_certificate_and_is_refused_without_or_after_revocation(app, ca, servers, tmp_path):
    mtls, _ = servers
    folder, rec = ca.issue("partner", "client", out=tmp_path / "partner")
    base = {"target": f"127.0.0.1:{mtls.port}", "server_name": "localhost", "trust": "file", "ca_file": str(ca.anchor)}
    client = {"client_cert": str(folder / "chain.pem"), "client_key": str(folder / "key.pem")}
    ok = call(app, "POST", "/api/check", base | client)[1]
    assert (ok["ok"], ok["group"], ok["peer_key"], ok["quantum_safe"]) == (True, "X25519MLKEM768", "ML-DSA-87", True)
    bare = call(app, "POST", "/api/check", base)[1]
    assert bare["ok"] is False and bare["refused_after_handshake"]
    ca.revoke(rec.serial)
    time.sleep(1.1)  # the server notices a rewritten CRL by its timestamp
    revoked = call(app, "POST", "/api/check", base | client)[1]
    assert revoked["ok"] is False


@needs_openssl
def test_a_server_from_another_ca_is_refused(app, ca, servers):
    _, stranger = servers
    out = call(app, "POST", "/api/check", {"target": f"127.0.0.1:{stranger.port}", "server_name": "localhost", "trust": "file", "ca_file": str(ca.anchor)})[1]
    assert out["ok"] is False and out["error"]


@pytest.mark.parametrize("body", [{"target": 7}, {"target": "x:1", "trust": "qcertificate"}, {"target": "x:1", "client_cert": "missing.pem", "client_key": "k"},
                                  {"target": "x:1", "client_cert": ["a"]}, {"url": []}])
def test_malformed_input_is_refused_in_words_never_an_internal_error(app, body):
    for route in ("/api/check", "/api/edges/add"):
        with pytest.raises(ValueError):
            call(app, "POST", route, body)
