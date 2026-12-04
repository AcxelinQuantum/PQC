"""The QGuard console's guided first run sits on core's first-run steps, offers CNSA 2.0 for a service, and says outright whether
a checked connection is CNSA 2.0."""
import pytest
from acxelin_core import openssl
from acxelin_core.pki import CA

from acxelin_tls import console as tc
from acxelin_tls.connection import cnsa2
from acxelin_tls.edge import load_config


def call(app, method, path, body=None):
    return app.routes[(method, path)](body or {})


def run(app):
    return call(app, "GET", "/api/first-run")[1]


def certificate(tmp_path, host):
    """The service's certificate, as the customer brings it (QCertificate's, or any ML-DSA CA's)."""
    root = tmp_path / "ca"
    ca = CA(root) if (root / "ca.crt").exists() else CA.init(root, "Example Root CA")
    out, _ = ca.issue(host, "server", [host], out=tmp_path / "certs" / host)
    return {"cert": str(out / "chain.pem"), "key": str(out / "key.pem")}


def test_steps_follow_the_real_work_and_resume(tmp_path):
    app = tc.build(tmp_path)
    assert run(app)["current"] == "service" and run(app)["open"]
    call(app, "POST", "/api/services/save", {"kind": "app", "host": "api.example", "port": 8443, "target": "127.0.0.1:8080", **certificate(tmp_path, "api.example")})
    assert run(tc.build(tmp_path))["current"] == "check"  # a restarted console resumes


def test_the_page_cannot_tick_off_protecting_a_service(tmp_path):
    app = tc.build(tmp_path)
    status, _ = call(app, "POST", "/api/first-run", {"action": "done", "step": "service"})
    assert status == 400 and run(app)["current"] == "service"


def test_settings_reopens_a_closed_first_run(tmp_path):
    app = tc.build(tmp_path)
    call(app, "POST", "/api/first-run", {"action": "close"})
    assert not run(app)["open"]
    call(app, "POST", "/api/first-run", {"action": "reopen"})
    assert run(app)["open"]


def test_a_service_can_be_cnsa2_only_but_not_a_public_website(tmp_path):
    app = tc.build(tmp_path)
    call(app, "POST", "/api/services/save", {"kind": "app", "host": "api.example", "port": 8443, "target": "127.0.0.1:8080", "cnsa2": True, **certificate(tmp_path, "api.example")})
    assert load_config(tmp_path / "edge.toml")[0][0].policy == "cnsa2"
    call(app, "POST", "/api/services/save", {"kind": "website", "host": "www.example", "port": 443, "target": "127.0.0.1:8081", "cnsa2": True, **certificate(tmp_path, "www.example")})
    assert next(r for r in load_config(tmp_path / "edge.toml")[0] if r.name == "www.example").policy == "transition"


def test_cnsa2_label():
    assert cnsa2({"group": "MLKEM1024", "peer_key": "ML-DSA-87", "cipher": "TLS_AES_256_GCM_SHA384"})
    assert not cnsa2({"group": "X25519MLKEM768", "peer_key": "ML-DSA-87", "cipher": "TLS_AES_256_GCM_SHA384"})
    assert not cnsa2({"group": "MLKEM1024", "peer_key": "ML-DSA-65", "cipher": "TLS_AES_256_GCM_SHA384"})
    assert not cnsa2({"group": "MLKEM1024", "peer_key": "ML-DSA-87", "cipher": "TLS_AES_128_GCM_SHA256"})


@pytest.mark.skipif(openssl.available() is not None, reason="needs OpenSSL 3.5+")
def test_a_successful_check_of_a_protected_service_finishes_the_first_run(tmp_path):
    import socket
    from acxelin_tls.edge import Edge
    backend = socket.create_server(("127.0.0.1", 0))  # the service behind QGuard: accepts and waits for a request
    app = tc.build(tmp_path)
    call(app, "POST", "/api/services/save", {"kind": "app", "host": "api.example", "port": 18443,
                                             "target": f"127.0.0.1:{backend.getsockname()[1]}", "watch": False, **certificate(tmp_path, "api.example")})
    routes, _ = load_config(tmp_path / "edge.toml")
    e = Edge(*routes).start()
    try:
        status, out = call(app, "POST", "/api/check", {"target": f"127.0.0.1:{e.port}", "server_name": "api.example", "trust": "file", "ca_file": str(tmp_path / "ca" / "ca.crt")})
        assert out["quantum_safe"] and "cnsa2" in out
        assert run(app)["current"] is None and not run(app)["open"]
    finally:
        e.stop(0)
        backend.close()
