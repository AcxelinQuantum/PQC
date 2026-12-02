import socket
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

from acxelin_core import openssl
from acxelin_core.pki import CA
from acxelin_verify import verification as verify
from test_challenge import Lab


@pytest.mark.skipif(openssl.available() is not None, reason="requires OpenSSL 3.5+")
def test_cnsa2_group_probe_succeeds_with_a_noncompliant_cipher(tmp_path):
    ca = CA.init(tmp_path / "ca", "Verify test root")
    leaf, _ = ca.issue("lab.test", "server", algorithm="ML-DSA-87")
    context = openssl.Context(True, "X25519MLKEM768:MLKEM1024", None, "TLS_AES_128_GCM_SHA256",
                              cert=leaf / "chain.pem", key=leaf / "key.pem")
    with closing(Lab(context)) as lab:
        target = verify.Endpoint("127.0.0.1", lab.port, "lab.test", ca.root / "ca.crt", addresses=("127.0.0.1",))
        report = verify.endpoint_report(target, "cnsa2")

    checks = {check["check"]: check for check in report["checks"]}
    assert report["verdict"] == "FAIL"
    assert checks["cipher"]["verdict"] == "FAIL"
    assert checks["signature"]["verdict"] == "PASS"
    assert checks["group"]["verdict"] == "PASS", checks["group"]
    assert checks["group"]["group"].lower() == "mlkem1024"


@pytest.mark.skipif(openssl.available() is not None, reason="requires OpenSSL 3.5+")
@pytest.mark.parametrize(("server_name", "host"), [("::1", "[::1]"), ("127.0.0.1", "127.0.0.1"), ("lab.test", "lab.test")])
def test_http_probe_formats_host(tmp_path, server_name, host):
    ca = CA.init(tmp_path / "ca", "Verify HTTP test root")
    leaf, _ = ca.issue(server_name, "server")
    family = socket.AF_INET6 if server_name == "::1" else socket.AF_INET
    address = "::1" if family == socket.AF_INET6 else "127.0.0.1"
    group = "X25519MLKEM768"
    context = openssl.Context(True, group, cert=leaf / "chain.pem", key=leaf / "key.pem")
    with closing(context), socket.socket(family) as listener, ThreadPoolExecutor(max_workers=1) as pool:
        listener.bind((address, 0))
        listener.listen()
        listener.settimeout(4)
        target = verify.Endpoint(address, listener.getsockname()[1], server_name, addresses=(address,))

        def serve():
            raw, _ = listener.accept()
            with context.wrap(raw, timeout=4) as conn:
                request = conn.recv(timeout=4)
                expected = f"Host: {host}".encode("ascii")
                response = b"204 No Content" if expected in request.split(b"\r\n") else b"400 Bad Request"
                conn.sendall(b"HTTP/1.1 " + response + b"\r\nConnection: close\r\n\r\n")

        server = pool.submit(serve)
        result = verify.outcome(target, verify.resolve(target), ca.root / "ca.crt", (group,), http=server_name)
        server.result()

    assert result == ("ACCEPTED", None)


@pytest.mark.parametrize(("ip", "allowed"), [
    ("64:ff9b::a00:1", False),
    ("64:ff9b::7f00:1", False),
    ("64:ff9b:1::a00:1", False),
    ("64:ff9b:1::808:808", False),
    ("::127.0.0.1", False),
    ("::8.8.8.8", False),
    ("64:ff9b::808:808", True),
    ("2001:4860:4860::8888", True),
    ("8.8.8.8", True),
])
def test_resolve_classifies_dns_answers(monkeypatch, ip, allowed):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    address = (ip, 443, 0, 0) if family == socket.AF_INET6 else (ip, 443)
    route = (family, socket.SOCK_STREAM, socket.IPPROTO_TCP, address)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(*route[:3], "", address)])
    target = verify.Endpoint("fixture.test", 443, "fixture.test")

    if allowed:
        assert verify.resolve(target) == route
    else:
        with pytest.raises(ValueError, match="allowed address"):
            verify.resolve(target)


def test_slow_dns_is_inconclusive_within_the_deadline(monkeypatch):
    def slow_lookup(*args, **kwargs):
        time.sleep(7)
        raise socket.gaierror("lookup failed")

    monkeypatch.setattr(socket, "getaddrinfo", slow_lookup)
    target = verify.Endpoint("fixture.test", 443, "fixture.test")
    start = time.monotonic()
    report = verify.endpoint_report(target, "observe")

    assert time.monotonic() - start < 6
    assert report["verdict"] == "INCONCLUSIVE"
    assert report["checks"] == [
        {"check": "tls", "verdict": "INCONCLUSIVE", "reason": "Looking up the configured endpoint took too long."},
    ]
