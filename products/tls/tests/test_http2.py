"""HTTP/2: a route with http2 = true offers "h2" in ALPN and relays the decrypted bytes to a target that speaks HTTP/2 without TLS
(h2c, prior knowledge). The edge does not parse HTTP/2, so forwarded headers (an HTTP/1.x rewrite) are refused with it."""
import socket
import threading

import pytest

from acxelin_core import tls
from acxelin_core.pki import CA

from acxelin_tls import policies
from acxelin_tls.edge import Edge, Route, load_config, render_config
from support_tls import REASON

needs_openssl = pytest.mark.skipif(bool(REASON), reason=REASON or "")

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
SETTINGS = b"\x00\x00\x06\x04\x00\x00\x00\x00\x00" + b"\x00\x03\x00\x00\x00\x64"  # SETTINGS_MAX_CONCURRENT_STREAMS = 100
REPLY = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00" + b"\x00\x00\x00\x04\x01\x00\x00\x00\x00"  # the backend's SETTINGS, then its ACK


def recv_exactly(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            break
        data += chunk
    return data


@pytest.fixture
def h2c():
    """A backend that reads what a client sends first and answers with an HTTP/2 SETTINGS frame and a SETTINGS ACK."""
    server = socket.create_server(("127.0.0.1", 0))
    seen = []

    def serve():
        try:
            conn, _ = server.accept()
            with conn:
                conn.settimeout(10)
                seen.append(recv_exactly(conn, len(PREFACE + SETTINGS)))
                conn.sendall(REPLY)
                conn.recv(1)
        except OSError:
            pass  # the test ended first

    threading.Thread(target=serve, daemon=True).start()
    yield server.getsockname()[1], seen
    server.close()


@pytest.fixture
def pki(tmp_path):
    ca = CA.init(tmp_path / "pki", "H2 Root")
    ca.issue("localhost", "server", ["127.0.0.1"], out=tmp_path / "web")
    return tmp_path


def edge(pki, port, **kw):
    return Edge(Route("web", "terminate", "127.0.0.1:0", f"127.0.0.1:{port}", cert=str(pki / "web" / "chain.pem"),
                      key=str(pki / "web" / "key.pem"), **kw)).start()


def exchange(conn):
    conn.sendall(PREFACE + SETTINGS)
    got = b""
    while len(got) < len(REPLY) and (chunk := conn.recv()):
        got += chunk
    return got


def client(pki, offer):
    ctx = tls.client_context(policies.policy("strict"), str(pki / "pki" / "ca.crt"))
    ctx.set_alpn(offer)
    return ctx


@needs_openssl
def test_h2_is_negotiated_and_the_preface_and_settings_reach_the_backend_unchanged(pki, h2c):
    port, seen = h2c
    e = edge(pki, port, http2=True)
    try:
        with tls.connect("127.0.0.1", e.port, client(pki, ["h2", "http/1.1"]), "localhost") as conn:
            assert conn.alpn == "h2"
            assert exchange(conn) == REPLY
        assert seen == [PREFACE + SETTINGS]
    finally:
        e.stop(0)


@needs_openssl
def test_a_client_that_does_not_offer_h2_gets_no_protocol_and_is_relayed_as_before(pki, h2c):
    port, seen = h2c
    e = edge(pki, port, http2=True)
    try:
        with tls.connect("127.0.0.1", e.port, client(pki, ["http/1.1"]), "localhost") as conn:
            assert conn.alpn is None
            assert exchange(conn) == REPLY, "the edge relays whatever the client sends; the target decides what it speaks"
        assert seen == [PREFACE + SETTINGS]
    finally:
        e.stop(0)


@needs_openssl
def test_without_http2_h2_is_not_offered_so_clients_keep_to_http_1_1(pki, h2c):
    port, _ = h2c
    e = edge(pki, port)
    try:
        with tls.connect("127.0.0.1", e.port, client(pki, ["h2", "http/1.1"]), "localhost") as conn:
            assert conn.alpn is None
    finally:
        e.stop(0)


def test_http2_with_forwarded_headers_is_refused_since_the_rewrite_is_http_1_only():
    with pytest.raises(ValueError, match="forwarded_headers.*HTTP/1"):
        Route("web", "terminate", "127.0.0.1:0", "127.0.0.1:1", cert="c", key="k", http2=True, forwarded_headers=True).validate()


def test_http2_is_for_terminate_routes():
    with pytest.raises(ValueError, match="http2"):
        Route("t", "originate", "127.0.0.1:0", "127.0.0.1:1", ca="c", http2=True).validate()


def test_the_setting_is_read_and_written_back(tmp_path):
    conf = tmp_path / "edge.toml"
    conf.write_text('[[edge]]\nname = "web"\nmode = "terminate"\nlisten = "127.0.0.1:8443"\ntarget = "127.0.0.1:8080"\n'
                    'cert = "c.pem"\nkey = "k.pem"\nhttp2 = true\n')
    routes, _ = load_config(conf)
    assert routes[0].http2 and "http2 = true" in render_config(routes, None)


def test_the_edge_command_takes_http2_and_refuses_it_with_forwarded_headers(monkeypatch, capsys):
    from acxelin_tls import cli, edge as edge_module
    made = []

    class Stop(Exception):
        pass

    def fake(route):
        route.validate()
        made.append(route)
        raise Stop
    monkeypatch.setattr(edge_module, "Edge", fake)
    base = ["edge", "--target", "127.0.0.1:8080", "--cert", "c.pem", "--key", "k.pem", "--http2"]
    with pytest.raises(Stop):
        cli.main(base)
    assert made[0].http2
    with pytest.raises(SystemExit) as refused:
        cli.main(base + ["--forwarded-headers"])
    assert refused.value.code == 1 and "http2 cannot go with forwarded_headers" in capsys.readouterr().err
    assert len(made) == 1
