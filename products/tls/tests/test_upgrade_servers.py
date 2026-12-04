"""`acxelin-qguard upgrade` beyond nginx: Apache, HAProxy and PostgreSQL edits, and finding every TLS service on the machine.
Measured on real servers with OpenSSL 3.5 (review/hardening): Apache, HAProxy, MariaDB and Redis offer X25519MLKEM768 by default
and stop when a classical list is pinned; PostgreSQL 18 is classical by default (its own ssl_groups default overrides OpenSSL's)."""
import pytest
from acxelin_core import openssl

from acxelin_tls import upgrade

PQ = upgrade.PQ_GROUPS


def edit(server, text):
    return upgrade.SERVERS[server].edit(text, "f")


def test_apache_curves_and_groups_get_ml_kem_first():
    text = "<VirtualHost *:443>\n  SSLOpenSSLConfCmd Curves X25519:prime256v1\n  SSLOpenSSLConfCmd Groups secp384r1\n</VirtualHost>\n"
    out, changes = edit("apache", text)
    assert f"SSLOpenSSLConfCmd Curves {PQ}:X25519:prime256v1" in out and f"SSLOpenSSLConfCmd Groups {PQ}:secp384r1" in out
    assert len(changes) == 2


def test_apache_protocol_lists_without_tls_1_3_get_it():
    out, _ = edit("apache", "SSLProtocol -all +TLSv1.2\n")
    assert "SSLProtocol -all +TLSv1.2 +TLSv1.3" in out
    assert edit("apache", "SSLProtocol all -SSLv3\n")[1] == [], "`all` already includes TLS 1.3"


def test_haproxy_global_and_per_listener_curves():
    text = ("global\n    ssl-default-bind-curves X25519:P-256\n"
            "frontend fe\n    bind :443 ssl crt /etc/ssl/site.pem curves X25519:P-256 alpn h2\n")
    out, changes = edit("haproxy", text)
    assert f"ssl-default-bind-curves {PQ}:X25519:P-256" in out
    assert f"bind :443 ssl crt /etc/ssl/site.pem curves {PQ}:X25519:P-256 alpn h2" in out and len(changes) == 2


def test_postgresql_gets_ssl_groups_even_when_unset_because_its_default_is_classical():
    out, changes = edit("postgresql", "listen_addresses = '*'\nssl = on\n")
    assert out.endswith(f"ssl_groups = '{PQ}:X25519:prime256v1'\t# added by acxelin-qguard upgrade\n") and len(changes) == 1
    out, _ = edit("postgresql", "ssl = on\nssl_groups = 'X25519'   # pinned\n")
    assert f"ssl_groups = '{PQ}:X25519'   # pinned" in out


@pytest.mark.parametrize("text", ["ssl = off\n", "#ssl = on\n", f"ssl = on\nssl_groups = '{PQ}:X25519'\n"])
def test_postgresql_without_tls_or_already_post_quantum_is_left_alone(text):
    assert edit("postgresql", text) == (text, [])


@pytest.mark.parametrize("server", ["apache", "haproxy", "postgresql"])
def test_every_edit_is_idempotent(server):
    text = {"apache": "SSLOpenSSLConfCmd Curves X25519\nSSLProtocol -all +TLSv1.2\n",
            "haproxy": "global\n    ssl-default-bind-curves X25519\n",
            "postgresql": "ssl = on\n"}[server]
    once, _ = edit(server, text)
    assert edit(server, once) == (once, [])


def test_listening_services_come_from_ss_on_linux():
    out = ('LISTEN 0 511 127.0.0.1:9443 0.0.0.0:* users:(("nginx",pid=812,fd=6),("nginx",pid=811,fd=6))\n'
           'LISTEN 0 244 0.0.0.0:5432 0.0.0.0:* users:(("postgres",pid=901,fd=7))\n'
           'LISTEN 0 4096 [::]:443 [::]:* users:(("haproxy",pid=77,fd=9))\n'
           'LISTEN 0 80 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=5,fd=14))\n')
    assert upgrade.parse_ss(out) == [("127.0.0.1", 9443, "nginx"), ("127.0.0.1", 5432, "postgres"), ("127.0.0.1", 443, "haproxy"),
                                     ("127.0.0.53", 53, "systemd-resolve")]


def test_listening_services_come_from_netstat_on_windows():
    net = ("  TCP    0.0.0.0:443            0.0.0.0:0              LISTENING       4120\n"
           "  TCP    127.0.0.1:8902         0.0.0.0:0              LISTENING       77\n"
           "  TCP    [::]:443               [::]:0                 LISTENING       4120\n"
           "  TCP    10.0.0.5:52000         1.2.3.4:443            ESTABLISHED     9\n")
    tasks = '"nginx.exe","4120","Console","1","9,000 K"\n"python.exe","77","Console","1","50,000 K"\n'
    assert upgrade.parse_netstat(net, tasks) == [("127.0.0.1", 443, "nginx"), ("127.0.0.1", 8902, "python")]


@pytest.mark.parametrize("process,group,want", [
    ("nginx", "X25519MLKEM768", "post-quantum"),
    ("nginx", "x25519", "fixable"),
    ("postgres", "x25519", "fixable"),
    ("java", "x25519", "needs-help"),
    ("redis-server", None, "no-tls"),
])
def test_every_service_gets_one_verdict(process, group, want):
    assert upgrade.verdict(process, group if group else None, tls=group is not None) == want


@pytest.mark.skipif(openssl.available() is not None, reason="needs OpenSSL 3.5+ (set ACXELIN_OPENSSL)")
def test_a_tls_1_2_only_server_is_classical_not_no_tls(tmp_path):
    """Public sweep: 30 of 208 well-known sites (mit.edu, hsbc.com, irs.gov...) speak only TLS 1.2, and the TLS 1.3 check
    called them "no TLS". A TLS 1.2 handshake is classical by definition, and must be reported as such."""
    import socket
    import ssl
    import threading
    import datetime as dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - dt.timedelta(1)).not_valid_after(now + dt.timedelta(1)).sign(key, hashes.SHA256()))
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    srv = socket.create_server(("127.0.0.1", 0))

    def serve():
        for _ in range(3):
            try:
                conn, _ = srv.accept()
                with ctx.wrap_socket(conn, server_side=True) as s:
                    s.recv(1)
            except OSError:
                pass
    threading.Thread(target=serve, daemon=True).start()
    group = upgrade.live_group("127.0.0.1", srv.getsockname()[1], "localhost")
    srv.close()
    assert group and "TLS 1.2" in group and "MLKEM" not in group.upper()
    assert upgrade.verdict("nginx", group, tls=True) == "fixable"


def test_a_handshake_without_a_named_group_is_reported_by_what_it_did_negotiate(monkeypatch):
    """Public sweep: swiggy.com, infosys.com and makemytrip.com completed TLS 1.2 with QGuard's client, but OpenSSL names no group
    for that handshake, and the check returned nothing: "no TLS". It now says what was negotiated, and that it is classical."""
    from acxelin_core import tls

    class Conn:
        group, version, cipher = None, "TLSv1.2", "ECDHE-RSA-AES128-GCM-SHA256"

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class Ctx:
        def wrap(self, sock, name, timeout):
            return Conn()

        def close(self):
            pass

    monkeypatch.setattr(tls, "client_context", lambda *a, **k: Ctx())
    monkeypatch.setattr(upgrade, "_open", lambda *a: object())
    group = upgrade.live_group("example.test", 443, "example.test")
    assert group == "TLSv1.2 (ECDHE-RSA-AES128-GCM-SHA256, classical)" and upgrade.verdict("java", group) == "needs-help"


def test_postgresql_before_18_is_not_edited_and_says_what_to_do():
    """PostgreSQL 17 and older have no ssl_groups: adding it would be rejected on reload. Say so instead of trying."""
    text = "ssl = on\n"
    assert upgrade.postgresql_edit(text, "/etc/postgresql/17/main/postgresql.conf") == (text, [])
    assert upgrade.postgresql_edit(text, "/etc/postgresql/18/main/postgresql.conf")[1]
    with pytest.raises(ValueError, match="PostgreSQL 17.*ssl_groups.*18.*QGuard in front"):
        upgrade.postgresql_too_old(["/etc/postgresql/17/main/postgresql.conf"])
