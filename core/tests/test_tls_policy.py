"""The TLS mechanism follows whatever policy the caller passes; core defines no policy of its own."""
import threading

import pytest
from acxelin_core import openssl, tls
from acxelin_core.pki import CA

pytestmark = pytest.mark.skipif(openssl.available() is not None, reason="needs OpenSSL 3.5+ (set ACXELIN_OPENSSL)")
SUITES = "TLS_AES_256_GCM_SHA384"


def policy(name, groups, sigalgs="mldsa87:mldsa65:mldsa44", cert_algorithm=None):
    return tls.Policy(name, groups, sigalgs, SUITES, cert_algorithm)


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")
    CA.init(d / "ca", "Core Test CA", passphrase=b"x")
    ca = CA(d / "ca", b"x")
    paths = {}
    for algorithm in ("ML-DSA-65", "ML-DSA-87"):
        out, _ = ca.issue("localhost", "server", names=["localhost"], algorithm=algorithm, out=d / algorithm, passphrase=b"x")
        paths[algorithm] = out
    paths["ca"] = d / "ca" / "ca.crt"
    return paths


def handshake(pki, server_policy, client_policy, algorithm="ML-DSA-65"):
    out = pki[algorithm]
    server = tls.server_context(server_policy, out / "cert.pem", out / "key.pem", key_passphrase=b"x")
    client = tls.client_context(client_policy, pki["ca"])
    import socket
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    box = {}

    def serve():
        try:
            conn = server.wrap(listener.accept()[0], None, 5)
            box["server"] = conn.group
            conn.close()
        except Exception as e:  # noqa: BLE001
            box["error"] = e
    t = threading.Thread(target=serve)
    t.start()
    try:
        with tls.connect("127.0.0.1", listener.getsockname()[1], client, "localhost", timeout=5) as conn:
            return conn.group
    finally:
        t.join(10)
        listener.close()


def test_core_defines_no_named_policy():
    assert not hasattr(tls, "POLICIES") and not hasattr(tls, "PQC_GROUPS") and not hasattr(tls, "policy")


def test_a_policy_has_no_defaults():
    with pytest.raises(TypeError):
        tls.Policy("x", "X25519MLKEM768", None)


def test_the_negotiated_group_follows_the_callers_policies(pki):
    both = policy("both", "X25519MLKEM768:SecP384r1MLKEM1024")
    assert handshake(pki, both, policy("c1", "SecP384r1MLKEM1024")) == "SecP384r1MLKEM1024"
    assert handshake(pki, both, policy("c2", "X25519MLKEM768")) == "X25519MLKEM768"


def test_no_shared_group_means_no_connection(pki):
    with pytest.raises(tls.TLSError):
        handshake(pki, policy("s", "X25519MLKEM768"), policy("c", "SecP384r1MLKEM1024"))


def test_a_certificate_requirement_comes_from_the_policy_not_a_name(pki):
    strict87 = policy("only87", "SecP384r1MLKEM1024", "mldsa87", "ML-DSA-87")
    out = pki["ML-DSA-65"]
    with pytest.raises(tls.TLSError, match="only87.*ML-DSA-87.*ML-DSA-65"):
        tls.server_context(strict87, out / "cert.pem", out / "key.pem", key_passphrase=b"x")
    assert handshake(pki, strict87, strict87, "ML-DSA-87") == "SecP384r1MLKEM1024"


@pytest.fixture(scope="module")
def weak_chain(tmp_path_factory):
    """ML-DSA-87 leaves under an ML-DSA-44 intermediate of an ML-DSA-87 root."""
    d = tmp_path_factory.mktemp("weak")
    root = CA.init(d / "root", "Root 87")
    weak = CA.init(d / "int", "Int 44", algorithm="ML-DSA-44", parent=root)
    server, _ = weak.issue("localhost", "server", names=["localhost"], out=d / "srv")
    client, _ = weak.issue("carol", "client", out=d / "cli")
    good, _ = root.issue("localhost", "server", names=["localhost"], out=d / "good")
    return {"root": d / "root" / "ca.crt", "srv": server, "cli": client, "good": good}


def test_an_ml_dsa_87_only_policy_refuses_a_peer_chain_signed_with_ml_dsa_44(weak_chain):
    only87 = policy("only87", "SecP384r1MLKEM1024", "mldsa87", "ML-DSA-87")
    loose = policy("loose", "SecP384r1MLKEM1024")
    import socket

    def run(server, client):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        box = {}

        def serve():
            try:
                server.wrap(listener.accept()[0], None, 5).close()
            except Exception as e:  # noqa: BLE001
                box["error"] = e
        t = threading.Thread(target=serve)
        t.start()
        try:
            with tls.connect("127.0.0.1", listener.getsockname()[1], client, "localhost", timeout=5):
                t.join(10)
        except tls.TLSError as e:
            box["client"] = e
        t.join(10)
        listener.close()
        return box

    w = weak_chain
    out = run(tls.server_context(loose, w["srv"] / "chain.pem", w["srv"] / "key.pem"), tls.client_context(only87, w["root"]))
    assert "ML-DSA-44" in str(out["client"]) and "only87" in str(out["client"])
    out = run(tls.server_context(only87, w["good"] / "chain.pem", w["good"] / "key.pem", w["root"], True),
              tls.client_context(loose, w["root"], w["cli"] / "chain.pem", w["cli"] / "key.pem"))
    assert "ML-DSA-44" in str(out["error"])
    assert run(tls.server_context(only87, w["good"] / "chain.pem", w["good"] / "key.pem"), tls.client_context(only87, w["root"])) == {}


def test_an_ml_dsa_87_only_policy_refuses_its_own_chain_signed_with_ml_dsa_44(weak_chain):
    only87 = policy("only87", "SecP384r1MLKEM1024", "mldsa87", "ML-DSA-87")
    with pytest.raises(tls.TLSError, match="only87.*ML-DSA-44"):
        tls.server_context(only87, weak_chain["srv"] / "chain.pem", weak_chain["srv"] / "key.pem")
