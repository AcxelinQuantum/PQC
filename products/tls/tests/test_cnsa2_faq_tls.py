"""`cnsa2` follows the NSA's CNSA 2.0 FAQ (ver. 2.2, October 2026, p. 28): a hybrid counts as CNSA 2.0 only where NSA named it, and
it names no TLS hybrid. So the edge offers and accepts pure ML-KEM-1024 only, and shadow mode says a hybrid-only client would be refused."""
from acxelin_tls import policies, shadow


def test_cnsa2_offers_pure_ml_kem_1024_only():
    p = policies.policy("cnsa2")
    assert p.groups == "MLKEM1024" and (p.sigalgs, p.ciphersuites) == ("mldsa87", "TLS_AES_256_GCM_SHA384")


def test_shadow_says_a_client_offering_only_the_p_384_hybrid_would_be_refused():
    hybrid = {"groups": ["SecP384r1MLKEM1024"], "sigalgs": ["mldsa87"], "suites": ["TLS_AES_256_GCM_SHA384"]}
    assert any("ML-KEM-1024" in r for r in shadow.reasons("cnsa2", hybrid))
    assert shadow.reasons("cnsa2", hybrid | {"groups": ["SecP384r1MLKEM1024", "MLKEM1024"]}) == []


def test_a_cnsa2_edge_refuses_chains_with_an_ml_dsa_44_link(tmp_path, caplog):
    import logging

    import pytest
    from acxelin_core import tls
    from acxelin_core.pki import CA
    from acxelin_tls.edge import Edge, Route
    from support_tls import REASON, wait
    if REASON:
        pytest.skip(REASON)
    root = CA.init(tmp_path / "root", "Root 87")
    weak = CA.init(tmp_path / "int", "Int 44", algorithm="ML-DSA-44", parent=root)
    srv, _ = root.issue("cn87", "server", out=tmp_path / "srv")
    weak_srv, _ = weak.issue("cn87", "server", out=tmp_path / "weak_srv")
    cli, _ = weak.issue("carol", "client", out=tmp_path / "cli")
    anchor = str(tmp_path / "root" / "ca.crt")
    with pytest.raises(tls.TLSError, match="cnsa2.*ML-DSA-44"):
        Edge(Route("w", "terminate", "127.0.0.1:0", "127.0.0.1:9", policy="cnsa2", cert=str(weak_srv / "chain.pem"),
                   key=str(weak_srv / "key.pem"))).start()
    e = Edge(Route("m", "terminate", "127.0.0.1:0", "127.0.0.1:9", policy="cnsa2", cert=str(srv / "chain.pem"), key=str(srv / "key.pem"),
                   ca=anchor, require_client_cert=True)).start()
    try:
        attacker = tls.Policy("any-chain", "MLKEM1024", "mldsa87", "TLS_AES_256_GCM_SHA384")
        ctx = tls.client_context(attacker, anchor, str(cli / "chain.pem"), str(cli / "key.pem"))
        with caplog.at_level(logging.WARNING), tls.connect("127.0.0.1", e.port, ctx, "cn87", 5) as c:
            assert c.recv(timeout=5) == b""
        assert wait(lambda: any("ML-DSA-44" in r.getMessage() for r in caplog.records))
    finally:
        e.stop(0)


def test_new_keys_default_to_ml_dsa_87_and_fingerprints_are_sha_384():
    import inspect
    from acxelin_tls import acme
    from acxelin_tls.cli import _tour, parser
    p = parser()
    assert p.parse_args(["ca", "issue", "server", "web.example"]).algorithm == "ML-DSA-87"
    assert p.parse_args(["ca", "csr", "web.example"]).algorithm == "ML-DSA-87"
    assert inspect.signature(acme.make_csr).parameters["algorithm"].default == "ML-DSA-87"
    sources = inspect.getsource(_tour) + inspect.getsource(__import__("acxelin_tls.ca_commands", fromlist=["x"]))
    assert "ML-DSA-65" not in sources and "SHA-256 fingerprint" not in sources


def test_every_policy_prefers_aes_256_and_cnsa2_allows_nothing_else(tmp_path):
    import pytest
    from acxelin_core import tls
    from acxelin_core.pki import CA
    from acxelin_core.server import Server
    from support_tls import REASON
    for name, p in policies.POLICIES.items():
        assert p.ciphersuites.split(":")[0] == "TLS_AES_256_GCM_SHA384", name
    assert policies.policy("cnsa2").ciphersuites == "TLS_AES_256_GCM_SHA384"
    if REASON:
        pytest.skip(REASON)
    ca = CA.init(tmp_path / "pki", "Root")
    out, _ = ca.issue("localhost", "server", out=tmp_path / "srv")
    for name in ("strict", "transition"):
        srv = Server(("127.0.0.1", 0), lambda: tls.server_context(policies.policy(name), out / "chain.pem", out / "key.pem"), lambda c, a: c.recv(timeout=5))
        srv.start()
        try:
            with tls.connect("127.0.0.1", srv.port, tls.client_context(policies.policy(name), tmp_path / "pki" / "ca.crt"), "localhost", 5) as c:
                assert c.cipher == "TLS_AES_256_GCM_SHA384", name
        finally:
            srv.stop(1)
