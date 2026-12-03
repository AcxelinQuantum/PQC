"""Customer-journey finding: a default (strict) QGuard service refused a CNSA 2.0 client offering only ML-KEM-1024. Strict now
accepts pure ML-KEM-1024 as well as the hybrids, and still refuses a classical client."""
import pytest

from acxelin_tls import policies, shadow


def test_strict_lists_pure_ml_kem_1024_after_the_hybrids():
    groups = policies.policy("strict").groups.split(":")
    assert groups[-1] == "MLKEM1024" and "X25519MLKEM768" in groups
    assert "MLKEM1024" in shadow.STRICT_GROUPS
    assert shadow.reasons("strict", {"groups": ["MLKEM1024"], "sigalgs": ["mldsa87"], "suites": ["TLS_AES_256_GCM_SHA384"]}) == []


def test_a_default_service_lets_a_cnsa2_client_in_and_refuses_a_classical_one(tmp_path):
    from acxelin_core import tls
    from acxelin_core.pki import CA
    from acxelin_tls.edge import Edge, Route
    from support_tls import REASON
    if REASON:
        pytest.skip(REASON)
    root = CA.init(tmp_path / "root", "Root")
    srv, _ = root.issue("api.example", "server", out=tmp_path / "srv")
    anchor = str(tmp_path / "root" / "ca.crt")
    e = Edge(Route("api", "terminate", "127.0.0.1:0", "127.0.0.1:9", cert=str(srv / "chain.pem"), key=str(srv / "key.pem"))).start()
    try:
        with tls.connect("127.0.0.1", e.port, tls.client_context(policies.policy("cnsa2"), anchor), "api.example", 5) as c:
            assert c.group == "MLKEM1024"
        classical = tls.Policy("classical", "X25519:secp256r1", None, policies.CIPHERSUITES)
        with pytest.raises(tls.TLSError):
            with tls.connect("127.0.0.1", e.port, tls.client_context(classical, anchor), "api.example", 5) as c:
                c.recv(timeout=5)
    finally:
        e.stop(0)
