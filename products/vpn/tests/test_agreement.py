"""IPsec sites agree keys through one module: the same mutual TLS session, message framing and exporter. The
label and context are pinned to what deployed gateways use."""
import inspect

import pytest
from acxelin_core import tls
from acxelin_core.pki import CA

from acxelin_vpn import agreement, controller


def test_labels_and_contexts_are_pinned():
    assert agreement.IPSEC == "EXPORTER-pqcsuite-ipsec-v1"
    assert agreement.ipsec_context("hq.acme", "branch.acme", "0123456789ab") == b"branch.acme|hq.acme|0123456789ab"
    assert (controller.LABEL, controller.context) == (agreement.IPSEC, agreement.ipsec_context)
    assert agreement.TAG.match(agreement.new_tag()) and not agreement.TAG.match("../x")


def test_the_sites_have_no_copy_of_the_agreement_of_their_own():
    for mod in (controller,):
        src = inspect.getsource(mod)
        for own in (".export(", "client_context(", "server_context(", "tls.connect(", "Server("):
            assert own not in src, f"{mod.__name__} does {own} itself"


def test_one_session_gives_both_sides_the_same_keys(tmp_path):
    try:
        tls.lib()
    except tls.OpenSSLUnavailable as e:
        pytest.skip(str(e))
    ca = CA.init(tmp_path / "ca", "VPN Root")
    for name in ("hq.acme", "branch.acme"):
        ca.issue(name, "site", ["127.0.0.1"], out=tmp_path / name)
    got = {}

    def respond(conn, addr):
        msg = agreement.read_line(conn)
        got["responder"] = agreement.ipsec_keys(conn, "hq.acme", agreement.common_name(conn.peer_certificate()), msg["tag"])
        agreement.send(conn, {"ok": True})
    d = lambda n: (tmp_path / n / "chain.pem", tmp_path / n / "key.pem")
    server = agreement.keyring("127.0.0.1:0", *d("hq.acme"), tmp_path / "ca/ca.crt", respond)
    try:
        with agreement.dial(("127.0.0.1", server.port), tmp_path / "ca/ca.crt", *d("branch.acme"), server_name="hq.acme") as conn:
            tag = agreement.new_tag()
            agreement.send(conn, {"v": 1, "site": "branch.acme", "tag": tag})
            mine = agreement.ipsec_keys(conn, "branch.acme", agreement.common_name(conn.peer_certificate()), tag)
            assert agreement.read_line(conn) == {"ok": True}
            assert "MLKEM" in conn.group.upper()
    finally:
        server.stop(1)
    assert len(mine) == 64 and mine == got["responder"]


def test_two_2_0_gateways_report_their_session_as_cnsa_2_0(tmp_path):
    try:
        tls.lib()
    except tls.OpenSSLUnavailable as e:
        pytest.skip(str(e))
    ca = CA.init(tmp_path / "ca", "VPN Root")
    for name in ("hq.acme", "branch.acme"):
        ca.issue(name, "site", ["127.0.0.1"], out=tmp_path / name)
    seen = {}

    def respond(conn, addr):
        agreement.read_line(conn)
        seen["responder"] = agreement.describe(conn)
        agreement.send(conn, {"ok": True})
    d = lambda n: (tmp_path / n / "chain.pem", tmp_path / n / "key.pem")
    server = agreement.keyring("127.0.0.1:0", *d("hq.acme"), tmp_path / "ca/ca.crt", respond)
    try:
        with agreement.dial(("127.0.0.1", server.port), tmp_path / "ca/ca.crt", *d("branch.acme"), server_name="hq.acme") as conn:
            agreement.send(conn, {"v": 1, "site": "branch.acme", "tag": agreement.new_tag()})
            assert agreement.read_line(conn) == {"ok": True}
            seen["initiator"] = agreement.describe(conn)
    finally:
        server.stop(1)
    for side in ("initiator", "responder"):
        assert seen[side] == {"group": "MLKEM1024", "certificate": "ML-DSA-87", "cipher": "TLS_AES_256_GCM_SHA384", "cnsa2": True}, side
