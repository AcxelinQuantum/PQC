"""Findings of the deep QVerify review, each shown failing before its fix."""
import json
import threading

import pytest

from acxelin_core import openssl
from acxelin_core.pki import CA
from acxelin_verify import challenge, verification as verify
from acxelin_verify.service import Service
from test_challenge import Lab
from test_review_hardening import _write_scope

needs_openssl = pytest.mark.skipif(openssl.available() is not None, reason="requires OpenSSL 3.5+")


@pytest.fixture
def server(tmp_path):
    ca = CA.init(tmp_path / "ca", "Deep review root")
    leaf, _ = ca.issue("lab.test", "server")
    lab = Lab(openssl.Context(True, "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024", cert=leaf / "chain.pem", key=leaf / "key.pem"))
    yield ca, leaf, lab
    lab.close()


@needs_openssl
def test_an_unloadable_scope_ca_stops_a_run_before_any_test_audit_line_or_approval(tmp_path, server, capsys):
    from acxelin_verify import cli

    _, _, lab = server
    garbage = tmp_path / "anchors.pem"
    garbage.write_text("not a certificate", encoding="utf-8")
    home = tmp_path / "home"
    scope = _write_scope(tmp_path / "scope.toml", f'port = {lab.port}\nca = "{garbage.as_posix()}"\n')
    challenge.approve(home, scope, "lab", minutes=10, runs=1)
    out = Service({}, {}, home, challenge_scope=scope).gated()("challenge_run", {"target_id": "lab"})
    assert out["verdict"] == "DENIED" and out["reason"] == "scope_invalid", out
    assert lab.connections == 0
    assert not (home / "challenge-audit.jsonl").exists(), "nothing may be logged as sent"
    assert not (home / "challenge-last" / "lab").exists(), "no cooldown for a run that sent nothing"
    assert json.loads((home / "challenge-approvals" / "lab.json").read_text(encoding="utf-8"))["runs"] == 1
    assert cli.main(["--home", str(home), "--scope", str(scope), "challenge-run", "lab"]) == 1
    assert "anchors.pem" in capsys.readouterr().err
    assert lab.connections == 0


@needs_openssl
@pytest.mark.parametrize("broken", ["ca", "client"])
def test_an_unloadable_ca_or_client_key_is_reported_as_such_not_as_a_failed_handshake(tmp_path, server, broken):
    ca, leaf, lab = server
    garbage = tmp_path / "garbage.pem"
    garbage.write_text("not PEM", encoding="utf-8")
    client = verify.Credential(leaf / "chain.pem", ca.root / "ca.crt", "client", key=garbage) if broken == "client" else None
    target = verify.Endpoint("lab.test", lab.port, "lab.test", garbage if broken == "ca" else ca.root / "ca.crt", client=client,
                             addresses=("127.0.0.1", "127.0.0.2"))
    report = verify.endpoint_report(target, "observe")
    assert report["checks"] == [{"check": "trust", "verdict": "INCONCLUSIVE",
                                 "reason": "The configured trust anchors or client credential could not be loaded."}], report
    assert lab.connections == 0


def test_an_approval_given_while_a_run_spends_one_is_not_overwritten(tmp_path, monkeypatch):
    home = tmp_path / "home"
    scope = _write_scope(tmp_path / "scope.toml")
    challenge.approve(home, scope, "lab", minutes=10, runs=3)
    digest = challenge.targets(scope)[1]
    real, racing = json.loads, []

    def loads(raw, *args, **kwargs):
        if not racing:  # the operator approves again (one run, five minutes) while the run is between its read and its write
            racing.append(threading.Thread(target=challenge.approve, args=(home, scope, "lab"), kwargs={"minutes": 5, "runs": 1}))
            racing[0].start()
            racing[0].join(0.5)
        return real(raw, *args, **kwargs)

    monkeypatch.setattr(challenge.json, "loads", loads)
    challenge.consume(home, "lab", digest)
    racing[0].join(5)
    monkeypatch.undo()
    assert json.loads((home / "challenge-approvals" / "lab.json").read_text(encoding="utf-8"))["runs"] == 1
