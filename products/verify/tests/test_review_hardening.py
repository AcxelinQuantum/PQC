"""Tests for production-readiness and usability issues found during the QVerify review."""
import json
import os
import pytest

from acxelin_core import openssl, tls
from acxelin_verify import challenge
from acxelin_verify.service import Service


def _write_scope(path, extra=""):
    text = '[targets.lab]\nhost = "lab.test"\naddresses = ["127.0.0.1"]\npolicy = "strict"\ncases = ["classical_only"]\n' + extra
    path.write_text(text, encoding="utf-8")
    if os.name != "nt":
        path.chmod(0o600)
    return path


def test_challenge_without_openssl35_reports_unsupported_and_keeps_approval_and_cooldown(tmp_path, monkeypatch):
    home = tmp_path / "home"
    scope = _write_scope(tmp_path / "scope.toml")
    challenge.approve(home, scope, "lab", minutes=10, runs=1)
    monkeypatch.setattr(openssl, "available", lambda: "OpenSSL 3.5+ not found")

    def fail_context(*a, **k):
        raise openssl.OpenSSLUnavailable("OpenSSL 3.5+ not found")

    monkeypatch.setattr(openssl, "Context", fail_context)
    report = Service({}, {}, home, challenge_scope=scope).gated()("challenge_run", {"target_id": "lab"})
    assert report["verdict"] == "INCONCLUSIVE", report
    assert report["checks"] == [{"check": "tls", "verdict": "UNSUPPORTED", "reason": "OpenSSL 3.5 or newer is required."}]
    assert json.loads((home / "challenge-approvals" / "lab.json").read_text(encoding="utf-8"))["runs"] == 1
    assert not (home / "challenge-last" / "lab").exists()
    assert not (home / "challenge-audit.jsonl").exists()


def test_challenge_broken_platform_roots_does_not_spend_approval_or_crash(tmp_path, monkeypatch):
    home = tmp_path / "home"
    scope = _write_scope(tmp_path / "scope.toml")
    challenge.approve(home, scope, "lab", minutes=10, runs=1)
    monkeypatch.setattr(openssl, "available", lambda: None)
    monkeypatch.setattr(tls, "public_roots", lambda _: (_ for _ in ()).throw(OSError("no roots")))
    report = Service({}, {}, home, challenge_scope=scope).gated()("challenge_run", {"target_id": "lab"})
    assert report["verdict"] == "INCONCLUSIVE", report
    assert report["checks"] == [{"check": "trust", "verdict": "INCONCLUSIVE", "reason": "Configured trust anchors are unavailable."}]
    assert json.loads((home / "challenge-approvals" / "lab.json").read_text(encoding="utf-8"))["runs"] == 1
    assert not (home / "challenge-last" / "lab").exists()
    assert not (home / "challenge-audit.jsonl").exists()


def test_damaged_saved_reports_give_clean_error_instead_of_traceback(tmp_path, capsys):
    from acxelin_verify import cli

    run_id = "b" * 32
    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / f"{run_id}.json").write_text("{damaged", encoding="utf-8")
    (tmp_path / "challenge-reports").mkdir()
    (tmp_path / "challenge-reports" / f"{run_id}.json").write_text('{"incomplete": true}', encoding="utf-8")
    service = Service({}, {}, tmp_path)
    with pytest.raises(ValueError, match="damaged"):
        service.call("verify_result", {"run_id": run_id})
    with pytest.raises(ValueError, match="damaged"):
        challenge.read_result(tmp_path, run_id)
    assert cli.main(["--home", str(tmp_path), "result", run_id]) == 1
    assert cli.main(["--home", str(tmp_path), "challenge-result", run_id]) == 1
    assert "damaged" in capsys.readouterr().err


def test_mcp_https_missing_uvicorn_gives_friendly_message(tmp_path, monkeypatch, capsys):
    from acxelin_verify import cli

    def missing_uvicorn(_):
        raise ModuleNotFoundError("No module named 'uvicorn'", name="uvicorn")

    monkeypatch.setattr(cli, "remote", missing_uvicorn)
    assert cli.main(["mcp-https", "--remote-config", str(tmp_path / "remote.toml")]) == 1
    assert "installer" in capsys.readouterr().err.lower()


def test_endpoint_report_falls_back_to_second_address_when_first_is_unreachable(monkeypatch):
    import socket
    from acxelin_verify import verification as verify

    v6 = (socket.AF_INET6, socket.SOCK_STREAM, 0, ("2001:4860:4860::8888", 443, 0, 0))
    v4 = (socket.AF_INET, socket.SOCK_STREAM, 0, ("93.184.216.34", 443))
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(*v6[:3], "", v6[3]), (*v4[:3], "", v4[3])])
    monkeypatch.setattr(tls, "public_roots", lambda p: p)
    tried = []

    def fake_probe(target, route, ca, groups, schemes=(), cipher=None):
        tried.append(route[3][0])
        if route[3][0] == "2001:4860:4860::8888":
            return None, verify.check("tls", "INCONCLUSIVE", "The ordinary handshake did not complete; the cause is unconfirmed.")
        return {"version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "group": "X25519MLKEM768",
                "signature": "mldsa87", "chain": [], "staple": None}, None

    monkeypatch.setattr(verify, "probe", fake_probe)
    report = verify.endpoint_report(verify.Endpoint("example.com", 443, "example.com"), "observe")
    assert tried[0] == "2001:4860:4860::8888" and "93.184.216.34" in tried
    assert report["address"] == "93.184.216.34"

