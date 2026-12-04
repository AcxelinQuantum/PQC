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


def test_config_and_scope_errors_name_offending_entries_and_options(tmp_path):
    from acxelin_verify.service import load

    inv = tmp_path / "verify.toml"
    inv.write_text('[endpoints.payments]\nhost = "api.example.com"\nbad_key = true\n', encoding="utf-8")
    with pytest.raises(ValueError, match="payments.*bad_key|bad_key.*payments"):
        load(inv)
    inv.write_text('[endpoints.payments]\nhost = "api.example.com"\naddresses = ["not-an-ip"]\n', encoding="utf-8")
    with pytest.raises(ValueError, match="payments"):
        load(inv)
    inv.write_text('[credentials.c1]\npurpose = "client"\nidentity = "x.example"\ncert = "c.pem"\nca = "a.pem"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="c1"):
        load(inv)
    scope = tmp_path / "scope.toml"
    scope.write_text('[targets.edge]\nhost = "lab.test"\naddresses = ["127.0.0.1"]\npolicy = "strict"\ncases = ["nope"]\n', encoding="utf-8")
    if os.name != "nt":
        scope.chmod(0o600)
    with pytest.raises(ValueError, match="edge.*nope|nope.*edge"):
        challenge.targets(scope)


def test_cli_help_lists_subcommands_and_inventory_command_lists_ids(tmp_path, capsys):
    from acxelin_verify import cli

    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0
    help_text = capsys.readouterr().out
    for cmd in ("endpoint", "credential", "inventory", "challenge-cases", "challenge-run", "doctor"):
        assert f"  {cmd}" in help_text, help_text

    (tmp_path / "verify.toml").write_text('[endpoints.public]\nhost = "example.com"\n', encoding="utf-8")
    _write_scope(tmp_path / "challenge-scope.toml")
    assert cli.main(["--home", str(tmp_path), "inventory"]) == 0
    out = capsys.readouterr().out
    assert "public" in out and "lab" in out
    assert cli.main(["--home", str(tmp_path), "inventory", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["endpoints"] == ["public"] and data["challenge_targets"][0]["target_id"] == "lab"


def test_cli_unknown_ids_and_text_evidence_are_helpful(tmp_path, capsys):
    from acxelin_verify import cli

    (tmp_path / "verify.toml").write_text('[endpoints.public]\nhost = "example.com"\n', encoding="utf-8")
    _write_scope(tmp_path / "challenge-scope.toml")
    assert cli.main(["--home", str(tmp_path), "endpoint", "typo", "--policy", "strict"]) == 1
    err = capsys.readouterr().err
    assert "typo" in err and "public" in err
    assert cli.main(["--home", str(tmp_path), "challenge-cases", "typo"]) == 1
    err = capsys.readouterr().err
    assert "typo" in err and "lab" in err

    run_id = "c" * 32
    (tmp_path / "reports").mkdir()
    sample = {
        "verdict": "FAIL",
        "summary": "FAIL: An observed result violates the policy.",
        "run_id": run_id,
        "checks": [
            {"check": "group", "verdict": "FAIL", "reason": "Group mismatch.", "negotiated": "X25519", "required": ["X25519MLKEM768"]},
            {"check": "signature", "verdict": "FAIL", "reason": "Compared signature.", "scheme": "ecdsa_secp256r1_sha256"},
            {"check": "certificate_profile", "verdict": "FAIL", "reason": "Compared leaf key.", "key_name": "ECDSA (EC public key)"},
            {"check": "cipher", "verdict": "FAIL", "reason": "Compared cipher.", "cipher": "TLS_AES_128_GCM_SHA256", "required": "TLS_AES_256_GCM_SHA384"},
        ],
    }
    (tmp_path / "reports" / f"{run_id}.json").write_text(json.dumps(sample), encoding="utf-8")
    assert cli.main(["--home", str(tmp_path), "result", run_id]) == 2
    out = capsys.readouterr().out
    assert "X25519" in out and "ecdsa_secp256r1_sha256" in out and "ECDSA (EC public key)" in out and "TLS_AES_128_GCM_SHA256" in out


def test_verify_docs_and_example_configs_are_consistent_and_loadable():
    from pathlib import Path
    from acxelin_verify.service import load

    root = Path(__file__).resolve().parents[1]
    assert load(root / "config/verify.example.toml")[0]["public"].host == "example.com"
    scope_text = (root / "config/challenge-scope.example.toml").read_text(encoding="utf-8")
    assert "[targets.example]" in scope_text
    manual = (root / "docs/manual.md").read_text(encoding="utf-8")
    assert "## Inventory" in manual
    assert "SHA256SUMS" in manual and "install.cmd" in manual and "--owner AcxelinQuantum" in manual
    assert "120" in manual and "cooldown" in manual and "scope_invalid" in manual
    assert "acxelin-qverify inventory" in manual
    readme = (root / "README.md").read_text(encoding="utf-8")
    assert "120" in readme and "verify.toml" in readme and "acxelin-qverify inventory" in readme



