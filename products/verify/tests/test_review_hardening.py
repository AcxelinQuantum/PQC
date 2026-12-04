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
