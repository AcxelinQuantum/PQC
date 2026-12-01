"""Fixes from a review: CBOM independent of the console's exports, MCP's workspace, Windows consoles, CNSA 2.0 dates, lenient
inputs and CNSA 2.0 first advice."""
import io
import json
import sys

import pytest

from acxelin_readiness import cli, compliance, console as rc, endpoints, readiness_mcp, workspace
from acxelin_readiness.model import Asset, Detection

RSA = "from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(public_exponent=65537, key_size=2048)\n"


def policies(bom):
    return [p for c in bom["components"] for p in c.get("properties", []) if p["name"] == "acxelin:policy"]


def test_the_console_cbom_carries_no_policy_tags_nobody_asked_for(tmp_path):
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / "keys.py").write_text(RSA)
    a = workspace.scan(tmp_path / "repo", out=tmp_path / "out", collect_exports=True)
    exports = a["mcp_evidence"]
    assert exports["compliance"]["cnsa-2.0"]["violations"], "compliance is still evaluated for every profile"
    assert policies(exports["cbom"]) == []
    assert policies(json.loads((tmp_path / "out" / "cbom.json").read_text())) == []


def test_mcp_uses_the_readiness_home_from_the_environment(tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setenv("ACXELIN_READINESS_HOME", str(tmp_path / "shared"))
    monkeypatch.setattr(readiness_mcp, "run", lambda home, inventory: seen.setdefault("home", home) and 0)
    cli.main(["mcp"])
    assert seen["home"] == tmp_path / "shared"


def test_scan_into_a_redirected_cp1252_console_still_fails_on_findings(tmp_path, monkeypatch):
    repo = tmp_path / "密钥"
    repo.mkdir()
    (repo / "legacy.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    out = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    monkeypatch.setattr(sys, "stdout", out)
    with pytest.raises(SystemExit) as e:
        cli.main(["scan", str(repo), "-o", str(tmp_path / "out"), "--fail-on", "high"])
    assert e.value.code == 2 and out.encoding == "cp1252"


def test_cnsa_2_0_is_overdue_only_after_the_end_of_its_year():
    a = Asset("r", "RSA", "RSA-3072", {"key_size": 3072}, [Detection("RSA", "a.py", 1, "call", "x")], 0.9, tier="high")
    overdue = lambda y: [v["overdue"] for v in compliance.evaluate([a], [], {"profiles": ["cnsa-2.0"], "as_of": y})["violations"]]
    assert overdue(2031) == [False] and overdue(2032) == [True]


def test_a_settings_file_saved_with_a_byte_order_mark_is_read(tmp_path):
    f = tmp_path / ".acxelin-readiness.toml"
    f.write_bytes("﻿rate = 1\n".encode())
    assert workspace.read_settings(f) == {"rate": 1}


def test_watch_keeps_watching_when_the_change_command_cannot_start(tmp_path, capsys):
    repo, out = tmp_path / "repo", tmp_path / "out"
    repo.mkdir()
    (repo / "keys.py").write_text(RSA)
    run = lambda: cli.main(["watch", str(repo), "-o", str(out), "--once", "--home", str(tmp_path / "home"), "--on-change", "no-such-command-xyz"])
    run()
    (repo / "legacy.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    assert run() == 0
    assert "no-such-command-xyz" in capsys.readouterr().err


def test_an_infinite_line_number_from_another_tool_is_no_line():
    assert workspace.line_of(float("inf")) == workspace.line_of(1e400) == 0


@pytest.mark.parametrize("target", ["host.example:0", "https://host.example:0/x", "ssh://host.example:0"])
def test_port_zero_is_refused(target):
    with pytest.raises(ValueError, match="port"):
        endpoints.endpoint(target)


@pytest.mark.parametrize("targets", [[None], ["a.example", 5], [["a.example"]]])
def test_endpoint_targets_must_be_text(targets):
    with pytest.raises(ValueError, match="text"):
        rc.Readiness.targets({"targets": targets})


def test_advice_is_cnsa_2_0_first_and_names_hybrids_as_not_cnsa():
    from acxelin_readiness import examples, remedy
    from acxelin_readiness.catalog import CATALOG
    assert "ML-KEM-1024" in CATALOG["RSA"].replace and "ML-DSA-87" in CATALOG["RSA"].replace
    for name in ("DH", "ECDH", "X25519"):
        assert CATALOG[name].replace.startswith("ML-KEM-1024") and "not CNSA 2.0" in CATALOG[name].replace
    assert CATALOG["MD5"].replace == "SHA-384 or SHA-512" and "ChaCha20" not in CATALOG["RC4"].replace
    assert "ML-KEM-1024" in remedy.KEX["python"] and "ML-DSA-87" in remedy.SIG["c"] and "sha384" in remedy.HASH["python"]
    assert "MLKEM1024" in remedy.CONFIG["nginx"]["kex"] and "not CNSA 2.0" in remedy.CONFIG["sshd"]["kex"]
    md5 = examples.example({"tier": "critical", "algorithm": "MD5", "name": "MD5", "locations": [["a.py", 1]]})
    assert "sha384" in md5["after"]
    ecdh = examples.example({"tier": "high", "algorithm": "ECDH", "name": "X25519", "locations": [["a.py", 1]]})
    assert "MLKEM1024PrivateKey" in ecdh["after"] and "not CNSA 2.0" in ecdh["note"]
    tls = endpoints.outlook([{"target": "a.example:443", "grade": "C", "protocol": "tls", "certificate": None, "group": "X25519"}])
    text = " ".join(a["text"] for a in tls["actions"])
    assert "ML-KEM-1024" in text and "X25519MLKEM768" in text and "not CNSA 2.0" in text and "ChaCha20" not in text
