"""Tests for production-readiness and usability issues found during the QReadiness review."""
import pytest

from acxelin_readiness import cli, workspace
from acxelin_readiness.detectors import tls


@pytest.mark.parametrize("line", [
    "shelf_life = true",
    "migration = false",
    "crqc_year = true",
    "threshold = true",
    "threshold = 1.5",
    "threshold = -0.1",
    "shelf_life = -1",
    "migration = -2",
    "threshold = nan",
    "shelf_life = inf",
])
def test_read_settings_refuses_booleans_and_out_of_range_numbers(tmp_path, line):
    cfg = tmp_path / ".acxelin-readiness.toml"
    cfg.write_text(line + "\n", encoding="utf-8")
    with pytest.raises(workspace.SettingsError):
        workspace.read_settings(cfg)


@pytest.mark.parametrize("args", [
    ["scan", "--threshold", "1.5"],
    ["scan", "--threshold", "nan"],
    ["scan", "--shelf-life", "-1"],
    ["scan", "--migration", "-1"],
    ["grade", "example.com:443", "--timeout", "0"],
    ["grade", "example.com:443", "--timeout", "-2"],
    ["grade", "example.com:443", "--timeout", "nan"],
    ["report", "--targets", "example.com:443", "--timeout", "0"],
])
def test_cli_refuses_invalid_numeric_options_up_front(args):
    with pytest.raises(SystemExit) as exc:
        cli.main(args)
    assert exc.value.code not in (0, None)


def test_scan_validates_tls_and_ssh_targets_before_scanning(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    for bad in ("example.com:0", "coaps://sensor.example", "example.com:70000"):
        with pytest.raises(SystemExit) as exc:
            cli.main(["scan", str(repo), "--tls", bad, "-o", str(tmp_path / "out")])
        assert isinstance(exc.value.code, str) and "acxelin-qreadiness:" in exc.value.code
    with pytest.raises(ValueError):
        tls._split("example.com:0", 443)
    with pytest.raises(ValueError):
        tls._split("example.com:70000", 443)


def test_mcp_https_missing_dependency_and_oserror_give_plain_messages(tmp_path, monkeypatch):
    from acxelin_readiness import readiness_mcp

    def missing_uvicorn(_):
        raise ModuleNotFoundError("No module named 'uvicorn'", name="uvicorn")

    monkeypatch.setattr(readiness_mcp, "remote", missing_uvicorn)
    with pytest.raises(SystemExit) as exc:
        cli.main(["mcp-https", "--remote-config", str(tmp_path / "remote.toml")])
    assert "installer" in str(exc.value.code).lower()

    def missing_file(_):
        raise FileNotFoundError(2, "No such file or directory", str(tmp_path / "remote.toml"))

    monkeypatch.setattr(readiness_mcp, "remote", missing_file)
    with pytest.raises(SystemExit) as exc:
        cli.main(["mcp-https", "--remote-config", str(tmp_path / "remote.toml")])
    assert "remote.toml" in str(exc.value.code)


def test_update_honours_acxelin_readiness_home(tmp_path, monkeypatch):
    from acxelin_core import update

    seen = {}
    monkeypatch.setenv("ACXELIN_READINESS_HOME", str(tmp_path / "custom-home"))
    monkeypatch.setattr(update, "run", lambda product, ver, home, *rest: seen.update(home=home) or 0)
    assert cli.main(["update", "--check"]) == 0
    assert seen["home"] == tmp_path / "custom-home"


def test_scan_recognises_uppercase_github_scheme(monkeypatch):
    from acxelin_readiness import remote

    called = {}
    monkeypatch.setattr(remote, "fetch", lambda url, dest, token=None: called.update(url=url) or (_ for _ in ()).throw(ValueError("stop")))
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", "HTTPS://github.com/acme/demo"])
    assert called.get("url") == "HTTPS://github.com/acme/demo"
    assert "stop" in str(exc.value.code)


def test_watch_reports_damaged_previous_cbom_cleanly(tmp_path):
    repo, out = tmp_path / "repo", tmp_path / "out"
    repo.mkdir()
    out.mkdir()
    (repo / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    (out / "cbom.json").write_text("{truncated", encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        cli.main(["watch", str(repo), "-o", str(out), "--once", "--home", str(tmp_path / "home")])
    assert "cbom.json" in str(exc.value.code)


def test_console_browse_returns_resolved_home_path(tmp_path, monkeypatch):
    from pathlib import Path
    from acxelin_readiness import console

    real_home = tmp_path / "real-home"
    real_home.mkdir()
    fake_unresolved = tmp_path / "link-home"

    class FakeHome(type(Path())):
        def resolve(self, strict=False):
            return real_home

    monkeypatch.setattr(console.Path, "home", classmethod(lambda cls: FakeHome(fake_unresolved)))
    page = console.Readiness(tmp_path / "console-home")
    status, data = page.browse({})
    assert status == 200
    assert data["home"] == str(real_home)


def test_mcp_run_accepts_ipv6_and_tls_schemes_and_refuses_ssh(tmp_path, monkeypatch):
    from acxelin_readiness import readiness_mcp

    captured = {}

    def fake_tools(home, allowed=None):
        captured["allowed"] = allowed
        return type("T", (), {"call": lambda self, *a: {}})()

    monkeypatch.setattr(readiness_mcp, "Tools", fake_tools)
    monkeypatch.setattr(readiness_mcp, "run_stdio", lambda *a, **k: None)
    readiness_mcp.run(tmp_path / "home", ["v6=[::1]:8443", "mail=smtp://mx.example.com", "mqtt=mqtts://broker.example.com"])
    assert captured["allowed"] == {"v6": "[::1]:8443", "mail": "smtp://mx.example.com", "mqtt": "mqtts://broker.example.com"}
    with pytest.raises(ValueError):
        readiness_mcp.run(tmp_path / "home", ["bad=ssh://bastion.example.com"])


def test_doctor_reports_version_and_optional_capabilities(capsys, monkeypatch):
    from acxelin_core import openssl

    monkeypatch.setattr(openssl, "available", lambda: None)
    assert cli.main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "acxelin-qreadiness " in out
    assert "AWS KMS and ACM scanning (boto3):" in out
    assert "customer-hosted MCP over HTTPS:" in out


def test_dockerfile_action_and_manual_match_shipped_features():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    dockerfile = (root / "deploy/Dockerfile").read_text(encoding="utf-8")
    assert "[crawler,aws,mcp]" in dockerfile
    action = (root / "action.yml").read_text(encoding="utf-8")
    assert "[crawler]" in action
    assert "steps.scan.outputs.code == '0' || steps.scan.outputs.code == '2'" in action
    manual = (root / "docs/manual.md").read_text(encoding="utf-8")
    assert "install.cmd" in manual and "Unblock-File" not in manual
    assert 'pip install "acxelin-qreadiness[aws]"' not in manual
    assert "Appearance" in manual
    assert "--config" in manual.split("### Scheduled scans")[1].split("## 7.")[0]



