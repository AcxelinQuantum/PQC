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
