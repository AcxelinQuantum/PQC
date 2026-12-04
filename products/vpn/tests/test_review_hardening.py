"""Tests for QIPVPN review fixes: console passphrase scrubbing, headless link output, qipvpn update tags, CLI validation and manual."""
import os
from pathlib import Path

import pytest

from acxelin_core import console as core
from acxelin_core.pki import CA
from acxelin_vpn import cli, console, desktop, setup


def test_console_pops_ca_passphrase_from_environment(monkeypatch, tmp_path):
    ca_dir = tmp_path / "ca"
    CA.init(ca_dir, "VPN Root", passphrase=b"s3cret-passphrase")
    monkeypatch.setenv("ACXELIN_VPN_CA_PASSPHRASE", "s3cret-passphrase")
    c = console.VPNConsole(tmp_path / "home", ca_dir)
    assert c.passphrase == b"s3cret-passphrase"
    assert "ACXELIN_VPN_CA_PASSPHRASE" not in os.environ


def test_console_link_exits_nonzero_off_tty_and_updates_use_qipvpn(monkeypatch, tmp_path):
    monkeypatch.setattr(core, "link_running", lambda port, home: None)
    args = type("A", (), {"home": str(tmp_path), "action": "link", "port": 8901, "ca": None, "no_browser": True, "container": False})()
    with pytest.raises(SystemExit) as e:
        console.cmd_console(args)
    assert e.value.code != 0

    console_src = Path(console.__file__).read_text(encoding="utf-8")
    assert 'update.Notice(home, "qipvpn"' in console_src
    assert "console link --port" in console_src

    desktop_src = Path(desktop.__file__).read_text(encoding="utf-8")
    assert 'update.check(folder(), "qipvpn"' in desktop_src
    assert "releases/tag/qipvpn-v" in desktop_src


def test_ca_cli_rejects_nonpositive_days_renew_within_and_expiring():
    for bad in (["ca", "init", "--name", "Root", "--days", "0"],
                ["ca", "issue", "server", "vpn.example", "--days", "-1"],
                ["ca", "maintain", "--renew-within", "0"],
                ["ca", "list", "--expiring", "-5"]):
        with pytest.raises(SystemExit) as e:
            cli.main(bad)
        assert e.value.code == 2


def test_laptop_status_handles_damaged_status_file(tmp_path):
    bad = tmp_path / "qvpn.status.json"
    bad.write_text("{damaged", encoding="utf-8")
    args = type("A", (), {"json": False, "details": False})()
    with pytest.raises(ValueError, match="damaged"):
        cli.laptop_status(bad, args)


def test_cli_setup_and_manual_reflect_standalone_qcertificate_and_current_install():
    assert "QGuard's QCertificate" not in Path(cli.__file__).read_text(encoding="utf-8")
    assert "QGuard's QCertificate" not in Path(setup.__file__).read_text(encoding="utf-8")
    manual = (Path(cli.__file__).resolve().parents[2] / "docs" / "manual.md").read_text(encoding="utf-8")
    assert "acxelin-qguard ca init" not in manual
    assert "QGuard's `ca maintain`" not in manual
    assert "acxelin-qcertificate init" in manual
    assert "install.cmd" in manual
    assert "Unblock-File" not in manual
    assert "acxelin-qipvpn 1.4.0" not in manual
