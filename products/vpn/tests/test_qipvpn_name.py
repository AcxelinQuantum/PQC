"""QVPN is QIPVPN now: acxelin-qipvpn is the command and package; acxelin-qvpn (2.1 and earlier) and acxelin-vpn (1.x) still run
and name the new command."""
import sys
import tomllib
from pathlib import Path

import pytest

from acxelin_vpn import cli

PROJECT = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8"))["project"]


@pytest.mark.parametrize("argv0,old", [("acxelin-vpn", "acxelin-vpn"), ("acxelin-qvpn", "acxelin-qvpn"), ("acxelin-qipvpn", None)])
def test_the_old_commands_still_run_and_name_the_new_one(monkeypatch, capsys, argv0, old):
    monkeypatch.setattr(sys, "argv", [argv0, "--version"])
    with pytest.raises(SystemExit) as e:
        cli.main(["--version"])
    out, err = capsys.readouterr()
    assert e.value.code == 0 and out.startswith("acxelin-qipvpn ")
    assert (f"{old} is now acxelin-qipvpn" in err) == bool(old)


def test_the_package_and_every_command_name():
    assert PROJECT["name"] == "acxelin-qipvpn"
    assert set(PROJECT["scripts"]) == {"acxelin-qipvpn", "acxelin-qvpn", "acxelin-vpn"}
    assert "QIPVPN" in PROJECT["description"]


def test_updates_come_from_qipvpn_releases(monkeypatch):
    from acxelin_core import update
    seen = []
    monkeypatch.setattr(update, "run", lambda prefix, *a, **k: seen.append(prefix) or 0)
    cli.cmd_update(type("A", (), {"check": True, "yes": False})())
    assert seen == ["qipvpn"]
