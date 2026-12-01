"""2.0 says OpenVPN everywhere a customer looks: doctor checks OpenVPN 2.7 and says how to get it on this OS, the app says so
before Connect, the console invites to OpenVPN, the installers name OpenVPN. WireGuard shows only where a customer still has a
WireGuard gateway or invitation, marked deprecated with the step to move."""
import json
import re
import sys
from pathlib import Path

import pytest
from acxelin_core.pki import CA

from acxelin_vpn import app as app_module, checks, join, openvpn, platforms

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def no_tools(monkeypatch):
    monkeypatch.setattr(checks.shutil, "which", lambda name: None)
    monkeypatch.setattr(openvpn, "find_openvpn", lambda: None)
    monkeypatch.setattr(checks, "_have", lambda module: False)


@pytest.mark.parametrize("system, hint", [("Windows", "https://openvpn.net/community-downloads/"), ("Darwin", "brew install openvpn"),
                                          ("Linux", "apt install openvpn")])
def test_doctor_checks_openvpn_and_says_how_to_get_it_on_this_os(no_tools, monkeypatch, system, hint):
    monkeypatch.setattr(platforms, "system", lambda: system)
    rows = {r["product"]: r for r in checks.prerequisites()}
    assert rows["openvpn"]["level"] == "warn" and "OpenVPN 2.7" in rows["openvpn"]["message"] + rows["openvpn"]["action"]
    assert hint in rows["openvpn"]["action"], rows["openvpn"]
    assert "wireguard" not in rows and "WireGuard" not in json.dumps(list(rows.values())), "no WireGuard on a machine without it"


def test_doctor_names_an_openvpn_that_is_too_old(no_tools, monkeypatch):
    monkeypatch.setattr(openvpn, "find_openvpn", lambda: "/usr/sbin/openvpn")
    monkeypatch.setattr(openvpn, "version", lambda path: (2, 6))
    row = next(r for r in checks.prerequisites() if r["product"] == "openvpn")
    assert row["level"] == "warn" and "2.6" in row["message"] and "too old" in row["message"]
    monkeypatch.setattr(openvpn, "version", lambda path: (2, 7))
    row = next(r for r in checks.prerequisites() if r["product"] == "openvpn")
    assert row["level"] == "ok" and "2.7" in row["message"]


def test_openvpn_version_is_read_from_its_banner(tmp_path, monkeypatch):
    class Done:
        stdout = "OpenVPN 2.7.1 x86_64-pc-linux-gnu [SSL (OpenSSL)] [LZO]\nlibrary versions: OpenSSL 3.5.0\n"
    monkeypatch.setattr(openvpn.subprocess, "run", lambda *a, **k: Done())
    assert openvpn.version("openvpn") == (2, 7)
    monkeypatch.setattr(openvpn.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(OSError("gone")))
    assert openvpn.version("openvpn") is None


def wireguard_invitation(folder):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "bob.acxinvite").write_text(json.dumps({"acxelin_invite": 1, "name": "bob", "enroll": "https://127.0.0.1:1", "ca_fingerprint": "ab" * 32,
                                                      "gateway": "127.0.0.1:7444", "expires": "2099-01-01T00:00:00+00:00"}), encoding="utf-8")
    return folder / "bob.acxinvite"


def test_wireguard_is_checked_only_where_a_wireguard_invitation_or_gateway_is(no_tools, tmp_path, monkeypatch):
    monkeypatch.setattr(checks.Path, "home", lambda: tmp_path)
    assert not checks.wireguard_in_use([])
    wireguard_invitation(tmp_path / ".acxelin-vpn")
    assert checks.wireguard_in_use([])
    rows = {r["product"]: r for r in checks.prerequisites(wireguard=True)}
    wg = rows["wireguard"]
    assert wg["level"] == "warn" and "deprecated" in wg["message"] and "OpenVPN invitation" in wg["action"], wg
    gateway = tmp_path / "gw.toml"
    gateway.write_text('[wireguard]\nname = "x"\n', encoding="utf-8")
    assert checks.wireguard_in_use([gateway], folder=tmp_path / "empty")
    openvpn_gateway = tmp_path / "ovpn.toml"
    openvpn_gateway.write_text('[openvpn]\nname = "x"\n', encoding="utf-8")
    assert not checks.wireguard_in_use([openvpn_gateway], folder=tmp_path / "empty")


def test_join_without_openvpn_says_where_to_get_it(monkeypatch):
    monkeypatch.setattr(join, "administrator", lambda: True)
    monkeypatch.setattr(openvpn, "find_openvpn", lambda: None)
    monkeypatch.setattr(platforms, "system", lambda: "Windows")
    with pytest.raises(ValueError, match=re.escape("https://openvpn.net/community-downloads/")):
        join.preflight("acxelin-qvpn join a.acxinvite", "openvpn")


@pytest.fixture
def ca(tmp_path):
    CA.init(tmp_path / "pki", "VPN Root")
    return CA(tmp_path / "pki")


def test_the_app_says_openvpn_is_missing_before_connect_and_spends_no_invitation(ca, tmp_path, monkeypatch):
    """The window shows the download link as soon as an OpenVPN invitation is open, and Connect refuses before the one-time
    token is used, so installing OpenVPN and connecting again still works."""
    monkeypatch.setattr(openvpn, "find_openvpn", lambda: None)
    monkeypatch.setattr(platforms, "system", lambda: "Windows")
    monkeypatch.setattr(join, "administrator", lambda: True)
    data, _ = join.make(ca, "alice", "https://vpn.acme:9443", "vpn.acme:1194", transport="openvpn", gateway_name="vpn.acme")
    (tmp_path / "home").mkdir()
    (tmp_path / "home" / "alice.acxinvite").write_bytes(data)
    window = app_module.App(tmp_path / "home" / "alice.acxinvite", tmp_path / "home")
    s = window.state()
    assert s["openvpn_missing"] and s["openvpn_download"] == "https://openvpn.net/community-downloads/" and not s.get("deprecated")
    with pytest.raises(ValueError, match="OpenVPN 2.7"):
        window.connect("a good passphrase", "a good passphrase")
    assert "token" in json.loads((tmp_path / "home" / "alice.acxinvite").read_text()), "the invitation is still usable"
    monkeypatch.setattr(openvpn, "find_openvpn", lambda: "C:/Program Files/OpenVPN/bin/openvpn.exe")
    monkeypatch.setattr(openvpn, "version", lambda path: (2, 7))
    window.checked = None
    assert not window.state()["openvpn_missing"]


def test_the_app_marks_a_wireguard_invitation_deprecated_with_the_step_to_move(tmp_path):
    invitation = wireguard_invitation(tmp_path / "home")
    s = app_module.App(invitation, tmp_path / "home").state()
    assert s["invitation"]["transport"] == "wireguard" and "deprecated" in s["deprecated"] and "OpenVPN invitation" in s["deprecated"]
    assert not s.get("openvpn_missing")


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows Run key")
def test_turning_start_at_login_off_removes_the_run_entry(monkeypatch):
    import winreg
    from acxelin_vpn import desktop
    monkeypatch.setattr(desktop, "NAME", "Acxelin VPN test entry")
    desktop.autostart(True)
    assert desktop.autostart()
    desktop.autostart(False)
    assert not desktop.autostart()
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as key:
        with pytest.raises(FileNotFoundError):
            winreg.QueryValueEx(key, "Acxelin VPN test entry")
