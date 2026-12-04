"""2.0 says OpenVPN everywhere a customer looks: doctor checks OpenVPN 2.7 and says how to get it on this OS, the app says so
before Connect, invitations are OpenVPN only, the installers name OpenVPN and where to get it. A 1.x WireGuard invitation or
gateway file is refused in one sentence that says what to do."""
import argparse
import json
import re
import sys
from pathlib import Path

import pytest
from acxelin_core.pki import CA

from acxelin_vpn import app as app_module, checks, cli, join, openvpn, platforms

ROOT = Path(__file__).resolve().parents[1]
UPGRADE = "ask your administrator for a new invitation from the OpenVPN gateway"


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
    assert "wireguard" not in rows and "WireGuard" not in json.dumps(list(rows.values()))


def test_on_windows_doctor_and_the_window_say_openvpn_comes_with_the_setup(no_tools, monkeypatch):
    monkeypatch.setattr(platforms, "system", lambda: "Windows")
    row = next(r for r in checks.prerequisites() if r["product"] == "openvpn")
    assert "included with the Acxelin QIPVPN Setup" in row["action"], row
    assert "It is included with the Acxelin QIPVPN Setup" in (ROOT / "src" / "acxelin_vpn" / "app.html").read_text(encoding="utf-8")
    for system in ("Darwin", "Linux"):
        assert "Setup" not in openvpn.install_hint(system)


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
    """What QVPN 1.x wrote: no transport, a WireGuard key agreement address."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "bob.acxinvite").write_text(json.dumps({"acxelin_invite": 1, "name": "bob", "enroll": "https://127.0.0.1:1", "ca_fingerprint": "ab" * 32,
                                                      "gateway": "127.0.0.1:7444", "server_name": "vpn.acme", "expires": "2099-01-01T00:00:00+00:00",
                                                      "keep_minutes": 15, "token": "0123abcd.secret"}), encoding="utf-8")
    return folder / "bob.acxinvite"


def run(*argv):
    import contextlib
    import io
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), pytest.raises(SystemExit) as e:
        cli.main(list(argv))
    return e.value.code, out.getvalue()


def test_a_1x_wireguard_invitation_is_refused_with_one_sentence_that_says_what_to_do(tmp_path, monkeypatch):
    invitation = wireguard_invitation(tmp_path / "home")
    with pytest.raises(ValueError) as refused:
        join.read(invitation)
    words = str(refused.value)
    assert UPGRADE in words and "WireGuard" in words and words.count(". ") == 0 and "\n" not in words
    s = app_module.App(invitation, tmp_path / "home").state()
    assert s["invitation"] is None and UPGRADE in s["error"]
    with pytest.raises(ValueError, match=re.escape(UPGRADE)):
        app_module.App(folder=tmp_path / "home").load("bob.acxinvite", invitation.read_text())
    monkeypatch.setattr(join, "administrator", lambda: True)
    code, out = run("join", str(invitation), "--no-apply", "--key-passphrase-env", "NO_SUCH_VARIABLE")
    assert code == 1 and UPGRADE in out and out.count("\n") == 1, out
    assert "token" in json.loads(invitation.read_text()) and not (tmp_path / "home" / "bob").exists(), "nothing was enrolled"


def test_a_1x_wireguard_gateway_file_is_refused_with_what_to_do(tmp_path):
    gateway = tmp_path / "gateway.toml"
    gateway.write_text('[wireguard]\nname = "vpn.acme"\nendpoint = "vpn.acme:51820"\nkeyring_listen = "0.0.0.0:7444"\n', encoding="utf-8")
    (level, message), = checks.config(gateway)
    assert level == "fail" and "QVPN 1.x WireGuard gateway" in message
    assert "acxelin-qipvpn setup" in checks.config(gateway)[0].action and "new invitation" in checks.config(gateway)[0].action
    code, out = run("gateway", "--config", str(gateway))
    assert code == 1 and "acxelin-qipvpn setup" in out and "new invitation" in out and out.count("\n") == 1, out
    with pytest.raises(ValueError, match="no \\[site\\] or \\[openvpn\\] section"):
        from acxelin_vpn import inventory
        inventory.cbom([gateway])


def test_join_without_openvpn_says_where_to_get_it(monkeypatch):
    monkeypatch.setattr(join, "administrator", lambda: True)
    monkeypatch.setattr(openvpn, "find_openvpn", lambda: None)
    monkeypatch.setattr(platforms, "system", lambda: "Windows")
    with pytest.raises(ValueError, match=re.escape("https://openvpn.net/community-downloads/")):
        join.preflight("acxelin-qipvpn join a.acxinvite")


@pytest.fixture
def ca(tmp_path):
    CA.init(tmp_path / "pki", "VPN Root")
    return CA(tmp_path / "pki")


def test_the_app_says_openvpn_is_missing_before_connect_and_spends_no_invitation(ca, tmp_path, monkeypatch):
    """The window shows the download link as soon as an invitation is open, and Connect refuses before the one-time token is
    used, so installing OpenVPN and connecting again still works."""
    monkeypatch.setattr(openvpn, "find_openvpn", lambda: None)
    monkeypatch.setattr(platforms, "system", lambda: "Windows")
    monkeypatch.setattr(join, "administrator", lambda: True)
    data, _ = join.make(ca, "alice", "https://vpn.acme:9443", "vpn.acme:1194")
    (tmp_path / "home").mkdir()
    (tmp_path / "home" / "alice.acxinvite").write_bytes(data)
    window = app_module.App(tmp_path / "home" / "alice.acxinvite", tmp_path / "home")
    s = window.state()
    assert s["openvpn_missing"] and s["openvpn_download"] == "https://openvpn.net/community-downloads/" and s["openvpn_in_setup"]
    with pytest.raises(ValueError, match="OpenVPN 2.7"):
        window.connect("a good passphrase", "a good passphrase")
    assert "token" in json.loads((tmp_path / "home" / "alice.acxinvite").read_text()), "the invitation is still usable"
    monkeypatch.setattr(openvpn, "find_openvpn", lambda: "C:/Program Files/OpenVPN/bin/openvpn.exe")
    monkeypatch.setattr(openvpn, "version", lambda path: (2, 7))
    window.checked = None
    assert not window.state()["openvpn_missing"]


def test_invite_is_openvpn_only_and_names_the_gateway(ca, tmp_path):
    out = tmp_path / "alice.acxinvite"
    assert run("invite", "alice", "--dir", str(ca.root), "--enroll", "https://vpn.acme:9443", "--gateway", "vpn.acme:1194", "--out", str(out))[0] == 0
    inv = json.loads(out.read_text())
    assert (inv["transport"], inv["gateway_name"]) == ("openvpn", "vpn.acme") and "server_name" not in inv and "keep_minutes" not in inv
    named = tmp_path / "bob.acxinvite"
    assert run("invite", "bob", "--dir", str(ca.root), "--enroll", "https://vpn.acme:9443", "--gateway", "203.0.113.5:1194",
               "--server-name", "gw.acme", "--out", str(named))[0] == 0
    assert json.loads(named.read_text())["gateway_name"] == "gw.acme"
    old = tmp_path / "carol.acxinvite"
    code, text = run("invite", "carol", "--dir", str(ca.root), "--enroll", "https://vpn.acme:9443", "--gateway", "vpn.acme:7444",
                     "--transport", "wireguard", "--out", str(old))
    assert code == 2 and "--transport" in text and not old.exists(), "there is no WireGuard invitation to make"


def test_help_and_pages_never_mention_wireguard(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    assert "wireguard" not in capsys.readouterr().out.lower()
    assert "wireguard" not in cli.START.lower()
    commands = [a for a in cli.parser()._actions if isinstance(a, argparse._SubParsersAction)][0].choices
    for name, sub in commands.items():
        assert "wireguard" not in sub.format_help().lower(), name
    for page in ("app.html", "console.html"):
        assert "wireguard" not in (ROOT / "src" / "acxelin_vpn" / page).read_text(encoding="utf-8").lower(), page


def packaging():
    import importlib.util
    spec = importlib.util.spec_from_file_location("qvpn_packaging_build", ROOT / "packaging" / "build.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_windows_setup_bundles_openvpns_own_installer_and_the_others_say_how_to_get_it():
    build = packaging()
    text = (ROOT / "packaging" / "build.py").read_text(encoding="utf-8")
    url, sha = build.OPENVPN_MSI
    assert url.startswith("https://swupdate.openvpn.org/community/releases/OpenVPN-2.7.") and url.endswith("-amd64.msi")
    assert re.fullmatch(r"[0-9a-f]{64}", sha) and re.fullmatch(r"[0-9a-f]{64}", build.OPENVPN_SOURCE[1])
    iss = build.ISS.format(version="2.0.0", out="o", icon="i", bundle="b", openvpn="v", openvpn_version=build.OPENVPN,
                           openvpn_features=build.OPENVPN_FEATURES)
    assert 'Source: "v\\OpenVPN.msi"; Flags: dontcopy' in iss, "the MSI is only unpacked when it is run"
    assert f"/qn /norestart ADDLOCAL={build.OPENVPN_FEATURES}" in iss and "msiexec.exe" in iss
    assert "(MS < $00020007)" in iss and "ShouldSkipPage" in iss, "run, and shown, only when OpenVPN 2.7 or newer is missing"
    assert "OpenVPN''s own installer, unchanged and signed" in iss and "GNU GPL version 2" in iss
    assert 'DestDir: "{app}\\OpenVPN"' in iss, "its licence and source offer are installed"
    assert "GNU General Public License version 2" in build.OPENVPN_NOTICE and build.OPENVPN_SOURCE[0] in build.OPENVPN_NOTICE
    assert set(build.OPENVPN_FEATURES.split(",")) == {"OpenVPN", "Drivers", "Drivers.OvpnDco", "Drivers.TAPWindows6"}
    depends = next(line for line in text.splitlines() if "Depends:" in line)
    assert "openvpn (>= 2.7)" in depends and "wireguard" not in depends.lower()
    assert "wireguard" not in text.lower() and "brew install openvpn" in text and "OpenVPN is not" in text, "macOS and Linux say how to get it"


def test_a_download_that_is_not_the_pinned_file_stops_the_build(tmp_path, monkeypatch):
    import hashlib
    import io
    build = packaging()
    monkeypatch.setattr(build, "BUILD", tmp_path)
    served = {"body": b"a tampered installer"}
    monkeypatch.setattr(build.urllib.request, "urlopen", lambda url, timeout: io.BytesIO(served["body"]))
    with pytest.raises(SystemExit, match="is not the pinned file"):
        build.fetch("https://example.invalid/OpenVPN.msi", hashlib.sha256(b"the real one").hexdigest())
    assert not (tmp_path / "downloads" / "OpenVPN.msi").exists(), "the wrong file is not kept"
    (tmp_path / "downloads" / "OpenVPN.msi").write_bytes(b"swapped in the build folder")
    served["body"] = b"the real one"
    assert build.fetch("https://example.invalid/OpenVPN.msi", hashlib.sha256(b"the real one").hexdigest()).read_bytes() == b"the real one"

    def offline(url, timeout):
        raise OSError("no network")
    monkeypatch.setattr(build.urllib.request, "urlopen", offline)
    with pytest.raises(SystemExit, match="could not download .*cannot be built without it"):
        build.fetch("https://example.invalid/other.msi", "0" * 64)


def test_the_setup_carries_openvpns_licence_from_the_pinned_source(tmp_path, monkeypatch):
    import hashlib
    import io
    import tarfile
    build = packaging()
    monkeypatch.setattr(build, "BUILD", tmp_path)
    source = io.BytesIO()
    with tarfile.open(fileobj=source, mode="w:gz") as t:
        for name, body in (("COPYING", b"OpenVPN license: GPL version 2"), ("COPYRIGHT.GPL", b"GNU GENERAL PUBLIC LICENSE")):
            info = tarfile.TarInfo(f"openvpn-{build.OPENVPN}/{name}")
            info.size = len(body)
            t.addfile(info, io.BytesIO(body))
    files = {"OpenVPN.msi": b"msi", "openvpn.tar.gz": source.getvalue()}
    monkeypatch.setattr(build, "OPENVPN_MSI", ("https://x.invalid/OpenVPN.msi", hashlib.sha256(files["OpenVPN.msi"]).hexdigest()))
    monkeypatch.setattr(build, "OPENVPN_SOURCE", ("https://x.invalid/openvpn.tar.gz", hashlib.sha256(files["openvpn.tar.gz"]).hexdigest()))
    monkeypatch.setattr(build.urllib.request, "urlopen", lambda url, timeout: io.BytesIO(files[url.full_url.rsplit("/", 1)[1]]))
    out = build.openvpn_files()
    assert (out / "OpenVPN.msi").read_bytes() == b"msi"
    assert (out / "licence" / "COPYING").read_bytes() == b"OpenVPN license: GPL version 2"
    assert (out / "licence" / "COPYRIGHT.GPL").read_bytes() == b"GNU GENERAL PUBLIC LICENSE"
    assert "Source code" in (out / "licence" / "OpenVPN-NOTICE.txt").read_text(encoding="utf-8")


def test_uninstall_removes_the_launcher_and_the_login_entry():
    for script, flag in (("install.ps1", "if ($Uninstall)"), ("install.sh", '"--uninstall"')):
        text = (ROOT / script).read_text(encoding="utf-8")
        block = text[text.index(flag):text.index("exit 0", text.index(flag))]
        assert "desktop --remove-launcher" in block and "--start-at-login off" in block, script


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


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows Run key")
def test_removing_the_command_line_copy_keeps_the_setup_apps_login_entry(monkeypatch):
    """The Windows Setup's app and install.ps1's copy share the Run entry's name: `install.cmd -Uninstall` turned start at login
    off and so deleted the Setup app's entry, which then no longer started at login. Only an entry that starts this copy goes."""
    import winreg
    from acxelin_vpn import desktop
    monkeypatch.setattr(desktop, "NAME", "Acxelin VPN test entry")
    run = r"Software\Microsoft\Windows\CurrentVersion\Run"
    setup_app = r'"C:\Program Files\Acxelin VPN\Acxelin VPN.exe" desktop --background'
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, run) as key:
        winreg.SetValueEx(key, desktop.NAME, 0, winreg.REG_SZ, setup_app)
    try:
        desktop.autostart(False)
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, run) as key:
            assert winreg.QueryValueEx(key, desktop.NAME)[0] == setup_app
    finally:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, run, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, desktop.NAME)
