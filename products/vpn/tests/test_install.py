"""The built-wheel install test: Acxelin QIPVPN's wheels installed into a fresh environment outside the repository, with no index
and no editable installs, then a CA, an invitation and the console from the installed copy. Slow; runs when
ACXELIN_INSTALL_TEST=1 (always in CI)."""
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import venv
from pathlib import Path

import pytest
from acxelin_vpn import __version__

ROOT = Path(__file__).resolve().parents[3]
pytestmark = pytest.mark.skipif(os.environ.get("ACXELIN_INSTALL_TEST") != "1", reason="set ACXELIN_INSTALL_TEST=1")


def test_wheels_install_alone_and_the_product_works(tmp_path):
    sys.path.insert(0, str(ROOT / "tools"))
    from wheelhouse import build
    house = build("vpn", tmp_path / "wheelhouse", "[vpn]")
    env_dir = tmp_path / "env"
    venv.create(env_dir, with_pip=True)
    bin_ = env_dir / ("Scripts" if os.name == "nt" else "bin")
    clean = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "VIRTUAL_ENV")}
    run = lambda *cmd: subprocess.run(cmd, cwd=tmp_path, env=clean, capture_output=True, text=True, check=True)
    run(str(bin_ / "python"), "-m", "pip", "install", "--quiet", "--no-index", "--find-links", str(house), "acxelin-qipvpn[vpn]")
    installed = {d["name"].lower(): d for d in json.loads(run(str(bin_ / "python"), "-m", "pip", "list", "--format", "json", "-v").stdout)}
    assert {"acxelin-qipvpn", "acxelin-core", "vici"} <= set(installed)
    assert not any("editable_project_location" in d for d in installed.values())
    assert not set(installed) & {"acxelin-qreadiness", "acxelin-qguard"}
    cli = str(bin_ / "acxelin-qipvpn")
    assert run(cli, "--version").stdout.strip() == f"acxelin-qipvpn {__version__}"
    doctor = subprocess.run([cli, "doctor", "--json"], cwd=tmp_path, env=clean, capture_output=True, text=True)
    assert doctor.returncode in (0, 3), doctor.stderr  # 3: this machine's OpenSSL is older than 3.5, and doctor says so
    assert json.loads(doctor.stdout)["checks"][0]["product"] == "key agreement"
    pki = tmp_path / "pki"
    run(cli, "ca", "init", "--name", "Wheel VPN Root", "--dir", str(pki), "--no-encrypt")
    run(cli, "ca", "issue", "server", "vpn.example.invalid", "--dir", str(pki), "--out", str(tmp_path / "gw"))
    run(cli, "invite", "alice", "--dir", str(pki), "--enroll", "https://ca.example.invalid:9443", "--gateway", "vpn.example.invalid:7443",
        "--out", str(tmp_path / "alice.acxinvite"))
    assert (tmp_path / "alice.acxinvite").stat().st_size > 100
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = subprocess.Popen([cli, "console", "--no-browser", "--port", str(port), "--home", str(tmp_path / "home")], cwd=tmp_path, env=clean,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                page = urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2).read().decode()
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise AssertionError("the console did not start")
        assert "Acxelin QIPVPN" in page and "data:font/woff2;base64," in page and "sessionStorage" in page
        with pytest.raises(urllib.error.HTTPError) as refused:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=2)
        assert refused.value.code == 401
    finally:
        server.terminate()
        server.wait(10)


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Console:
    """The installed console as a person runs it, reached the way the console's own link command does (its token, a ticket, a session)."""

    def __init__(self, command, home, env):
        self.port, self.home = free_port(), home
        self.proc = subprocess.Popen([*command, "console", "--no-browser", "--port", str(self.port), "--home", str(home)], env=env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=home.parent)
        from acxelin_core.console import _ticket
        for _ in range(300):
            try:
                ticket = _ticket(self.port, (home / "console.token").read_text().strip())
                break
            except (OSError, ValueError, KeyError):
                time.sleep(0.2)
        else:
            raise AssertionError("the installed console did not start")
        self.token = self.call("session", {"ticket": ticket}, auth=False)[1]["token"]

    def call(self, path, body=None, auth=True):
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        h = {"Host": f"127.0.0.1:{self.port}", "Content-Type": "application/json"} | ({"Authorization": f"Bearer {self.token}"} if auth else {})
        c.request("GET" if body is None else "POST", f"/api/{path}", None if body is None else json.dumps(body), h)
        r = c.getresponse()
        return r.status, json.loads(r.read() or b"{}")


def test_reinstalling_over_a_running_console_stops_it_and_keeps_its_settings(tmp_path):
    """The upgrade a customer does: install, use the console, run the installer again while the console runs. The installer closes
    the running console (it would keep serving the old code), the new install answers, and the console's CA and settings stay."""
    script = ROOT / "products" / "vpn" / ("install.ps1" if os.name == "nt" else "install.sh")
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "VIRTUAL_ENV")} | {
        "ACXELIN_PREFIX": str(tmp_path / "prefix"), "ACXELIN_BIN": str(tmp_path / "bin"), "ACXELIN_MENU": str(tmp_path / "menu"),
        "ACXELIN_APPLICATIONS": str(tmp_path / "apps"), "APPDATA": str(tmp_path / "appdata"), "XDG_DATA_HOME": str(tmp_path / "share"),
        "XDG_CONFIG_HOME": str(tmp_path / "config"), "ACXELIN_NO_UPDATE_CHECK": "1"}
    if os.name != "nt":
        env["PATH"] = f"{Path(sys.executable).parent}:/usr/bin:/bin"
    (tmp_path / "appdata").mkdir()
    install = (["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)] if os.name == "nt" else ["sh", str(script)])
    command = [str(tmp_path / "bin" / "acxelin-qipvpn.cmd")] if os.name == "nt" else [str(tmp_path / "bin" / "acxelin-qipvpn")]
    saved_path = None
    if os.name == "nt":  # install.ps1 adds its bin folder to this account's PATH: put the real one back afterwards
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as k:
            saved_path = winreg.QueryValueEx(k, "Path")
    first = second = None
    try:
        r = subprocess.run(install, env=env, cwd=tmp_path, capture_output=True, text=True, timeout=900)
        assert r.returncode == 0, r.stdout + r.stderr
        home = tmp_path / "console-home"
        first = Console(command, home, env)
        assert first.call("ca/create", {"name": "Upgrade Root"})[0] == 200
        assert first.call("people/settings", {"gateway_name": "vpn.example.invalid"})[0] == 200
        settings = (home / "settings.json").read_bytes()

        r = subprocess.run(install, env=env, cwd=tmp_path, capture_output=True, text=True, timeout=900)
        assert r.returncode == 0, r.stdout + r.stderr
        assert "Closing Acxelin QIPVPN" in r.stdout, r.stdout
        first.proc.wait(60)  # stopped by the installer, not by this test
        with pytest.raises(OSError):
            urllib.request.urlopen(f"http://127.0.0.1:{first.port}/", timeout=3)

        assert subprocess.run([*command, "--version"], env=env, capture_output=True, text=True).stdout.strip() == f"acxelin-qipvpn {__version__}"
        second = Console(command, home, env)
        assert (home / "settings.json").read_bytes() == settings
        status, invited = second.call("people/invite", {"name": "bob"})
        assert status == 200, invited  # refused without the saved gateway name or the CA
    finally:
        for c in (first, second):
            if c and c.proc.poll() is None:
                c.proc.kill()
        if os.name == "nt":
            if saved_path is not None:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as k:
                    winreg.SetValueEx(k, "Path", 0, saved_path[1], saved_path[0])
