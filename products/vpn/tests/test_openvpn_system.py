"""OpenVPN on real machines: the Windows kill switch, a real adapter on each OS, and traffic through the tunnel. The unit tests
run everywhere; the real ones need administrator or root rights and run in CI (ACXELIN_OPENVPN_ROOT, ACXELIN_OPENVPN_TRAFFIC)."""
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import threading
import time

import pytest

from acxelin_core.pki import CA
from acxelin_vpn import openvpn, platforms
from acxelin_vpn.platforms import WGError, WindowsKillSwitch

PROFILES = json.dumps([{"Name": n, "Enabled": True, "DefaultOutboundAction": a} for n, a in (("Domain", 0), ("Private", 0), ("Public", 0))])


class Runner:
    """Records PowerShell scripts and answers the profile query."""

    def __init__(self, profiles=PROFILES):
        self.scripts, self.profiles = [], profiles

    def __call__(self, cmd, secret=None, env=None):
        script = cmd[-1]
        self.scripts.append(script)
        return self.profiles if "Get-NetFirewallProfile" in script else ""


def test_the_windows_kill_switch_blocks_everything_but_the_tunnel_and_the_gateway_then_restores(tmp_path):
    run = Runner()
    ks = WindowsKillSwitch(tmp_path, run)
    ks.on("OpenVPN Data Channel Offload", (("203.0.113.9",), 1194), (("203.0.113.9",), 9443))
    script = run.scripts[-1]
    assert "-InterfaceAlias 'OpenVPN Data Channel Offload'" in script and "-Action Allow" in script
    assert "-RemoteAddress '203.0.113.9' -Protocol UDP -RemotePort 1194" in script
    assert script.rstrip().endswith("Set-NetFirewallProfile -All -DefaultOutboundAction Block")
    assert (tmp_path / "killswitch-windows.json").exists(), "the previous defaults survive a crash, so disconnect can restore them"
    ks.off()
    restore = run.scripts[-1]
    assert "Set-NetFirewallProfile -Name 'Domain' -DefaultOutboundAction NotConfigured" in restore
    assert "Remove-NetFirewallRule -Group 'Acxelin QVPN kill switch'" in restore
    assert not (tmp_path / "killswitch-windows.json").exists()


def test_the_windows_kill_switch_refuses_when_the_firewall_is_off(tmp_path):
    off = json.dumps([{"Name": "Public", "Enabled": False, "DefaultOutboundAction": 0}])
    with pytest.raises(WGError, match="Windows Firewall is off"):
        WindowsKillSwitch(tmp_path, Runner(off)).on("tun", (("203.0.113.9",), 1194), (("203.0.113.9",), 1194))


def test_the_windows_kill_switch_cannot_be_steered_by_an_adapter_name_or_address(tmp_path):
    run = Runner()
    ks = WindowsKillSwitch(tmp_path, run)
    ks.on("Evil'; Set-NetFirewallProfile -All -Enabled False; '", (("203.0.113.9",), 1194), (("203.0.113.9",), 1194))
    assert "-InterfaceAlias 'Evil''; Set-NetFirewallProfile -All -Enabled False; '''" in run.scripts[-1]
    with pytest.raises(ValueError):
        ks.on("tun", (("203.0.113.9; Remove-Item C:\\",), 1194), (("203.0.113.9",), 1194))


def test_the_openvpn_client_uses_the_windows_kill_switch_for_a_full_tunnel(tmp_path, monkeypatch):
    ca = CA.init(tmp_path / "ca", "Root")
    me, _ = ca.issue("alice", "client", out=tmp_path / "alice")
    shutil.copy(ca.anchor, me / "ca.crt")
    monkeypatch.setattr(platforms, "system", lambda: "Windows")
    assert isinstance(openvpn.Client("vpn.acme", "127.0.0.1:1194", me).kill_switch, WindowsKillSwitch)
    seen = []

    class Recorder:
        def on(self, *args):
            seen.append(("on", args))

        def off(self):
            seen.append(("off",))

    c = openvpn.Client("vpn.acme", "127.0.0.1:1194", me, kill_switch=Recorder())
    monkeypatch.setattr(c, "adapter", lambda: "OpenVPN Data Channel Offload")
    c.feed("PUSH: Received control message: 'PUSH_REPLY,redirect-gateway def1,ifconfig 10.8.0.2 255.255.255.0'")
    c.feed("Initialization Sequence Completed")
    assert seen[-1] == ("on", ("OpenVPN Data Channel Offload", (("127.0.0.1",), 1194), (("127.0.0.1",), 1194)))


OPENVPN = openvpn.find_openvpn()
ROOT = os.environ.get("ACXELIN_OPENVPN_ROOT") == "1"
root = pytest.mark.skipif(not (ROOT and OPENVPN), reason="needs OpenVPN 2.7+ with OpenSSL 3.5+ and administrator rights (ACXELIN_OPENVPN_ROOT=1)")


def free_port(kind=socket.SOCK_DGRAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(predicate, seconds=40):
    end = time.time() + seconds
    while time.time() < end:
        if predicate():
            return True
        time.sleep(0.5)
    return False


def shell(command):
    if platform.system() == "Windows":
        return subprocess.run(["powershell", "-NoProfile", "-Command", command], capture_output=True, text=True, timeout=60).stdout
    return subprocess.run(command.split(), capture_output=True, text=True, timeout=60).stdout


def present(address, route):
    """Whether this machine holds `address` and a route to `route` (an IPv4 network)."""
    kind = platform.system()
    if kind == "Windows":
        return (bool(shell(f"Get-NetIPAddress -IPAddress {address} -ErrorAction SilentlyContinue").strip()),
                bool(shell(f"Get-NetRoute -DestinationPrefix {route} -ErrorAction SilentlyContinue").strip()))
    if kind == "Darwin":
        return f"inet {address} " in shell("ifconfig"), route.split("/")[0].rsplit(".0", 2)[0] in shell("netstat -rn -f inet")
    return f"inet {address}/" in shell("ip -4 addr"), route in shell("ip -4 route")


@pytest.fixture
def lab(tmp_path):
    ca = CA.init(tmp_path / "ca", "Root")
    gw, _ = ca.issue("vpn.test", "server", ["vpn.test"], out=tmp_path / "gw")
    me, rec = ca.issue("alice", "client", out=tmp_path / "alice")
    shutil.copy(ca.anchor, me / "ca.crt")
    ca.crl()
    return tmp_path, ca, gw, me, rec


def gateway(tmp_path, ca, gw, listen="127.0.0.1", interface="null", **extra):
    port = free_port()
    cfg = openvpn.GatewayConfig(name="vpn.test", endpoint=f"{listen}:{port}", listen=f"{listen}:{port}", pool="10.8.0.0/24",
                                cert=str(gw / "chain.pem"), key=str(gw / "key.pem"), ca=str(ca.anchor), crl=str(ca.root / "crl.pem"),
                                crl_every=5, state=str(tmp_path / "state" / "leases.json"), interface=interface, openvpn=OPENVPN,
                                management=f"127.0.0.1:{free_port(socket.SOCK_STREAM)}", manage_interface=False, **extra).validate()
    return cfg, openvpn.Gateway(cfg).start()


@root
def test_a_real_adapter_comes_up_with_cnsa_and_leaves_nothing_behind(lab):
    tmp_path, ca, gw, me, _ = lab
    cfg, g = gateway(tmp_path, ca, gw, routes=["10.77.0.0/16"])
    c = openvpn.Client("vpn.test", cfg.endpoint, me, apply=True)
    threading.Thread(target=c.run, daemon=True).start()
    try:
        assert wait_for(lambda: c.status()["state"] == "protected"), c.status()
        s = c.status()
        assert s["key_agreement"]["cnsa2"] is True, s
        address = s["address"].split("/")[0]
        assert wait_for(lambda: present(address, "10.77.0.0/16") == (True, True), 20), (address, present(address, "10.77.0.0/16"))
    finally:
        c.close()
        g.shutdown()
    assert wait_for(lambda: present(address, "10.77.0.0/16") == (False, False), 20), present(address, "10.77.0.0/16")


@pytest.mark.skipif(not (ROOT and platform.system() == "Windows"), reason="needs Windows and administrator rights (ACXELIN_OPENVPN_ROOT=1)")
def test_the_windows_kill_switch_really_blocks_and_really_restores(tmp_path):
    def reachable():
        try:
            socket.create_connection(("1.1.1.1", 443), timeout=5).close()
            return True
        except OSError:
            return False
    assert reachable(), "this test needs the internet before it starts"
    before = shell("Get-NetFirewallProfile | Select-Object Name,DefaultOutboundAction | ConvertTo-Json")
    ks = WindowsKillSwitch(tmp_path)
    ks.on("Loopback Pseudo-Interface 1", (("192.0.2.1",), 1194), (("192.0.2.1",), 1194))
    try:
        assert not reachable(), "with the kill switch on, nothing leaves except through the tunnel or to the gateway"
    finally:
        ks.off()
    assert reachable() and shell("Get-NetFirewallProfile | Select-Object Name,DefaultOutboundAction | ConvertTo-Json") == before


TRAFFIC = os.environ.get("ACXELIN_OPENVPN_TRAFFIC") == "1" and platform.system() == "Linux"
NETNS_CLIENT = r'''
import json, subprocess, sys, threading, time
from pathlib import Path
from acxelin_vpn import openvpn
c = openvpn.Client("vpn.test", sys.argv[1], Path(sys.argv[2]), apply=True)
threading.Thread(target=c.run, daemon=True).start()
end = time.time() + 40
while time.time() < end and c.status()["state"] != "protected":
    time.sleep(0.5)
out = {"status": c.status()}
for target in ("10.8.0.1", "10.77.0.1"):
    out[target] = subprocess.run(["ping", "-c", "3", "-W", "2", target], capture_output=True, text=True).returncode == 0
out["tun"] = subprocess.run(["ip", "-s", "link", "show", "dev", c.device or "tun0"], capture_output=True, text=True).stdout
c.close()
out["after"] = subprocess.run(["ping", "-c", "1", "-W", "2", "10.77.0.1"], capture_output=True, text=True).returncode == 0
print(json.dumps(out, default=str))
'''


@pytest.mark.skipif(not (TRAFFIC and OPENVPN), reason="needs Linux, root and OpenVPN 2.7+ with OpenSSL 3.5+ (ACXELIN_OPENVPN_TRAFFIC=1)")
def test_traffic_flows_through_the_tunnel_and_stops_with_it(lab):
    """A real gateway (tun) on this machine and a real computer in its own network namespace: pings to the gateway's tunnel
    address and to a network behind it cross the tunnel, and stop when the computer disconnects."""
    tmp_path, ca, gw, me, _ = lab
    ns, host, peer = "qvpn-ovc", "10.99.7.1", "10.99.7.2"
    sh = lambda *a: subprocess.run(a, capture_output=True, text=True)
    sh("ip", "netns", "del", ns)
    sh("ip", "link", "del", "qvpn-ovh")
    for cmd in (["ip", "netns", "add", ns], ["ip", "link", "add", "qvpn-ovh", "type", "veth", "peer", "name", "qvpn-ovn"],
                ["ip", "link", "set", "qvpn-ovn", "netns", ns], ["ip", "addr", "add", f"{host}/24", "dev", "qvpn-ovh"],
                ["ip", "link", "set", "qvpn-ovh", "up"], ["ip", "-n", ns, "addr", "add", f"{peer}/24", "dev", "qvpn-ovn"],
                ["ip", "-n", ns, "link", "set", "qvpn-ovn", "up"], ["ip", "-n", ns, "link", "set", "lo", "up"],
                ["ip", "link", "add", "qvpn-behind", "type", "dummy"], ["ip", "addr", "add", "10.77.0.1/16", "dev", "qvpn-behind"],
                ["ip", "link", "set", "qvpn-behind", "up"]):
        r = sh(*cmd)
        assert r.returncode == 0, (cmd, r.stderr)
    cfg, g = gateway(tmp_path, ca, gw, listen=host, interface="tun7", routes=["10.77.0.0/16"])
    try:
        r = subprocess.run(["ip", "netns", "exec", ns, sys.executable, "-c", NETNS_CLIENT, cfg.endpoint, str(me)],
                           capture_output=True, text=True, timeout=180, env=os.environ | {"ACXELIN_OPENVPN": OPENVPN})
        out = json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {"stderr": r.stderr[-2000:]}
        assert out.get("status", {}).get("state") == "protected", out
        assert out["status"]["key_agreement"]["cnsa2"] is True, out["status"]
        assert out["10.8.0.1"] and out["10.77.0.1"], out
        assert out["after"] is False, "after disconnecting, nothing reaches the network behind the gateway"
    finally:
        g.shutdown()
        sh("ip", "netns", "del", ns)
        sh("ip", "link", "del", "qvpn-ovh")
        sh("ip", "link", "del", "qvpn-behind")


def test_turning_off_a_kill_switch_that_was_never_on_runs_nothing(tmp_path):
    run = Runner()
    WindowsKillSwitch(tmp_path, run).off()
    assert run.scripts == [], "a split tunnel never turned it on, and the removal would fail on Windows"


def test_a_split_tunnel_leaves_the_kill_switch_alone(tmp_path, monkeypatch):
    ca = CA.init(tmp_path / "ca", "Root")
    me, _ = ca.issue("alice", "client", out=tmp_path / "alice")
    shutil.copy(ca.anchor, me / "ca.crt")
    calls = []

    class Recorder:
        def on(self, *args):
            calls.append("on")

        def off(self):
            calls.append("off")

    c = openvpn.Client("vpn.acme", "127.0.0.1:1194", me, kill_switch=Recorder())
    c.feed("PUSH: Received control message: 'PUSH_REPLY,route 10.20.0.0 255.255.0.0,ifconfig 10.8.0.2 255.255.255.0'")
    for _ in range(3):
        c.feed("Initialization Sequence Completed")
    assert calls == []
