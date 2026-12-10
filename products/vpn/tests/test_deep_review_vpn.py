"""Deep review of QIPVPN 2.2: each test shows a bug that was found, refused or fixed."""
import datetime as dt
import json
import os
import subprocess
import threading
import time
import types
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from acxelin_core.pki import CA
from acxelin_vpn import Peer, Site, access, app, cli, console, evidence_commands, join, openvpn, platforms, setup
from acxelin_vpn.controller import Controller
from acxelin_vpn.openvpn import Gateway, GatewayConfig


def invitation(**extra):
    return json.dumps({"acxelin_invite": 1, "name": "bob", "enroll": "https://vpn.acme:9443", "ca_fingerprint": "ab" * 32,
                       "gateway": "vpn.acme:1194", "transport": "openvpn", "gateway_name": "vpn.acme",
                       "expires": "2099-01-01T00:00:00+00:00", "token": "0123abcd.secret"} | extra)


class Held:
    """Like openvpn.Client: run() returns only once close() has stopped OpenVPN."""

    def __init__(self):
        self.stop, self.closed = threading.Event(), threading.Event()

    def run(self):
        self.closed.wait(30)

    def close(self):
        self.stop.set()
        self.closed.set()

    def status(self):
        return {"state": "disconnected"}


def test_disconnect_stops_openvpn_at_once_instead_of_waiting_out_the_run_thread(tmp_path):
    window = app.App(folder=tmp_path, apply=False)
    window.client = client = Held()
    window.thread = threading.Thread(target=client.run, daemon=True)
    window.thread.start()
    started = time.monotonic()
    window.disconnect()
    assert time.monotonic() - started < 5, "the tray asks with a 10 s timeout, so a 15 s disconnect is reported as a failure"
    assert client.closed.is_set() and not window.thread.is_alive()


def test_an_invitation_opened_without_a_file_name_stays_in_the_vpn_folder(tmp_path):
    window = app.App(folder=tmp_path / "a" / "vpn", apply=False)
    for name in (".", "/"):
        window.load(name, invitation(name="../../escaped"))
    assert not (tmp_path / "escaped.acxinvite").exists(), "the invitation's name must never become a path"
    assert [p.parent for p in tmp_path.rglob("*.acxinvite")] == [tmp_path / "a" / "vpn"]


@pytest.mark.skipif(os.name == "nt", reason="the window's service runs as root from a person's folder on Linux and macOS (pkexec, sudo)")
def test_the_window_never_follows_a_link_planted_as_its_lock(tmp_path):
    folder, target = tmp_path / "vpn", tmp_path / "nologin"
    folder.mkdir()
    (folder / "qvpn.app.lock").symlink_to(target)
    with pytest.raises(OSError):
        app.claim(folder, "qvpn.app")
    assert not target.exists(), "a root service must not create or open a file a link points at"


def make_cert(folder, name="bob"):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + dt.timedelta(days=1)).sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM)
    folder.mkdir(parents=True, exist_ok=True)
    for f in ("cert.pem", "chain.pem", "ca.crt"):
        (folder / f).write_bytes(pem)
    (folder / "key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


class OpenVPNProcess:
    """OpenVPN as Client.run sees it: it logs, then runs until it is stopped."""
    started = []

    def __init__(self, *a, **k):
        self.done = threading.Event()
        self.stdout = self.lines()
        OpenVPNProcess.started.append(self)

    def lines(self):
        yield "OpenVPN 2.7.0 starting\n"
        self.done.wait(30)

    def poll(self):
        return 0 if self.done.is_set() else None

    def wait(self, timeout=None):
        if not self.done.wait(30 if timeout is None else timeout):
            raise subprocess.TimeoutExpired("openvpn", timeout)
        return 0

    def terminate(self):
        self.done.set()

    kill = terminate


def test_a_disconnect_while_openvpn_restarts_leaves_no_openvpn_running(tmp_path, monkeypatch):
    make_cert(tmp_path / "bob")
    c = openvpn.Client("vpn.acme", "vpn.acme:1194", tmp_path / "bob", apply=False)
    c.renew = c.close  # the person disconnects just before the next OpenVPN starts
    OpenVPNProcess.started = []
    shim = {k: getattr(subprocess, k) for k in ("PIPE", "STDOUT", "TimeoutExpired", "SubprocessError", "run")}
    monkeypatch.setattr(openvpn, "subprocess", types.SimpleNamespace(**shim, Popen=OpenVPNProcess))  # only OpenVPN is stood in for
    t = threading.Thread(target=c.run, daemon=True)
    t.start()
    t.join(5)
    try:
        assert OpenVPNProcess.started and all(p.done.is_set() for p in OpenVPNProcess.started), "an OpenVPN started after disconnect keeps the tunnel up"
        assert not t.is_alive()
    finally:
        for p in OpenVPNProcess.started:
            p.done.set()


class NoCA:
    def __init__(self, root):
        self.root = root


@pytest.mark.parametrize("name", ["-alice", ".alice", "_alice", "bob smith", "a" * 65, "alice/../x"])
def test_an_invitation_is_only_made_for_a_name_the_gateway_admits(tmp_path, name):
    (tmp_path / "ca").mkdir()
    assert not openvpn.NAME.match(name)
    with pytest.raises(ValueError, match="certificate name"):
        join.make(NoCA(tmp_path / "ca"), name, "https://vpn.acme:9443", "vpn.acme:1194")
    assert not (tmp_path / "ca" / "tokens.json").exists(), "no one-time token for a person the gateway would refuse"


def test_the_console_refuses_to_invite_a_name_the_gateway_would_refuse(tmp_path):
    c = console.VPNConsole(tmp_path / "home")
    c.create({"name": "VPN Root"})
    c.settings({"gateway_name": "vpn.acme.example"})
    with pytest.raises(ValueError, match="certificate name"):
        c.invite({"name": "-alice"})
    assert c.invite({"name": "alice"})[0] == 200


def test_the_console_gives_ca_files_back_to_the_service_user_as_the_cli_does(tmp_path, monkeypatch):
    """`sudo acxelin-qipvpn console --ca /var/lib/acxelin-vpn/ca` (what the console's first run says): tokens.json and the lock it
    writes as root must go back to the acxelin user, or the enrollment service can no longer read them and every invitation fails."""
    given = []
    monkeypatch.setattr(console, "keep_owner", lambda root: given.append(Path(root)))
    c = console.VPNConsole(tmp_path / "home")
    c.create({"name": "VPN Root"})
    c.settings({"gateway_name": "vpn.acme.example"})
    given.clear()
    c.invite({"name": "alice"})
    assert given and given[-1] == c.ca_dir
    given.clear()
    c.cancel({"id": c._pending()[0]["id"]})
    assert given and given[-1] == c.ca_dir


def test_setup_writes_nothing_for_a_gateway_that_would_not_load(tmp_path):
    for kw in ({"routes": ["2001:db8::/64"]}, {"routes": ["0.0.0.0/0"]}, {"pool": "10.99.0.0/31"}, {"pool": "fd00::/64"}):
        folder = tmp_path / str(len(list(tmp_path.iterdir())))
        with pytest.raises(ValueError):
            setup.gateway(folder, "vpn.acme.example", **kw)
        assert not folder.exists(), f"{kw}: a refused setup leaves no half-made gateway behind (setup refuses to run again without --force)"


def test_setup_takes_a_route_written_with_its_host_bits_and_writes_a_gateway_that_loads(tmp_path):
    conf = setup.gateway(tmp_path, "vpn.acme.example", routes=["192.168.10.1/24"])
    assert openvpn.load_gateway(conf).routes == ["192.168.10.0/24"]


class Keys:
    def __init__(self, keys):
        self.keys, self.terminated = set(keys), []

    def shared_ids(self):
        return sorted(self.keys)

    def unload_key(self, key):
        self.keys.discard(key)

    def terminate(self, peer):
        self.terminated.append(peer)


def test_cutting_one_site_leaves_the_keys_of_a_site_whose_name_starts_with_it(tmp_path):
    peers = [Peer(n, "10.0.0.2", ["10.1.0.0/16"], ["10.2.0.0/16"]) for n in ("branch", "branch-2")]
    site = Site(name="hq", address="10.0.0.1", cert="c", key="k", ca="a", peers=peers, keyring_listen="0.0.0.0:7443")
    keys = Keys({"psk-branch", "ppk-branch-aaaaaaaaaaaa", "ppk-branch-static", "psk-branch-2", "ppk-branch-2-bbbbbbbbbbbb", "ppk-branch-2-static"})
    Controller(site, charon=keys).cut("branch", "revoked")
    assert keys.keys == {"psk-branch-2", "ppk-branch-2-bbbbbbbbbbbb", "ppk-branch-2-static"}


def test_lifting_the_windows_kill_switch_restores_an_outbound_allow_as_allow(tmp_path):
    """Get-NetFirewallProfile | ConvertTo-Json writes DefaultOutboundAction as a number: NotConfigured 0, Allow 2, Block 4."""
    scripts = []
    ks = platforms.WindowsKillSwitch(tmp_path, runner=lambda cmd: scripts.append(cmd[-1]) or "")
    ks.state.write_text(json.dumps([{"Name": "Domain", "Enabled": 1, "DefaultOutboundAction": 2},
                                    {"Name": "Public", "Enabled": 1, "DefaultOutboundAction": 4},
                                    {"Name": "Private", "Enabled": 1, "DefaultOutboundAction": 0}]), encoding="utf-8")
    ks.off()
    assert "-Name 'Domain' -DefaultOutboundAction Allow" in scripts[0]
    assert "-Name 'Public' -DefaultOutboundAction Block" in scripts[0] and "-Name 'Private' -DefaultOutboundAction NotConfigured" in scripts[0]


class Firewall:
    def __init__(self):
        self.applied = []

    def apply(self, text):
        self.applied.append(text)


def gateway(tmp_path, **kw):
    cfg = GatewayConfig(**({"name": "vpn", "endpoint": "vpn:1194", "pool": "10.99.0.0/24", "cert": "c", "key": "k", "ca": "a",
                            "state": str(tmp_path / "state.json"), "routes": ["10.20.0.0/16", "10.30.0.0/16"], "manage_interface": False} | kw)).validate()
    gw = Gateway(cfg, firewall=Firewall())
    gw.sent = []
    gw.send = gw.sent.append
    return gw


def connect(gw, who, cid=0):
    for line in (f">CLIENT:CONNECT,{cid},1", f">CLIENT:ENV,common_name={who}", f">CLIENT:ENV,tls_serial_0={cid + 1}",
                 ">CLIENT:ENV,untrusted_ip=203.0.113.9", f">CLIENT:ENV,untrusted_port={50000 + cid}", ">CLIENT:ENV,END"):
        gw.handle(line)
    return gw.sent[-1]


def test_a_restricted_branch_site_is_restricted_for_the_hosts_behind_it_too(tmp_path):
    gw = gateway(tmp_path, sites={"branch": ["192.168.20.0/24"]}, access={"branch": ["10.20.1.0/24"]})
    answer = connect(gw, "branch")
    address = answer.split("ifconfig-push ", 1)[1].split()[0]
    assert "iroute 192.168.20.0 255.255.255.0" in answer
    rule = next(line for line in gw.firewall.applied[-1].splitlines() if "drop" in line)
    assert f"ip saddr {{ {address}, 192.168.20.0/24 }} ip daddr != {{ 10.20.1.0/24 }} drop" in rule, rule
    assert "ip saddr 10.99.0.2 ip daddr" in access.ruleset("tun0", {"alice": ("10.99.0.2", ["10.20.1.0/24"])}), "a person's rule is as before"


def test_access_rules_command_restricts_a_branch_site_as_the_gateway_does(tmp_path, capsys):
    conf = tmp_path / "gateway.toml"
    conf.write_text('[openvpn]\nname = "vpn"\nendpoint = "vpn:1194"\npool = "10.99.0.0/24"\ncert = "c"\nkey = "k"\nca = "a"\n'
                    f'state = "{(tmp_path / "state.json").as_posix()}"\nroutes = ["10.20.0.0/16"]\n'
                    '[openvpn.sites]\nbranch = ["192.168.20.0/24"]\n[openvpn.access]\nbranch = ["10.20.1.0/24"]\n', encoding="utf-8")
    (tmp_path / "state.json").write_text('{"branch": "10.99.0.2"}', encoding="utf-8")
    assert cli.cmd_access(type("A", (), {"config": str(conf), "action": "rules"})()) == 0
    assert "ip saddr { 10.99.0.2, 192.168.20.0/24 } ip daddr != { 10.20.1.0/24 } drop" in capsys.readouterr().out


def test_status_reads_the_connections_under_the_gateways_lock(tmp_path):
    gw = gateway(tmp_path)
    connect(gw, "alice")
    out = []
    with gw.lock:  # the management thread holds it while it adds or removes a connection
        t = threading.Thread(target=lambda: out.append(gw.status()), daemon=True)
        t.start()
        t.join(0.5)
        assert t.is_alive(), "status iterated the connections while another thread was changing them"
    t.join(5)
    assert out and "alice" in out[0]


def wireguard(tmp_path):
    path = tmp_path / "old.toml"
    path.write_text('[wireguard]\nname = "vpn.acme"\nendpoint = "vpn.acme:51820"\n', encoding="utf-8")
    return path


@pytest.mark.parametrize("command", [openvpn.load_gateway, evidence_commands._loaded,
                                     lambda p: cli.cmd_access(type("A", (), {"config": str(p), "action": "show"})())])
def test_every_command_refuses_a_1x_wireguard_gateway_with_what_to_do(tmp_path, command):
    with pytest.raises(ValueError, match="QVPN 1.x WireGuard gateway.*acxelin-qipvpn setup.*new invitation"):
        command(wireguard(tmp_path))


@pytest.mark.parametrize("expires", [None, "soon", "2099-01-01T00:00:00", 5])
def test_an_invitation_without_a_usable_expiry_is_refused_in_words(tmp_path, capsys, expires):
    path = tmp_path / "bob.acxinvite"
    text = json.loads(invitation())
    text.pop("expires") if expires is None else text.update(expires=expires)
    path.write_text(json.dumps(text), encoding="utf-8")
    with pytest.raises(ValueError, match="not an Acxelin QIPVPN invitation"):
        join.read(path)
    with pytest.raises(SystemExit) as e:
        cli.main(["join", str(path), "--no-apply"])
    assert e.value.code == 1 and "error:" in capsys.readouterr().err


def test_the_ordinary_invitation_and_a_valid_setup_still_work(tmp_path):
    assert join.parse(invitation())["name"] == "bob"
    ca = CA.init(tmp_path / "ca", "VPN Root")
    data, _ = join.make(ca, "alice@acme.example", "https://vpn.acme:9443", "vpn.acme:1194")
    assert json.loads(data)["name"] == "alice@acme.example"
    assert openvpn.load_gateway(setup.gateway(tmp_path / "gw", "vpn.acme.example", routes=["10.20.0.0/16"])).routes == ["10.20.0.0/16"]
