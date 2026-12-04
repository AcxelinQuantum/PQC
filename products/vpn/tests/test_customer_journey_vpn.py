"""The customer-journey audit's QIPVPN findings (review/customer-journey-audit.md, problems 3, 4, 5, 10 and 11), each as the
customer met it: the CNSA 2.0 label race, `join` and `status` on Linux, `sudo` and per-user installs, one command to a lasting
gateway, same-name devices, restarting the app, OpenVPN 2.7's warnings, and doctor's gateway check."""
import json
import logging
import os
import shutil
import socket
import threading
import time
from pathlib import Path

import pytest

from acxelin_core.pki import CA, encrypted
from acxelin_vpn import app as app_module, checks, cli, join, openvpn, platforms, setup

ROOT = Path(__file__).resolve().parents[1]
CHANNEL = ("Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384, peer certificate: 20736 bits ML-DSA-87, "
           "signature: id-ml-dsa-87, peer signing digest/type: mldsa87 id-ml-dsa-87, key agreement: ML-KEM-1024")


@pytest.fixture
def pki(tmp_path):
    ca = CA.init(tmp_path / "ca", "VPN Root")
    gw, _ = ca.issue("vpn.acme", "server", ["vpn.acme"], out=tmp_path / "gw")
    return ca, gw


def gateway(tmp_path, pki, **extra):
    ca, gw = pki
    cfg = openvpn.GatewayConfig(**{"name": "vpn.acme", "endpoint": "vpn.acme:1194", "pool": "10.8.0.0/24", "cert": str(gw / "chain.pem"),
                                   "key": str(gw / "key.pem"), "ca": str(ca.root / "ca.crt"), "state": str(tmp_path / "state" / "leases.json"),
                                   "manage_interface": False} | extra).validate()
    g = openvpn.Gateway(cfg)
    g.label_wait = 3600  # tests settle a connection themselves
    sent = []
    g.send = sent.append
    return g, sent


def connect(g, cid, cn, serial, port=50000, kind="CONNECT"):
    g.handle(f">CLIENT:{kind},{cid},1")
    for line in (f"common_name={cn}", f"tls_serial_0={serial}", "untrusted_ip=203.0.113.5", f"untrusted_port={port}"):
        g.handle(f">CLIENT:ENV,{line}")
    g.handle(">CLIENT:ENV,END")


# Problem 3: the gateway labelled CNSA 2.0 connections "not CNSA 2.0" when the management event beat OpenVPN's log line

def test_a_connection_decided_before_its_handshake_is_logged_is_labelled_when_the_log_arrives(tmp_path, pki, caplog):
    g, sent = gateway(tmp_path, pki)
    caplog.set_level(logging.INFO, "acxelin_vpn.openvpn")
    connect(g, 0, "alice", 11)  # the management interface first, as in the audit
    assert sent[-1].startswith("client-auth 0 1")
    assert g.status()["alice"]["cnsa2"] is None and "not CNSA 2.0" not in caplog.text, "no verdict before the handshake is known"
    assert 'cnsa2="false"} 0' in g.metrics()
    g.log_line(f"2026-12-01 10:00:00 alice/203.0.113.5:50000 {CHANNEL}")  # OpenVPN prefixes a known peer with its name
    s = g.status()["alice"]
    assert (s["cnsa2"], s["certificate_algorithm"], s["key_exchange"]) == (True, "ML-DSA-87", "ML-KEM-1024")
    assert "not CNSA 2.0" not in caplog.text and "alice: connected at 10.8.0.2, CNSA 2.0" in caplog.text
    assert g.counts["not_cnsa2"] == 0 and 'cnsa2="true"} 1' in g.metrics()


def test_the_second_connection_in_reconnect_churn_is_labelled_cnsa2_every_time(tmp_path, pki, caplog):
    g, _ = gateway(tmp_path, pki)
    caplog.set_level(logging.INFO, "acxelin_vpn.openvpn")
    for cid in range(42):  # the audit's 42 reconnects, each with its log line after the decision
        connect(g, cid, "alice", 11, port=50000 + cid)
        g.log_line(f"udp4:203.0.113.5:{50000 + cid} {CHANNEL}")
        g.handle(f">CLIENT:DISCONNECT,{cid}")
        g.handle(">CLIENT:ENV,END")
    assert g.counts["not_cnsa2"] == 0 and "not CNSA 2.0" not in caplog.text


def test_with_cnsa2_only_openssl_admits_nothing_else_so_the_connection_is_cnsa2_without_the_log(tmp_path, pki, caplog):
    g, _ = gateway(tmp_path, pki, cnsa2_only=True)
    connect(g, 0, "alice", 11)
    assert g.status()["alice"]["cnsa2"] is True and g.counts["not_cnsa2"] == 0 and "not CNSA 2.0" not in caplog.text


def test_a_handshake_never_logged_is_reported_as_not_cnsa2_after_the_wait(tmp_path, pki, caplog):
    g, _ = gateway(tmp_path, pki)
    g.label_wait = 0.05
    connect(g, 0, "alice", 11)
    deadline = time.time() + 5
    while g.status()["alice"]["cnsa2"] is None and time.time() < deadline:
        time.sleep(0.02)
    assert g.status()["alice"]["cnsa2"] is False and g.counts["not_cnsa2"] == 1
    assert "an unreported certificate and an unreported key exchange" in caplog.text
    g.log_line(f"203.0.113.5:50000 {CHANNEL}")  # a very late line still corrects the status, without a second verdict
    assert g.status()["alice"]["cnsa2"] is True and g.counts["not_cnsa2"] == 1


def test_a_hybrid_handshake_is_still_reported_as_not_cnsa2(tmp_path, pki, caplog):
    g, _ = gateway(tmp_path, pki)
    connect(g, 0, "old-laptop", 11)
    g.log_line(f"203.0.113.5:50000 {CHANNEL.replace('ML-KEM-1024', 'X25519MLKEM768').replace('20736 bits ML-DSA-87', '15616 bits ML-DSA-65')}")
    assert g.status()["old-laptop"]["cnsa2"] is False and g.counts["not_cnsa2"] == 1 and "not CNSA 2.0" in caplog.text


# Problem 10: same-name devices, and an old certificate still valid after a new invitation

def test_a_device_replaced_by_another_with_the_same_name_is_explained(tmp_path, pki, caplog):
    from acxelin_vpn import audit
    g, sent = gateway(tmp_path, pki)
    connect(g, 0, "alice", 11, port=50000)
    connect(g, 1, "alice", 11, port=50001)
    assert "client-kill 0" in sent
    why = g.status()["alice"]["replaced_another_device"]
    assert why["replaced"] == "203.0.113.5:50000" and why["by"] == "203.0.113.5:50001" and "same certificate name" in why["why"]
    assert "same certificate name" in caplog.text and "its own invitation" in caplog.text
    assert any(e["action"] == "replaced" for e in audit.recent(tmp_path / "state", 10))


def test_redeeming_a_new_invitation_for_the_same_person_shuts_out_the_old_certificate(tmp_path, pki):
    ca, _ = pki
    _, old = ca.issue("alice", "client", out=tmp_path / "alice-laptop")
    _, new = ca.issue("alice", "client", out=tmp_path / "alice-new-laptop")  # what EST does when the new invitation is redeemed
    g, sent = gateway(tmp_path, pki)
    connect(g, 0, "alice", int(old.serial, 16))
    assert sent[-1] == 'client-deny 0 1 "replaced" "replaced"' and not g.clients
    connect(g, 1, "alice", int(new.serial, 16), port=50001)
    assert sent[-1].startswith("client-auth 1 1") and g.counts["replaced_refused"] == 1
    ca.revoke(new.serial)  # the newest revoked: the older one is not the newest valid one any more, and stays as the CRL says
    assert not g.superseded("alice", int(old.serial, 16))


def test_the_refused_old_device_hears_why_and_stops_retrying(tmp_path, pki):
    ca, _ = pki
    me, _ = ca.issue("alice", "client", out=tmp_path / "alice")
    shutil.copy(ca.anchor, me / "ca.crt")
    c = openvpn.Client("vpn.acme", "vpn.acme:1194", me, apply=False)
    c.feed("2026-12-01 10:00:02 AUTH: Received control message: AUTH_FAILED,replaced")
    s = c.status()
    assert c.refused and s["state"] == "not_protected" and "newer invitation" in s["error"]


# Problem 4: `join` on Linux ends in "Protected", raw OpenVPN log only with --verbose; `status` finds the tunnel for any user

class FakeClient:
    def __init__(self, states):
        self.states, self.on_status, self.refused, self.closed = states, None, False, 0
        self.stop = threading.Event()

    def run(self):
        for s in self.states:
            self.on_status(s)

    def status(self):
        return {"state": "connecting"}

    def close(self):
        self.closed += 1


PROTECTED = {"state": "protected", "gateway": "vpn.acme:1194", "device": "alice", "error": None, "full_tunnel": False, "routes": ["10.20.0.0/16"],
             "address": "10.8.0.10/24", "key_agreement": {"transport": "openvpn", "tls_group": "ML-KEM-1024", "gateway_certificate": "ML-DSA-87",
                                                          "gateway": "vpn.acme", "post_quantum": True, "cnsa2": True}}


def test_join_on_linux_says_protected_with_ml_kem_ml_dsa_and_cnsa2(tmp_path, pki, monkeypatch, capsys):
    ca, _ = pki
    me, _ = ca.issue("alice", "client", out=tmp_path / "alice")
    shutil.copy(ca.anchor, me / "ca.crt")
    monkeypatch.setattr(cli.platform, "system", lambda: "Linux")
    fake = FakeClient([{"state": "connecting", "gateway": "vpn.acme:1194"}, PROTECTED])
    assert cli.openvpn_connect(me, "vpn.acme", "vpn.acme:1194", None, client=fake) == 0
    out = capsys.readouterr().out
    assert "Protected. Traffic to 10.20.0.0/16 (split tunnel) goes through vpn.acme:1194 as 10.8.0.10/24." in out
    assert "TLS group ML-KEM-1024, gateway certificate ML-DSA-87 (CNSA 2.0)" in out and "Control Channel" not in out
    assert fake.closed


def test_join_stops_with_words_when_the_gateway_refuses(tmp_path, pki, monkeypatch, capsys):
    ca, _ = pki
    me, _ = ca.issue("alice", "client", out=tmp_path / "alice")
    shutil.copy(ca.anchor, me / "ca.crt")
    monkeypatch.setattr(cli.platform, "system", lambda: "Linux")
    fake = FakeClient([{"state": "not_protected", "gateway": "vpn.acme:1194", "error": "this computer's certificate has been revoked", "revoked": True}])
    fake.refused = True
    assert cli.openvpn_connect(me, "vpn.acme", "vpn.acme:1194", None, client=fake) == 1
    assert "revoked" in capsys.readouterr().out


def test_the_client_logs_openvpn_only_at_debug_and_keeps_its_status_file_fresh(tmp_path, pki, monkeypatch):
    ca, _ = pki
    me, _ = ca.issue("alice", "client", out=tmp_path / "alice")
    shutil.copy(ca.anchor, me / "ca.crt")
    status = tmp_path / "run" / "qvpn.status.json"
    c = openvpn.Client("vpn.acme", "vpn.acme:1194", me, apply=False, status_file=status)
    for line in (f"2026-12-01 10:00:00 {CHANNEL}", "PUSH: Received control message: 'PUSH_REPLY,route 10.20.0.0 255.255.0.0,ifconfig 10.8.0.10 255.255.255.0'",
                 "Initialization Sequence Completed"):
        c.feed(line)
    assert json.loads(status.read_text())["state"] == "protected"
    monkeypatch.setattr(platforms, "folder", lambda: tmp_path / "run")
    monkeypatch.setattr(cli, "running_window", lambda *a, **k: None)
    with pytest.raises(SystemExit) as e:
        cli.main(["status"])
    assert e.value.code == 0
    src = (ROOT / "src/acxelin_vpn/openvpn.py").read_text(encoding="utf-8")
    assert 'log.debug("openvpn: %s", line.rstrip())' in src and "self.stop.wait(10)" in src


def test_status_reads_the_tunnel_the_app_holds_as_root_from_the_shared_status_file(tmp_path, pki, monkeypatch):
    ca, _ = pki
    made = []
    monkeypatch.setattr(openvpn, "Client", lambda *a, **kw: made.append(kw) or FakeClient([]))
    monkeypatch.setattr(join, "preflight", lambda command: None)
    monkeypatch.setattr(platforms, "folder", lambda: tmp_path / "run")
    data, _ = join.make(ca, "alice", "https://vpn.acme:9443", "vpn.acme:1194", gateway_name="vpn.acme")
    inv = json.loads(data)
    del inv["token"]
    (tmp_path / "home").mkdir()
    (tmp_path / "home" / "alice.acxinvite").write_text(json.dumps(inv), encoding="utf-8")
    me, _ = ca.issue("alice", "client", out=tmp_path / "home" / "alice")
    window = app_module.App(tmp_path / "home" / "alice.acxinvite", tmp_path / "home", apply=True)
    window.connect("")
    assert made[0]["status_file"] == tmp_path / "run" / "qvpn.status.json", "the root-only folder every account's `status` reads"
    made.clear()
    app_module.App(tmp_path / "home" / "alice.acxinvite", tmp_path / "home", apply=False).connect("")
    assert "status_file" not in made[0], "a check without a tunnel writes no status other accounts would trust"


# Problem 5: sudo and per-user installs; one command to a lasting gateway

@pytest.mark.skipif(os.name == "nt", reason="sudo and secure_path are Linux and macOS")
def test_commands_to_run_with_sudo_name_the_absolute_path(tmp_path, monkeypatch):
    shim = tmp_path / "bin" / "acxelin-qipvpn"
    shim.parent.mkdir()
    shim.write_text("#!/bin/sh\n")
    shim.chmod(0o755)
    monkeypatch.setattr("sys.argv", [str(shim)])
    monkeypatch.setenv("PATH", str(shim.parent))
    assert join.as_root("acxelin-qipvpn join alice.acxinvite") == f"sudo {shim} join alice.acxinvite"
    monkeypatch.setattr(join, "administrator", lambda: False)
    with pytest.raises(ValueError, match=f"sudo {shim} join alice.acxinvite"):
        join.preflight("acxelin-qipvpn join alice.acxinvite")


def test_the_start_here_lines_lead_with_doctor_and_setup_gateway_not_ca_init():
    assert "setup NAME --gateway --route CIDR" in cli.START and "ca init" not in cli.START and "full path" in cli.START


def test_an_openvpn_too_old_for_ml_kem_is_named_before_connecting(monkeypatch):
    monkeypatch.setattr(join, "administrator", lambda: True)
    monkeypatch.setattr(openvpn, "find_openvpn", lambda: "/usr/sbin/openvpn")
    monkeypatch.setattr(openvpn, "version", lambda path: (2, 6))
    with pytest.raises(ValueError, match="OpenVPN 2.6 at /usr/sbin/openvpn is too old.*OpenVPN 2.7"):
        join.preflight("acxelin-qipvpn app")
    monkeypatch.setattr(openvpn, "find_openvpn", lambda: None)
    monkeypatch.setattr(platforms, "system", lambda: "Linux")
    with pytest.raises(ValueError, match="not installed.*apt install openvpn.*OpenVPN's own repository"):
        join.preflight("acxelin-qipvpn app")


def test_the_window_names_what_to_install_when_openvpn_is_missing(tmp_path, pki, monkeypatch):
    ca, _ = pki
    monkeypatch.setattr(openvpn, "find_openvpn", lambda: None)
    data, _ = join.make(ca, "alice", "https://vpn.acme:9443", "vpn.acme:1194", gateway_name="vpn.acme")
    (tmp_path / "alice.acxinvite").write_bytes(data)
    s = app_module.App(tmp_path / "alice.acxinvite", tmp_path).state()
    assert s["openvpn_missing"] and "OpenVPN 2.7" in s["openvpn_hint"]
    assert "s.openvpn_hint" in (ROOT / "src/acxelin_vpn/app.html").read_text(encoding="utf-8")


class Machine:
    def __init__(self, root, user=(999, 999)):
        self.root, self.calls, self.owned, self.account = root, [], [], user

    def runner(self, cmd):
        self.calls.append(cmd)
        if cmd[0] == "useradd":
            self.account = (999, 999)
        return ""

    def user(self, name):
        return self.account

    def chown(self, path, uid, gid):
        self.owned.append((Path(path), uid, gid))


def venv(tmp_path):
    v = tmp_path / "home" / "monish" / ".acxelin" / "vpn"
    (v / "bin").mkdir(parents=True)
    (v / "bin" / "python3").write_text("")
    (v / "pyvenv.cfg").write_text("home = /usr/bin\n")
    return v


def system_gateway(tmp_path, m, **kw):
    v = venv(tmp_path)
    return setup.system_gateway("vpn.acme.example", routes=["192.168.10.0/24"], system=setup.System(root=m.root, runner=m.runner, user=m.user, chown=m.chown),
                                kind="Linux", euid=0, prefix=v, base_prefix="/usr", **kw)


def test_setup_gateway_refuses_off_linux_and_without_root_and_says_what_to_run(tmp_path):
    with pytest.raises(ValueError, match="only a Linux gateway"):
        setup.system_gateway("vpn.acme.example", kind="Windows", euid=0)
    with pytest.raises(ValueError, match=r"needs root\. Run:\n  .*setup vpn\.acme\.example --gateway --route 192\.168\.10\.0/24"):
        setup.system_gateway("vpn.acme.example", routes=["192.168.10.0/24"], kind="Linux", euid=1000)
    m = Machine(tmp_path / "root")
    with pytest.raises(ValueError, match="not installed in its own environment"):
        setup.system_gateway("vpn.acme.example", system=setup.System(root=m.root, runner=m.runner, user=m.user, chown=m.chown),
                             kind="Linux", euid=0, prefix="/usr", base_prefix="/usr")
    assert not m.calls and not (m.root / "etc").exists(), "a refusal changes nothing"


def test_setup_gateway_lays_out_what_the_shipped_units_expect_starts_them_and_prints_the_invitation(tmp_path):
    from acxelin_vpn.openvpn import load_gateway
    m = Machine(tmp_path / "root", user=None)
    out = system_gateway(tmp_path, m)
    r = m.root
    cfg = load_gateway(r / "etc/acxelin-vpn/gateway.toml")
    assert (cfg.name, cfg.routes, Path(cfg.ca), Path(cfg.state)) == ("vpn.acme.example", ["192.168.10.0/24"], r / "var/lib/acxelin-vpn/ca/ca.crt",
                                                                     r / "var/lib/acxelin-vpn/openvpn/leases.json")
    assert openvpn.Gateway(cfg).own_chain, "ML-DSA-87 throughout, so connections can be CNSA 2.0"
    env = (r / "etc/acxelin-vpn/ca.env").read_text()
    passphrase = env.split("ACXELIN_VPN_CA_PASSPHRASE=", 1)[1].strip()
    assert len(passphrase) >= 32 and encrypted(r / "var/lib/acxelin-vpn/ca/ca.key"), "the CA key is encrypted; the services read its passphrase"
    if os.name != "nt":
        assert (r / "etc/acxelin-vpn/ca.env").stat().st_mode & 0o077 == 0
    assert (r / "etc/acxelin-vpn/enroll/chain.pem").exists() and (r / "etc/acxelin-vpn/enroll/key.pem").exists()
    owned = {p for p, uid, _ in m.owned if uid == 999}
    assert r / "var/lib/acxelin-vpn/ca/ca.key" in owned and r / "etc/acxelin-vpn/enroll/key.pem" in owned
    assert r / "etc/acxelin-vpn/gateway/key.pem" not in owned and r / "etc/acxelin-vpn/ca.env" not in owned, "root's stay root's"
    for u in setup.SYSTEM_UNITS:
        assert (r / "etc/systemd/system" / u).read_bytes() == (ROOT / "deploy/systemd" / u).read_bytes()
    launcher = (r / "opt/acxelin-vpn/bin/acxelin-qipvpn").read_text()
    assert launcher.startswith("#!/bin/sh") and 'exec /opt/acxelin-vpn/bin/python3 -I -m acxelin_vpn "$@"' in launcher
    assert "net.ipv4.ip_forward = 1" in (r / "etc/sysctl.d/90-acxelin-vpn.conf").read_text()
    assert (r / "opt/acxelin-vpn/bin/acxelin-qipvpn", 0, 999) in m.owned, "root's, run by the acxelin services through their group"
    if os.name != "nt":  # nobody else reads the launcher or lists the folders (CodeQL: overly permissive modes)
        assert (r / "opt/acxelin-vpn/bin/acxelin-qipvpn").stat().st_mode & 0o777 == 0o750
        assert all((r / d).stat().st_mode & 0o777 == 0o711 for d in ("etc/acxelin-vpn", "var/lib/acxelin-vpn"))
    assert m.calls[0][0] == "useradd" and "--system" in m.calls[0] and m.calls[0][-1] == "acxelin"
    assert ["systemctl", "daemon-reload"] in m.calls
    assert ["systemctl", "enable", "--now", "acxelin-vpn-enroll.service", "acxelin-vpn-openvpn.service", "acxelin-vpn-ca-maintain.timer"] == m.calls[-1]
    assert f"sudo {r / 'opt/acxelin-vpn/bin/acxelin-qipvpn'} invite alice --dir {r / 'var/lib/acxelin-vpn/ca'} --enroll https://vpn.acme.example:9443 " \
           "--gateway vpn.acme.example:1194" in out


def test_setup_gateway_does_not_overwrite_an_existing_gateway_without_force_and_keeps_the_ca_with_it(tmp_path):
    m = Machine(tmp_path / "root")
    system_gateway(tmp_path, m)
    r = m.root
    conf, anchor = (r / "etc/acxelin-vpn/gateway.toml").read_bytes(), (r / "var/lib/acxelin-vpn/ca/ca.crt").read_bytes()
    calls = len(m.calls)
    with pytest.raises(ValueError, match="already has a gateway, and nothing was changed.*--force"):
        setup.system_gateway("other.example", system=setup.System(root=r, runner=m.runner, user=m.user, chown=m.chown), kind="Linux", euid=0,
                             prefix=tmp_path / "home" / "monish" / ".acxelin" / "vpn", base_prefix="/usr")
    assert (r / "etc/acxelin-vpn/gateway.toml").read_bytes() == conf and len(m.calls) == calls
    shutil.rmtree(tmp_path / "home")
    system_gateway(tmp_path, m, force=True)
    assert (r / "var/lib/acxelin-vpn/ca/ca.crt").read_bytes() == anchor, "the CA is kept: every enrolled computer still trusts it"
    assert not any(c[0] == "useradd" for c in m.calls), "the acxelin user already existed"


def test_setup_gateway_from_the_cli_keeps_plain_setup_and_refuses_mixing_folders(tmp_path, capsys):
    with pytest.raises(SystemExit):
        cli.main(["setup", "vpn.acme.example", "--gateway", "--dir", str(tmp_path / "x")])
    assert "leave out --dir" in capsys.readouterr().err
    assert not cli.parser().parse_args(["setup", "vpn.acme.example"]).gateway


def test_the_packaged_units_are_the_shipped_units():
    for u in setup.SYSTEM_UNITS:
        assert (ROOT / "src/acxelin_vpn/systemd" / u).read_bytes() == (ROOT / "deploy/systemd" / u).read_bytes(), u


# Problem 10: restarting the app right after Ctrl+C

def test_a_window_still_stopping_is_waited_for_instead_of_a_connection_reset(tmp_path):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
    held, _ = app_module.claim(tmp_path, "qvpn.app")
    (tmp_path / "qvpn.app.json").write_text(json.dumps({"port": dead, "token": "x"}))
    with pytest.raises(ValueError, match="may still be stopping. Wait a few seconds"):
        cli.claim_window(tmp_path, "qvpn", wait=0.3)
    threading.Timer(0.3, held.close).start()  # the old window lets go once OpenVPN has stopped
    again, url = cli.claim_window(tmp_path, "qvpn", wait=10)
    assert again and url is None
    again.close()


# Problem 10: OpenVPN 2.7's warnings about generated configurations

def test_generated_configurations_carry_no_deprecated_persist_key_and_do_not_cache_passwords(tmp_path, pki):
    g, _ = gateway(tmp_path, pki)
    server = openvpn.server_config(g.cfg, tmp_path / "pw")
    ca, _ = pki
    me, _ = ca.issue("alice", "client", out=tmp_path / "alice")
    shutil.copy(ca.anchor, me / "ca.crt")
    profile = openvpn.client_profile("vpn.acme", "vpn.acme:1194", me)
    assert "persist-key" not in server and "persist-key" not in profile
    assert "auth-nocache" in profile.splitlines()


# Problem 11: doctor checks that this machine can be the gateway

GOOD = "OpenVPN 2.7.9 x86_64-pc-linux-gnu [SSL (OpenSSL)] [LZ4]\nlibrary versions: OpenSSL 3.5.5 27 Jan 2026, LZO 2.10\n"


def machine(tmp_path, tun=True, forwarding="1"):
    r = tmp_path / "m"
    (r / "proc/sys/net/ipv4").mkdir(parents=True)
    (r / "proc/sys/net/ipv4/ip_forward").write_text(forwarding + "\n")
    if tun:
        (r / "dev/net").mkdir(parents=True)
        (r / "dev/net/tun").write_text("")
    return r


def free(kind):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_doctor_says_whether_this_machine_can_be_the_gateway(tmp_path):
    ports = f"127.0.0.1:{free(socket.SOCK_DGRAM)}", f"127.0.0.1:{free(socket.SOCK_STREAM)}"
    rows = checks.gateway_ready(*ports, root=machine(tmp_path), banner=GOOD)
    assert all(r["level"] == "ok" for r in rows), rows
    assert "OpenVPN 2.7.9 with OpenSSL 3.5.5 can serve ML-KEM-1024 and ML-DSA-87" in rows[0]["message"]
    old = checks.gateway_ready(*ports, root=machine(tmp_path / "b", tun=False, forwarding="0"), banner=GOOD.replace("2.7.9", "2.6.12"))
    levels = {r["message"].split(" ")[0]: r["level"] for r in old}
    assert old[0]["level"] == "fail" and "too old" in old[0]["message"]
    assert any(r["level"] == "fail" and "/dev/net/tun" in r["message"] for r in old)
    assert any(r["level"] == "warn" and "IP forwarding is off" in r["message"] for r in old), levels
    weak = checks.gateway_ready(*ports, root=machine(tmp_path / "c"), banner=GOOD.replace("OpenSSL 3.5.5", "OpenSSL 3.0.13"))
    assert weak[0]["level"] == "fail" and "no ML-KEM" in weak[0]["message"]
    assert "OpenVPN is not installed" in checks.gateway_ready(*ports, root=machine(tmp_path / "d"), banner="")[0]["message"]
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        rows = checks.gateway_ready(ports[0], f"127.0.0.1:{busy.getsockname()[1]}", root=machine(tmp_path / "e"), banner=GOOD)
    assert any(r["level"] == "warn" and "in use" in r["message"] for r in rows)
    assert cli.parser().parse_args(["doctor", "--gateway"]).gateway


def test_setup_gateway_writes_the_revocation_list_the_gateway_needs_to_start(tmp_path):
    """Stage 3 walk on a real systemd host: without crl.pem the gateway refused to start ("no CRL"), and systemd gave up after
    five restarts, so no one could connect."""
    m = Machine(tmp_path / "root", user=None)
    system_gateway(tmp_path, m)
    ca_dir = m.root / "var/lib/acxelin-vpn/ca"
    assert (ca_dir / "crl.pem").exists()
    assert m.root / "var/lib/acxelin-vpn/ca/crl.pem" in {p for p, uid, _ in m.owned if uid == 999}, "the daily timer re-signs it"


def test_the_root_gateway_can_read_the_ca_files_the_acxelin_user_owns(tmp_path):
    """Stage 3 walk on a real systemd host: the CA folder is the acxelin user's (0700) and its services write with UMask=0077,
    while the gateway runs as root with only network capabilities, so it could not read ca.crt, crl.pem or index.json and
    never started. It keeps CAP_DAC_READ_SEARCH: it can read files it does not own, never write them."""
    for folder in (ROOT / "deploy/systemd", ROOT / "src/acxelin_vpn/systemd"):
        unit = (folder / "acxelin-vpn-openvpn.service").read_text()
        caps = unit.split("CapabilityBoundingSet=", 1)[1].splitlines()[0].split()
        assert "CAP_DAC_READ_SEARCH" in caps and "CAP_DAC_OVERRIDE" not in caps and "CAP_FOWNER" not in caps
        assert "UMask=0077" in unit and "NoNewPrivileges=yes" in unit


def test_setup_gateway_with_an_address_prints_an_invitation_that_can_connect(tmp_path):
    """Expert walkthrough in network namespaces: with --address the printed `invite` named the gateway by its IP, so the laptop's
    OpenVPN checked for a certificate named 203.0.113.10, the gateway's is vpn.acme.example, and it kept saying "Connecting"."""
    import shlex
    from acxelin_vpn import join
    from acxelin_core.pki import CA
    m = Machine(tmp_path / "root", user=None)
    out = system_gateway(tmp_path, m, address="203.0.113.10")
    line = next(x for x in out.splitlines() if " invite alice " in x)
    args = shlex.split(line)
    opt = lambda flag: args[args.index(flag) + 1] if flag in args else None
    assert opt("--gateway") == "203.0.113.10:1194"
    data, _ = join.make(CA(m.root / "var/lib/acxelin-vpn/ca", (m.root / "etc/acxelin-vpn/ca.env").read_text().split("=", 1)[1].strip()),
                        "alice", opt("--enroll"), opt("--gateway"), opt("--server-name"))
    assert json.loads(data)["gateway_name"] == "vpn.acme.example", "the name in the gateway's certificate"
