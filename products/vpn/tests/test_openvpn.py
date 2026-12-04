"""OpenVPN remote access (QIPVPN's only remote access): CNSA 2.0 first, 1.x computers still admitted, everything decided by the gateway."""
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

from acxelin_core import openssl
from acxelin_core.pki import CA
from acxelin_vpn import openvpn

needs_openssl = pytest.mark.skipif(openssl.available() is not None, reason="the enrollment service needs OpenSSL 3.5+ (set ACXELIN_OPENSSL); ACXELIN_REQUIRE_OPENSSL turns that into a failure in CI")


def computer(ca, name, folder, **kw):
    out, rec = ca.issue(name, "client", out=folder, **kw)
    shutil.copy(ca.anchor, out / "ca.crt")
    return out, rec


@pytest.fixture
def pki(tmp_path):
    ca = CA.init(tmp_path / "ca", "VPN Root")
    gw, _ = ca.issue("vpn.acme", "server", ["vpn.acme"], out=tmp_path / "gw")
    return ca, gw


def config(tmp_path, pki, **extra):
    ca, gw = pki
    values = {"name": "vpn.acme", "endpoint": "vpn.acme:1194", "pool": "10.8.0.0/24", "cert": str(gw / "chain.pem"),
              "key": str(gw / "key.pem"), "ca": str(ca.root / "ca.crt"), "state": str(tmp_path / "state" / "leases.json"),
              "manage_interface": False} | extra
    return openvpn.GatewayConfig(**values).validate()


def options(text):
    return {line.split(" ", 1)[0]: line.split(" ", 1)[1] if " " in line else "" for line in text.splitlines() if line and not line.startswith("#")}


def test_the_server_puts_cnsa_first_and_never_offers_classical_key_exchange(tmp_path, pki):
    o = options(openvpn.server_config(config(tmp_path, pki), tmp_path / "pw"))
    assert o["tls-groups"].split(":")[0] == "MLKEM1024" and "X25519MLKEM768" in o["tls-groups"]
    assert not any(g in o["tls-groups"].split(":") for g in ("X25519", "secp256r1", "secp384r1", "X448"))
    assert (o["tls-version-min"], o["tls-ciphersuites"], o["data-ciphers"]) == ("1.3", "TLS_AES_256_GCM_SHA384", "AES-256-GCM")
    assert "management-client-auth" in o and o["management"].startswith("127.0.0.1 ")
    strict = config(tmp_path, pki, cnsa2_only=True)
    assert options(openvpn.server_config(strict, tmp_path / "pw"))["tls-groups"] == "MLKEM1024"
    env = openvpn.environment(strict, tmp_path)
    assert "SignatureAlgorithms = mldsa87" in Path(env["OPENSSL_CONF"]).read_text() and "OPENSSL_CONF" not in openvpn.environment(config(tmp_path, pki), tmp_path)


@pytest.mark.parametrize("field,value", [("cert", "a\nscript-security 3"), ("openvpn", "openvpn\n--up evil"), ("name", 'vpn"acme'), ("management", "0.0.0.0:7505"),
                                         ("routes", ["0.0.0.0/0"]), ("interface", "eth0; up evil"), ("users", ["bob\npush x"])])
def test_configuration_that_would_inject_or_expose_is_refused(tmp_path, pki, field, value):
    with pytest.raises(ValueError):
        config(tmp_path, pki, **{field: value})


def test_the_client_profile_is_cnsa_first_pins_the_gateway_and_carries_no_injection(tmp_path, pki):
    ca, _ = pki
    me, _ = computer(ca, "alice", tmp_path / "alice")
    text = openvpn.client_profile("vpn.acme", "vpn.acme:1194", me)
    o = options(text)
    assert o["verify-x509-name"] == "vpn.acme name" and o["remote-cert-tls"] == "server" and o["remote"] == "vpn.acme 1194"
    assert o["tls-groups"].split(":")[0] == "MLKEM1024" and o["data-ciphers"] == "AES-256-GCM"
    assert "<key>" in text and "<ca>" in text
    for bad in (("vpn.acme\nscript-security 2", "vpn.acme:1194"), ("vpn.acme", "vpn.acme:1194\nup /bin/sh")):
        with pytest.raises(ValueError):
            openvpn.client_profile(*bad, me)


class Rules(list):
    def apply(self, text):
        self.append(text)


class Wire:
    """The management interface, as OpenVPN speaks it, without OpenVPN."""

    def __init__(self, gateway):
        self.sent, self.gateway = [], gateway
        gateway.send = self.sent.append

    def connect(self, cid, cn, serial, kind="CONNECT", ip="203.0.113.5", port=50000):
        self.gateway.handle(f">CLIENT:{kind},{cid},1")
        for line in (f"common_name={cn}", f"tls_serial_0={serial}", f"untrusted_ip={ip}", f"untrusted_port={port}"):
            self.gateway.handle(f">CLIENT:ENV,{line}")
        self.gateway.handle(">CLIENT:ENV,END")
        return self.sent[-1]


def test_only_listed_people_get_in_each_keeps_their_address_and_reaches_only_their_networks(tmp_path, pki):
    gw = openvpn.Gateway(config(tmp_path, pki, users=["alice", "bob"], routes=["10.20.0.0/16"], dns=["10.20.0.53"],
                                access={"bob": ["10.20.5.0/24"]}), firewall=Rules())
    wire = Wire(gw)
    alice = wire.connect(0, "alice", 11)
    assert alice.startswith("client-auth 0 1\n") and 'push "route 10.20.0.0 255.255.0.0"' in alice and 'push "dhcp-option DNS 10.20.0.53"' in alice
    address = alice.split("ifconfig-push ", 1)[1].split()[0]
    bob = wire.connect(1, "bob", 12)
    assert 'push "route 10.20.5.0 255.255.255.0"' in bob and "10.20.0.0 255.255.0.0" not in bob
    assert gw.firewall and "10.20.5.0/24" in gw.firewall[-1]
    assert wire.connect(2, "mallory", 13).startswith('client-deny 2 1 "not allowed"')
    wire.gateway.handle(">CLIENT:DISCONNECT,0")
    wire.gateway.handle(">CLIENT:ENV,END")
    assert wire.connect(3, "alice", 11).split("ifconfig-push ", 1)[1].split()[0] == address


def test_full_tunnel_sends_everything_through_the_gateway(tmp_path, pki):
    wire = Wire(openvpn.Gateway(config(tmp_path, pki, full_tunnel=True)))
    assert 'push "redirect-gateway def1"' in wire.connect(0, "alice", 1)


def test_a_revoked_certificate_is_refused_and_a_connected_one_is_cut_off(tmp_path, pki):
    ca, _ = pki
    _, rec = ca.issue("alice", "client", out=tmp_path / "alice")
    ca.crl()
    crl = ca.root / "crl.pem"
    gw = openvpn.Gateway(config(tmp_path, pki, crl=str(crl)))
    gw.start_revocation()
    wire = Wire(gw)
    serial = int(rec.serial, 16)
    assert wire.connect(0, "alice", serial).startswith("client-auth 0 1")
    ca.revoke(rec.serial)
    ca.crl()
    gw.expire(gw.revocation)
    assert wire.sent[-1] == "client-kill 0" and not gw.clients
    assert wire.connect(1, "alice", serial).startswith('client-deny 1 1 "revoked"')


def test_connections_outside_cnsa_are_admitted_but_reported(tmp_path, pki):
    gw = openvpn.Gateway(config(tmp_path, pki))
    wire = Wire(gw)
    gw.log_line("203.0.113.5:50000 Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384, peer certificate: 15616 bits "
                "ML-DSA-65, signature: id-ml-dsa-65, peer temporary key: 1216 bits X25519MLKEM768")
    gw.log_line("2026-11-30 16:52:47 udp4:203.0.113.6:50001 Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384, peer certificate: 20736 bits "
                "ML-DSA-87, signature: id-ml-dsa-87, peer temporary key: 1024 bits ML-KEM-1024")
    wire.connect(0, "old-laptop", 1, ip="203.0.113.5", port=50000)
    wire.connect(1, "new-laptop", 2, ip="203.0.113.6", port=50001)
    wire.connect(2, "late-log", 3, ip="203.0.113.7", port=50002)
    gw.log_line("udp4:203.0.113.7:50002 Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384, peer certificate: 20736 bits "
                "ML-DSA-87, signature: id-ml-dsa-87, peer temporary key: 1024 bits ML-KEM-1024")
    status = gw.status()
    assert status["late-log"]["cnsa2"] is True
    assert status["old-laptop"]["cnsa2"] is False and status["old-laptop"]["certificate_algorithm"] == "ML-DSA-65"
    assert status["new-laptop"]["cnsa2"] is True and status["new-laptop"]["key_exchange"] == "ML-KEM-1024"
    assert 'acxelin_vpn_openvpn_clients{cnsa2="false"} 1' in gw.metrics()


OPENVPN = openvpn.find_openvpn()
real = pytest.mark.skipif(not OPENVPN, reason="needs OpenVPN 2.7 or newer with OpenSSL 3.5 or newer (ACXELIN_OPENVPN, or installed)")


def free_port(kind=socket.SOCK_DGRAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def client(profile, log):
    return subprocess.Popen([OPENVPN, "--config", str(profile), "--dev", "null", "--verb", "4"], stdout=open(log, "w"), stderr=subprocess.STDOUT)


def wait_for(predicate, seconds=40):  # CI runners can be slow to start three OpenVPN clients at once
    end = time.time() + seconds
    while time.time() < end:
        if predicate():
            return True
        time.sleep(0.25)
    return False


@real
@pytest.mark.parametrize("cnsa2_only", [False, True])
def test_a_real_gateway_admits_its_people_and_refuses_strangers(tmp_path, pki, cnsa2_only):
    ca, _ = pki
    new, _ = computer(ca, "alice", tmp_path / "alice")
    old, _ = computer(ca, "bob", tmp_path / "bob", algorithm="ML-DSA-65")
    stranger_ca = CA.init(tmp_path / "other", "Other Root")
    stranger, _ = computer(stranger_ca, "alice", tmp_path / "mallory")
    shutil.copy(ca.anchor, stranger / "ca.crt")  # it trusts the real gateway; the gateway must not trust it
    port = free_port()
    cfg = config(tmp_path, pki, listen=f"127.0.0.1:{port}", endpoint=f"127.0.0.1:{port}", interface="null", openvpn=OPENVPN,
                 management=f"127.0.0.1:{free_port(socket.SOCK_STREAM)}", cnsa2_only=cnsa2_only)
    gw = openvpn.Gateway(cfg).start()
    procs = []
    try:
        for who, folder in (("alice", new), ("bob", old), ("mallory", stranger)):
            profile = tmp_path / f"{who}.ovpn"
            profile.write_text(openvpn.client_profile("vpn.acme", cfg.endpoint, folder), encoding="utf-8")
            procs.append(client(profile, tmp_path / f"{who}.log"))
        assert wait_for(lambda: "alice" in gw.status()), (tmp_path / "alice.log").read_text()[-2000:]
        assert gw.status()["alice"]["cnsa2"] is True and gw.status()["alice"]["key_exchange"] == "ML-KEM-1024"
        if cnsa2_only:
            assert not wait_for(lambda: "bob" in gw.status(), 6)
        else:
            assert wait_for(lambda: "bob" in gw.status()) and gw.status()["bob"]["cnsa2"] is False
        assert "mallory" not in gw.status() and "alice" == gw.status()["alice"]["name"]
    finally:
        for p in procs:
            p.terminate()
            p.wait()
        gw.shutdown()


@real
def test_a_real_gateway_cuts_off_a_revoked_computer(tmp_path, pki):
    ca, _ = pki
    me, rec = computer(ca, "alice", tmp_path / "alice")
    ca.crl()
    crl = ca.root / "crl.pem"
    port = free_port()
    cfg = config(tmp_path, pki, listen=f"127.0.0.1:{port}", endpoint=f"127.0.0.1:{port}", interface="null", openvpn=OPENVPN,
                 management=f"127.0.0.1:{free_port(socket.SOCK_STREAM)}", crl=str(crl), crl_every=5)
    gw = openvpn.Gateway(cfg).start()
    profile = tmp_path / "alice.ovpn"
    profile.write_text(openvpn.client_profile("vpn.acme", cfg.endpoint, me), encoding="utf-8")
    p = client(profile, tmp_path / "alice.log")
    try:
        assert wait_for(lambda: "alice" in gw.status())
        ca.revoke(rec.serial)
        ca.crl()
        assert wait_for(lambda: "alice" not in gw.status(), 20)
        assert gw.status()["_events"].get("revoked", 0) >= 1
    finally:
        p.terminate()
        p.wait()
        gw.shutdown()


def test_invitations_are_openvpn_only_and_accept_both_fingerprint_forms(tmp_path, pki):
    import json
    from acxelin_vpn import join
    ca, _ = pki
    data, _ = join.make(ca, "alice", "https://vpn.acme:9443", "vpn.acme:1194", gateway_name="vpn.acme")
    inv = join.parse(data.decode())
    assert inv["transport"] == "openvpn" and inv["gateway_name"] == "vpn.acme" and len(inv["ca_fingerprint"]) == 96
    assert join.parse(json.dumps(json.loads(data) | {"ca_fingerprint": "ab" * 32}))["ca_fingerprint"] == "ab" * 32
    old = json.loads(data) | {"ca_fingerprint": "ab" * 32, "gateway": "vpn.acme:7444"}
    del old["transport"], old["gateway_name"]
    for invitation in (old, old | {"transport": "wireguard"}):  # 1.x: no transport, a WireGuard gateway
        with pytest.raises(ValueError, match="QVPN 1.x WireGuard gateway.*ask your administrator for a new invitation from the OpenVPN gateway"):
            join.parse(json.dumps(invitation))
    for bad in ({"ca_fingerprint": "ab" * 40}, {"transport": "ipsec"}, {"gateway_name": "vpn.acme\nscript-security 2"}):
        with pytest.raises(ValueError):
            join.parse(json.dumps(json.loads(data) | bad))


def test_setup_writes_a_checked_openvpn_gateway(tmp_path):
    from acxelin_vpn import setup
    conf = setup.gateway(tmp_path / "gw", "vpn.acme.example", routes=["10.20.0.0/24"])
    cfg = openvpn.load_gateway(conf)
    assert cfg.endpoint == "vpn.acme.example:1194" and cfg.routes == ["10.20.0.0/24"] and not cfg.cnsa2_only
    steps = setup.next_steps(conf, "vpn.acme.example")
    assert "--gateway vpn.acme.example:1194" in steps and "--transport" not in steps and "51820" not in steps


def test_the_profile_command_writes_an_owner_only_cnsa_first_profile(tmp_path, pki):
    from acxelin_vpn import cli
    ca, _ = pki
    me, _ = computer(ca, "alice", tmp_path / "alice")
    out = tmp_path / "alice.ovpn"
    with pytest.raises(SystemExit) as done:
        cli.main(["openvpn-profile", "--cert-dir", str(me), "--gateway-name", "vpn.acme", "--endpoint", "vpn.acme:1194", "--out", str(out)])
    assert done.value.code == 0
    assert options(out.read_text(encoding="utf-8"))["tls-groups"].startswith("MLKEM1024")
    if os.name != "nt":
        assert out.stat().st_mode & 0o077 == 0


def test_the_management_interface_needs_a_password_only_the_gateway_knows(tmp_path, pki):
    cfg = config(tmp_path, pki)
    gw = openvpn.Gateway(cfg)
    line = next(line for line in openvpn.server_config(cfg, gw.password_file(tmp_path)).splitlines() if line.startswith("management "))
    host, port, secret = line.split(" ")[1:]
    assert host == "127.0.0.1" and Path(secret.strip('"')).read_text(encoding="utf-8").strip() == gw.password and len(gw.password) >= 32
    if os.name != "nt":
        assert Path(secret.strip('"')).stat().st_mode & 0o077 == 0


def test_adding_access_rules_while_running_without_a_packet_filter_needs_a_restart(tmp_path, pki):
    gw = openvpn.Gateway(config(tmp_path, pki, users=["bob"], manage_interface=True))
    assert gw.firewall is None
    assert gw.reconfigure(config(tmp_path, pki, users=["bob"], routes=["10.20.0.0/16"], access={"bob": ["10.20.5.0/24"]}, manage_interface=True)) is False


def test_changing_sites_needs_a_restart(tmp_path, pki):
    gw = openvpn.Gateway(config(tmp_path, pki))
    assert gw.reconfigure(config(tmp_path, pki, sites={"branch": ["10.50.0.0/16"]})) is False


@pytest.mark.parametrize("field,value", [("routes", ["2001:db8::/32"]), ("sites", {"branch": ["2001:db8:5::/48"]})])
def test_ipv6_networks_are_refused_rather_than_written_wrongly(tmp_path, pki, field, value):
    with pytest.raises(ValueError, match="IPv4"):
        config(tmp_path, pki, **{field: value})


def test_cnsa2_needs_ml_dsa_87_signatures_on_both_sides(tmp_path, pki):
    gw = openvpn.Gateway(config(tmp_path, pki))
    wire = Wire(gw)
    gw.log_line("udp4:203.0.113.5:50000 Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384, peer certificate: 20736 bits "
                "ML-DSA-87, signature: id-ml-dsa-65, peer temporary key: 1024 bits ML-KEM-1024")
    wire.connect(0, "alice", 1, ip="203.0.113.5", port=50000)
    assert gw.status()["alice"]["cnsa2"] is False
    old_ca = CA.init(tmp_path / "old", "1.x Root", algorithm="ML-DSA-65")
    gw65, _ = old_ca.issue("vpn.acme", "server", ["vpn.acme"], algorithm="ML-DSA-65", out=tmp_path / "gw65")
    old = openvpn.Gateway(config(tmp_path, (old_ca, gw65)))
    wire = Wire(old)
    old.log_line("udp4:203.0.113.6:50001 Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384, peer certificate: 20736 bits "
                 "ML-DSA-87, signature: id-ml-dsa-87, peer temporary key: 1024 bits ML-KEM-1024")
    wire.connect(0, "alice", 1, ip="203.0.113.6", port=50001)
    assert old.status()["alice"]["cnsa2"] is False, "a gateway whose own chain is ML-DSA-65 cannot offer CNSA 2.0"


def test_an_unexpected_failure_while_deciding_refuses_instead_of_leaving_the_computer_waiting(tmp_path, pki):
    class Broken:
        def apply(self, text):
            raise OSError("nft vanished")
    gw = openvpn.Gateway(config(tmp_path, pki, users=["bob"], routes=["10.20.0.0/16"], access={"bob": ["10.20.5.0/24"]}), firewall=Broken())
    assert Wire(gw).connect(0, "bob", 1).startswith("client-deny 0 1")


@pytest.mark.parametrize("cnsa2_only", [True, False])
def test_the_cbom_lists_what_an_openvpn_gateway_admits(tmp_path, pki, cnsa2_only):
    import json
    from acxelin_vpn import inventory
    ca, gw = pki
    conf = tmp_path / "gateway.toml"
    conf.write_text("\n".join(["[openvpn]", 'name = "vpn.acme"', 'endpoint = "vpn.acme:1194"', 'pool = "10.8.0.0/24"',
                               f'cert = "{(gw / "chain.pem").as_posix()}"', f'key = "{(gw / "key.pem").as_posix()}"',
                               f'ca = "{(ca.root / "ca.crt").as_posix()}"', f'state = "{(tmp_path / "s.json").as_posix()}"',
                               f"cnsa2_only = {'true' if cnsa2_only else 'false'}"]) + "\n", encoding="utf-8")
    bom = json.loads(inventory.cbom([conf]))
    tunnel = next(c for c in bom["components"] if c["bom-ref"] == "protocol/openvpn/vpn.acme")
    refs = set(tunnel["cryptoProperties"]["protocolProperties"]["cryptoRefArray"])
    cnsa = {"algorithm/ML-KEM-1024", "algorithm/ML-DSA-87", "algorithm/AES-256-GCM", "algorithm/SHA-384"}
    assert cnsa <= refs
    assert ("algorithm/X25519MLKEM768" in refs) is not cnsa2_only and ("algorithm/ML-DSA-65" in refs) is not cnsa2_only
    assert not refs & {"algorithm/X25519", "algorithm/ChaCha20-Poly1305", "algorithm/BLAKE2s", "algorithm/AES-128-GCM"}
    assert {"name": "acxelin:cnsa2-only", "value": "yes" if cnsa2_only else "no"} in tunnel["properties"]


def a_client(tmp_path, pki, **kw):
    ca, _ = pki
    me, _ = computer(ca, "alice", tmp_path / "alice")
    return openvpn.Client("vpn.acme", "vpn.acme:1194", me, apply=False, **kw)


PUSH = ("2026-12-01 10:00:01 PUSH: Received control message: 'PUSH_REPLY,route 10.20.0.0 255.255.0.0,dhcp-option DNS 10.20.0.53,"
        "ifconfig 10.8.0.10 255.255.255.0,peer-id 0,cipher AES-256-GCM'")
CHANNEL = ("2026-12-01 10:00:00 Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384, peer certificate: 20736 bits ML-DSA-87, "
           "signature: id-ml-dsa-87, peer signing digest/type: mldsa87 id-ml-dsa-87, key agreement: ML-KEM-1024")


def test_the_client_reports_protected_with_what_it_negotiated(tmp_path, pki):
    c = a_client(tmp_path, pki)
    assert c.status()["state"] == "connecting"
    for line in (CHANNEL, PUSH, "2026-12-01 10:00:01 Initialization Sequence Completed"):
        c.feed(line)
    s = c.status()
    assert (s["state"], s["address"], s["routes"], s["full_tunnel"]) == ("protected", "10.8.0.10/24", ["10.20.0.0/16"], False)
    assert s["key_agreement"] | {} == {"transport": "openvpn", "tls_group": "ML-KEM-1024", "gateway_certificate": "ML-DSA-87",
                                       "gateway": "vpn.acme", "post_quantum": True, "cnsa2": True}
    c.feed("2026-12-01 10:05:00 SIGUSR1[soft,ping-restart] received, process restarting")
    assert c.status()["state"] == "connecting"


def test_a_full_tunnel_and_a_hybrid_gateway_are_reported_as_they_are(tmp_path, pki):
    c = a_client(tmp_path, pki)
    spelled = a_client(tmp_path / "x", pki)
    spelled.feed(CHANNEL.replace("ML-KEM-1024", "MLKEM1024"))  # how OpenSSL spells it in the client's log
    assert spelled.status()["key_agreement"]["cnsa2"] is True
    c.feed(CHANNEL.replace("ML-KEM-1024", "X25519MLKEM768").replace("20736 bits ML-DSA-87", "15616 bits ML-DSA-65"))
    c.feed(PUSH.replace("route 10.20.0.0 255.255.0.0", "redirect-gateway def1"))
    c.feed("Initialization Sequence Completed")
    s = c.status()
    assert s["full_tunnel"] is True and s["key_agreement"]["cnsa2"] is False and s["key_agreement"]["post_quantum"] is True


def test_a_refusal_stops_the_client_with_words(tmp_path, pki):
    c = a_client(tmp_path, pki)
    c.feed("2026-12-01 10:00:02 AUTH: Received control message: AUTH_FAILED,revoked")
    s = c.status()
    assert s["state"] == "not_protected" and "revoked" in s["error"] and c.refused


def test_the_client_finds_openvpn_and_keeps_the_passphrase_off_the_command_line(tmp_path, pki, monkeypatch):
    monkeypatch.setenv("ACXELIN_OPENVPN", str(tmp_path / "openvpn-custom"))
    assert openvpn.find_openvpn() == str(tmp_path / "openvpn-custom")
    c = a_client(tmp_path, pki, key_passphrase=b"correct horse")
    command = c.command(tmp_path / "p.ovpn", tmp_path / "askpass")
    assert command[:3] == [str(tmp_path / "openvpn-custom"), "--config", str(tmp_path / "p.ovpn")]
    assert "--askpass" in command and "correct horse" not in " ".join(command)
    assert command[command.index("--dev") + 1] == "null"  # apply=False: no tunnel device


def test_the_window_connects_an_openvpn_invitation_with_the_openvpn_client(tmp_path, pki, monkeypatch):
    import json
    from acxelin_vpn import app as app_module, join
    ca, _ = pki
    started = []

    class Fake:
        def __init__(self, *a, **kw):
            started.append((a, kw))
            self.stop = __import__("threading").Event()

        def run(self):
            pass

        def status(self):
            return {"state": "connecting"}

        def close(self):
            pass

    monkeypatch.setattr(openvpn, "Client", Fake)
    data, _ = join.make(ca, "alice", "https://vpn.acme:9443", "vpn.acme:1194", gateway_name="vpn.acme")
    inv = json.loads(data)
    del inv["token"]
    folder = tmp_path / "home"
    folder.mkdir()
    (folder / "alice.acxinvite").write_text(json.dumps(inv), encoding="utf-8")
    computer(ca, "alice", folder / "alice")
    window = app_module.App(folder / "alice.acxinvite", folder, apply=False)
    window.connect("")
    (args, kwargs), = started
    assert args[:3] == ("vpn.acme", "vpn.acme:1194", folder / "alice") and kwargs["apply"] is False
    assert window.state()["invitation"]["transport"] == "openvpn"


@real
def test_the_desktop_client_connects_and_learns_it_was_revoked(tmp_path, pki):
    import threading
    ca, _ = pki
    me, rec = computer(ca, "alice", tmp_path / "alice")
    ca.crl()
    port = free_port()
    cfg = config(tmp_path, pki, listen=f"127.0.0.1:{port}", endpoint=f"127.0.0.1:{port}", interface="null", openvpn=OPENVPN,
                 management=f"127.0.0.1:{free_port(socket.SOCK_STREAM)}", crl=str(ca.root / "crl.pem"), crl_every=5)
    gw = openvpn.Gateway(cfg).start()
    c = openvpn.Client("vpn.acme", cfg.endpoint, me, apply=False)
    threading.Thread(target=c.run, daemon=True).start()
    try:
        assert wait_for(lambda: c.status()["state"] == "protected", 20), c.status()
        s = c.status()
        assert s.get("key_agreement", {}).get("cnsa2") is True and s["address"].startswith("10.8.0."), (s.get("key_agreement"), s["address"])
        ca.revoke(rec.serial)
        ca.crl()
        assert wait_for(lambda: c.status()["state"] == "not_protected" and c.status().get("revoked"), 40), c.status()
    finally:
        c.close()
        gw.shutdown()
    assert c.status()["state"] == "disconnected"


def test_computers_are_told_the_subnet_topology_and_the_tunnel_gateway(tmp_path, pki):
    """Without these, OpenVPN on a real adapter (Windows above all) reads `ifconfig 10.8.0.2 255.255.255.0` as a point-to-point
    pair and stops, and routes have no next hop."""
    lines = openvpn.server_config(config(tmp_path, pki), tmp_path / "pw").splitlines()
    assert 'push "topology subnet"' in lines and 'push "route-gateway 10.8.0.1"' in lines


def test_disconnecting_asks_openvpn_to_stop_so_it_removes_its_routes(tmp_path, pki):
    """A hard kill (all Windows can do to a process) leaves OpenVPN's routes and address behind: stop it through its management
    interface, behind a password only this client knows."""
    import threading
    c = a_client(tmp_path, pki)
    command = c.command(tmp_path / "p.ovpn", None, management=(41999, tmp_path / "pw"))
    i = command.index("--management")
    assert command[i + 1:i + 4] == ["127.0.0.1", "41999", str(tmp_path / "pw")]
    heard = []
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()

        def openvpn_side():
            conn, _ = listener.accept()
            with conn:
                conn.sendall(b"ENTER PASSWORD:")
                heard.append(conn.recv(256))
                conn.sendall(b"SUCCESS: password is correct\r\n>INFO:OpenVPN Management Interface\r\n")
                heard.append(conn.recv(256))
        t = threading.Thread(target=openvpn_side)
        t.start()
        assert c.ask_to_stop(listener.getsockname()[1], "s3cret") is True
        t.join(5)
    assert heard == [b"s3cret\n", b"signal SIGTERM\n"]


@needs_openssl
def test_invite_then_join_enrolls_and_writes_the_openvpn_profile_in_one_step(tmp_path, pki):
    """The enrollment service, a real invitation and `join`: the CA is pinned, the one-time token works once, the device key is
    encrypted, and the computer gets an OpenVPN profile for the gateway the invitation names."""
    import contextlib
    import io
    import json
    from unittest import mock
    from acxelin_core.pki import encrypted, est
    from acxelin_vpn import cli, join
    ca, gw = pki
    ca.issue("localhost", "server", ["localhost"], out=tmp_path / "enroll")
    srv = est.serve(ca.root, "127.0.0.1:0", tmp_path / "enroll" / "chain.pem", tmp_path / "enroll" / "key.pem")
    srv.start()
    invite = tmp_path / "laptop.acxinvite"

    def run(*argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), pytest.raises(SystemExit) as e:
            cli.main(list(argv))
        return e.value.code, out.getvalue()
    try:
        code, text = run("invite", "bob", "--dir", str(ca.root), "--enroll", f"https://localhost:{srv.port}", "--gateway", "vpn.acme:1194",
                         "--out", str(invite))
        assert code == 0 and "acxelin-qipvpn join laptop.acxinvite" in text, text
        good = invite.read_text()
        assert (json.loads(good)["transport"], json.loads(good)["gateway_name"]) == ("openvpn", "vpn.acme")
        os.environ["ACXELIN_TEST_PW"] = "device pass"
        for name, change, words in (("tampered", lambda i: i | {"ca_fingerprint": "00" * 32}, "do not trust"),
                                    ("expired", lambda i: i | {"expires": "2020-01-01T00:00:00+00:00"}, "expired"),
                                    ("malformed", lambda i: {"name": "x"}, "not an Acxelin QIPVPN invitation")):
            bad = tmp_path / f"{name}.acxinvite"
            bad.write_text(json.dumps(change(json.loads(good))))
            code, text = run("join", str(bad), "--no-apply", "--key-passphrase-env", "ACXELIN_TEST_PW")
            assert code == 1 and words in text, (name, text)
            assert not (tmp_path / name / "key.pem").exists()
        with mock.patch.object(join, "administrator", return_value=False), mock.patch.object(cli.platform, "system", return_value="Linux"):
            code, text = run("join", str(invite))
        assert code == 1 and "needs administrator rights" in text
        code, text = run("join", str(invite), "--no-apply", "--key-passphrase-env", "ACXELIN_TEST_PW")
        assert code == 0 and "Enrolled" in text, text
        assert encrypted(tmp_path / "laptop" / "key.pem")
        assert "token" not in json.loads(invite.read_text()), "the used token is removed from the file"
        profile = options((tmp_path / "laptop" / "qvpn.ovpn").read_text(encoding="utf-8"))
        assert profile["remote"] == "vpn.acme 1194" and profile["verify-x509-name"] == "vpn.acme name"
        code, text = run("join", str(invite), "--no-apply", "--key-passphrase-env", "ACXELIN_TEST_PW")
        assert code == 0, "joining again uses the enrolled device"
        code, text = run("join", str(invite), "--device", str(tmp_path / "other"), "--no-apply", "--key-passphrase-env", "ACXELIN_TEST_PW")
        assert code == 1 and "already used" in text
    finally:
        os.environ.pop("ACXELIN_TEST_PW", None)
        srv.stop(1)


def test_a_crl_that_cannot_be_used_lets_nobody_in(tmp_path, pki):
    ca, _ = pki
    _, rec = ca.issue("alice", "client", out=tmp_path / "alice")
    ca.crl()
    crl = ca.root / "crl.pem"
    gw = openvpn.Gateway(config(tmp_path, pki, crl=str(crl)))
    gw.start_revocation()
    crl.write_text("not a revocation list")
    assert Wire(gw).connect(0, "alice", int(rec.serial, 16)).startswith('client-deny 0 1 "revocation list unusable"')
    assert not gw.clients


def test_a_second_device_with_the_same_certificate_replaces_the_first(tmp_path, pki):
    gw = openvpn.Gateway(config(tmp_path, pki))
    wire = Wire(gw)
    first = wire.connect(0, "alice", 1, port=50000).split("ifconfig-push ", 1)[1].split()[0]
    second = wire.connect(1, "alice", 1, port=50001)
    assert "client-kill 0" in wire.sent and list(gw.clients) == ["1"] and second.split("ifconfig-push ", 1)[1].split()[0] == first
    assert gw.status()["_events"]["replaced_devices"] == 1


def test_people_who_left_do_not_keep_the_pool_full(tmp_path, pki):
    gw = openvpn.Gateway(config(tmp_path, pki, pool="10.8.0.0/29"))  # 10.8.0.2 to .6 for people
    wire = Wire(gw)
    for cid, who in enumerate("abcde"):
        wire.connect(cid, who, cid + 1, port=50000 + cid)
    for cid in range(5):  # all five went offline (revoked, or left the company)
        gw.handle(f">CLIENT:DISCONNECT,{cid}")
        gw.handle(">CLIENT:ENV,END")
    assert "ifconfig-push 10.8.0." in wire.connect(10, "f", 11, port=50010), "a newcomer gets an address someone offline held"
    for cid, who in enumerate("bcde"):
        wire.connect(20 + cid, who, cid + 2, port=50020 + cid)
    assert wire.connect(30, "g", 30, port=50030).startswith('client-deny 30 1 "the address pool is full"')


def test_a_gateway_whose_name_differs_from_its_certificate_does_not_start(tmp_path, pki):
    with pytest.raises(ValueError, match="vpn.other.example.*vpn.acme"):
        openvpn.Gateway(config(tmp_path, pki, name="vpn.other.example")).start()
    assert not (tmp_path / "state" / "openvpn-server.conf").exists(), "nothing is written before the name is checked"


def test_the_access_history_records_connections_refusals_and_removals(tmp_path, pki):
    from acxelin_vpn import audit
    ca, _ = pki
    _, rec = ca.issue("alice", "client", out=tmp_path / "alice")
    ca.crl()
    gw = openvpn.Gateway(config(tmp_path, pki, users=["alice"], crl=str(ca.root / "crl.pem")))
    gw.start_revocation()
    wire = Wire(gw)
    wire.connect(0, "alice", int(rec.serial, 16))
    wire.connect(1, "mallory", 99, port=50001)
    ca.revoke(rec.serial)
    ca.crl()
    gw.expire(gw.revocation)
    events = [(e["action"], e["name"]) for e in reversed(audit.recent(tmp_path / "state", 20))]
    assert events == [("connected", "alice"), ("refused", "mallory"), ("revoked, removed", "alice")]
    assert gw.status()["_gateway"]["history"][0]["action"] == "revoked, removed"


@needs_openssl
def test_the_vpn_window_joins_connects_and_refuses_strangers(tmp_path, pki, monkeypatch):
    """The window's own defences, with the OpenVPN client stood in for: a page from elsewhere, a missing or guessed key, a file
    that is not an invitation, a path in a file name, a mismatched or wrong passphrase, and a second connection are all refused."""
    import http.client
    import json
    import threading
    from acxelin_core.pki import encrypted, est
    from acxelin_core.pki.est import create_token, fingerprint
    from cryptography.x509 import load_pem_x509_certificate
    from acxelin_vpn import app

    class Fake:
        def __init__(self, gateway_name, endpoint, folder, apply=True, key_passphrase=None):
            self.stop, self.folder = threading.Event(), folder

        def run(self):
            pass

        def status(self):
            return {"state": "connecting", "gateway": "vpn.acme:1194", "device": "bob"}

        def close(self):
            pass
    monkeypatch.setattr(openvpn, "Client", Fake)
    ca, _ = pki
    ca.issue("localhost", "server", ["localhost"], out=tmp_path / "enroll")
    srv = est.serve(ca.root, "127.0.0.1:0", tmp_path / "enroll" / "chain.pem", tmp_path / "enroll" / "key.pem")
    srv.start()
    invite = json.dumps({"acxelin_invite": 1, "name": "bob", "enroll": f"https://localhost:{srv.port}", "transport": "openvpn",
                         "gateway_name": "vpn.acme", "ca_fingerprint": fingerprint(load_pem_x509_certificate(ca.anchor.read_bytes())),
                         "gateway": "vpn.acme:1194", "expires": "2099-01-01T00:00:00+00:00", "token": create_token(ca, "bob", "client", hours=1)})
    window = app.App(folder=tmp_path / "vpn", apply=False)
    httpd = app.serve(window)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]

    def call(method, path, body=None, token=window.token, host=f"127.0.0.1:{port}"):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        c.request(method, path, json.dumps(body) if body is not None else None,
                  {"Host": host, "Content-Type": "application/json"} | ({"Authorization": f"Bearer {token}"} if token else {}))
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, (json.loads(data) if r.getheader("Content-Type") == "application/json" else data), r
    try:
        status, page, r = call("GET", "/", token=None)
        assert status == 200 and "script-src 'sha384-" in r.getheader("Content-Security-Policy")
        assert window.token.encode() not in page, "the page itself carries no key; it comes from the address"
        assert call("GET", "/api/state", host=f"attacker.example:{port}")[0] == 421, "DNS rebinding is refused"
        assert call("GET", "/api/state", token=None)[0] == 401 and call("GET", "/api/state", token="guess")[0] == 401
        assert call("POST", "/api/invitation", {"name": "x", "text": "{}"})[1]["error"].split(" is ")[1][:5] == "not a"
        status, state, _ = call("POST", "/api/invitation", {"name": "../../laptop.acxinvite", "text": invite})
        assert status == 200 and (state["invitation"]["file"], state["enrolled"]) == ("laptop.acxinvite", False), state
        assert (tmp_path / "vpn" / "laptop.acxinvite").exists(), "a name with a path is reduced to a file name in the VPN folder"
        status, body, _ = call("POST", "/api/connect", {"passphrase": "device pass", "repeat": "different"})
        assert status == 400 and "type it twice" in body["error"]
        assert not (tmp_path / "vpn" / "laptop" / "key.pem").exists(), "a mismatched passphrase changes nothing"
        status, body, _ = call("POST", "/api/connect", {"passphrase": "device pass", "repeat": "device pass"})
        assert status == 200 and body["enrolled"] and encrypted(tmp_path / "vpn" / "laptop" / "key.pem"), body
        assert "device pass" not in json.dumps(body)
        assert "token" not in json.loads((tmp_path / "vpn" / "laptop.acxinvite").read_text())
        assert call("POST", "/api/connect", {"passphrase": "device pass"})[0] == 400, "a second connection is refused"
        assert "disconnect before" in call("POST", "/api/invitation", {"name": "x", "text": invite})[1]["error"]
        assert call("POST", "/api/disconnect", {})[1]["status"]["state"] == "disconnected"
        status, body, _ = call("POST", "/api/connect", {"passphrase": "wrong"})
        assert status == 400 and "does not unlock" in body["error"]
        assert call("POST", "/api/connect", {"passphrase": "device pass"})[0] == 200
        assert app.App(folder=tmp_path / "vpn", apply=False).state()["invitation"]["file"] == "laptop.acxinvite", "reopening finds it"
    finally:
        window.disconnect()
        httpd.shutdown()
        httpd.server_close()
        srv.stop(1)
