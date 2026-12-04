"""The administrator console: Sites (each IPsec tunnel, its algorithms, its last key rotation and the peer's certificate),
People (invite someone and download their invitation, who is connected and since when, revoke someone and watch their session
end) and Health. It runs on acxelin-core's console mechanism, so the API is only reachable on loopback with a session."""
import http.client
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from acxelin_core import console as core
from acxelin_core.pki import CA
from acxelin_core.server import Revocation

from acxelin_vpn import console, join
from support_vpn import REASON

PASS = "vpn-ca-pass-31c9"


class Status:
    """A running site or gateway's /status, as `acxelin-qipvpn up` and `acxelin-qipvpn gateway` serve it with metrics on."""
    def __init__(self, data):
        self.data = data
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                body = json.dumps(outer.data() if callable(outer.data) else outer.data).encode()
                self.send_response(200 if self.path == "/status" else 404)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    CA.init(h / "ca", "VPN Root", passphrase=PASS.encode())
    return h


@pytest.fixture
def app(home):
    a = console.build(home)
    srv = core.serve(a)
    port = srv.server_address[1]
    token = a.sessions.redeem(a.sessions.ticket())

    def call(path, body=None, headers=None, raw=False):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        h = {"Host": f"127.0.0.1:{port}", "Content-Type": "application/json"} | ({"Authorization": f"Bearer {token}"} if token else {}) | (headers or {})
        c.request("GET" if body is None else "POST", f"/api/{path}", None if body is None else json.dumps(body), h)
        r = c.getresponse()
        data = r.read()
        return (r.status, data, dict(r.getheaders())) if raw else (r.status, json.loads(data))
    call.port, call.app = port, a
    yield call
    srv.shutdown()


def unlocked(app):
    assert app("ca/unlock", {"passphrase": "wrong"})[0] == 400
    assert app("ca/unlock", {"passphrase": PASS}) == (200, {"unlocked": True})


def test_status_says_what_is_set_up_and_a_locked_ca_asks_for_its_passphrase(app):
    code, s = app("status")
    assert code == 200 and s["configured"] and s["encrypted"] and not s["unlocked"] and s["name"] == "VPN Root"
    code, e = app("people/invite", {"name": "alice"})
    assert code == 400 and "locked" in e["error"]
    unlocked(app)
    assert app("status")[1]["unlocked"]


def test_the_console_creates_the_certificate_authority_once_and_keeps_its_passphrase_in_memory(tmp_path):
    a = console.build(tmp_path / "fresh")
    srv = core.serve(a)
    token = a.sessions.redeem(a.sessions.ticket())

    def call(path, body=None):
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=30)
        c.request("GET" if body is None else "POST", f"/api/{path}", None if body is None else json.dumps(body),
                  {"Host": f"127.0.0.1:{srv.server_address[1]}", "Content-Type": "application/json", "Authorization": f"Bearer {token}"})
        r = c.getresponse()
        return r.status, json.loads(r.read())
    try:
        assert call("status")[1]["configured"] is False
        assert call("ca/create", {"name": ""})[0] == 400
        code, r = call("ca/create", {"name": "Example VPN Root", "passphrase": PASS})
        assert code == 200 and r["name"] == "Example VPN Root"
        s = call("status")[1]
        assert s["configured"] and s["encrypted"] and s["unlocked"]
        ca = tmp_path / "fresh/ca"
        assert (ca / "crl.pem").exists() and PASS.encode() not in b"".join(f.read_bytes() for f in ca.rglob("*") if f.is_file())
        assert any(e["action"] == "create" and e["name"] == "Example VPN Root" for e in console.audit.recent(ca))
        code, e = call("ca/create", {"name": "Again"})
        assert code == 400 and "already" in e["error"]
    finally:
        srv.shutdown()


def test_sites_show_each_tunnel_its_algorithms_last_rotation_and_the_peers_certificate(app, home):
    unlocked(app)
    _, rec = CA(home / "ca", PASS.encode()).issue("branch.acme", "site", ["10.0.0.2"], out=home / "branch")
    site = Status({"branch.acme": {"initiate": True, "profile": "standard", "keys_age_s": 42, "certificate": rec.serial,
                                   "tunnel": {"peer": "branch.acme", "state": "ESTABLISHED", "key_exchange": "CURVE_25519 + ML_KEM_768", "ppk": True,
                                              "encryption": "AES_GCM_16_256", "established_s": 300,
                                              "children": [{"name": "net", "state": "INSTALLED", "encryption": "AES_GCM_16_256", "bytes_in": 10, "bytes_out": 20}]}},
                   "lab.acme": {"initiate": False, "profile": "high", "keys_age_s": None, "tunnel": None}, "_events": {"key_agreements": 3}})
    assert app("services/add", {"kind": "site", "name": "hq", "url": site.url})[0] == 200
    code, d = app("sites")
    assert code == 200 and [s["name"] for s in d["sites"]] == ["hq"]
    branch, lab = d["sites"][0]["tunnels"]
    assert (branch["peer"], branch["protected"], branch["key_exchange"], branch["encryption"], branch["last_rotation_s"]) == \
        ("branch.acme", True, "CURVE_25519 + ML_KEM_768", "AES_GCM_16_256", 42)
    assert branch["certificate"]["status"] == "valid" and branch["certificate"]["common_name"] == "branch.acme" and branch["certificate"]["not_after"]
    assert (lab["peer"], lab["protected"], lab["state"]) == ("lab.acme", False, "no tunnel")


def test_an_unreachable_site_and_a_bad_address_are_explained_in_words(app):
    assert app("services/add", {"kind": "site", "name": "gone", "url": "http://127.0.0.1:1"})[0] == 200
    site = app("sites")[1]["sites"][0]
    assert site["error"] and "127.0.0.1:1" in site["error"]
    for bad in ("file:///etc/passwd", "ftp://x", "not a url", ""):
        code, e = app("services/add", {"kind": "site", "name": "x", "url": bad})
        assert code == 400 and "http://" in e["error"]
    assert app("services/add", {"kind": "router", "name": "x", "url": "http://127.0.0.1:2"})[0] == 400
    assert app("services/remove", {"name": "gone"})[0] == 200 and app("sites")[1]["sites"] == []


def test_inviting_a_person_downloads_an_invitation_that_joins_and_is_audited(app, home):
    unlocked(app)
    code, e = app("people/invite", {"name": "alice"})
    assert code == 400 and "enrollment service" in e["error"]
    assert app("people/settings", {"gateway_name": "vpn.example", "port": 7443, "enroll": "https://ca.example:9443"})[0] == 200
    code, data, headers = app("people/invite", {"name": "alice", "hours": 12}, raw=True)
    assert code == 200 and 'filename="alice.acxinvite"' in headers["Content-Disposition"]
    inv = join.parse(data)
    assert (inv["name"], inv["gateway"], inv["enroll"], inv["gateway_name"]) == ("alice", "vpn.example:7443", "https://ca.example:9443", "vpn.example") and inv["token"]
    assert not list(home.rglob("*.acxinvite")), "the invitation holds a one-time token: it goes to the browser, never to disk"
    acts = app("people")[1]["activity"]
    assert acts[0]["action"] == "invite" and acts[0]["name"] == "alice" and inv["token"] not in json.dumps(acts)
    for bad in ({"name": ""}, {"name": "a/b"}, {"name": "alice", "hours": 0}, {"name": "alice", "hours": "x"}):
        assert app("people/invite", bad)[0] == 400, bad
    assert app("people/settings", {"gateway_name": "vpn.example", "enroll": "http://ca.example"})[0] == 400


@pytest.mark.skipif(bool(REASON), reason=REASON or "")
def test_who_is_connected_since_when_and_revoking_someone_ends_their_session(app, home, tmp_path):
    from acxelin_vpn.openvpn import Gateway, GatewayConfig
    unlocked(app)
    ca = CA(home / "ca", PASS.encode())
    ca.issue("localhost", "server", out=tmp_path / "gw")
    serials = {who: int(ca.issue(who, "client", out=tmp_path / who)[1].serial, 16) for who in ("alice", "bob")}
    ca.crl()
    cfg = GatewayConfig(name="localhost", endpoint="203.0.113.1:1194", pool="10.99.0.0/24", cert=str(tmp_path / "gw" / "chain.pem"),
                        key=str(tmp_path / "gw" / "key.pem"), ca=str(home / "ca" / "ca.crt"), crl=str(home / "ca" / "crl.pem"),
                        state=str(tmp_path / "state.json"), manage_interface=False).validate()
    sent = []
    gw = Gateway(cfg, send=sent.append)
    gw.start_revocation()
    try:
        status = Status(gw.status)
        assert app("services/add", {"kind": "gateway", "name": "remote access", "url": status.url})[0] == 200
        for cid, who in enumerate(("alice", "bob")):  # as OpenVPN's management interface reports each connection
            for line in (f">CLIENT:CONNECT,{cid},1", f">CLIENT:ENV,common_name={who}", f">CLIENT:ENV,tls_serial_0={serials[who]}",
                         ">CLIENT:ENV,untrusted_ip=203.0.113.9", f">CLIENT:ENV,untrusted_port={50000 + cid}", ">CLIENT:ENV,END"):
                gw.handle(line)
        people = {p["name"]: p for p in app("people")[1]["people"]}
        assert people["alice"]["connected"] and people["alice"]["since"] and people["alice"]["address"] == "10.99.0.2"
        assert people["alice"]["certificate"] == "valid" and people["bob"]["connected"]
        code, r = app("people/revoke", {"name": "alice"})
        assert code == 200 and r["revoked"] == 1
        gw.expire(Revocation(cfg.crl, cfg.ca))  # what the gateway's watch does every few seconds once it has the new CRL
        people = {p["name"]: p for p in app("people")[1]["people"]}
        assert not people["alice"]["connected"] and people["alice"]["certificate"] == "revoked" and people["bob"]["connected"]
        d = app("people")[1]
        acts = [{k: v for k, v in a.items() if k != "time"} for a in d["activity"]]
        assert {"action": "revoke", "name": "alice", "certificates": 1} in acts, "the administrator's revoke"
        assert any(a["action"] == "revoked, removed" and a["name"] == "alice" and a["gateway"] == "remote access" for a in acts), "the gateway cutting her off"
        assert any(a["action"] == "connected" and a["name"] == "bob" for a in acts)
        assert sent[-1] == "client-kill 0", "the gateway cut alice's connection"
        assert d["gateways"][0]["name"] == "remote access" and d["gateways"][0]["up_s"] is not None and not d["gateways"][0]["error"]
        assert app("people/revoke", {"name": "alice"})[0] == 400, "nobody valid by that name is left to revoke"
    finally:
        gw.shutdown()


def test_health_lists_each_check_with_what_to_do(app):
    code, d = app("health")
    assert code == 200 and d["version"] and {c["level"] for c in d["checks"]} <= {"ok", "warn", "fail"}
    assert any("CA VPN Root" in c["message"] or "CN=VPN Root" in c["message"] for c in d["checks"])


def test_health_on_the_administrators_machine_gives_only_advice_that_applies(app, home, monkeypatch):
    """V5: no OpenVPN, desktop-app or pip advice on the machine the console runs on, and every problem says what to do."""
    from acxelin_vpn import checks
    monkeypatch.setattr(checks.shutil, "which", lambda name: None)
    monkeypatch.setattr(checks, "_have", lambda module: False)
    rows = app("health")[1]["checks"]
    text = json.dumps(rows)
    assert "pip install" not in text and "OpenVPN" not in text and "desktop app" not in text and "IPsec" not in text, text
    assert app("services/add", {"kind": "site", "name": "gone", "url": "http://127.0.0.1:1"})[0] == 200
    (home / "ca" / "crl.pem").unlink(missing_ok=True)
    rows = app("health")[1]["checks"]
    fails = [r for r in rows if r["level"] == "fail"]
    assert len(fails) >= 2 and all(r["action"].strip() for r in fails), fails
    assert app("status")[1]["ca_dir"] == str(home / "ca"), "the console says which CA folder it uses"


def test_people_lists_pending_invitations_and_cancels_one(app, home):
    """V10: an invitation shows as pending until it is used, and the administrator can cancel it."""
    from acxelin_core.pki.est import create_token
    unlocked(app)
    assert app("people/settings", {"gateway_name": "vpn.example", "enroll": "https://ca.example:9443"})[0] == 200
    code, data, _ = app("people/invite", {"name": "carol", "hours": 2}, raw=True)
    assert code == 200
    ca = CA(home / "ca", PASS.encode())
    create_token(ca, "dave", "client", hours=-1)  # expired: not pending any more
    create_token(ca, "enroll.example", "server")  # not a person's invitation
    d = app("people")[1]
    assert [p["name"] for p in d["pending"]] == ["carol"], d["pending"]
    carol = d["pending"][0]
    assert carol["invited"] and carol["expires"] and carol["id"]
    assert join.parse(data)["token"].split(".", 1)[1] not in json.dumps(d), "the token's secret never goes back to the browser"
    assert app("people/cancel", {"id": "nope"})[0] == 400
    code, r = app("people/cancel", {"id": carol["id"]})
    assert code == 200 and r["cancelled"] == "carol"
    d = app("people")[1]
    assert d["pending"] == [] and any(a["action"] == "cancel invitation" and a["name"] == "carol" for a in d["activity"])
    assert app("people/cancel", {"id": carol["id"]})[0] == 400, "a cancelled invitation cannot be cancelled again"


@pytest.mark.skipif(bool(REASON), reason=REASON or "")
def test_an_enrollment_with_a_cancelled_invitation_is_refused(app, home, tmp_path):
    """V10, the attack: someone holding a cancelled invitation tries to enroll with it anyway."""
    from acxelin_core.pki import est
    unlocked(app)
    ca = CA(home / "ca", PASS.encode())
    ca.issue("localhost", "server", out=tmp_path / "enroll")
    srv = est.serve(home / "ca", "127.0.0.1:0", tmp_path / "enroll" / "chain.pem", tmp_path / "enroll" / "key.pem", PASS.encode())
    srv.start()
    try:
        assert app("people/settings", {"gateway_name": "vpn.example", "enroll": f"https://localhost:{srv.port}"})[0] == 200
        data = app("people/invite", {"name": "carol"}, raw=True)[1]
        (tmp_path / "carol.acxinvite").write_bytes(data)
        assert app("people/cancel", {"id": app("people")[1]["pending"][0]["id"]})[0] == 200
        inv = join.read(tmp_path / "carol.acxinvite")
        with pytest.raises(ValueError, match="cancelled"):
            join.enroll(inv, tmp_path / "carol", tmp_path / "carol.acxinvite", b"device passphrase")
        assert not (tmp_path / "carol" / "cert.pem").exists()
        assert not [r for r in CA(home / "ca").records() if r.common_name == "carol"], "nothing was signed"
    finally:
        srv.stop(1)


def test_a_revoked_site_shows_as_revoked_and_the_console_revokes_sites(app, home):
    """V7: revoking a site from the console is the CA revocation the command line does, and Sites then says revoked."""
    from cryptography import x509
    ca = CA(home / "ca", PASS.encode())
    _, rec = ca.issue("branch.acme", "site", ["10.0.0.2"], out=home / "branch")
    up = {"initiate": True, "keys_age_s": 3, "certificate": rec.serial,
          "tunnel": {"peer": "branch.acme", "state": "ESTABLISHED", "key_exchange": "CURVE_25519 + ML_KEM_768", "ppk": True,
                     "encryption": "AES_GCM_16_256", "established_s": 30, "children": [{"name": "net", "state": "INSTALLED"}]}}
    state = {"branch.acme": up}
    site = Status(lambda: state)
    assert app("services/add", {"kind": "site", "name": "hq", "url": site.url})[0] == 200
    t = app("sites")[1]["sites"][0]["tunnels"][0]
    assert t["protected"] and not t["revoked"] and t["certificate"]["status"] == "valid"
    code, e = app("sites/revoke", {"name": "branch.acme"})
    assert code == 400 and "locked" in e["error"]
    unlocked(app)
    assert app("sites/revoke", {"name": "nobody.acme"})[0] == 400
    code, r = app("sites/revoke", {"name": "branch.acme"})
    assert code == 200 and r["revoked"] == 1
    assert CA(home / "ca").find(rec.serial).status == "revoked"
    crl = x509.load_pem_x509_crl((home / "ca" / "crl.pem").read_bytes())
    assert crl.get_revoked_certificate_by_serial_number(int(rec.serial, 16)) is not None, "gateways see it in the CRL"
    state["branch.acme"] = {"initiate": True, "keys_age_s": None, "tunnel": None}  # the site cut the tunnel; it no longer reports the certificate
    t = app("sites")[1]["sites"][0]["tunnels"][0]
    assert t["revoked"] and t["certificate"]["status"] == "revoked" and not t["protected"]
    acts = [{k: v for k, v in a.items() if k != "time"} for a in app("people")[1]["activity"]]
    assert {"action": "revoke", "name": "branch.acme", "kind": "site", "certificates": 1} in acts
    assert app("sites/revoke", {"name": "branch.acme"})[0] == 400, "nothing valid is left to revoke"


@pytest.mark.parametrize("headers,status", [
    ({"Authorization": ""}, 401), ({"Authorization": "Bearer wrong"}, 401),
    ({"Host": "evil.example"}, 421), ({"Origin": "http://evil.example"}, 403), ({"Sec-Fetch-Site": "cross-site"}, 403),
], ids=["no-token", "wrong-token", "wrong-host", "wrong-origin", "cross-site"])
def test_the_console_refuses_requests_it_should_not_answer(app, headers, status):
    assert app("status", headers=headers)[0] == status


def test_wrong_tokens_lock_the_address_out(app):
    codes = [app("status", headers={"Authorization": "Bearer wrong"})[0] for _ in range(11)]
    assert codes[:10] == [401] * 10 and codes[10] == 429


def test_the_console_listens_on_loopback_and_the_page_carries_no_cookie(home):
    a = console.build(home)
    srv = core.start(a, home, port=0)
    try:
        assert srv.server_address[0] == "127.0.0.1"
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
        c.request("GET", "/", headers={"Host": f"127.0.0.1:{srv.server_address[1]}"})
        r = c.getresponse()
        page = r.read().decode()
        assert r.status == 200 and "Set-Cookie" not in dict(r.getheaders()) and "Acxelin QIPVPN" in page
        assert all(t in page for t in ("Sites", "People", "Health"))
    finally:
        srv.shutdown()


def test_the_gateways_name_is_all_an_administrator_types_and_invitations_use_openvpn(app):
    """The People tab asks one thing: the name people's computers reach the gateway by. Enrollment, port, certificate name and
    OpenVPN follow from it."""
    unlocked(app)
    for bad in ({"gateway_name": "vpn example"}, {"gateway_name": "https://vpn.example"}, {"gateway_name": "vpn.example", "port": 0}):
        assert app("people/settings", bad)[0] == 400, bad
    assert app("people/settings", {"gateway_name": "vpn.example"})[0] == 200
    assert app("status")[1]["settings"] | {} == {"transport": "openvpn", "gateway_name": "vpn.example", "gateway": "vpn.example:1194",
                                                 "enroll": "https://vpn.example:9443"}
    inv = join.parse(app("people/invite", {"name": "alice"}, raw=True)[1])
    assert (inv["transport"], inv["gateway"], inv["gateway_name"], inv["enroll"]) == ("openvpn", "vpn.example:1194", "vpn.example", "https://vpn.example:9443")


def test_a_gateway_made_by_setup_needs_nothing_typed(tmp_path):
    """`acxelin-qipvpn setup` writes gateway.toml next to the CA: the console reads it, so invitations and who is connected work at once."""
    from acxelin_vpn import setup
    conf = setup.gateway(tmp_path / "vpn", "vpn.acme.example", passphrase=PASS.encode())
    a = console.VPNConsole(tmp_path / "console", conf.parent / "pki")
    a.passphrase = PASS.encode()
    s = a.status({})[1]["settings"]
    assert (s["transport"], s["gateway_name"], s["gateway"], s["detected"]) == ("openvpn", "vpn.acme.example", "vpn.acme.example:1194", True)
    inv = join.parse(a.invite({"name": "bob"})[1].data)
    assert inv["transport"] == "openvpn" and inv["gateway_name"] == "vpn.acme.example"
    assert [g["name"] for g in a.people({})[1]["gateways"]] == ["vpn.acme.example"]


def test_1x_settings_pointing_at_a_wireguard_gateway_invite_nobody_until_the_openvpn_gateway_is_named(app, home):
    """Settings saved by 1.x (enrollment and gateway only, a WireGuard gateway): QIPVPN cannot connect there, so the console
    asks for the OpenVPN gateway's name instead of writing an invitation nobody can use."""
    unlocked(app)
    (home / "settings.json").write_text(json.dumps({"enroll": "https://ca.example:9443", "gateway": "vpn.example:7444", "server_name": None}))
    assert app("status")[1]["settings"] == {}
    code, e = app("people/invite", {"name": "carol"})
    assert code == 400 and "set the OpenVPN gateway's name" in e["error"]
    assert app("people/settings", {"enroll": "https://ca.example:9443", "gateway": "vpn.example:7444"})[0] == 400, "the 1.x form is refused"
    assert app("people/settings", {"gateway_name": "vpn.example"})[0] == 200
    assert join.parse(app("people/invite", {"name": "carol"}, raw=True)[1])["transport"] == "openvpn"


TWO_SITES = {"site": {"name": "hq.acme.example", "address": "203.0.113.10", "subnets": "10.1.0.0/16"},
             "peer": {"name": "branch1.acme.example", "address": "198.51.100.7", "subnets": "10.2.0.0/16, 10.3.0.0/16"}}


def test_connecting_two_sites_gives_each_gateway_a_certificate_and_a_configuration_it_starts_from(app, home, tmp_path):
    import io
    import zipfile
    from cryptography import x509
    from acxelin_vpn import load_config
    code, e = app("sites/kit", TWO_SITES)
    assert code == 400 and "locked" in e["error"]
    unlocked(app)
    code, data, headers = app("sites/kit", TWO_SITES, raw=True)
    assert code == 200 and 'filename="hq.acme.example-branch1.acme.example.zip"' in headers["Content-Disposition"]
    z = zipfile.ZipFile(io.BytesIO(data))
    for name in ("hq.acme.example", "branch1.acme.example"):
        assert {f"{name}/{f}" for f in ("site.toml", "chain.pem", "key.pem", "ca.crt", "crl.pem")} <= set(z.namelist())
    assert PASS.encode() not in data
    z.extractall(tmp_path / "kit")
    sites = {}
    for name in ("hq.acme.example", "branch1.acme.example"):
        folder = tmp_path / "kit" / name
        toml = (folder / "site.toml").read_text(encoding="utf-8").replace("/etc/acxelin-vpn/", folder.as_posix() + "/")
        (folder / "site.toml").write_text(toml, encoding="utf-8")
        sites[name] = s = load_config(folder / "site.toml")
        assert x509.load_pem_x509_certificate((folder / "chain.pem").read_bytes()).subject.rfc4514_string() == "CN=" + name
        assert s.metrics == "127.0.0.1:9101" and all(p.profile == "cnsa2-rfc9370" for p in s.peers), "CNSA 2.0 first"
    hq, branch = sites["hq.acme.example"], sites["branch1.acme.example"]
    assert (hq.address, hq.keyring_listen, hq.peers[0].name, hq.peers[0].initiate) == ("203.0.113.10", "0.0.0.0:7443", "branch1.acme.example", False)
    assert hq.peers[0].local_subnets == ["10.1.0.0/16"] and hq.peers[0].remote_subnets == ["10.2.0.0/16", "10.3.0.0/16"]
    assert (branch.peers[0].name, branch.peers[0].initiate, branch.peers[0].keyring) == ("hq.acme.example", True, "203.0.113.10:7443")
    assert branch.peers[0].remote_subnets == ["10.1.0.0/16"]
    issued = app("sites")[1]["certificates"]
    assert sorted((c["name"], c["status"]) for c in issued) == [("branch1.acme.example", "valid"), ("hq.acme.example", "valid")]
    assert [e["name"] for e in console.audit.recent(home / "ca") if e["action"] == "issue"] == ["branch1.acme.example", "hq.acme.example"]


@pytest.mark.parametrize("change, words", [
    ({"site": {"name": ""}}, "this site's name"),
    ({"site": {"name": 'hq"\n[site]'}}, "this site's name"),
    ({"peer": {"name": "hq.acme.example"}}, "different names"),
    ({"site": {"address": "203.0.113.10:500"}}, "public address"),
    ({"peer": {"subnets": "10.2.0.0/33"}}, "network"),
    ({"peer": {"subnets": ""}}, "network"),
    ({"profile": "none"}, "profile"),
])
def test_connecting_two_sites_refuses_what_a_gateway_could_not_start_from_and_issues_nothing(app, home, change, words):
    unlocked(app)
    body = {k: dict(v) for k, v in TWO_SITES.items()}
    for k, v in change.items():
        body[k] = body[k] | v if isinstance(v, dict) else v
    code, e = app("sites/kit", body)
    assert code == 400 and words in e["error"]
    assert CA(home / "ca").records() == []
