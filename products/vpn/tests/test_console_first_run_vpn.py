"""The QIPVPN console's guided first run, on core's first-run steps: set up the gateway, invite the first person, see them connect.
Each step is done when its work can be seen; the page cannot tick one off; progress survives a restart; Settings reopens it;
a console that already has people starts with it closed."""
import http.client
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from acxelin_core import console as core
from acxelin_core.pki import CA

from acxelin_vpn import console


def call(app, method, path, body=None):
    try:
        return app.routes[(method, path)](body or {})
    except ValueError as e:  # what the console's server answers 400 with
        return 400, {"error": str(e)}


def run(app):
    return call(app, "GET", "/api/first-run")[1]


class Status:
    def __init__(self, data):
        outer = self
        self.data = data

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                body = json.dumps(outer.data).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"


def test_steps_follow_the_real_work_resume_and_close_when_done(tmp_path):
    app = console.build(tmp_path)
    r = run(app)
    assert r["open"] and r["current"] == "gateway" and [s["title"] for s in r["steps"]] == [
        "Set up your gateway", "Invite the first person", "See them connect"]
    code, out = call(app, "POST", "/api/gateway/setup", {"name": "vpn.acme.example", "routes": ["192.168.10.0/24"], "passphrase": "ca-pass-123456"})
    assert code == 200, out
    assert (tmp_path / "gateway.toml").exists() and (tmp_path / "ca" / "ca.crt").exists()
    assert "acxelin-qipvpn ca serve" in out["next"] and "acxelin-qipvpn gateway --config" in out["next"]
    assert run(console.build(tmp_path))["current"] == "invite", "a restarted console resumes"
    code, _ = call(app, "POST", "/api/people/invite", {"name": "alice"})
    assert code == 200 and run(app)["current"] == "connect"
    gw = Status({"alice": {"name": "alice", "address": "10.99.0.2", "connected_s": 4, "cnsa2": True}, "_gateway": {"started": 1}})
    try:
        call(app, "POST", "/api/services/add", {"kind": "gateway", "name": "vpn.acme.example", "url": gw.url})
        r = run(app)
        assert r["current"] is None and not r["open"], "the run closes itself once someone is connected"
    finally:
        gw.srv.shutdown()


def test_the_page_cannot_tick_off_steps_the_product_can_see(tmp_path):
    app = console.build(tmp_path)
    for step in ("gateway", "invite", "connect"):
        code, _ = call(app, "POST", "/api/first-run", {"action": "done", "step": step})
        assert code == 400, step
    assert run(app)["current"] == "gateway"


def test_setting_up_the_gateway_refuses_bad_input_and_never_replaces_one(tmp_path):
    app = console.build(tmp_path)
    for body in ({"name": "not a host!"}, {"name": "vpn.acme.example", "routes": ["300.1.1.0/24"]}, {"name": "vpn.acme.example", "routes": "10.0.0.0/8"}):
        assert call(app, "POST", "/api/gateway/setup", body)[0] == 400, body
    assert not (tmp_path / "gateway.toml").exists() and not (tmp_path / "ca" / "ca.crt").exists(), "a refusal leaves nothing behind"
    assert call(app, "POST", "/api/gateway/setup", {"name": "vpn.acme.example"})[0] == 200
    before = (tmp_path / "gateway.toml").read_bytes()
    code, out = call(app, "POST", "/api/gateway/setup", {"name": "other.example"})
    assert code == 400 and "already" in out["error"] and (tmp_path / "gateway.toml").read_bytes() == before


def test_a_locked_ca_must_be_unlocked_before_the_gateway_is_set_up(tmp_path):
    CA.init(tmp_path / "ca", "VPN Root", passphrase=b"ca-pass-123456")
    app = console.build(tmp_path)
    code, out = call(app, "POST", "/api/gateway/setup", {"name": "vpn.acme.example"})
    assert code == 400 and "locked" in out["error"]
    call(app, "POST", "/api/ca/unlock", {"passphrase": "ca-pass-123456"})
    assert call(app, "POST", "/api/gateway/setup", {"name": "vpn.acme.example"})[0] == 200
    assert run(app)["current"] == "invite"


def test_status_gives_the_page_what_it_needs_for_the_linux_service_command(tmp_path):
    s = call(console.build(tmp_path), "GET", "/api/status")[1]
    assert "system" in s and s["configured"] is False
    page = console.page().decode() if isinstance(console.page(), bytes) else console.page()
    assert 'sudo "$(command -v acxelin-qipvpn)" setup ' in page and "--gateway" in page
    assert "acxFirstRun" in page and "Show getting started again" in page


def test_a_console_that_already_has_people_starts_with_the_run_closed(tmp_path):
    ca = CA.init(tmp_path / "ca", "VPN Root")
    ca.issue("alice", "client", out=tmp_path / "alice")
    r = run(console.build(tmp_path))
    assert not r["open"]
    app = console.build(tmp_path)
    call(app, "POST", "/api/first-run", {"action": "reopen"})
    assert run(app)["open"] and run(app)["current"] == "gateway"


def test_first_run_and_gateway_setup_routes_need_a_session(tmp_path):
    app = console.build(tmp_path)
    srv = core.serve(app)
    port = srv.server_address[1]
    try:
        def ask(method, path, body=None, token=None):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            h = {"Host": f"127.0.0.1:{port}", "Content-Type": "application/json"} | ({"Authorization": f"Bearer {token}"} if token else {})
            c.request(method, path, None if body is None else json.dumps(body), h)
            r = c.getresponse()
            return r.status, json.loads(r.read() or b"{}")
        assert ask("GET", "/api/first-run")[0] == 401
        assert ask("POST", "/api/first-run", {"action": "close"})[0] == 401
        assert ask("POST", "/api/gateway/setup", {"name": "vpn.acme.example"})[0] == 401
        assert not (tmp_path / "gateway.toml").exists()
        token = app.sessions.redeem(app.sessions.ticket())
        code, r = ask("GET", "/api/first-run", token=token)
        assert code == 200 and r["current"] == "gateway"
    finally:
        srv.shutdown()
