"""The Acxelin QIPVPN administrator console in a real browser: what an administrator does, with axe on every tab in light, dark
and phone width."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from acxelin_core import console as core
from acxelin_core.pki import CA

from acxelin_vpn import console as vc
from acxelin_vpn import join

sync = pytest.importorskip("playwright.sync_api")
AXE = Path(__file__).resolve().parents[4] / "tools/browser/node_modules/axe-core/axe.min.js"
PASS = "vpn-ca-pass-81d0"


@pytest.fixture(scope="module")
def browser():
    with sync.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as e:  # noqa: BLE001
            pytest.skip(f"no Playwright browser: {e}")
        yield b
        b.close()


@pytest.fixture
def console(tmp_path):
    home = tmp_path / "home"
    ca = CA.init(home / "ca", "VPN Root", passphrase=PASS.encode())
    _, rec = ca.issue("branch.acme", "site", ["10.0.0.2"], out=tmp_path / "branch")
    ca.issue("alice", "client", out=tmp_path / "alice")
    status = {"branch.acme": {"initiate": True, "profile": "standard", "keys_age_s": 42, "certificate": rec.serial,
                              "tunnel": {"peer": "branch.acme", "state": "ESTABLISHED", "key_exchange": "CURVE_25519 + ML_KEM_768", "ppk": True,
                                         "encryption": "AES_GCM_16_256", "established_s": 300,
                                         "children": [{"name": "net", "state": "INSTALLED", "encryption": "AES_GCM_16_256", "bytes_in": 10, "bytes_out": 20}]}}}

    class Site(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps(status).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    site = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=site.serve_forever, daemon=True).start()
    app = vc.build(home)
    server = core.start(app, home, port=0)
    yield app, f"http://127.0.0.1:{server.server_address[1]}", home, f"http://127.0.0.1:{site.server_address[1]}"
    server.shutdown()
    site.shutdown()


def opened(browser, console, **ctx):
    app, base, _, _ = console
    c = browser.new_context(accept_downloads=True, **({"viewport": {"width": 1280, "height": 900}} | ctx))
    page = c.new_page()
    page.goto(f"{base}/#{app.sessions.ticket()}")
    page.get_by_role("heading", name="Unlock the certificate authority").wait_for()
    page.get_by_label("Passphrase").fill("wrong")
    page.get_by_role("button", name="Unlock").click()
    page.get_by_text("does not open the CA key").wait_for()
    page.get_by_label("Passphrase").fill(PASS)
    page.get_by_role("button", name="Unlock").click()
    page.get_by_role("heading", name="Sites").wait_for()
    return c, page


def test_an_administrator_adds_a_site_and_reads_its_tunnel(browser, console):
    c, page = opened(browser, console)
    page.get_by_label("Name", exact=True).fill("Headquarters")
    page.get_by_label("Status address").fill(console[3])
    page.get_by_role("button", name="Add a site").click()
    page.get_by_role("heading", name="Headquarters").wait_for()
    for text in ("branch.acme", "Protected", "CURVE_25519 + ML_KEM_768", "AES_GCM_16_256", "42 s ago", "branch.acme · valid"):
        assert page.get_by_text(text).first.is_visible(), text
    # V7: revoking a site takes a confirmation, then Sites says revoked
    page.get_by_role("button", name="Revoke site branch.acme").click()
    page.get_by_role("button", name="Confirm revoke site branch.acme").wait_for()
    assert next(r for r in CA(console[2] / "ca").records() if r.common_name == "branch.acme").status == "valid", "the first click changes nothing"
    page.get_by_role("button", name="Confirm revoke site branch.acme").click()
    page.get_by_text("Certificate revoked").wait_for()
    assert next(r for r in CA(console[2] / "ca").records() if r.common_name == "branch.acme").status == "revoked"
    assert page.get_by_role("button", name="Revoke site branch.acme").count() == 0
    # Remove asks too, and only stops reading the site
    page.get_by_role("button", name="Remove Headquarters").click()
    page.get_by_role("heading", name="Headquarters").wait_for()
    page.get_by_role("button", name="Confirm remove Headquarters").click()
    page.get_by_text("No sites added yet").wait_for()
    c.close()


def test_an_unconfirmed_revoke_says_so_when_it_times_out(browser, console):
    """V11: the armed button reverts after a few seconds; the page says nothing was revoked instead of silently changing back."""
    c, page = opened(browser, console)
    page.get_by_role("tab", name="People").click()
    page.get_by_role("button", name="Revoke alice").click()
    page.get_by_text("Click Confirm revoke to go ahead").wait_for()
    page.get_by_text("Not revoked: not confirmed in time").wait_for(timeout=10000)
    page.get_by_role("button", name="Revoke alice").wait_for()
    assert next(r for r in CA(console[2] / "ca").records() if r.common_name == "alice").status == "valid"
    c.close()


def test_an_administrator_invites_someone_downloads_the_file_and_revokes_alice_in_two_steps(browser, console, tmp_path):
    c, page = opened(browser, console)
    page.get_by_role("tab", name="People").click()
    page.get_by_label("Your VPN gateway's name").fill("vpn.example")
    page.get_by_role("button", name="Save", exact=True).click()
    page.get_by_text("They connect to vpn.example:1194 with OpenVPN").wait_for()
    page.get_by_label("Their name").fill("bob")
    with page.expect_download() as d:
        page.get_by_role("button", name="Download invitation").click()
    saved = tmp_path / d.value.suggested_filename
    d.value.save_as(saved)
    assert saved.name == "bob.acxinvite" and join.read(saved)["name"] == "bob"
    page.get_by_text("Downloaded bob.acxinvite").wait_for()
    # V10: the invitation shows until it is used, and can be cancelled
    pending = page.locator("#pending")
    pending.get_by_text("bob").wait_for()
    assert "not enrolled yet" in pending.inner_text()
    page.get_by_role("button", name="Cancel the invitation for bob").click()
    page.get_by_text("Cancelled the invitation for bob").wait_for()
    page.wait_for_function("!(document.querySelector('#pending')?.textContent || '').includes('bob')")
    page.get_by_role("cell", name="alice", exact=True).wait_for()
    page.get_by_role("button", name="Revoke alice").click()
    page.get_by_role("button", name="Confirm revoke alice").click()
    page.get_by_role("cell", name="Revoked", exact=True).wait_for()
    assert page.get_by_text("Revoked alice").is_visible() and page.get_by_text("Invited bob").is_visible()
    assert PASS not in page.content() and join.parse(saved.read_text())["token"] not in page.content()
    c.close()


def test_a_connected_person_s_row_fits_with_its_revoke_button_in_view(browser, console):
    """With someone connected (traffic, key age, address), the People table still fits its area on a laptop screen, so the Revoke
    button, armed or not, is never past the edge."""
    import time
    now = time.time()
    status = {"_gateway": {"started": now - 3600, "history": []},
              "alice": {"latest_handshake": now - 20, "since": now - 1800, "address": "10.99.0.2", "rx_bytes": 1234567, "tx_bytes": 98765, "keys_age_s": 16}}

    class Gateway(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps(status).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    gw = ThreadingHTTPServer(("127.0.0.1", 0), Gateway)
    threading.Thread(target=gw.serve_forever, daemon=True).start()
    try:
        c, page = opened(browser, console)
        page.get_by_role("tab", name="People").click()
        page.get_by_text("See who is connected", exact=True).click()
        page.get_by_label("Name", exact=True).fill("Remote access")
        page.get_by_label("Status address").fill(f"http://127.0.0.1:{gw.server_address[1]}")
        page.get_by_role("button", name="Add the gateway").click()
        page.get_by_text("Connected", exact=True).first.wait_for()
        region = page.get_by_role("region", name="People, scrolls sideways")
        for armed in (False, True):
            if armed:
                page.get_by_role("button", name="Revoke alice").click()
            button = page.get_by_role("button", name="Confirm revoke alice" if armed else "Revoke alice")
            assert region.evaluate("r => r.querySelector('table').scrollWidth <= r.clientWidth"), "the People table is wider than its area"
            b, r = button.bounding_box(), region.bounding_box()
            assert b["x"] + b["width"] <= r["x"] + r["width"]
        c.close()
    finally:
        gw.shutdown()


def test_health_lists_checks_with_what_to_do(browser, console):
    c, page = opened(browser, console)
    page.get_by_role("tab", name="Health").click()
    page.locator("th", has_text="What to do").wait_for()
    assert page.get_by_text("VPN Root").first.is_visible()
    # V5 and V6: advice for the administrator's machine, a fix for every problem, and the CA folder the command line should use
    assert "pip install" not in page.content() and "desktop app (tray icon)" not in page.content()
    for row in page.locator("tbody tr").all():
        cells = row.locator("td").all_inner_texts()
        if cells[0] == "Problem":
            assert cells[2].strip(), cells
    assert str(console[2] / "ca") in page.locator("#ca-folder").inner_text()
    c.close()


def test_health_says_what_to_do_about_a_site_that_does_not_answer(browser, console):
    c, page = opened(browser, console)
    page.get_by_label("Name", exact=True).fill("Gone")
    page.get_by_label("Status address").fill("http://127.0.0.1:1")
    page.get_by_role("button", name="Add a site").click()
    page.get_by_role("heading", name="Gone").wait_for()
    page.get_by_role("tab", name="Health").click()
    row = page.locator("tbody tr", has_text="127.0.0.1:1")
    row.wait_for()
    cells = row.locator("td").all_inner_texts()
    assert cells[0] == "Problem" and "metrics" in cells[2], cells
    c.close()


def test_a_used_link_says_how_to_open_a_new_one(browser, console):
    app, base, _, _ = console
    ticket = app.sessions.ticket()
    c = browser.new_context()
    first, second = c.new_page(), c.new_page()
    first.goto(f"{base}/#{ticket}")
    first.get_by_role("heading", name="Unlock the certificate authority").wait_for()
    assert "#" not in first.url and c.cookies() == []
    second.goto(f"{base}/#{ticket}")
    second.get_by_role("heading", name="This link has expired").wait_for()
    assert "acxelin-qipvpn console" in second.content()
    c.close()


def test_a_new_administrator_creates_the_certificate_authority_in_the_console(browser, tmp_path):
    home = tmp_path / "fresh"
    app = vc.build(home)
    server = core.start(app, home, port=0)
    c = browser.new_context()
    page = c.new_page()
    try:
        page.goto(f"http://127.0.0.1:{server.server_address[1]}/#{app.sessions.ticket()}")
        page.get_by_role("heading", name="Create the VPN's certificate authority").wait_for()
        page.get_by_label("Name").fill("Example VPN Root")
        page.get_by_label("Passphrase (recommended)").fill(PASS)
        page.get_by_label("Repeat passphrase").fill(PASS + "x")
        page.get_by_role("button", name="Create certificate authority").click()
        page.get_by_text("The two passphrases are different").wait_for()
        assert not (home / "ca/ca.crt").exists()
        page.get_by_label("Repeat passphrase").fill(PASS)
        page.get_by_role("button", name="Create certificate authority").click()
        page.get_by_role("heading", name="Sites").wait_for()
        assert CA(home / "ca").cert.subject.rfc4514_string() == "CN=Example VPN Root"
        page.get_by_role("tab", name="People").click()
        page.get_by_role("heading", name="Where is your VPN gateway?").wait_for()
        assert not page.get_by_role("heading", name="Invite someone").count(), "one question first: inviting needs the gateway's name"
        assert page.get_by_label("Your VPN gateway's name").get_attribute("placeholder") == "vpn.acme.example"
        page.get_by_text("Invitations tell people's computers where to connect.").wait_for()
        assert "on the left" not in page.content()
    finally:
        c.close()
        server.shutdown()


@pytest.mark.parametrize("width,scheme", [(1280, "light"), (1280, "dark"), (390, "light")])
def test_every_tab_passes_axe_and_fits_the_screen(browser, console, width, scheme):
    c, page = opened(browser, console, viewport={"width": width, "height": 900}, color_scheme=scheme)
    axe = AXE.read_text()
    run = "Promise.all(document.getAnimations().map(a=>a.finished.catch(()=>0))).then(()=>axe.run()).then(r=>r.violations.map(v=>v.id+': '+v.help))"
    found = {"sites": page.evaluate(axe + ";" + run)}
    for tab in ("People", "Health"):
        page.get_by_role("tab", name=tab).click()
        page.get_by_role("heading", name=tab, exact=True).wait_for()
        found[tab] = page.evaluate(run)
        assert page.evaluate("(ids => new Set(ids).size === ids.length)([...document.querySelectorAll('[id]')].map(e => e.id))"), (tab, "two elements share an id, so a label fills the wrong box")
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), (tab, "scrolls sideways")
    assert not any(found.values()), found
    c.close()


@pytest.mark.parametrize("width", [390, 1280])
def test_a_first_time_administrator_connects_two_sites_step_by_step(browser, tmp_path, width):
    """From an empty console: the steps say what is next, the form says what each field needs, a mistake is explained next to
    nothing lost, and one download holds each gateway's folder; then the first step shows as done."""
    import io
    import zipfile
    home = tmp_path / "fresh"
    CA.init(home / "ca", "VPN Root")
    app = vc.build(home)
    server = core.start(app, home, port=0)
    c = browser.new_context(accept_downloads=True, viewport={"width": width, "height": 900})
    page = c.new_page()
    try:
        page.goto(f"http://127.0.0.1:{server.server_address[1]}/#{app.sessions.ticket()}")
        steps = page.get_by_role("list", name="Connecting two sites")
        steps.wait_for()
        assert steps.locator("[aria-current=step]").inner_text() == "Prepare both gateways"
        assert page.get_by_role("group", name="Site A · Headquarters waits").is_visible()
        assert page.get_by_role("group", name="Site B · Branch connects").is_visible()
        assert page.get_by_text("ssh -N -L 127.0.0.1:19101:127.0.0.1:9101 SITE_A_SSH", exact=True).is_visible()
        assert page.get_by_text("ssh -N -L 127.0.0.1:29101:127.0.0.1:9101 SITE_B_SSH", exact=True).is_visible()
        assert page.get_by_role("button", name="Refresh tunnel status").is_visible()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert page.locator("#a-sname").get_attribute("aria-required") == "true"
        page.locator("#a-sname").fill("hq.acme.example")
        page.locator("#a-saddress").fill("203.0.113.10")
        page.locator("#a-snets").fill("10.1.0.0/16")
        page.locator("#b-sname").fill("branch1.acme.example")
        page.locator("#b-saddress").fill("198.51.100.7")
        page.locator("#b-snets").fill("10.2.0.0/33")
        page.get_by_role("button", name="Download both gateways' files").click()
        page.get_by_text("network is not valid").wait_for()
        assert page.locator("#a-sname").input_value() == "hq.acme.example", "a mistake keeps what was typed"
        page.locator("#b-snets").fill("10.2.0.0/16")
        with page.expect_download() as d:
            page.get_by_role("button", name="Download both gateways' files").click()
        names = zipfile.ZipFile(io.BytesIO(d.value.path().read_bytes())).namelist()
        assert "hq.acme.example/site.toml" in names and "branch1.acme.example/key.pem" in names
        page.get_by_text("Next: start each gateway").wait_for()
        page.wait_for_function("document.querySelector('[aria-current=step]')?.textContent === 'Start them and add them here'")
        assert page.get_by_role("heading", name="Start each gateway").is_visible()
    finally:
        c.close()
        server.shutdown()


def test_getting_started_sets_up_the_gateway_then_asks_for_the_first_invitation_and_reopens_from_settings(browser, tmp_path):
    home = tmp_path / "fresh"
    CA.init(home / "ca", "VPN Root")
    app = vc.build(home)
    server = core.start(app, home, port=0)
    c = browser.new_context()
    page = c.new_page()
    try:
        page.goto(f"http://127.0.0.1:{server.server_address[1]}/#{app.sessions.ticket()}")
        page.get_by_role("link", name="continue on the People tab").click()
        steps = page.get_by_role("list", name="Getting started")
        assert steps.locator("[aria-current=step]").inner_text() == "Set up your gateway"
        page.get_by_label("The gateway's name").fill("vpn.acme.example")
        page.get_by_label("Networks behind it").fill("192.168.10.0/24")
        page.get_by_role("button", name="Set up gateway").click()
        page.get_by_text("acxelin-qipvpn ca serve", exact=False).first.wait_for()
        assert (home / "gateway.toml").exists()
        page.get_by_role("button", name="Continue").click()
        page.get_by_text("Next: invite the first person").wait_for()
        assert page.get_by_role("list", name="Getting started").locator("[aria-current=step]").inner_text() == "Invite the first person"
        page.get_by_role("tab", name="Settings").click()
        page.get_by_role("button", name="Show getting started again").wait_for()
    finally:
        c.close()
        server.shutdown()


def test_a_connected_person_shows_how_long_and_how_their_keys_were_agreed(browser, console):
    """The People table shows what an OpenVPN gateway reports: since when someone is connected and the key exchange, and no
    columns the gateway never fills."""
    status = {"_gateway": {"started": 0, "transport": "openvpn", "history": []},
              "alice": {"name": "alice", "address": "10.99.0.2", "connected_s": 1800, "certificate_algorithm": "ML-DSA-87",
                        "key_exchange": "MLKEM1024", "cnsa2": True}}

    class Gateway(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps(status).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    gw = ThreadingHTTPServer(("127.0.0.1", 0), Gateway)
    threading.Thread(target=gw.serve_forever, daemon=True).start()
    try:
        c, page = opened(browser, console)
        page.get_by_role("tab", name="People").click()
        page.get_by_text("See who is connected", exact=True).click()
        page.get_by_label("Name", exact=True).fill("Remote access")
        page.get_by_label("Status address").fill(f"http://127.0.0.1:{gw.server_address[1]}")
        page.get_by_role("button", name="Add the gateway").click()
        page.get_by_text("Connected", exact=True).first.wait_for()
        table = page.get_by_role("region", name="People, scrolls sideways").inner_text()
        assert "since 20" in table and "UTC" in table and "1970" not in table, table
        assert "MLKEM1024" in table and "CNSA 2.0" in table, table
        heads = page.locator("#people-list th").all_inner_texts()
        assert "Traffic" not in heads and "Key renewed" not in heads, heads
        c.close()
    finally:
        gw.shutdown()
