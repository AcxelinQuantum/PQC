"""The Acxelin QIPVPN window in a real browser, against a real CA and enrollment service on this machine (with a stand-in for
the OpenVPN client): one-time addresses, opening an invitation, enrolling, connecting and disconnecting, axe in light and dark
at desktop and phone width, and the guided tour. Moved from the suite's Playwright specs with their assertions."""
import re
import threading
from pathlib import Path

import pytest
from acxelin_core import tls
from acxelin_core.pki import CA, est

from acxelin_vpn import app, join, openvpn

sync = pytest.importorskip("playwright.sync_api")
expect = sync.expect
AXE = Path(__file__).resolve().parents[4] / "tools/browser/node_modules/axe-core/axe.min.js"


class FakeOpenVPN:
    """What the OpenVPN client reports once its tunnel is up, without OpenVPN."""

    def __init__(self, gateway_name, endpoint, folder, apply=True, key_passphrase=None):
        self.stop, self.endpoint, self.gateway_name = threading.Event(), endpoint, gateway_name
        self.state, self.error = "protected", None

    def run(self):
        pass

    def close(self):
        self.state = "disconnected"

    def status(self):
        return {"state": self.state, "gateway": self.endpoint, "device": "bob", "error": self.error, "full_tunnel": False,
                "routes": ["192.168.10.0/24"], "address": "10.99.0.2/24", "connected_since": 1,
                "key_agreement": {"transport": "openvpn", "tls_group": "ML-KEM-1024", "gateway_certificate": "ML-DSA-87",
                                  "gateway": self.gateway_name, "post_quantum": True, "cnsa2": True}}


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
def window(tmp_path):
    w = app.App(folder=tmp_path / "vpn", apply=False)
    server = app.serve(w)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield w, f"http://127.0.0.1:{server.server_address[1]}/"
    server.shutdown()


@pytest.fixture
def invitation(tmp_path, monkeypatch):
    try:
        tls.lib()
    except tls.OpenSSLUnavailable as e:
        pytest.skip(f"the enrollment service behind the window needs OpenSSL 3.5: {e}")
    monkeypatch.setattr(openvpn, "Client", FakeOpenVPN)
    d = tmp_path / "gw"
    ca = CA.init(d / "pki", "VPN Root")
    ca.issue("localhost", "server", out=d / "gw")
    ca.crl()
    srv = est.serve(d / "pki", "127.0.0.1:0", d / "gw/chain.pem", d / "gw/key.pem")
    srv.start()
    path = tmp_path / "laptop.acxinvite"
    path.write_bytes(join.make(ca, "bob", f"https://localhost:{srv.port}", "vpn.acme.example:1194", hours=1)[0])
    yield path
    srv.stop(1)


def axe(page):
    return page.evaluate(AXE.read_text() + ";Promise.all(document.getAnimations().map(a=>a.finished.catch(()=>0))).then(()=>axe.run()).then(r=>r.violations.map(v=>v.id+': '+v.help))")


def closed(page, why=None):
    """V9: without a working launch link the window shows a short page that says where to open it, and no set-up screen."""
    expect(page.get_by_role("heading", name="Open Acxelin QIPVPN from its tray icon")).to_be_visible()
    expect(page.locator("#closed")).to_contain_text("acxelin-qipvpn app")
    if why:
        expect(page.locator("#closed")).to_contain_text(why)
    for hidden in ("#word", "#setup", "#form", "#invite"):
        expect(page.locator(hidden)).to_be_hidden()


def test_without_a_valid_one_time_address_the_window_shows_no_state(browser, window):
    w, base = window
    page = browser.new_page()
    page.goto(base)
    closed(page)
    assert axe(page) == []
    page.goto("about:blank")
    page.goto(base + "#wrong")
    closed(page, "already used or has expired")
    page.goto("about:blank")
    once = base + "#" + w.ticket()
    page.goto(once)
    expect(page.locator("#word")).to_have_text("Not set up")
    expect(page.locator("header .tag")).to_have_text("Acxelin QIPVPN")
    other = browser.new_page()
    other.goto(once)
    closed(other, "already used")
    assert axe(page) == []
    page.close()
    other.close()


def test_a_wrong_file_says_what_happened_and_what_to_do_and_it_stays_said(browser, window, tmp_path):
    """V4: the page keeps polling; the error must not vanish with the next poll."""
    w, base = window
    wrong = tmp_path / "holiday.png"
    wrong.write_bytes(b"\x89PNG\r\n\x1a\n not an invitation")
    page = browser.new_page()
    page.goto(base + "#" + w.ticket())
    expect(page.locator("#word")).to_have_text("Not set up")
    page.set_input_files("#invite", str(wrong))
    error = page.locator("#error")
    expect(error).to_contain_text("holiday.png is not an Acxelin QIPVPN invitation")
    expect(error).to_contain_text("administrator")
    page.wait_for_timeout(4500)  # two polls later
    expect(error).to_contain_text("holiday.png is not an Acxelin QIPVPN invitation")
    expect(page.locator("#setup")).to_be_visible()
    assert axe(page) == []
    page.close()


def test_open_an_invitation_enroll_connect_disconnect(browser, window, invitation):
    w, base = window
    for scheme, width in (("light", 1280), ("dark", 390)):
        ctx = browser.new_context(color_scheme=scheme, viewport={"width": width, "height": 850})
        page = ctx.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(base + "#" + w.ticket())
        expect(page).to_have_url(base)
        assert page.evaluate("document.documentElement.scrollWidth - innerWidth") <= 0
        assert axe(page) == []
        if scheme == "light":
            expect(page.locator("#word")).to_have_text("Not set up")
            page.set_input_files("#invite", str(invitation))
            expect(page.locator("#inv-name")).to_have_text("laptop.acxinvite")
            expect(page.locator("#form")).to_contain_text(f"At least {join.MIN_PASSPHRASE} characters")
            page.fill("#pass", "short")
            page.fill("#repeat", "short")
            page.click("#connect")
            expect(page.locator("#error")).to_contain_text(f"at least {join.MIN_PASSPHRASE} characters")
            kept = invitation.parent / "vpn" / "laptop.acxinvite"
            assert "token" in kept.read_text() and not list(kept.parent.glob("*/key.pem")), "the invitation is still unused"
            page.fill("#pass", "device pass")
            page.fill("#repeat", "something else")
            page.click("#connect")
            expect(page.locator("#error")).to_contain_text("different")
            page.click("#again .show")
            expect(page.locator("#repeat")).to_have_attribute("type", "text")
            page.fill("#pass", "device pass")
            page.fill("#repeat", "device pass")
            page.click("#connect")
        else:
            expect(page.locator("#again")).to_be_hidden()
            page.fill("#pass", "wrong")
            page.click("#connect")
            expect(page.locator("#error")).to_contain_text("does not unlock")
            page.fill("#pass", "device pass")
            page.click("#connect")
        expect(page.locator("#word")).to_have_text("Protected", timeout=30000)
        expect(page).to_have_title(re.compile("Protected"))
        page.reload()
        expect(page.locator("#word")).to_have_text("Protected")
        expect(page.locator("#facts")).to_contain_text("10.99.0.")
        expect(page.locator("#pq")).to_contain_text("CNSA 2.0")
        page.click("#more summary")
        expect(page.locator("#details")).to_contain_text("OpenVPN, TLS 1.3")
        expect(page.locator("#details")).to_contain_text("ML-KEM-1024")
        if scheme == "light":
            w.client.state = "not_protected"
            w.client.error = "this computer's certificate has been revoked: ask your administrator for a new invitation"
            page.reload()
            expect(page.locator("#line")).to_contain_text("access was revoked")
            expect(page.locator("#line")).not_to_contain_text("Trying again")
            assert axe(page) == []
            w.client.state, w.client.error = "protected", None
        assert axe(page) == []
        page.click("#disconnect")
        expect(page.locator("#word")).to_have_text("Disconnected")
        expect(page.locator("#pass")).to_have_value("")
        assert errors == []
        ctx.close()


def test_the_window_tour(browser, window):
    w, base = window
    page = browser.new_page()
    page.add_init_script("Object.defineProperty(navigator, 'webdriver', {get: () => false})")
    page.goto(base + "#" + w.ticket())
    card = page.locator(".tour-card")
    expect(card).to_contain_text("Step 1 of 6")
    expect(card).not_to_contain_text(re.compile(r"\b(Two|Three|Four|Five|Seven|Eight) short steps"))
    assert page.evaluate(AXE.read_text() + ";Promise.all(document.getAnimations().map(a=>a.finished.catch(()=>0))).then(()=>axe.run('.tour-card')).then(r=>r.violations.map(v=>v.id))") == []
    page.click(".tour-card .go")
    expect(card).to_contain_text("Step 2 of 6")
    page.click(".tour-card button:has-text('Back')")
    expect(card).to_contain_text("Step 1 of 6")
    for i in range(1, 6):
        page.keyboard.press("ArrowRight")
        expect(card).to_contain_text(f"Step {i + 1} of 6")
    expect(page.locator(".tour-card .go")).to_have_text("Finish")
    page.click(".tour-card .go")
    expect(card).to_have_count(0)
    page.click("#tour")
    expect(card).to_contain_text("Step 1 of 6")
    page.close()


@pytest.mark.parametrize("motion", ["no-preference", "reduce"])
def test_a_new_state_crossfades_in_and_protected_pulses_unless_motion_is_reduced(browser, window, motion):
    w, base = window
    ctx = browser.new_context(reduced_motion=motion)
    page = ctx.new_page()
    page.goto(base + "#" + w.ticket())
    expect(page.locator("#word")).to_have_text("Not set up")
    moving = page.evaluate("""() => { try { render({...last, invitation: {name: "laptop"}, enrolled: true,
        status: {state: "protected", full_tunnel: false, routes: [], key_agreement: {}}}); } catch (e) {}
        return [document.querySelector('.core').getAnimations().length, document.querySelector('.dial').getAnimations().length]; }""")
    assert moving == ([1, 1] if motion == "no-preference" else [0, 0])
    ctx.close()
