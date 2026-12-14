"""Acxelin QGuard console journeys in a real browser: what a customer does, not what the API returns. The certificates come
from core's CA here, standing in for QCertificate or the customer's own ML-DSA CA."""
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from acxelin_core import console as core
from acxelin_core import openssl
from acxelin_core.pki import CA

from acxelin_tls import console as tc

sync = pytest.importorskip("playwright.sync_api")
AXE = Path(__file__).resolve().parents[4] / "tools/browser/node_modules/axe-core/axe.min.js"
needs_openssl = pytest.mark.skipif(openssl.available() is not None, reason="needs OpenSSL 3.5+ (set ACXELIN_OPENSSL)")
TABS = ("Overview", "Your servers", "Services", "Check a connection", "Settings")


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
    app = tc.build(home)
    app.ca = CA.init(tmp_path / "ca", "Example Root CA")
    app.ca.crl(7)
    server = core.start(app, home, port=0)
    yield app, f"http://127.0.0.1:{server.server_address[1]}", home
    state = app.routes[("GET", "/api/status")].__self__
    state._stop()
    server.shutdown()


@pytest.fixture
def page(browser, console):
    ctx = browser.new_context(viewport={"width": 1280, "height": 900})
    pg = ctx.new_page()
    yield pg
    ctx.close()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def web_app():
    """An ordinary web app with no post-quantum support: the service a customer puts QGuard in front of."""
    class Hello(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"hello from the shop"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Hello)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def open_console(page, console):
    app, base, _ = console
    page.goto(f"{base}/#{app.sessions.ticket()}")


def certificate(console, host):
    """The service's certificate and key, as the customer brings them."""
    app = console[0]
    folder = Path(app.ca.root).parent / "certs" / host
    if not (folder / "chain.pem").exists():
        app.ca.issue(host, "server", [host, "127.0.0.1"], out=folder)
    return str(folder / "chain.pem"), str(folder / "key.pem")


def first_screen(page):
    page.get_by_role("heading", name="Protect your first service").wait_for()


def tab(page, name):
    page.get_by_role("tab", name=name, exact=True).click()


def protect(page, kind, host, port, target, watch=None, console=None):
    page.get_by_label(kind).check()
    page.get_by_label("Address people use").fill(host)
    if console:
        cert, key = certificate(console, host)
        page.get_by_label("Post-quantum certificate (full chain)", exact=True).fill(cert)
        page.get_by_label("Post-quantum key", exact=True).fill(key)
    page.get_by_label("Port", exact=True).fill(str(port))
    page.get_by_label("Where it runs now").fill(target)
    if watch is not None:
        page.get_by_label("Start by watching").set_checked(watch)
    page.get_by_role("button", name="Protect service").click()
    page.get_by_role("heading", name=f"{host}:{port}").wait_for()


def axe(page):
    return page.evaluate("Promise.all(document.getAnimations().map(a=>a.finished.catch(()=>0))).then(()=>axe.run()).then(r=>r.violations.map(v=>v.id+': '+v.help))")


def test_first_run_signs_in_without_a_ticket_or_cookie_and_asks_for_a_service_with_its_certificate(page, console):
    app, base, home = console
    ticket = app.sessions.ticket()
    page.goto(f"{base}/#{ticket}")
    first_screen(page)
    assert "#" not in page.url and ticket not in page.url and page.context.cookies() == []
    assert page.evaluate("sessionStorage.getItem('acx-token')")
    assert "QCertificate" in page.inner_text("main"), "it says where the certificate comes from"
    assert page.get_by_label("Post-quantum certificate (full chain)", exact=True).get_attribute("aria-required") == "true"
    assert not (home / "ca").exists()
    again = page.context.new_page()
    again.goto(f"{base}/#{ticket}")
    again.get_by_role("heading", name="This link has expired").wait_for()
    assert "acxelin-qguard console" in again.content()


@needs_openssl
def test_protect_a_website_start_qguard_and_check_it_end_to_end(page, console, web_app):
    app, base, home = console
    open_console(page, console)
    first_screen(page)
    port = free_port()
    protect(page, "Public website", "shop.example", port, web_app, console=console)
    assert "not private" in page.inner_text("main")  # no public certificate yet: what browsers will show is said up front
    (home / "edge.toml").write_text((home / "edge.toml").read_text().replace("127.0.0.1:9100", f"127.0.0.1:{free_port()}"))
    page.get_by_role("button", name="Start QGuard on this computer").click()
    page.get_by_text("QGuard is running").first.wait_for(timeout=30000)
    page.get_by_role("button", name="Check shop.example").click()
    page.get_by_role("heading", name="Check a connection").wait_for()
    page.get_by_role("button", name="Check", exact=True).click()
    page.get_by_text("quantum-safe key exchange, quantum-safe certificate").wait_for(timeout=20000)
    tab(page, "Overview")
    page.get_by_role("cell", name=f"shop.example:{port}").wait_for()
    assert "Needs attention" in page.inner_text("main") and "not private" in page.inner_text("main")
    tab(page, "Services")
    page.get_by_role("button", name="Stop QGuard").click()
    page.get_by_text("QGuard is not running").first.wait_for(timeout=20000)


def test_watch_first_then_turn_on_enforcement_in_two_steps(page, console):
    app, base, home = console
    open_console(page, console)
    first_screen(page)
    protect(page, "Internal app or API", "intranet.example", 8443, "127.0.0.1:8080", watch=True, console=console)
    assert page.get_by_text("Watching").first.is_visible()
    page.get_by_role("button", name="Turn on enforcement for intranet.example").click()
    page.get_by_role("button", name="Confirm: refuse clients that are not quantum-safe").click()
    page.get_by_text("Enforcing").first.wait_for()
    assert "shadow" not in (home / "edge.toml").read_text()


def test_partner_mtls_is_explicit_and_a_stale_browser_edit_is_refused(page, console, browser):
    from acxelin_tls.edge import load_config

    _, _, home = console
    open_console(page, console)
    first_screen(page)
    page.get_by_label("Partner API").check()
    assert not page.get_by_label("Require a client certificate").is_checked()
    protect(page, "Partner API", "partners.example", 8443, "127.0.0.1:8080", console=console)
    assert not load_config(home / "edge.toml")[0][0].require_client_cert
    page.get_by_role("button", name="Edit partners.example").click()
    page.get_by_role("button", name="Save changes").wait_for()

    other = browser.new_context()
    try:
        second = other.new_page()
        open_console(second, console)
        tab(second, "Services")
        second.get_by_role("button", name="Edit partners.example").click()
        second.get_by_label("Partner API").check()
        second.get_by_label("Require a client certificate").check()
        second.get_by_label("Client certificates come from").fill(str(console[0].ca.anchor))
        second.get_by_label("Its revocation list").fill(str(Path(console[0].ca.root) / "crl.pem"))
        second.get_by_role("button", name="Save changes").click()
        second.get_by_role("button", name="Save changes").wait_for(state="hidden")

        page.get_by_label("Where it runs now").fill("127.0.0.1:8081")
        page.get_by_role("button", name="Save changes").click()
        page.locator("#service-form [role=alert]").get_by_text("This service changed").wait_for()
        route, = load_config(home / "edge.toml")[0]
        assert route.require_client_cert and route.target == "127.0.0.1:8080"
    finally:
        other.close()


def test_a_bad_address_is_explained_next_to_the_form_and_nothing_is_saved(page, console):
    app, base, home = console
    open_console(page, console)
    first_screen(page)
    page.get_by_label("Internal app or API").check()
    page.get_by_label("Address people use").fill("bad host!")
    page.get_by_label("Where it runs now").fill("127.0.0.1:8080")
    page.get_by_role("button", name="Protect service").click()
    form_msg = page.locator("#service-form [role=alert]")
    form_msg.get_by_text("not a valid host name").wait_for()
    assert not (home / "edge.toml").exists()


@needs_openssl
def test_check_a_connection_explains_a_refusal(page, console):
    open_console(page, console)
    first_screen(page)
    tab(page, "Check a connection")
    page.get_by_label("Address", exact=True).fill(f"127.0.0.1:{free_port()}")
    page.get_by_role("button", name="Check", exact=True).click()
    page.get_by_text("connection refused").wait_for(timeout=20000)


@needs_openssl
def test_settings_show_where_things_are_and_what_this_computer_can_do(page, console):
    app, base, home = console
    open_console(page, console)
    first_screen(page)
    tab(page, "Settings")
    page.get_by_text("can do post-quantum TLS 1.3").wait_for()
    assert str(home / "edge.toml") in page.inner_text("main")
    assert page.get_by_role("button", name="Check again").is_visible()


@needs_openssl
def test_other_qguard_services_can_be_watched_by_their_status_address(page, console):
    from acxelin_tls.edge import Edge, Route, serve_metrics
    app, base, home = console
    open_console(page, console)
    first_screen(page)
    cert, key = certificate(console, "localhost")
    edge = Edge(Route("remote-shop", "terminate", "127.0.0.1:0", "127.0.0.1:9", cert=cert, key=key)).start()
    metrics = serve_metrics("127.0.0.1:0", [edge], None)
    try:
        tab(page, "Settings")
        page.get_by_label("Status address of another QGuard").fill(f"http://127.0.0.1:{metrics.server_address[1]}")
        page.get_by_role("button", name="Watch it").click()
        page.get_by_text("remote-shop").wait_for()
        page.get_by_role("button", name="Stop watching http://127.0.0.1", exact=False).click()
        page.get_by_text("No other QGuard services watched").wait_for()
    finally:
        edge.stop(0)
        metrics.shutdown()


@needs_openssl
@pytest.mark.parametrize("width,scheme", [(1280, "light"), (1280, "dark"), (390, "light")])
def test_no_accessibility_violations_and_no_sideways_scroll(browser, console, width, scheme):
    ctx = browser.new_context(viewport={"width": width, "height": 900}, color_scheme=scheme)
    page = ctx.new_page()
    try:
        open_console(page, console)
        first_screen(page)
        page.evaluate(AXE.read_text())
        found = {"first service": axe(page)}
        protect(page, "Internal app or API", "intranet.example", 8443, "127.0.0.1:8080", watch=True, console=console)
        for name in TABS:
            tab(page, name)
            page.wait_for_timeout(400)
            found[name] = axe(page)
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), name
        assert {k: v for k, v in found.items() if v} == {}, found
    finally:
        ctx.close()


def test_partner_policy_controls_fit_at_200_percent_and_respond_to_keyboard(page, console):
    page.set_viewport_size({"width": 640, "height": 600})
    open_console(page, console)
    first_screen(page)
    page.evaluate("document.documentElement.style.zoom = '200%'")
    partner = page.get_by_label("Partner API")
    partner.focus()
    page.keyboard.press("Space")
    assert partner.is_checked()
    mtls = page.get_by_label("Require a client certificate")
    mtls.focus()
    page.keyboard.press("Space")
    assert mtls.is_checked()
    page.get_by_role("button", name="Protect service").focus()
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    assert page.get_by_role("button", name="Protect service").evaluate("el => el.getBoundingClientRect().right <= window.innerWidth")


def test_no_browser_errors_through_every_view(browser, console):
    ctx = browser.new_context()
    page = ctx.new_page()
    problems = []
    page.on("console", lambda m: m.type == "error" and problems.append(f"console: {m.text}"))
    page.on("pageerror", lambda e: problems.append(f"exception: {e}"))
    page.on("requestfailed", lambda r: problems.append(f"failed: {r.url} {r.failure}"))
    page.on("response", lambda r: r.status >= 400 and problems.append(f"HTTP {r.status}: {r.url}"))
    try:
        open_console(page, console)
        first_screen(page)
        for name, ready in zip(TABS, ("Protected services", "Checking every service", "Protect your first service", "Whom to trust", "Where things are")):
            tab(page, name)
            page.get_by_text(ready).first.wait_for()
        assert problems == []
    finally:
        ctx.close()


def test_the_owner_only_launch_page_opens_the_console_signed_in(page, console):
    app, url, home = console
    launch = core.launch_page(f"{url}/#{app.sessions.ticket()}", home)
    assert "#" not in launch, "the ticket is not in what the browser is given"
    page.goto(launch)
    page.wait_for_url(f"{url}/**", timeout=10000)
    page.wait_for_function("Object.keys(sessionStorage).length > 0", timeout=10000)
    assert "#" not in page.url or not page.url.split("#", 1)[1], "the redeemed ticket is cleared from the address bar"


def test_a_first_time_customer_is_told_each_step_what_to_enter_and_what_comes_next(page, console, web_app):
    open_console(page, console)
    first_screen(page)
    steps = page.get_by_role("list", name="Getting started")
    assert steps.locator("[aria-current=step]").inner_text() == "Protect your first service"
    page.get_by_role("button", name="Protect service").click()
    page.locator("#service-form [role=alert]").first.wait_for()
    for label in ("Address people use", "Where it runs now", "Post-quantum certificate (full chain)", "Post-quantum key"):
        assert page.get_by_label(label, exact=True).get_attribute("aria-required") == "true", label
    assert page.get_by_role("heading", name="QGuard on this computer").count() == 0, "nothing to start before a service exists"
    port = free_port()
    protect(page, "Internal app or API", "intranet.example.com", port, web_app, console=console)
    assert steps.locator("[aria-current=step]").inner_text() == "Start QGuard and check it"
    start = page.get_by_role("button", name="Start QGuard on this computer")
    assert start.bounding_box()["y"] < page.get_by_role("heading", name=f"intranet.example.com:{port}").bounding_box()["y"], "the next step comes first"


def test_cnsa2_only_waits_behind_more_options_and_is_saved_from_there(page, console, web_app):
    open_console(page, console)
    first_screen(page)
    page.get_by_label("Internal app or API").check()
    assert not page.get_by_label("CNSA 2.0 only", exact=False).is_visible(), "one recommended path first"
    page.get_by_text("More options").first.click()
    page.get_by_label("CNSA 2.0 only", exact=False).check()
    assert "policy cnsa2" in page.locator("#service-form").inner_text()
    page.get_by_label("Address people use").fill("api.example.invalid")
    cert, key = certificate(console, "api.example.invalid")
    page.get_by_label("Post-quantum certificate (full chain)", exact=True).fill(cert)
    page.get_by_label("Post-quantum key", exact=True).fill(key)
    page.get_by_label("Port", exact=True).fill(str(free_port()))
    page.get_by_label("Where it runs now").fill(web_app)
    page.get_by_role("button", name="Protect service").click()
    page.get_by_text("api.example.invalid").first.wait_for()
    assert [s["policy"] for s in page.evaluate("acx.api('services').then((d) => d.services)")] == ["cnsa2"]
