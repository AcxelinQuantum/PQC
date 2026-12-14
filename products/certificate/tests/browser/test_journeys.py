"""Acxelin QCertificate console journeys in a real browser: what a customer does, not what the API returns."""
import io
import zipfile
from pathlib import Path

import pytest
from acxelin_core import console as core

from acxelin_certificate import console as cc

sync = pytest.importorskip("playwright.sync_api")
AXE = Path(__file__).resolve().parents[4] / "tools/browser/node_modules/axe-core/axe.min.js"
PASS = "ca-pass-7f3e91"
TABS = ("Certificates", "Enrolment", "Authority", "Settings")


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
    app = cc.build(home)
    server = core.start(app, home, port=0)
    yield app, f"http://127.0.0.1:{server.server_address[1]}", home
    server.shutdown()


@pytest.fixture
def page(browser, console):
    ctx = browser.new_context(viewport={"width": 1280, "height": 900})
    pg = ctx.new_page()
    yield pg
    ctx.close()


def open_console(page, console):
    app, base, _ = console
    page.goto(f"{base}/#{app.sessions.ticket()}")


def create_ca(page, passphrase=""):
    page.get_by_label("Name", exact=True).fill("Example Root CA")
    if passphrase:
        page.get_by_label("Passphrase (recommended)").fill(passphrase)
        page.get_by_label("Repeat passphrase").fill(passphrase)
    page.get_by_role("button", name="Create certificate authority").click()
    page.get_by_role("heading", name="Issue a certificate").wait_for()


def tab(page, name):
    page.get_by_role("tab", name=name, exact=True).click()


def issue(page, cn, kind="A service"):
    tab(page, "Certificates")
    page.get_by_label("Certificate for").select_option(label=kind)
    page.get_by_label("Name", exact=True).fill(cn)
    page.get_by_role("button", name="Issue certificate").click()
    page.get_by_text(f"Issued {cn}.").wait_for()


def axe(page):
    return page.evaluate("Promise.all(document.getAnimations().map(a=>a.finished.catch(()=>0))).then(()=>axe.run()).then(r=>r.violations.map(v=>v.id+': '+v.help))")


def test_first_run_signs_in_without_a_ticket_or_cookie_and_creates_the_ca(page, console):
    app, base, home = console
    ticket = app.sessions.ticket()
    page.goto(f"{base}/#{ticket}")
    page.get_by_role("heading", name="Create your certificate authority").wait_for()
    assert "#" not in page.url and ticket not in page.url and page.context.cookies() == []
    assert page.evaluate("sessionStorage.getItem('acx-token')")
    create_ca(page)
    assert (home / "ca/ca.crt").exists()
    again = page.context.new_page()
    again.goto(f"{base}/#{ticket}")
    again.get_by_role("heading", name="This link has expired").wait_for()
    assert "acxelin-qcertificate console" in again.content()


def test_an_encrypted_ca_asks_for_its_passphrase_after_a_restart(page, console, browser):
    app, base, home = console
    open_console(page, console)
    create_ca(page, PASS)
    assert b"ENCRYPTED" in (home / "ca/ca.key").read_bytes()
    restarted = cc.build(home)
    server = core.start(restarted, home, port=0)
    try:
        ctx = browser.new_context()
        p2 = ctx.new_page()
        p2.goto(f"http://127.0.0.1:{server.server_address[1]}/#{restarted.sessions.ticket()}")
        p2.get_by_role("heading", name="Unlock the certificate authority").wait_for()
        p2.get_by_label("Passphrase").fill("wrong")
        p2.get_by_role("button", name="Unlock").click()
        p2.get_by_text("wrong passphrase").wait_for()
        p2.get_by_label("Passphrase").fill(PASS)
        p2.get_by_role("button", name="Unlock").click()
        p2.get_by_role("heading", name="Issue a certificate").wait_for()
        assert PASS not in p2.content()
        ctx.close()
    finally:
        server.shutdown()


def test_issue_then_revoke_in_two_steps_and_the_list_shows_it(page, console):
    open_console(page, console)
    create_ca(page)
    issue(page, "web.example.invalid")
    page.get_by_role("cell", name="web.example.invalid", exact=True).wait_for()
    assert page.get_by_text("Valid").first.is_visible()
    assert "PRIVATE KEY" not in page.content()
    page.get_by_role("button", name="Revoke web.example.invalid").click()
    page.get_by_role("button", name="Confirm revoke web.example.invalid").click()
    page.get_by_role("cell", name="Revoked", exact=True).wait_for()
    page.get_by_role("button", name="Refresh the revocation list").click()
    page.get_by_text("Revocation list valid for").first.wait_for()


def test_a_bad_certificate_name_is_explained_and_nothing_is_issued(page, console):
    open_console(page, console)
    create_ca(page)
    page.get_by_label("Name", exact=True).fill("bad name!")
    page.get_by_role("button", name="Issue certificate").click()
    page.locator("#issue-form [role=alert]").get_by_text("is not a valid name").wait_for()
    assert page.get_by_text("Nothing issued yet").first.is_visible()


def test_download_each_format_renew_and_see_it_in_recent_activity(page, console):
    open_console(page, console)
    create_ca(page)
    issue(page, "api.example.invalid")
    page.get_by_role("button", name="Download api.example.invalid").click()
    with page.expect_download() as d:
        page.get_by_role("button", name="Certificate and chain (zip)").click()
    assert sorted(zipfile.ZipFile(io.BytesIO(Path(d.value.path()).read_bytes())).namelist()) == ["ca.crt", "cert.pem", "chain.pem"]
    with page.expect_download() as d:
        page.get_by_role("button", name="With the private key (zip)").click()
    assert "key.pem" in zipfile.ZipFile(io.BytesIO(Path(d.value.path()).read_bytes())).namelist()
    with page.expect_download() as d:
        page.get_by_role("button", name="One PEM file: full chain and key").click()
    pem = Path(d.value.path()).read_bytes()
    assert pem.count(b"BEGIN CERTIFICATE") >= 2 and b"PRIVATE KEY" in pem
    page.get_by_role("button", name="Renew api.example.invalid").click()
    page.get_by_text("Renewed api.example.invalid").first.wait_for()
    activity = page.inner_text("#activity")
    assert "Issued api.example.invalid" in activity and "Downloaded api.example.invalid (with key)" in activity


def test_a_device_enrolment_token_is_shown_once_and_listed_without_it(page, console):
    open_console(page, console)
    create_ca(page)
    tab(page, "Enrolment")
    page.get_by_label("Device or service name").fill("device1.example")
    page.get_by_role("button", name="Create a one-time token").click()
    token = page.locator("#token-result code").first.inner_text()
    assert "." in token
    tab(page, "Certificates")
    tab(page, "Enrolment")
    page.get_by_role("cell", name="device1.example").wait_for()
    assert token not in page.content() and page.get_by_role("cell", name="Unused").is_visible()


@pytest.mark.parametrize("width,scheme", [(1280, "light"), (1280, "dark"), (390, "light")])
def test_no_accessibility_violations_and_no_sideways_scroll(browser, console, width, scheme):
    ctx = browser.new_context(viewport={"width": width, "height": 900}, color_scheme=scheme)
    page = ctx.new_page()
    try:
        open_console(page, console)
        page.get_by_role("heading", name="Create your certificate authority").wait_for()
        page.evaluate(AXE.read_text())
        found = {"setup": axe(page)}
        create_ca(page)
        issue(page, "web.example.invalid")
        for name in TABS:
            tab(page, name)
            page.wait_for_timeout(400)
            found[name] = axe(page)
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), name
        assert {k: v for k, v in found.items() if v} == {}, found
    finally:
        ctx.close()


def test_keyboard_only_creates_the_ca(page, console):
    open_console(page, console)
    page.get_by_label("Name", exact=True).wait_for()
    assert page.evaluate("document.activeElement.id") == "ca-name"
    page.keyboard.type("Keyboard CA")
    page.keyboard.press("Enter")
    page.get_by_role("heading", name="Issue a certificate").wait_for()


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
        create_ca(page)
        issue(page, "web.example.invalid")
        for name, ready in zip(TABS, ("Issued certificates", "Let a device enrol", "The authority", "Where things are")):
            tab(page, name)
            page.get_by_text(ready).first.wait_for()
        assert problems == []
    finally:
        ctx.close()


def test_a_mistyped_passphrase_is_caught_before_the_ca_exists(page, console):
    app, base, home = console
    open_console(page, console)
    page.get_by_label("Name", exact=True).fill("Example Root CA")
    page.get_by_label("Passphrase (recommended)").fill("first-try-1")
    page.get_by_label("Repeat passphrase").fill("first-try-2")
    page.get_by_role("button", name="Create certificate authority").click()
    page.get_by_text("The two passphrases are different").wait_for()
    assert not (home / "ca/ca.crt").exists()


def test_an_issued_certificate_says_where_its_files_are_and_what_to_do_next(page, console):
    app, base, home = console
    open_console(page, console)
    create_ca(page)
    issue(page, "web.example.invalid")
    folder = next((home / "issued").iterdir())
    text = page.locator("#issued").inner_text()
    assert str(folder / "chain.pem") in text and str(folder / "key.pem") in text, text
    assert "QGuard" in text


def test_the_owner_only_launch_page_opens_the_console_signed_in(page, console):
    app, url, home = console
    launch = core.launch_page(f"{url}/#{app.sessions.ticket()}", home)
    assert "#" not in launch, "the ticket is not in what the browser is given"
    page.goto(launch)
    page.wait_for_url(f"{url}/**", timeout=10000)
    page.wait_for_function("Object.keys(sessionStorage).length > 0", timeout=10000)
    assert "#" not in page.url or not page.url.split("#", 1)[1], "the redeemed ticket is cleared from the address bar"


def test_a_first_time_customer_is_told_each_step_and_the_first_certificate_finishes_it(page, console):
    open_console(page, console)
    steps = page.get_by_role("list", name="Getting started")
    assert steps.locator("[aria-current=step]").inner_text() == "Create your certificate authority"
    assert page.get_by_label("Name", exact=True).get_attribute("aria-required") == "true"
    page.get_by_role("button", name="Create certificate authority").click()
    page.get_by_role("alert").filter(has_text="name").first.wait_for()
    create_ca(page)
    assert steps.locator("[aria-current=step]").inner_text() == "Issue your first certificate"
    issue(page, "web.example.invalid")
    page.get_by_text("Getting started is done").wait_for()


def test_each_issued_file_path_has_a_copy_button_that_confirms(browser, console):
    ctx = browser.new_context(permissions=["clipboard-read", "clipboard-write"])
    page = ctx.new_page()
    try:
        app, base, home = console
        open_console(page, console)
        create_ca(page)
        issue(page, "web.example.invalid")
        folder = next((home / "issued").iterdir())
        copy = page.get_by_role("button", name="Copy the certificate path")
        copy.click()
        page.get_by_role("button", name="Copy the certificate path").get_by_text("Copied").wait_for()
        assert page.evaluate("navigator.clipboard.readText()") == str(folder / "chain.pem")
        page.get_by_role("button", name="Copy the key path").click()
        assert page.evaluate("navigator.clipboard.readText()") == str(folder / "key.pem")
    finally:
        ctx.close()


def test_the_authority_shows_its_sha384_fingerprint_and_commands_show_as_code(page, console):
    open_console(page, console)
    create_ca(page)
    assert "`" not in page.inner_text("#panel")
    assert page.locator("#panel code", has_text="acxelin-qcertificate publish").count() == 1
    tab(page, "Authority")
    page.get_by_text("Fingerprint (SHA-384)").wait_for()
    shown = page.locator("dt:text-is('Fingerprint (SHA-384)') + dd").inner_text()
    assert len(shown) == 96 and shown == page.evaluate("acx.api('authority').then((a) => a.fingerprint_sha384)")
    assert "SHA-256" not in page.inner_text("#panel")


def test_a_server_error_at_start_is_shown_not_called_an_expired_link(page, console):
    page.route("**/api/status", lambda r: r.fulfill(status=500, content_type="application/json", body='{"error": "the console hit an unexpected error; try again"}'))
    open_console(page, console)
    page.get_by_text("the console hit an unexpected error").first.wait_for()
    assert page.get_by_role("heading", name="This link has expired").count() == 0


def test_rarely_used_issue_options_wait_behind_more_options(page, console):
    app, base, home = console
    open_console(page, console)
    create_ca(page)
    assert not page.get_by_label("Valid for (days)").is_visible()
    page.get_by_text("More options").first.click()
    page.get_by_label("Valid for (days)").fill("30")
    issue(page, "short.example.invalid")
    tab(page, "Enrolment")
    assert not page.get_by_label("What it is for").is_visible(), "ACME account keys are folded away"
