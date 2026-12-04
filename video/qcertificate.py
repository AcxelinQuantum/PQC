"""Film 3: Acxelin QCertificate (3:00 animated user-story cut).
Combines animated vault and fleet-constellation cinema scenes with live footage of the QCertificate 1.0 console:
creating Acme Corp Root CA (ML-DSA-87), issuing server & partner certificates, creating EST & ACME enrolment credentials,
and revoking a partner certificate live beside a real mutual-TLS terminal with measured wall-clock elapsed time."""
import secrets
import time

import films
import render
from capture import VIEW, Recorder
from qcertificate_world import HOME, World
from script import shots

CONSOLE_BOX = {"x": 56, "y": 200, "w": 1040}
TERM_BOX, TERM_W, TERM_H = {"x": 1118, "y": 200, "w": 746}, 820, 706
TITLE = "Acxelin QCertificate"


def mark(sc, rec, name):
    sc.setdefault("marks", {})[name] = round(rec.t, 3)


def spot(sc, name, loc):
    b = loc.bounding_box()
    sc.setdefault("focus", {})[name] = [round(b["x"] + b["width"] / 2), round(b["y"] + b["height"] / 2)]


def bring(rec, loc, top=160, dur=1.0):
    y = rec.page.evaluate("() => window.scrollY") + loc.bounding_box()["y"] - top
    most = rec.page.evaluate("() => document.documentElement.scrollHeight - innerHeight")
    y = max(0, min(most, y))
    if abs(y - rec.page.evaluate("() => window.scrollY")) > 4:
        rec.scroll(y, dur)


def press(rec, target, ready, dur=0.7, after=0.35):
    rec.move(target, dur)
    rec.cursor.append({"t": round(rec.t, 3), "x": round(rec.pos[0]), "y": round(rec.pos[1]), "click": True})
    target.click()
    ready.wait_for(timeout=40000)
    rec.page.wait_for_timeout(300)
    rec.t += 0.15
    rec.shot(after)


def save(rec, extra):
    sc = rec.save(rec.folder.name)
    sc.update(extra)
    return sc


def lines_at(t, cmd, result_lines, cps=24, gap=0.4, comment=None):
    out = []
    if comment:
        out.append({"t": t, "text": comment, "kind": "dim"})
        t += 0.45
    out.append({"t": t, "text": cmd, "kind": "cmd", "cps": cps})
    shown = t + len(cmd) / cps + gap
    out += [{"t": shown, **line} for line in result_lines]
    return out, shown


def capture(raw):
    from playwright.sync_api import sync_playwright
    scenes, terminal = {}, {}
    passphrase = "acme-" + secrets.token_urlsafe(9)
    with World() as w, sync_playwright() as p:
        browser = render.launch_browser(p)
        try:
            page = browser.new_page(viewport=VIEW, device_scale_factor=2)
            ticket = w.ticket()
            ban = [ticket, passphrase]
            page.goto(f"{w.base}/#{ticket}")
            page.locator("#ca-name").wait_for()
            page.wait_for_timeout(400)
            tab = lambda name: page.get_by_role("tab", name=name)

            # Meet + 01 Authority: Create Acme Corp Root CA
            rec, sc = Recorder(page, raw / "authority", ban), {}
            rec.hide()
            rec.shot(2.0)
            mark(sc, rec, "start_create")
            rec.type(page.locator("#ca-name"), "Acme Corp Root CA", cps=14)
            rec.type(page.locator("#ca-pass"), passphrase, cps=18)
            rec.type(page.locator("#ca-pass2"), passphrase, cps=18)
            rec.hold(0.3)
            press(rec, page.get_by_role("button", name="Create certificate authority"),
                  page.get_by_role("tab", name="Certificates"), after=0.5)
            mark(sc, rec, "created")
            spot(sc, "header", page.locator("h1"))
            rec.hide()
            rec.shot(5.0)
            scenes["authority"] = save(rec, sc)

            # 02 Issue: shop.acme.example (server) + acme-partner (client), then Breather on table
            rec, sc = Recorder(page, raw / "issue", ban), {}
            rec.shot(0.6)
            rec.type(page.locator("#cn"), "shop.acme.example", cps=16)
            rec.hold(0.25)
            press(rec, page.get_by_role("button", name="Issue certificate"),
                  page.get_by_text("Issued shop.acme.example."), after=0.5)
            mark(sc, rec, "server_issued")
            kind = page.locator("#kind")
            rec.move(kind, 0.6)
            rec.cursor.append({"t": round(rec.t, 3), "x": round(rec.pos[0]), "y": round(rec.pos[1]), "click": True})
            kind.select_option("client")
            rec.t += 0.15
            rec.shot(0.4)
            rec.type(page.locator("#cn"), "acme-partner", cps=16)
            rec.hold(0.25)
            press(rec, page.get_by_role("button", name="Issue certificate"),
                  page.get_by_text("Issued acme-partner."), after=0.4)
            mark(sc, rec, "partner_issued")
            bring(rec, page.locator("#cert-list"), top=90, dur=1.2)
            mark(sc, rec, "table")
            spot(sc, "table", page.locator("#cert-list"))
            rec.hide()
            rec.shot(9.0)
            scenes["issue"] = save(rec, sc)

            # Start real mTLS server using QCertificate's freshly issued server cert & live CRL
            shop_dir = next((HOME / "issued").glob("shop.acme.example-*"))
            partner_dir = next((HOME / "issued").glob("acme-partner-*"))
            w.start_mtls(shop_dir)
            ok, before_lines = w.partner_call(partner_dir / "chain.pem", partner_dir / "key.pem")
            assert ok, f"partner mTLS call before revoke failed: {before_lines}"
            terminal["before"] = before_lines

            # 03 Enrol: create one-time EST token + ACME EAB account key
            rec, sc = Recorder(page, raw / "enrol", ban), {}
            page.evaluate("() => window.scrollTo(0, 0)")
            rec.shot(0.4)
            rec.click(tab("Enrolment"), dur=0.7, after=0.4)
            page.locator("#t-cn").wait_for()
            rec.type(page.locator("#t-cn"), "web1.acme.example", cps=16)
            rec.hold(0.25)
            press(rec, page.get_by_role("button", name="Create a one-time token"),
                  page.get_by_text("One-time token for web1.acme.example"), after=0.6)
            # Ban the one-time token value from later frames just in case, though it's demo-only
            mark(sc, rec, "token")
            spot(sc, "token", page.locator("#token-result"))
            bring(rec, page.locator("#eab-note"), top=260, dur=1.0)
            rec.type(page.locator("#eab-note"), "certbot on web1", cps=16)
            press(rec, page.get_by_role("button", name="Create an account key"),
                  page.locator("#eab-list li").first, after=0.5)
            mark(sc, rec, "eab")
            rec.hide()
            rec.shot(5.0)
            scenes["enrol"] = save(rec, sc)

            # 04 Revoke: real live revocation beside real mTLS terminal
            tab("Certificates").click()
            row = page.locator("tr", has=page.get_by_role("cell", name="acme-partner", exact=True))
            row.wait_for()
            page.wait_for_timeout(300)
            rec, sc = Recorder(page, raw / "revoke", ban), {}
            bring(rec, row, top=320, dur=0.8)
            rec.shot(2.0)
            mark(sc, rec, "click_revoke")
            rec.click(row.get_by_role("button", name="Revoke"), dur=0.7, after=0.7)
            confirm = row.get_by_role("button", name="Confirm revoke acme-partner")
            rec.move(confirm, 0.35)
            rec.cursor.append({"t": round(rec.t, 3), "x": round(rec.pos[0]), "y": round(rec.pos[1]), "click": True})
            t0 = time.monotonic()
            confirm.click()
            page.locator("tr", has=page.get_by_role("cell", name="acme-partner", exact=True)).locator(".pill.bad").wait_for()
            ok_after, after_lines = w.partner_call(partner_dir / "chain.pem", partner_dir / "key.pem")
            while ok_after and time.monotonic() - t0 < 15:
                time.sleep(0.15)
                ok_after, after_lines = w.partner_call(partner_dir / "chain.pem", partner_dir / "key.pem")
            elapsed = round(time.monotonic() - t0, 1)
            assert not ok_after, "partner should be refused after revocation"
            rec.page.wait_for_timeout(200)
            rec.t += 0.15
            rec.shot(0.2)
            mark(sc, rec, "revoked")
            spot(sc, "revoked", page.locator("tr", has=page.get_by_role("cell", name="acme-partner", exact=True)))
            rec.hide()
            rec.shot(14.0)
            scenes["revoke"] = save(rec, sc)
            terminal["after"] = after_lines
            terminal["elapsed"] = elapsed

            # Final breather: Authority tab
            page.evaluate("() => window.scrollTo(0, 0)")
            tab("Authority").click()
            page.locator("#auth-h").wait_for()
            page.wait_for_timeout(300)
            rec, sc = Recorder(page, raw / "trust_tab", ban), {}
            rec.hide()
            spot(sc, "auth", page.locator("#auth-h"))
            rec.shot(7.0)
            scenes["trust_tab"] = save(rec, sc)
            page.close()
        finally:
            browser.close()
    scenes["terminal"] = terminal
    return scenes


# ---- the film

def opening(s):
    first, second = s[0].text, s[1].text
    return [
        films.cinema(s[0], "vault", start=0, end=s[1].end, fade_in=0, fade_out=0.4),
        {"type": "title", "start": 0, "end": s[1].end, "bg": "ondark", "fadeIn": 0, "fadeOut": 0.4, "lines": [
            {"text": first, "at": 1.8, "size": 108},
            {"text": second, "at": 6.2, "size": 108, "rule": len(second.split()) - 1, "ruleAt": 8.6, "stagger": 0.28},
        ]},
        {"type": "black", "start": 0, "end": 1.0, "from": 1, "to": 0},
    ]


def problem(s):
    story_shot, diag_shot = s[2], s[3]
    items = [
        {"kind": "box", "text": "Acme Corp Root CA", "sub": "ML-DSA-87 · on your server", "x": 160, "y": 430, "w": 420, "cls": "edge", "at": 0.3},
        {"kind": "line", "x1": 580, "y1": 495, "x2": 1020, "y2": 265, "color": "#17704a", "width": 5, "at": 1.1},
        {"kind": "line", "x1": 580, "y1": 495, "x2": 1020, "y2": 495, "color": "#17704a", "width": 5, "at": 1.4},
        {"kind": "line", "x1": 580, "y1": 495, "x2": 1020, "y2": 725, "color": "#ad3218", "width": 4, "at": 1.7},
        {"kind": "box", "text": "Servers & gateways", "sub": "shop.acme.example", "x": 1020, "y": 200, "w": 470, "at": 1.2},
        {"kind": "box", "text": "Partners & devices", "sub": "acme-partner · EST · ACME", "x": 1020, "y": 430, "w": 470, "at": 1.5},
        {"kind": "box", "text": "Revocation list", "sub": "crl.pem · live refusal", "x": 1020, "y": 660, "w": 470, "at": 1.8},
        {"kind": "tag", "text": "private keys stay with you", "x": 160, "y": 600, "at": 2.6},
    ]
    return [
        films.cinema(story_shot, "fleet",
                     eyebrow="EVERY PRIVATE CONNECTION",
                     headline="Who vouches for your fleet?",
                     sub="Internal servers, partner APIs, and remote laptops — all trusting keys you need to own.",
                     pill="Private PKI · ML-DSA-87",
                     rule=4),
        {"type": "diagram", "start": diag_shot.start, "end": diag_shot.end, "fadeIn": 0.4, "fadeOut": 0.4, "items": items,
         "camera": [{"t": 0, "s": 1.0, "fx": 960, "fy": 540}, {"t": diag_shot.end - diag_shot.start, "s": 1.05, "fx": 960, "fy": 520, "dur": diag_shot.end - diag_shot.start}]},
    ]


def cam(*keys):
    return [{"t": 0, "s": 1, "fx": VIEW["width"] / 2, "fy": VIEW["height"] / 2}] + list(keys)


def push(t, focus, s=1.3, dur=1.4):
    return {"t": t, "s": s, "fx": focus[0], "fy": focus[1], "dur": dur}


def back(t, dur=1.2):
    return {"t": t, "s": 1, "fx": VIEW["width"] / 2, "fy": VIEW["height"] / 2, "dur": dur}


def scenes(s, sc):
    meet, auth_s, issue_s, breath1, enrol_s, revoke_s, res_s, breath2 = s[4], s[5], s[6], s[7], s[8], s[9], s[10], s[11]
    t = sc["terminal"]
    out = []

    # Meet (s[4])
    meet_end = meet.start + 5.5
    out += films.meet(s, meet_end)
    a = sc["authority"]
    out.append(films.window(meet, a, start=meet_end, title=TITLE, enter="rise", camera=cam()))

    # 01 Authority (s[5]): Create Acme Corp Root CA
    a_off = a["marks"]["start_create"]
    created_local = a["marks"]["created"] - a_off
    out.append(films.window(auth_s, a, offset=a_off, title=TITLE,
                            camera=cam({"t": max(0.1, created_local - 0.1), "s": 1, "fx": 720, "fy": 450, "dur": 0.1},
                                       push(created_local + 1.8, a["focus"]["header"], 1.25, 1.5))))

    # 02 Issue (s[6]) + Breather (s[7])
    iss = sc["issue"]
    out.append(films.window(issue_s, iss, end=breath1.start + 0.3, title=TITLE, camera=cam()))
    br1 = films.window(breath1, iss, title=TITLE, offset=iss["marks"]["table"],
                       camera=cam(push(breath1.end - breath1.start - 0.8, iss["focus"]["table"], 1.22, 5.5)))
    br1["fadeIn"] = 0.3
    out.append(br1)

    # 03 Enrol (s[8])
    en = sc["enrol"]
    out.append(films.window(enrol_s, en, title=TITLE,
                            camera=cam(push(en["marks"]["token"] + 1.6, en["focus"]["token"], 1.22, 1.4),
                                       back(en["marks"]["token"] + 4.5, 1.2))))

    # 04 Revoke (s[9]): split screen console left, live partner mTLS terminal right
    rv = sc["revoke"]
    body9 = films.body(revoke_s)
    r_off = max(0.0, rv["marks"]["click_revoke"] - 2.0)
    revoked_local = rv["marks"]["revoked"] - r_off
    out.append(films.window(revoke_s, rv, offset=r_off, title=TITLE, box=CONSOLE_BOX))
    pre, shown = lines_at(0.5, "curl --cert acme-partner.pem --key acme-partner.key https://shop.acme.example/",
                          t["before"], cps=34, comment="# before revocation: partner authenticates")
    post, refused = lines_at(max(shown + 0.8, revoked_local + 0.6),
                             "curl --cert acme-partner.pem --key acme-partner.key https://shop.acme.example/",
                             t["after"], cps=34, comment="# after clicking Revoke: live CRL check")
    term_cam = [{"t": 0, "s": 1, "fx": TERM_W / 2, "fy": TERM_H / 2},
                {"t": refused + 1.5, "s": 1.1, "fx": TERM_W / 2, "fy": TERM_H * 0.55, "dur": 1.4}]
    out.append(films.terminal(body9, revoke_s.end, pre + post, title="Terminal · partner mTLS check", box=TERM_BOX, w=TERM_W, h=TERM_H, camera=term_cam))
    out.append({"type": "marker", "start": body9 + refused + 0.3, "end": revoke_s.end,
                "html": f"Revoked → refused <b>{t['elapsed']:.1f} s</b> · real time"})

    # Resolution cinema scene (s[10])
    out.append(films.cinema(res_s, "fleet",
                            eyebrow="OWN YOUR TRUST CHAIN",
                            headline="Every key under your own roof.",
                            sub="Issue, automate, and revoke quantum-safe certificates on your own servers.",
                            pill="ML-DSA-87 · FIPS 204",
                            rule=1))

    # Breather: Authority tab (s[11])
    tr = sc["trust_tab"]
    out.append(films.window(breath2, tr, title=TITLE,
                            camera=cam(push(breath2.end - breath2.start - 0.5, tr["focus"]["auth"], 1.18, 4.5))))
    return out


_s = shots("qcertificate")
SOCIAL = [(_s[1].start, _s[1].end, True), (_s[9].start + 8.0, _s[9].start + 15.0, True)]


def thumb_frame(scenes):
    iss = scenes["issue"]
    return [f for f in iss["frames"] if f["t"] <= iss["marks"]["table"] + 0.5][-1]["src"]
