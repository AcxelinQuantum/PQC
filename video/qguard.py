"""Film 2: Acxelin QGuard 3.0 (3:00 animated user-story cut).
Combines animated server-hall, twilight studio, and glass-threshold cinema scenes with live footage of QGuard 3.0:
Your servers in-place check, Services protecting shop.acme.example with its ML-DSA + public certs, Overview traffic,
Watch mode -> Enforcement beside a live terminal, and Check a connection."""
import time

import films
import render
from capture import VIEW, Recorder
from qguard_world import CA_DIR, CERTS, INTRANET, SHOP, World
from script import shots

CONSOLE_BOX = {"x": 56, "y": 200, "w": 1040}
TERM_BOX, TERM_W, TERM_H = {"x": 1118, "y": 200, "w": 746}, 820, 706
TITLE = "Acxelin QGuard"


def mark(sc, rec, name):
    sc.setdefault("marks", {})[name] = round(rec.t, 3)


def spot(sc, name, loc):
    b = loc.bounding_box()
    sc.setdefault("focus", {})[name] = [round(b["x"] + b["width"] / 2), round(b["y"] + b["height"] / 2)]


def bring(rec, loc, top=150, dur=1.0):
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


def lines_at(t, cmd, result, cps=24, gap=0.45, comment=None):
    out = []
    if comment:
        out.append({"t": t, "text": comment, "kind": "dim"})
        t += 0.45
    out.append({"t": t, "text": cmd, "kind": "cmd", "cps": cps})
    shown = t + len(cmd) / cps + gap
    out += [{"t": shown, **line} for line in result["lines"]]
    return out, shown


def capture(raw):
    from playwright.sync_api import sync_playwright
    scenes, terminal = {}, {}
    with World() as w, sync_playwright() as p:
        browser = render.launch_browser(p)
        try:
            page = browser.new_page(viewport=VIEW, device_scale_factor=2)
            page.set_default_timeout(120000)
            ticket = w.ticket()
            page.goto(f"{w.base}/#{ticket}")
            page.get_by_role("tab", name="Overview").wait_for()
            ban = [ticket, *w.secrets()]
            tab = lambda name: page.get_by_role("tab", name=name)

            # 01 Your servers: scan this computer + check a live classical TLS server in place
            tab("Your servers").click()
            page.locator("#u-address").wait_for()
            page.wait_for_timeout(500)
            rec, sc = Recorder(page, raw / "servers", ban), {}
            rec.shot(1.2)
            bring(rec, page.locator("#u-address"), top=260, dur=1.0)
            rec.type(page.locator("#u-address"), f"127.0.0.1:{w.legacy.port}", cps=16)
            press(rec, page.locator("form button[type=submit]", has_text="Check"), page.locator(".verdict"), after=0.6)
            mark(sc, rec, "checked")
            spot(sc, "verdict", page.locator(".verdict"))
            rec.hide()
            rec.shot(6.0)
            scenes["servers"] = save(rec, sc)

            # 02 Protect: shop.acme.example with its ML-DSA + public certs, then Start QGuard
            page.evaluate("() => window.scrollTo(0, 0)")
            tab("Services").click()
            page.get_by_role("button", name="Protect a service").wait_for()
            page.wait_for_timeout(350)
            rec, sc = Recorder(page, raw / "protect", ban), {}
            rec.shot(0.6)
            rec.click(page.get_by_role("button", name="Protect a service"), after=0.4)
            rec.click(page.locator("label:has(input[value=website])"), dur=0.6, after=0.2)
            rec.type(page.locator("#s-host"), SHOP, cps=20)
            rec.type(page.locator("#s-target"), "127.0.0.1:8080", cps=20)
            bring(rec, page.locator("#s-cert"), top=150, dur=0.8)
            rec.type(page.locator("#s-cert"), str(CERTS / "shop" / "chain.pem").replace("/", "\\"), cps=26)
            rec.type(page.locator("#s-key"), str(CERTS / "shop" / "key.pem").replace("/", "\\"), cps=26)
            bring(rec, page.locator("#s-pub"), top=200, dur=0.8)
            rec.type(page.locator("#s-pub"), str(CERTS / "fullchain.pem").replace("/", "\\"), cps=26)
            rec.type(page.locator("#s-pubkey"), str(CERTS / "privkey.pem").replace("/", "\\"), cps=26)
            rec.hold(0.3)
            mark(sc, rec, "submit")
            press(rec, page.get_by_role("button", name="Protect service", exact=True),
                  page.get_by_role("button", name="Start QGuard on this computer"), after=0.6)
            bring(rec, page.locator("#guard-h"), top=280, dur=0.9)
            press(rec, page.get_by_role("button", name="Start QGuard on this computer"),
                  page.get_by_text("QGuard is running, started from this console"), after=0.3)
            mark(sc, rec, "running")
            spot(sc, "running", page.get_by_text("QGuard is running, started from this console"))
            rec.hide()
            rec.shot(5.0)
            scenes["protect"] = save(rec, sc)

            # Breather: Overview fills in as real connections hit QGuard
            page.evaluate("() => window.scrollTo(0, 0)")
            rec, sc = Recorder(page, raw / "overview", ban), {}
            rec.shot(0.3)
            rec.click(tab("Overview"), dur=0.7, after=0.2)
            page.get_by_text("Protected services").wait_for()
            rec.shot(1.4)
            spot(sc, "table", page.locator("table"))
            for _ in range(3):
                w.hello(SHOP)
            for classical in (False, False, True, False):
                w.hello(INTRANET, classical=classical)
            time.sleep(0.4)
            rec.click(tab("Overview"), dur=0.5, after=0.3)
            rec.hide()
            rec.shot(6.0)
            scenes["overview"] = save(rec, sc)

            # 03 Watch -> 04 Enforce beside live terminal
            rec, sc = Recorder(page, raw / "watch", ban), {}
            tab("Services").click()
            item = page.locator(f"section.svc:has(h2:text-is('{INTRANET}:443'))")
            item.wait_for()
            page.wait_for_timeout(350)
            rec.shot(0.5)
            bring(rec, item, top=180, dur=1.1)
            rec.hold(0.3)
            reason = item.get_by_text("Why they would be refused")
            spot(sc, "reason", reason)
            rec.shot(10.0)
            mark(sc, rec, "enforce")
            rec.click(item.get_by_role("button", name="Turn on enforcement"), dur=0.7, after=0.8)
            press(rec, item.get_by_role("button", name="Confirm: refuse clients that are not quantum-safe"),
                  page.locator(f"section.svc:has(h2:text-is('{INTRANET}:443')) .pill.ok"), dur=0.35, after=0.2)
            mark(sc, rec, "enforced")
            spot(sc, "enforced", page.locator(f"section.svc:has(h2:text-is('{INTRANET}:443'))"))
            rec.hide()
            rec.shot(14.0)
            scenes["watch"] = save(rec, sc)

            w.wait_for(lambda: not w.hello(INTRANET, classical=True)[0])
            terminal["old"] = w.probe_lines(INTRANET, classical=True)
            terminal["new"] = w.probe_lines(INTRANET, classical=False)

            # 05 Check a connection (QGuard 3.0 uses trust="file" + #c-ca)
            rec, sc = Recorder(page, raw / "check", ban), {}
            page.evaluate("() => window.scrollTo(0, 0)")
            rec.shot(0.4)
            rec.click(tab("Check a connection"), dur=0.7, after=0.3)
            rec.type(page.locator("#c-target"), "127.0.0.1:443", cps=18)
            rec.click(page.locator("label:has(input[value=file])"), dur=0.6, after=0.3)
            rec.type(page.locator("#c-ca"), str(CA_DIR / "ca.crt").replace("/", "\\"), cps=24)
            rec.click(page.get_by_text("More options"), dur=0.6, after=0.3)
            bring(rec, page.locator("#c-name"), top=260, dur=0.7)
            rec.type(page.locator("#c-name"), INTRANET, cps=18)
            press(rec, page.get_by_role("button", name="Check", exact=True), page.locator("#c-result .verdict").last, after=0.4)
            mark(sc, rec, "verdict")
            bring(rec, page.locator("#c-result .verdict").last, top=280, dur=0.9)
            spot(sc, "verdict", page.locator("#c-result .verdict").last)
            rec.hide()
            rec.shot(8.0)
            scenes["check"] = save(rec, sc)
            page.close()
        finally:
            browser.close()
    scenes["terminal"] = terminal
    return scenes


# ---- the film

def opening(s):
    first, second = s[0].text, s[1].text
    return [
        films.cinema(s[0], "datacenter", start=0, end=s[1].end, fade_in=0, fade_out=0.4),
        {"type": "title", "start": 0, "end": s[1].end, "bg": "ondark", "fadeIn": 0, "fadeOut": 0.4, "lines": [
            {"text": first, "at": 1.8, "size": 108},
            {"text": second, "at": 6.2, "size": 108, "rule": len(second.split()) - 1, "ruleAt": 8.6, "stagger": 0.28},
        ]},
        {"type": "black", "start": 0, "end": 1.0, "from": 1, "to": 0},
    ]


def problem(s):
    return [
        films.cinema(s[2], "desk",
                     eyebrow="FRIDAY · 16:45",
                     headline="Some systems can't be rewritten.",
                     sub="A ten-year-old checkout app, vendor binaries, and the server nobody dares restart.",
                     pill="Legacy stack · Production",
                     rule=4),
        films.cinema(s[3], "threshold",
                     eyebrow="THE SHIFT",
                     headline="Upgrade the edge, not the app.",
                     sub="Quantum-safe connections terminate in front. Your software stays untouched.",
                     pill="ML-KEM-1024 · Zero app changes",
                     rule=2),
    ]


def meet_diagram(start, end):
    q = 1.6
    services = [("website", 250), ("API", 470), ("database", 690)]
    items = [{"kind": "box", "text": "Outside", "sub": "browsers · apps · partners", "x": 140, "y": 452, "w": 420, "at": 0.15}]
    for i, (name, y) in enumerate(services):
        items.append({"kind": "line", "x1": 560, "y1": 515, "x2": 1380, "y2": y + 50, "at": 0.4 + 0.15 * i, "out": q + 0.5})
        items.append({"kind": "line", "x1": 1120, "y1": 515, "x2": 1380, "y2": y + 50, "at": q + 0.7 + 0.15 * i})
        items.append({"kind": "box", "text": name, "sub": "unchanged", "x": 1380, "y": y, "w": 330, "at": 0.25 + 0.12 * i})
    items += [{"kind": "line", "x1": 560, "y1": 515, "x2": 820, "y2": 515, "color": "#17704a", "width": 9, "at": q + 0.9, "dur": 1.3},
              {"kind": "box", "text": "Acxelin QGuard", "sub": "in front", "x": 820, "y": 448, "w": 300, "cls": "edge", "at": q, "dx": -140, "dur": 1.2},
              {"kind": "tag", "text": "quantum-safe", "x": 610, "y": 452, "at": q + 1.8,
               "style": {"color": "#17704a", "background": "#e3f4ec", "borderColor": "#7cc4a1"}}]
    camera = [{"t": 0, "s": 1, "fx": 960, "fy": 540}, {"t": end - start, "s": 1.05, "fx": 960, "fy": 520, "dur": end - start}]
    return {"type": "diagram", "start": start, "end": end, "items": items, "camera": camera, "fadeIn": 0.35, "fadeOut": 0.3}


def cam(*keys):
    return [{"t": 0, "s": 1, "fx": VIEW["width"] / 2, "fy": VIEW["height"] / 2}] + list(keys)


def push(t, focus, s=1.32, dur=1.4):
    return {"t": t, "s": s, "fx": focus[0], "fy": focus[1], "dur": dur}


def back(t, dur=1.2):
    return {"t": t, "s": 1, "fx": VIEW["width"] / 2, "fy": VIEW["height"] / 2, "dur": dur}


def scenes(s, sc):
    meet, srv_s, prot_s, breath_s, watch_s, enf_s, chk_s, res_s = s[4], s[5], s[6], s[7], s[8], s[9], s[10], s[11]
    t = sc["terminal"]
    out = films.meet(s, meet.start + 5.2) + [meet_diagram(meet.start + 5.2, meet.end)]

    # 01 Your servers (s[5])
    sv = sc["servers"]
    out.append(films.window(srv_s, sv, title=TITLE, enter="rise",
                            camera=cam(push(sv["marks"]["checked"] + 1.4, sv["focus"]["verdict"], 1.28, 1.5))))

    # 02 Protect (s[6])
    p = sc["protect"]
    prot_len = prot_s.end - films.body(prot_s)
    off = max(0.0, p["marks"]["running"] - (prot_len - 4.2))
    local_run = p["marks"]["running"] - off
    out.append(films.window(prot_s, p, offset=off, title=TITLE,
                            camera=cam({"t": max(0.1, local_run - 0.1), "s": 1, "fx": 720, "fy": 450, "dur": 0.1},
                                       push(local_run + 1.6, p["focus"]["running"], 1.32, 1.5))))

    # Breather: Overview (s[7])
    o = sc["overview"]
    out.append(films.window(breath_s, o, title=TITLE,
                            camera=cam(push(breath_s.end - breath_s.start - 0.5, o["focus"]["table"], 1.28, breath_s.end - breath_s.start - 1.2))))

    # 03 Watch (s[8])
    wv = sc["watch"]
    wlen = watch_s.end - films.body(watch_s)
    w_off = max(0.0, wv["marks"]["enforce"] - wlen)
    out.append(films.window(watch_s, wv, offset=w_off, title=TITLE,
                            camera=cam(push(max(2.0, wlen - 7.0), wv["focus"]["reason"], 1.35, 1.8), back(wlen - 0.4, 1.2))))

    # 04 Enforce (s[9]): split screen console left, terminal right
    b9 = films.body(enf_s)
    e_off = max(0.0, wv["marks"]["enforce"] - 0.3)
    done = wv["marks"]["enforced"] - e_off
    out.append(films.window(enf_s, wv, offset=e_off, title=TITLE, box=CONSOLE_BOX))
    old, shown = lines_at(done + 0.5, f"curl --curves X25519 -i https://{INTRANET}/", t["old"], cps=28, comment="# old client: classical key exchange only")
    new, _ = lines_at(shown + 0.8, f"curl -i https://{INTRANET}/", t["new"], cps=28, comment="# quantum-safe client")
    out.append(films.terminal(b9, enf_s.end, old + new, title="Terminal", box=TERM_BOX, w=TERM_W, h=TERM_H))

    # 05 Check a connection (s[10])
    c = sc["check"]
    c_len = chk_s.end - films.body(chk_s)
    c_off = max(0.0, c["marks"]["verdict"] - (c_len - 4.2))
    v_local = c["marks"]["verdict"] - c_off
    out.append(films.window(chk_s, c, offset=c_off, title=TITLE,
                            camera=cam(push(v_local + 1.5, c["focus"]["verdict"], 1.35, 1.6))))

    # Resolution cinema scene (s[11])
    out.append(films.cinema(res_s, "datacenter",
                            eyebrow="SAME APPS · NEW FRONT DOOR",
                            headline="Same proven apps. Quantum-safe edge.",
                            pill="Acxelin QGuard · Enforcing",
                            rule=4))
    return out


_s = shots("qguard")
SOCIAL = [(_s[1].start, _s[1].end, True), (_s[9].start + 4.5, _s[9].start + 11.5, True)]


def thumb_frame(scenes):
    return scenes["check"]["frames"][-1]["src"]
