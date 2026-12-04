"""Film 4: Acxelin QIPVPN 2.2 (3:00 animated user-story cut).
Combines animated twilight skyline & airport-concourse cinema scenes with live footage from WSL (video/qvpn_lab.py)
running this checkout's Acxelin QIPVPN 2.2 console, strongSwan IPsec ML-KEM site tunnel, OpenVPN 2.7 gateway,
and Alice's desktop app — including live revocation with real wall-clock elapsed time."""
import json
import queue
import secrets
import subprocess
import threading
import time
from pathlib import Path

import films
import render
from capture import VIEW, Recorder, free_port
from script import shots as read_shots

HERE = Path(__file__).resolve().parent
HOME = Path(r"C:\acme\qipvpn")
WSL = ["wsl", "-d", "Ubuntu", "-u", "root", "--"]
PY = "/srv/acme/venv/bin/python"
LAB = "/mnt/" + HERE.drive[0].lower() + (HERE / "qvpn_lab.py").as_posix()[2:]
CONSOLE, APP = "Acxelin QIPVPN console", "Acxelin QIPVPN"
LEFT_BOX = {"x": 56, "y": 190, "w": 960}
RIGHT_BOX = {"x": 1038, "y": 190, "w": 826}


def find(s, words):
    return next(x for x in s if words in x.screen)


class Rec(Recorder):
    def check(self):
        seen = self.page.evaluate("() => document.body.innerText + '\\n' + [...document.querySelectorAll('input:not([type=password]),textarea,select')]"
                                  ".map(e => e.value).join('\\n')")
        for w in self.banned:
            if w.lower() in seen.lower():
                raise RuntimeError(f"refusing to record a frame that shows {w[:3]}…: change the demo data")

    def click(self, target, dur=0.65, settle=400, after=0.3):
        self.move(target, dur)
        self.cursor.append({"t": round(self.t, 3), "x": round(self.pos[0]), "y": round(self.pos[1]), "click": True})
        target.click()
        self.wall = time.time()
        self.page.wait_for_timeout(settle)
        self.t += 0.12
        self.shot(after)

    def pad(self, until):
        self.hold(max(0.0, until - self.t))


def centre(*locators, pad=0):
    boxes = [loc.bounding_box() for loc in locators]
    x0, y0 = min(b["x"] for b in boxes), min(b["y"] for b in boxes)
    x1, y1 = max(b["x"] + b["width"] for b in boxes), max(b["y"] + b["height"] for b in boxes)
    return [round((x0 + x1) / 2), round((y0 + y1) / 2 + pad)]


def until_text(page, needle, seconds, every=400):
    end = time.time() + seconds
    while time.time() < end:
        if needle in page.evaluate("() => document.body.innerText"):
            return True
        page.wait_for_timeout(every)
    raise RuntimeError(f"waited {seconds} s for {needle!r} on {page.url.split('#')[0]}")


class Lab:
    def __init__(self, console_port, app_port):
        self.p = subprocess.Popen([*WSL, "timeout", "2400", PY, LAB, "up", str(console_port), str(app_port)], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
        self.lines = queue.Queue()
        threading.Thread(target=lambda: [self.lines.put(line) for line in self.p.stdout] + [self.lines.put(None)], daemon=True).start()

    def ready(self, seconds=420):
        end, seen = time.time() + seconds, []
        while time.time() < end:
            try:
                line = self.lines.get(timeout=5)
            except queue.Empty:
                continue
            if line is None:
                break
            if line.startswith("{"):
                return json.loads(line)
            seen.append(line)
        raise RuntimeError("the WSL lab did not come up:\n" + "".join(seen[-40:]))

    def close(self):
        try:
            self.p.stdin.write("quit\n")
            self.p.stdin.close()
            self.p.wait(90)
        except (OSError, subprocess.TimeoutExpired):
            self.p.kill()
        subprocess.run([*WSL, "timeout", "90", PY, LAB, "down"], capture_output=True, timeout=120)


def capture(raw: Path) -> dict:
    s = read_shots("qipvpn")
    HOME.mkdir(parents=True, exist_ok=True)
    lab = Lab(free_port(), free_port())
    try:
        info = lab.ready()
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            browser = render.launch_browser(pw)
            try:
                ctx = browser.new_context(viewport=VIEW, device_scale_factor=2, accept_downloads=True)
                ctx.set_default_timeout(60000)
                con, app = ctx.new_page(), ctx.new_page()
                con.goto(info["console"])
                app.goto(info["app"])
                con.get_by_role("tab", name="Sites").click()
                con.get_by_text("branch.acme.example").first.wait_for()
                app.get_by_text("Set up this computer").wait_for()
                tickets = [info["console"].split("#")[1], info["app"].split("#")[1]]
                return record(Path(raw).resolve(), s, con, app, info, tickets)
            finally:
                browser.close()
    finally:
        lab.close()
        for f in HOME.glob("*.acxinvite"):
            f.unlink()


def record(raw, s, con, app, info, tickets):
    passphrase = "acme-" + secrets.token_urlsafe(9)
    rec = lambda page, name: (r := Rec(page, raw / name, banned=tickets), r.ban(passphrase), r)[2]
    out = {}

    # Meet: clean QIPVPN 2.2 console Sites view
    con.bring_to_front()
    r = rec(con, "home")
    r.hide()
    r.shot(8.0)
    out["home"] = r.save("home")

    # 01 Sites (s[5]) + Breather (s[6]): add Branch office and show both Protected
    r = rec(con, "sites")
    r.shot(0.8)
    con.locator("#site-name").scroll_into_view_if_needed()
    r.shot(0.3)
    r.type(con.locator("#site-name"), "Branch office", cps=16)
    r.type(con.locator("#site-url"), info["branch"], cps=20)
    r.click(con.get_by_role("button", name="Add a site"), after=0.2)
    con.get_by_text("hq.acme.example", exact=True).wait_for()
    con.evaluate("() => window.scrollTo(0, 0)")
    con.wait_for_timeout(300)
    r.hide()
    r.shot(0.0)
    pills = con.locator(".pill.ok", has_text="Protected")
    assert pills.count() >= 2, "both sites should report a protected tunnel"
    at = r.t
    r.hold(14.0)
    out["sites"] = r.save("sites") | {"focus": {"result": centre(pills.nth(0), pills.nth(1))}, "at": {"result": at}}

    # 02 Invite (s[7]): People tab, invite alice and download invitation
    con.get_by_role("tab", name="People").click()
    con.locator("#who").wait_for()
    con.wait_for_timeout(450)
    r = rec(con, "people")
    r.shot(0.8)
    r.type(con.locator("#who"), "alice", cps=14)
    r.hold(0.3)
    with con.expect_download() as dl:
        r.click(con.get_by_role("button", name="Download invitation"), after=0.1)
    invitation = HOME / dl.value.suggested_filename
    dl.value.save_as(invitation)
    con.locator("#pending").wait_for()
    con.wait_for_timeout(300)
    r.hide()
    r.shot(0.0)
    at = r.t
    row = con.locator("#pending li").first
    r.hold(10.0)
    out["people"] = r.save("people") | {"focus": {"done": centre(row)}, "at": {"done": at}}

    # 03 Connect (s[8]): Acxelin QIPVPN desktop app opens invite, connects -> Protected
    app.bring_to_front()
    r = rec(app, "join")
    r.shot(1.0)
    with app.expect_file_chooser() as fc:
        r.click(app.locator("#drop"), after=0.1)
    fc.value.set_files(str(invitation))
    app.locator("#form").wait_for(state="visible")
    app.wait_for_timeout(300)
    r.shot(0.6)
    r.type(app.locator("#pass"), passphrase, cps=14)
    r.type(app.locator("#repeat"), passphrase, cps=14)
    r.click(app.locator("#connect"), settle=50, after=0.0)
    words, end = [], time.time() + 90
    while time.time() < end:
        word = app.locator("#word").inner_text()
        text = app.evaluate("() => document.querySelector('main').innerText")
        if not words or text != words[-1]:
            r.shot(0.35)
            words.append(text)
        if word == "Protected":
            break
        app.wait_for_timeout(250)
    else:
        raise RuntimeError("the app never said Protected: " + app.locator("#line").inner_text())
    at = r.t
    r.hide()
    for _ in range(8):
        app.wait_for_timeout(500)
        r.shot(1.0)
    out["join"] = r.save("join") | {"focus": {"protected": centre(app.locator("#word"), app.locator("#pq"))}, "at": {"protected": at}}

    # 04 Revoke (s[9]): console revokes alice; app drops to Revoked with real elapsed time
    con.bring_to_front()
    con.get_by_role("tab", name="People").click()
    con.locator("td .pill.ok", has_text="Connected").wait_for()
    con.wait_for_timeout(300)
    r = rec(con, "revoke")
    r.shot(1.2)
    r.click(con.get_by_role("button", name="Revoke alice"), after=0.6)
    r.click(con.get_by_role("button", name="Confirm revoke alice"), after=0.0)
    revoked_at = r.wall
    con.get_by_text("certificate is revoked").wait_for()
    con.wait_for_timeout(250)
    r.hide()
    r.shot(0.0)
    at = r.t
    focus_revoked = centre(con.locator("tbody tr", has_text="alice").first)
    until_text(con, "Cut off (revoked): alice", 120)
    cut = round(time.time() - revoked_at, 1)
    r.hold(2.5)
    r.shot(0.0)
    cut_at = r.t
    r.hold(14.0)
    out["revoke"] = r.save("revoke") | {"focus": {"revoked": focus_revoked}, "at": {"revoked": at, "cut": cut_at}, "elapsed": {"cut": cut}}

    app.bring_to_front()
    ra = rec(app, "revoked")
    ra.hide()
    ra.shot(max(1.0, at + 1.5))
    until_text(app, "Your access was revoked", 240, every=250)
    told = round(time.time() - revoked_at, 1)
    ra.shot(0.0)
    app_at = ra.t
    ra.hold(14.0)
    out["revoked"] = ra.save("revoked") | {"focus": {"line": centre(app.locator("#word"), app.locator("#line"))}, "at": {"line": app_at}, "elapsed": {"told": told}}
    return out


# ---- the film

def opening(s):
    first, second = s[0].text, s[1].text
    return [
        films.cinema(s[0], "skyline", start=0, end=s[1].end, fade_in=0, fade_out=0.4),
        {"type": "title", "start": 0, "end": s[1].end, "bg": "ondark", "fadeIn": 0, "fadeOut": 0.4, "lines": [
            {"text": first, "at": 1.8, "size": 108},
            {"text": second, "at": 6.2, "size": 108, "rule": len(second.split()) - 1, "ruleAt": 8.6, "stagger": 0.28},
        ]},
        {"type": "black", "start": 0, "end": 1.0, "from": 1, "to": 0},
    ]


def problem(s):
    items = [
        {"kind": "box", "text": "Headquarters", "sub": "main office", "x": 180, "y": 240, "w": 360, "at": 0.3},
        {"kind": "box", "text": "Branch office", "sub": "across town", "x": 180, "y": 540, "w": 360, "at": 0.55},
        {"kind": "box", "text": "Gateway", "sub": "quantum-safe edge", "x": 800, "y": 390, "w": 320, "cls": "edge", "at": 0.4},
        {"kind": "box", "text": "Laptop", "sub": "airport lounge", "x": 1380, "y": 390, "w": 360, "at": 0.8},
        {"kind": "line", "x1": 540, "y1": 300, "x2": 800, "y2": 430, "at": 0.9},
        {"kind": "line", "x1": 540, "y1": 600, "x2": 800, "y2": 460, "at": 1.1},
        {"kind": "line", "x1": 1120, "y1": 450, "x2": 1380, "y2": 450, "at": 1.3},
        {"kind": "line", "x1": 960, "y1": 520, "x2": 960, "y2": 760, "color": "#d9a21b", "width": 3, "at": 2.0},
        {"kind": "box", "text": "recorded today", "x": 790, "y": 760, "w": 340, "at": 2.2,
         "style": {"borderStyle": "dashed", "textAlign": "center", "color": "#56636f"}},
        {"kind": "tag", "text": "opened later", "x": 1160, "y": 795, "at": 3.0},
    ]
    return [
        films.cinema(s[2], "transit",
                     eyebrow="OFFICE TO OFFICE · ROAD TO HQ",
                     headline="Two offices. One laptop on the road.",
                     sub="Payroll between buildings and code from an airport lounge — all crossing public wires.",
                     pill="Site-to-site · Remote access",
                     rule=5),
        {"type": "diagram", "start": s[3].start, "end": s[3].end, "fadeIn": 0.4, "fadeOut": 0.4, "items": items,
         "camera": [{"t": 0, "s": 1.0, "fx": 960, "fy": 520}, {"t": s[3].end - s[3].start, "s": 1.06, "fx": 960, "fy": 540, "dur": s[3].end - s[3].start}]},
    ]


def push(sc, t, focus, s=1.32, hold=2.4, into=1.5, back_d=1.3):
    w, h = sc["w"] / 2, sc["h"] / 2
    return [{"t": round(t + into, 2), "s": s, "fx": focus[0], "fy": focus[1], "dur": into},
            {"t": round(t + into + hold + back_d, 2), "s": 1, "fx": w, "fy": h, "dur": back_d}]


def cam(sc, *moves):
    return [{"t": 0, "s": 1, "fx": sc["w"] / 2, "fy": sc["h"] / 2}] + [k for m in moves for k in m]


def took(seconds):
    return f"{seconds:.1f} s" if seconds < 60 else f"{int(seconds // 60)} min {round(seconds % 60):02d} s"


def scenes(s, sc):
    meet, sites_s, breath_s, inv_s, conn_s, rev_s, res_s = s[4], s[5], s[6], s[7], s[8], s[9], s[10]
    out = []

    # Meet (s[4])
    meet_end = meet.start + 5.2
    out += films.meet(s, meet_end)
    out.append(films.window(meet, sc["home"], start=meet_end, title=CONSOLE, enter="rise", camera=cam(sc["home"])))

    # 01 Sites (s[5]) + Breather (s[6])
    st = sc["sites"]
    s5_len = sites_s.end - films.body(sites_s)
    st_off = max(0.0, st["at"]["result"] - (s5_len - 4.0))
    out.append(films.window(sites_s, st, end=breath_s.start + 0.3, offset=st_off, title=CONSOLE,
                            camera=cam(st, push(st, max(1.0, st["at"]["result"] - st_off + 0.4), st["focus"]["result"], 1.25, 3.0))))
    br = films.window(breath_s, st, offset=st["at"]["result"], title=CONSOLE,
                      camera=cam(st, [{"t": breath_s.end - breath_s.start - 0.5, "s": 1.28, "fx": st["focus"]["result"][0], "fy": st["focus"]["result"][1], "dur": breath_s.end - breath_s.start - 1.0}]))
    br["fadeIn"] = 0.3
    out.append(br)

    # 02 Invite (s[7])
    pe = sc["people"]
    out.append(films.window(inv_s, pe, title=CONSOLE,
                            camera=cam(pe, push(pe, pe["at"]["done"] + 0.4, pe["focus"]["done"], 1.3, 3.2))))

    # 03 Connect (s[8])
    jn = sc["join"]
    c_len = conn_s.end - films.body(conn_s)
    j_off = max(0.0, jn["at"]["protected"] - (c_len - 5.5))
    out.append(films.window(conn_s, jn, offset=j_off, title=APP, enter="rise",
                            camera=cam(jn, push(jn, max(1.0, jn["at"]["protected"] - j_off + 0.3), jn["focus"]["protected"], 1.35, 3.6))))

    # 04 Revoke (s[9]): split screen — console left, desktop app right + real time marker
    rv, ra = sc["revoke"], sc["revoked"]
    b9 = films.body(rev_s)
    out.append(films.window(rev_s, rv, title=CONSOLE, box=LEFT_BOX))
    out.append(films.window(rev_s, ra, title=APP, box=RIGHT_BOX))
    out.append({"type": "marker", "start": round(b9 + max(rv["at"]["cut"], ra["at"]["line"]) + 0.3, 2), "end": rev_s.end,
                "html": f"Revoked → cut off <b>{took(rv['elapsed']['cut'])}</b> · app notified <b>{took(ra['elapsed']['told'])}</b> real time"})

    # Resolution cinema scene (s[10])
    out.append(films.cinema(res_s, "skyline",
                            eyebrow="ONE CONSOLE · ZERO CLOUD",
                            headline="Offices linked. Travellers protected.",
                            sub="Post-quantum tunnels for sites and laptops — with revocation in seconds.",
                            pill="ML-KEM-1024 · ML-DSA-87",
                            rule=1))
    return out


_s = read_shots("qipvpn")
SOCIAL = [(_s[8].start, _s[8].start + 7.0, True), (_s[-1].start, _s[-1].start + 8.0, True)]


def thumb_frame(scenes):
    sc = scenes["join"]
    return next(f["src"] for f in reversed(sc["frames"]) if f["t"] <= sc["at"]["protected"] + 0.01)
