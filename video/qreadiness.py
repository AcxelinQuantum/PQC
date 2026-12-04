"""Film 1: Acxelin QReadiness (3:00 animated user-story cut).
Combines animated twilight cinema scenes with live footage of the current QReadiness 2.1 console:
scanning payments-api, grading three real Acme TLS test hosts (A/B/C), assigning an owner and due date,
Overview's riskiest services, CycloneDX 1.6 CBOM export and the one-page board summary."""
import json
import re
import time

import films
import qreadiness_world as world
import render
from capture import VIEW, Recorder
from script import shots

W, H = VIEW["width"], VIEW["height"]
FPS = 30
HOSTS = list(world.HOSTS)
TITLE = "Acxelin QReadiness"


def until(rec, t):
    if rec.t < t:
        rec.hold(t - rec.t)


def centre(loc):
    b = loc.bounding_box()
    return round(b["x"] + b["width"] / 2), round(b["y"] + b["height"] / 2)


def click_at(rec, x, y, dur=0.7, settle=350, after=0.3):
    rec.move((x, y), dur)
    rec.cursor.append({"t": round(rec.t, 3), "x": round(x), "y": round(y), "click": True})
    rec.page.mouse.click(x, y)
    rec.page.wait_for_timeout(settle)
    rec.t += 0.12
    rec.shot(after)


def click(rec, loc, **kw):
    loc.scroll_into_view_if_needed()
    b = loc.bounding_box()
    click_at(rec, b["x"] + min(b["width"] / 2, 60 if b["width"] > 160 else b["width"] / 2), b["y"] + b["height"] / 2, **kw)


def keys(rec, text, cps=13.0):
    for ch in text:
        if ch == "\n":
            rec.page.keyboard.press("Enter")
        else:
            rec.page.keyboard.type(ch)
        rec.shot(rec.rand.uniform(0.75, 1.25) / cps)


def choose(rec, select, value, dur=0.7):
    x, y = centre(select)
    rec.move((x, y), dur)
    rec.cursor.append({"t": round(rec.t, 3), "x": x, "y": y, "click": True})
    rec.t += 0.4
    select.select_option(value)
    rec.page.wait_for_timeout(150)
    rec.shot(0.35)


def follow(rec, read, done, hold=0.8, limit=180):
    seen, end = object(), time.monotonic() + limit
    while time.monotonic() < end:
        now = read()
        if now != seen:
            rec.shot(hold)
            seen = now
        if done():
            return
        rec.page.wait_for_timeout(80)
    raise RuntimeError("the console did not finish in time")


def scroll_y(page):
    return page.evaluate("() => window.scrollY")


def jump(page, y):
    page.evaluate(f"() => window.scrollTo(0, {y})")
    page.wait_for_timeout(120)


def top_of(page, loc, margin=0):
    return max(0, round(scroll_y(page) + loc.bounding_box()["y"] - margin))


def pan(rec, y, dur, fps=FPS):
    start = scroll_y(rec.page)
    n = max(1, round(dur * fps))
    for i in range(1, n + 1):
        k = i / n
        k = k * k * (3 - 2 * k)
        rec.page.evaluate(f"() => window.scrollTo(0, {start + (y - start) * k})")
        rec.shot(1 / fps)


def scene(rec, name, **marks):
    out = rec.save(name)
    out["marks"] = marks
    return out


def capture(raw):
    from playwright.sync_api import sync_playwright
    s = shots("qreadiness")
    repos, home = world.repositories()
    hosts = world.TestHosts(world.ACME / "hosts")
    scenes = {}
    try:
        app, ids = world.console(repos, home)
        app.routes[("POST", "/api/first-run")]({"action": "close"})
        server, base = world.serve(app, home)
        try:
            with sync_playwright() as p:
                browser = render.launch_browser(p)
                try:
                    ctx = browser.new_context(viewport=VIEW, device_scale_factor=2, accept_downloads=True, reduced_motion="reduce")
                    page = ctx.new_page()
                    page.set_default_timeout(60000)
                    ticket = app.sessions.ticket()
                    page.goto(f"{base}/#{ticket}")
                    page.get_by_text("things to fix now").first.wait_for()
                    page.wait_for_timeout(600)
                    record(page, raw, s, scenes, ticket, app, ids)
                finally:
                    browser.close()
        finally:
            server.shutdown()
    finally:
        hosts.close()
    return scenes


def record(page, raw, s, scenes, ticket, app, ids):
    rec = lambda name: Recorder(page, raw / name, banned=[ticket])

    # Meet: console home screen
    r = rec("home")
    r.hide()
    card = page.locator(".glance .cards li").first
    r.shot(8.0)
    scenes["home"] = scene(r, "home", card=centre(card))

    # 01 Scan (s[5]), result (s[6]), breather (s[7])
    s5, s6, s7 = s[5], s[6], s[7]
    t0 = films.body(s5)
    r = rec("project")
    r.shot(0.7)
    click(r, page.locator(".side .list button", has_text="payments-api"))
    page.get_by_text("Not scanned yet").wait_for()
    r.shot(1.2)
    click(r, page.locator("#scan"), settle=50, after=0.0)
    follow(r, lambda: page.locator("#pj-state").inner_text(), lambda: page.locator(".glance .cards li").count() > 0, hold=1.2)
    page.wait_for_timeout(400)
    r.shot(0.0)
    results_at = r.t
    count = centre(page.locator(".glance .cards li").first)
    r.move((count[0] + 150, count[1] + 110), 1.0)
    r.shot(0)
    until(r, s6.start - t0 + 4.4)
    row = page.locator("#pj-result tr", has=page.locator("details.where summary", has_text=re.compile(r"^AES-ECB$")))
    r.hide()
    pan(r, top_of(page, page.locator("#pj-result table").first, 150), 1.2)
    click(r, row.locator("details.where summary"))
    r.hold(0.9)
    click(r, row.locator("details.fix summary"))
    page.wait_for_timeout(200)
    r.shot(0)
    fix_box = row.bounding_box()
    found_at = r.t
    until(r, s7.start - t0)
    r.hide()
    breather_at = r.t
    jump(page, top_of(page, page.locator("#pj-descriptive"), 70))
    r.shot(0.5)
    pan(r, top_of(page, page.locator("#pj-prescriptive"), 90), s7.end - s7.start - 0.8, fps=24)
    r.hold(0.5)
    scenes["project"] = scene(r, "project", results=results_at, count=count, found=found_at,
                              row={"x": fix_box["x"], "y": fix_box["y"], "w": fix_box["width"], "h": fix_box["height"]}, breather=breather_at)

    # 02 Grade (s[8]): three Acme test hosts graded A, B and C
    s8 = s[8]
    jump(page, 0)
    r = rec("grade")
    r.shot(0.5)
    click(r, page.locator("#tab-endpoints"))
    page.locator("#targets").wait_for()
    r.shot(0.4)
    click(r, page.locator("#targets"), after=0.15)
    keys(r, "\n".join(HOSTS), cps=16)
    click(r, page.locator("#check"), settle=100, after=0.0)
    follow(r, lambda: page.locator("#ep-state").inner_text(), lambda: page.locator("#ep-result tbody tr").count() == 3, hold=0.8)
    page.wait_for_timeout(350)
    r.shot(0)
    r.hide()
    table = page.locator("#ep-result table").first
    pan(r, top_of(page, table, 120), 1.2)
    grades = {g: centre(page.locator("#ep-result tbody tr").nth(i).locator(".pill")) for i, g in enumerate("ABC")}
    reasons = page.locator("#ep-diagnostic").locator("xpath=..").locator("dl.key dd")
    graded_at = r.t
    r.shot(0)
    until(r, s8.end - films.body(s8) + 0.6)
    c_row = page.locator("#ep-result tbody tr").nth(2).bounding_box()
    scenes["grade"] = scene(r, "grade", graded=graded_at, grades=grades, c_row=[c_row["x"], c_row["y"], c_row["width"], c_row["height"]],
                            reasons=[centre(reasons.nth(i)) for i in range(reasons.count())] if reasons.count() else [])

    # 03 Track (s[9]): assign owner & due date, then dissolve to Overview
    page.locator("#tab-projects").click()
    page.locator(".glance .cards li").first.wait_for()
    page.wait_for_timeout(300)
    row = lambda: page.locator("#pj-result tr", has=page.locator("details.where summary", has_text=re.compile(r"^AES-ECB$")))
    jump(page, top_of(page, page.locator("#pj-progress"), 40) if page.locator("#pj-progress").count() else top_of(page, page.locator("#pj-result table"), 160))
    r = rec("track")
    r.shot(0.5)
    click(r, row().locator("details.track > summary"))
    form = row().locator("details.track form")
    owner, due, status = form.locator("input[type=text]").first, form.locator("input[type=date]").first, form.locator("select")
    click(r, owner, after=0.15)
    keys(r, "Payments team", cps=16)
    b = due.bounding_box()
    click_at(r, b["x"] + 16, b["y"] + b["height"] / 2, after=0.15)
    keys(r, "03312027", cps=12)
    choose(r, status, "in_progress")
    click(r, form.locator("button[type=submit]"), settle=500, after=0.6)
    r.hide()
    r.shot(0)
    done_at = r.t
    label = centre(row().locator("details.track > summary"))
    r.hold(4.0)
    scenes["track"] = scene(r, "track", done=done_at, label=label)

    # Overview: services most at risk
    world.owners(app, ids["payments-api"], "payments-api")
    jump(page, 0)
    page.locator("#tab-overview").click()
    page.get_by_role("heading", name="Services most at risk").wait_for()
    page.wait_for_timeout(450)
    heading = page.get_by_role("heading", name="Services most at risk")
    jump(page, top_of(page, heading, 210))
    r = rec("overview")
    r.hide()
    table = page.locator("#ov table").nth(1)
    tb = table.bounding_box()
    r.shot(9.0)
    scenes["overview"] = scene(r, "overview", table=[tb["x"], tb["y"], tb["width"], tb["height"]], heading=centre(heading))

    # 04 Share (s[10]): Download CBOM + Board summary
    page.locator("#tab-endpoints").click()
    page.locator("#export").wait_for()
    page.wait_for_timeout(350)
    jump(page, 10**6)
    r = rec("cbom")
    r.shot(0.5)
    with page.expect_download(timeout=180000) as got:
        click(r, page.locator("#export"), settle=50, after=0.0)
    path = world.ACME / "endpoints-cbom.json"
    got.value.save_as(path)
    page.get_by_text("Downloaded endpoints-cbom.json").wait_for()
    page.wait_for_timeout(200)
    r.shot(0)
    downloaded_at = r.t
    note = centre(page.locator("#ep-export"))
    r.hold(2.5)
    scenes["cbom"] = scene(r, "cbom", downloaded=downloaded_at, note=note, head=path.read_text(encoding="utf-8").splitlines()[:16])

    jump(page, 0)
    page.locator("#tab-overview").click()
    page.locator("#board-btn").wait_for()
    page.wait_for_timeout(350)
    r = rec("board")
    r.shot(0.4)
    click(r, page.locator("#board-btn"), settle=800, after=0.0)
    page.locator("#board").wait_for()
    jump(page, top_of(page, page.locator("#board"), 24))
    r.hide()
    r.shot(0)
    board_at = r.t
    cards = centre(page.locator("#board .cards"))
    r.hold(9.0)
    scenes["board"] = scene(r, "board", board=board_at, cards=cards)


# ---- the film

def opening(s):
    first, second = s[0].text, s[1].text
    return [
        films.cinema(s[0], "boardroom", start=0, end=s[1].end, fade_in=0, fade_out=0.4),
        {"type": "title", "start": 0, "end": s[1].end, "bg": "ondark", "fadeIn": 0, "fadeOut": 0.4, "lines": [
            {"text": first, "at": 1.8, "size": 108},
            {"text": second, "at": 6.2, "size": 108, "rule": len(second.split()) - 1, "ruleAt": 8.6, "stagger": 0.28},
        ]},
        {"type": "black", "start": 0, "end": 1.0, "from": 1, "to": 0},
    ]


def problem(s):
    story_shot, tiles_shot = s[2], s[3]
    words = [t.strip("`") for t in tiles_shot.text.split(" · ")]
    samples = ['Cipher.getInstance("AES/ECB/PKCS5Padding")', "ssl_protocols TLSv1.1 TLSv1.2;", "api.crt · RSA-2048", "billing.acme.example:443"]
    push_at = 4.2
    tiles = []
    for i, (word, sample) in enumerate(zip(words, samples)):
        tiles.append({"kind": "box", "text": f"`{word}`", "sub": sample, "x": 140 + i * 420, "y": 410, "w": 380, "at": 0.35 + 0.14 * i, "dur": 0.65,
                      "out": push_at if i < 2 else None, "style": {"height": "230px", "fontSize": "40px", "overflowWrap": "anywhere"}})
    tiles.append({"kind": "tag", "text": "last login: years ago", "x": 1430, "y": 572, "at": 2.2, "dur": 0.75})
    return [
        films.cinema(story_shot, "boardroom",
                     eyebrow="MONDAY · 09:00",
                     headline="When do we switch?",
                     sub="Every team starts with the same honest answer: we don't know where all our cryptography lives.",
                     pill="Board meeting · Item 4",
                     rule=3),
        {"type": "diagram", "start": tiles_shot.start, "end": tiles_shot.end, "fadeIn": 0.4, "fadeOut": 0.4, "items": tiles,
         "camera": [{"t": 0, "s": 1.0, "fx": 960, "fy": 530}, {"t": push_at, "s": 1.0, "fx": 960, "fy": 530},
                    {"t": tiles_shot.end - tiles_shot.start - 0.5, "s": 1.28, "fx": 1590, "fy": 540, "dur": tiles_shot.end - tiles_shot.start - 0.5 - push_at}]},
    ]


def push(t, at, s=1.35, dur=1.5):
    return {"t": t, "s": s, "fx": at[0], "fy": at[1], "dur": dur}


def rest(t, dur=1.3):
    return {"t": t, "s": 1.0, "fx": W / 2, "fy": H / 2, "dur": dur}


def scenes(s, sc):
    out = []
    # Meet (s[4])
    meet_end = s[4].start + 5.5
    out += films.meet(s, meet_end)
    home = sc["home"]
    out.append(films.window(s[4], home, start=meet_end, title=TITLE, enter="rise",
                            camera=[rest(0, 0), push(s[4].end - meet_end - 0.4, home["marks"]["card"], 1.15, 5.0)]))

    # 01 Scan (s[5]), result (s[6]), breather (s[7])
    p, m = sc["project"], sc["project"]["marks"]
    t0 = films.body(s[5])
    r6 = s[6].start - t0
    found, row = m["found"], m["row"]
    cam = [rest(0, 0), rest(r6, 0), push(r6 + 1.4, m["count"], 1.38, 1.4), push(r6 + 3.2, m["count"], 1.38, 0.1), rest(r6 + 4.4, 1.2),
           rest(found + 0.2, 0.1), push(found + 1.6, (row["x"] + row["w"] * 0.42, row["y"] + row["h"] / 2), 1.28, 1.5),
           push(s[7].start - t0 - 1.4, (row["x"] + row["w"] * 0.42, row["y"] + row["h"] / 2), 1.28, 0.1), rest(s[7].start - t0 - 0.1, 1.2)]
    out.append(films.window(s[5], p, end=s[7].start + 0.3, title=TITLE, camera=cam))
    br = films.window(s[7], p, title=TITLE, offset=m["breather"], camera=[rest(0, 0)])
    br["fadeIn"] = 0.3
    out.append(br)

    # 02 Grade (s[8])
    g, gm = sc["grade"], sc["grade"]["marks"]
    b8 = films.body(s[8])
    c = gm["c_row"]
    why = gm["reasons"][2][1] if len(gm["reasons"]) > 2 else c[1] + c[3]
    c_at = (560, (c[1] + 20 + why) / 2)
    out.append(films.window(s[8], g, title=TITLE,
                            camera=[rest(0, 0), rest(gm["graded"] + 0.6, 0.1), push(gm["graded"] + 2.2, c_at, 1.3, 1.6),
                                    push(s[8].end - b8 - 1.3, c_at, 1.3, 0.1), rest(s[8].end - b8, 1.2)]))

    # 03 Track + Overview (s[9])
    t, tm = sc["track"], sc["track"]["marks"]
    b9 = films.body(s[9])
    ov_at = min(s[9].end - 6.5, b9 + tm["done"] + 2.6)
    lab = tm["label"]
    out.append(films.window(s[9], t, end=ov_at + 0.3, title=TITLE,
                            camera=[rest(0, 0), rest(tm["done"] + 0.1, 0.1), push(tm["done"] + 1.5, (lab[0] - 260, lab[1] - 60), 1.28, 1.4)]))
    o, om = sc["overview"], sc["overview"]["marks"]
    tb = om["table"]
    ov = films.window(s[9], o, start=ov_at, end=s[9].end, title=TITLE,
                      camera=[rest(0, 0), push(s[9].end - ov_at - 0.6, (tb[0] + tb[2] * 0.4, tb[1] + tb[3] * 0.45), 1.22, 5.2)])
    ov["fadeIn"] = 0.3
    out.append(ov)

    # 04 Share (s[10]): CBOM download -> terminal -> Board summary
    b10 = films.body(s[10])
    cb, cm = sc["cbom"], sc["cbom"]["marks"]
    term_at = b10 + cm["downloaded"] + 1.4
    out.append(films.window(s[10], cb, end=term_at, title=TITLE,
                            camera=[rest(0, 0), rest(cm["downloaded"] - 0.2, 0.1), push(cm["downloaded"] + 1.2, cm["note"], 1.28, 1.2)]))
    lines = [{"t": 0.3, "kind": "cmd", "text": "head -n 12 endpoints-cbom.json", "cps": 22}]
    lines += [{"t": 2.0 + 0.05 * i, "kind": "dim" if i == 0 else "", "text": line} for i, line in enumerate(cm["head"][:12])]
    board_at = term_at + 5.8
    out.append(films.terminal(term_at, board_at + 0.3, lines, title="Terminal · C:\\acme\\qreadiness", w=1100, h=560))
    bd, bm = sc["board"], sc["board"]["marks"]
    lead = 1.0
    bw = films.window(s[10], bd, start=board_at, offset=max(0.0, bm["board"] - lead), title=TITLE,
                      camera=[rest(0, 0), rest(lead + 0.3, 0.1), push(lead + 2.0, bm["cards"], 1.22, 1.8)])
    bw["fadeIn"] = 0.3
    out.append(bw)

    # Resolution cinema scene (s[11])
    out.append(films.cinema(s[11], "horizon",
                            eyebrow="BEFORE ANYONE TOUCHES PRODUCTION",
                            headline="A ranked plan before lunch.",
                            sub="Every repository, live endpoint, owner and board report — built on your own computer.",
                            pill="Zero data sent off-site",
                            rule=1))
    return out


def _social():
    s = shots("qreadiness")
    return [(s[1].start + 0.1, s[1].end, True), (s[6].start + 0.5, s[6].start + 3.5, False), (s[-1].start + 0.2, s[-1].start + 5.2, True)]


SOCIAL = _social()


def thumb_frame(scenes):
    p = scenes["project"]
    at = p["marks"]["results"] + 0.5
    return [f for f in p["frames"] if f["t"] <= at][-1]["src"]


if __name__ == "__main__":
    print(json.dumps(SOCIAL))
