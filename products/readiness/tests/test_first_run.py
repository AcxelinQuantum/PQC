"""The console's guided first run: choose a folder (server-side browser), scan it, read the report; and the browser's refusals."""
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from acxelin_core import console as core

from acxelin_readiness import console as rc


@pytest.fixture
def home(tmp_path):
    return tmp_path / "state"


@pytest.fixture
def repos(tmp_path):
    root = tmp_path.resolve() / "repos"
    (root / "shop").mkdir(parents=True)
    (root / "shop/keys.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    (root / "shop/sub").mkdir()
    (root / ".hidden").mkdir()
    (root / "notes.txt").write_text("secret contents")
    return root


def call(app, method, path, body=None):
    return app.routes[(method, path)](body or {})


def run(app):
    return call(app, "GET", "/api/first-run")[1]


def wait(app):
    end = time.monotonic() + 30
    while time.monotonic() < end:
        if not call(app, "GET", "/api/projects/status")[1]["running"]:
            return
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


def link(target, at):
    """A junction on Windows (no privilege needed), a symbolic link elsewhere; None when this system allows neither."""
    try:
        if sys.platform == "win32":
            import _winapi
            _winapi.CreateJunction(str(target), str(at))
        else:
            os.symlink(target, at, target_is_directory=True)
        return at
    except (OSError, ImportError, AttributeError):
        return None


def test_a_new_console_opens_on_choosing_a_folder(home):
    state = run(rc.build(home))
    assert state["open"] and state["current"] == "folder"
    assert [s["title"] for s in state["steps"]] == ["Choose a folder to scan", "Scan it", "Read the report"]


def test_choose_scan_and_read_the_report_then_the_run_closes_and_stays_closed(home, repos):
    app = rc.build(home)
    status, chosen = call(app, "POST", "/api/projects/folder", {"path": str(repos / "shop")})
    assert status == 200 and chosen == {"project": 0, "name": "shop"}
    assert run(app)["current"] == "scan"
    assert call(app, "GET", "/api/status")[1]["selected"] == 0
    assert run(rc.build(home))["current"] == "scan"  # a restarted console resumes
    call(app, "POST", "/api/projects/scan", {"project": 0})
    wait(app)
    assert run(app)["current"] == "report"
    app = rc.build(home)
    assert run(app)["current"] == "report"
    status, state = call(app, "POST", "/api/first-run", {"action": "done", "step": "report"})
    assert status == 200 and state["open"] is False and state["current"] is None
    assert run(rc.build(home))["open"] is False


def test_the_page_cannot_mark_the_folder_or_the_scan_done(home):
    app = rc.build(home)
    for step in ("folder", "scan"):
        assert call(app, "POST", "/api/first-run", {"action": "done", "step": step})[0] == 400
    assert run(app)["current"] == "folder"


def test_the_report_cannot_be_marked_read_before_a_scan(home, repos):
    app = rc.build(home)
    call(app, "POST", "/api/projects/folder", {"path": str(repos / "shop")})
    with pytest.raises(ValueError, match="scan"):
        call(app, "POST", "/api/first-run", {"action": "done", "step": "report"})
    assert "report" not in json.loads((home / "first-run.json").read_text())["marked"]


def test_an_existing_user_with_scans_is_not_sent_through_it_and_settings_reopens_it(home, repos):
    app = rc.build(home)
    call(app, "POST", "/api/setup", {"directory": str(repos)})
    call(app, "POST", "/api/projects/register", {"name": "shop"})
    call(app, "POST", "/api/projects/scan", {"project": 0})
    wait(app)
    (home / "first-run.json").unlink()  # as an upgrade from a version without a first run finds it
    app = rc.build(home)
    assert run(app)["open"] is False
    status, state = call(app, "POST", "/api/first-run", {"action": "reopen"})
    assert status == 200 and state["open"] and state["current"] == "report"
    assert [s["done"] for s in state["steps"]] == [True, True, False]


def test_settings_reopens_a_skipped_run_at_the_first_step_not_done(home):
    app = rc.build(home)
    call(app, "POST", "/api/first-run", {"action": "close"})
    assert run(rc.build(home))["open"] is False
    assert call(app, "POST", "/api/first-run", {"action": "reopen"})[1]["current"] == "folder"


# --- the folder browser


def test_the_browser_starts_at_home_and_lists_only_folder_names(home, repos):
    app = rc.build(home)
    status, here = call(app, "POST", "/api/folders", {})
    assert status == 200 and Path(here["path"]) == Path.home().resolve()
    assert ("roots" in here) and (bool(here["roots"]) == (sys.platform == "win32"))
    status, listing = call(app, "POST", "/api/folders", {"path": str(repos)})
    assert [f["name"] for f in listing["folders"]] == ["shop"]  # no files, no hidden folders
    assert listing["folders"][0]["path"] == str(repos / "shop") and listing["parent"] == str(repos.parent)
    assert "secret contents" not in json.dumps(listing) and "notes.txt" not in json.dumps(listing)
    assert set(listing) == {"path", "parent", "folders", "more", "roots", "home"}


@pytest.mark.parametrize("path", [
    "{repos}/shop/../shop", "{repos}/../repos", "{repos}/notes.txt", "{repos}/missing", "repos/shop", "~", "", "   ", "a\0b",
    "\\\\server\\share\\code", 7, None, ["x"]])
def test_the_browser_and_the_choice_refuse_bad_paths(home, repos, path):
    app = rc.build(home)
    given = path.format(repos=repos) if isinstance(path, str) else path
    for route in ("/api/folders", "/api/projects/folder"):
        if path is None and route == "/api/folders":
            continue  # no path: the browser starts at home
        with pytest.raises(ValueError, match="Folder"):
            call(app, "POST", route, {"path": given})
    assert run(app)["current"] == "folder" and not (home / "settings.json").exists()


def test_links_and_junctions_are_neither_listed_nor_followed(home, repos, tmp_path):
    outside = tmp_path.resolve() / "outside"
    (outside / "private").mkdir(parents=True)
    if not link(outside, repos / "door"):
        pytest.skip("this system can create neither junctions nor symbolic links")
    app = rc.build(home)
    assert [f["name"] for f in call(app, "POST", "/api/folders", {"path": str(repos)})[1]["folders"]] == ["shop"]
    for route in ("/api/folders", "/api/projects/folder"):
        for path in (repos / "door", repos / "door" / "private"):
            with pytest.raises(ValueError, match="link"):
                call(app, "POST", route, {"path": str(path)})


def test_the_existing_scan_rules_still_apply_to_the_chosen_folder(home, repos):
    app = rc.build(home)
    with pytest.raises(ValueError, match="inside the folder"):
        call(app, "POST", "/api/projects/folder", {"path": str(repos / ".hidden")})
    with pytest.raises(ValueError, match="whole drive"):
        call(app, "POST", "/api/projects/folder", {"path": Path(repos).anchor})
    assert not (home / "settings.json").exists()


def test_choosing_is_refused_while_a_scan_runs(home, repos):
    app = rc.build(home)
    call(app, "POST", "/api/projects/folder", {"path": str(repos / "shop")})
    call(app, "POST", "/api/projects/scan", {"project": 0})
    try:
        with pytest.raises(ValueError, match="running scan|already running"):
            call(app, "POST", "/api/projects/folder", {"path": str(repos / "shop" / "sub")})
    finally:
        wait(app)


def test_the_browser_choice_and_first_run_need_a_signed_in_session(home, repos):
    app = rc.build(home)
    server = core.start(app, home, port=0)
    port = server.server_address[1]
    try:
        for method, path, body in (("POST", "/api/folders", {"path": str(repos)}), ("POST", "/api/projects/folder", {"path": str(repos / "shop")}),
                                   ("GET", "/api/first-run", None), ("POST", "/api/first-run", {"action": "close"})):
            req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", json.dumps(body).encode() if body else None,
                                         {"Content-Type": "application/json", "Authorization": "Bearer " + "x" * 43}, method=method)
            with pytest.raises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(req, timeout=5)
            assert e.value.code == 401, path
        assert run(app)["open"] and not (home / "settings.json").exists()
    finally:
        server.shutdown()


def test_an_ordinary_folder_is_not_a_link_on_any_system(tmp_path):
    """CI on Linux: the junction check used a constant only Windows' stat module has."""
    from acxelin_readiness.console import is_link
    assert is_link(tmp_path) is False and is_link(tmp_path / "missing") is False
