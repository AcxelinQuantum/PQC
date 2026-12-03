import json

from acxelin_core.console import App, Sessions, serve
from acxelin_core.firstrun import FirstRun, Step
from support import call_console


def steps(world):
    return [Step("ca", "Create your certificate authority", lambda: "ca" in world),
            Step("service", "Protect your first service", lambda: "service" in world),
            Step("check", "Check it")]


def test_progress_comes_from_real_state_and_resumes(tmp_path):
    world = set()
    run = FirstRun(tmp_path, "qguard", steps(world))
    assert run.state() == {"open": True, "current": "ca", "steps": [
        {"id": "ca", "title": "Create your certificate authority", "done": False},
        {"id": "service", "title": "Protect your first service", "done": False},
        {"id": "check", "title": "Check it", "done": False}]}
    world.add("ca")
    again = FirstRun(tmp_path, "qguard", steps(world))  # a restarted console picks up where the person stopped
    assert again.state()["current"] == "service"


def test_a_step_without_observable_state_is_marked_by_the_product(tmp_path):
    world = {"ca", "service"}
    run = FirstRun(tmp_path, "qguard", steps(world))
    assert run.state()["current"] == "check"
    run.mark("check")
    assert FirstRun(tmp_path, "qguard", steps(world)).state()["current"] is None


def test_close_and_reopen_from_settings(tmp_path):
    run = FirstRun(tmp_path, "qguard", steps(set()))
    run.close()
    assert FirstRun(tmp_path, "qguard", steps(set())).state()["open"] is False
    run.reopen()
    assert FirstRun(tmp_path, "qguard", steps(set())).state()["open"] is True


def test_finished_run_closes_itself(tmp_path):
    run = FirstRun(tmp_path, "qguard", steps({"ca", "service"}))
    run.mark("check")
    assert run.state()["open"] is False


def test_unknown_step_and_action_refused(tmp_path):
    run = FirstRun(tmp_path, "qguard", steps(set()))
    for body in ({"action": "done", "step": "nope"}, {"action": "explode"}, {"action": "done", "step": "ca"}):
        status, answer = run.routes()[("POST", "/api/first-run")](body)
        assert status == 400, body
    assert not (tmp_path / "first-run.json").exists() or "ca" not in json.loads((tmp_path / "first-run.json").read_text())["marked"]


def test_a_step_with_observable_state_cannot_be_marked_done_from_the_page(tmp_path):
    """The page may only mark steps the product cannot observe; a CA is done when it exists, not when the page says so."""
    run = FirstRun(tmp_path, "qguard", steps(set()))
    status, _ = run.routes()[("POST", "/api/first-run")]({"action": "done", "step": "ca"})
    assert status == 400 and run.state()["current"] == "ca"


def test_corrupt_progress_file_starts_over(tmp_path):
    (tmp_path / "first-run.json").write_text("{not json", encoding="utf-8")
    assert FirstRun(tmp_path, "qguard", steps(set())).state()["open"] is True


def test_routes_need_a_session(tmp_path):
    run = FirstRun(tmp_path, "qguard", steps(set()))
    server = serve(App(b"<html><script></script></html>", run.routes(), Sessions(automation_token="t" * 43)))
    try:
        port = server.server_address[1]
        assert call_console(port, "GET", "/api/first-run")[0] == 401
        status, body = call_console(port, "GET", "/api/first-run", token="t" * 43)
        assert status == 200 and body["current"] == "ca"
        assert call_console(port, "POST", "/api/first-run", {"action": "close"}, token="t" * 43)[0] == 200
        assert FirstRun(tmp_path, "qguard", steps(set())).state()["open"] is False
    finally:
        server.shutdown()
