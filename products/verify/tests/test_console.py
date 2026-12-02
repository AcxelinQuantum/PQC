import json
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from acxelin_core.console import serve
from acxelin_verify import cli, console, verification
from acxelin_verify.console import build
from acxelin_verify.service import load

SITE = {"id": "lab", "host": "lab.example", "port": 8443, "address": "::1", "ca": "lab-ca.pem"}
SCOPE = b"""
[targets.lab]
host = "lab.example"
addresses = ["127.0.0.1"]
port = 8443
policy = "strict"
cases = ["classical_only"]
ca = "root.pem"
"""


@pytest.fixture
def running(tmp_path):
    servers = []

    def start():
        app = build(tmp_path)
        server = serve(app)
        servers.append(server)
        url = f"http://127.0.0.1:{server.server_address[1]}"

        def request(path, body=None, auth=True, headers=None, method=None):
            h = {"Content-Type": "application/json"}
            if auth:
                h["Authorization"] = "Bearer " + token
            req = Request(url + path, None if body is None else json.dumps(body).encode(),
                          h | (headers or {}), method=method)
            try:
                with urlopen(req, timeout=5) as response:
                    return response.status, json.load(response), response.headers
            except HTTPError as error:
                with error:
                    return error.code, json.load(error) if error.code != 501 else {}, error.headers

        ticket = app.sessions.ticket()
        status, data, headers = request("/api/session", {"ticket": ticket}, auth=False)
        assert status == 200 and "Set-Cookie" not in headers
        token = data["token"]
        request.ticket = ticket
        return request

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def test_routes_require_session_and_same_origin(running, tmp_path):
    request = running()
    assert request("/api/session", {"ticket": request.ticket}, auth=False)[0] == 401
    assert request("/api/inventory", SITE, auth=False)[0] == 401
    assert request("/api/inventory", SITE, headers={"Host": "attacker.example"})[0] == 421
    assert request("/api/inventory", SITE, headers={"Origin": "http://attacker.example"})[0] == 403
    assert not (tmp_path / "verify.toml").exists()
    for _ in range(9):
        assert request("/api/inventory", headers={"Authorization": "Bearer wrong"})[0] == 401
    assert request("/api/inventory", headers={"Authorization": "Bearer wrong"})[0] == 429
    assert request("/api/inventory")[0] == 200


def test_scope_is_read_only_even_with_a_forged_write(running, tmp_path):
    scope = tmp_path / "challenge-scope.toml"
    scope.write_bytes(SCOPE)
    request = running()
    assert request("/api/scope")[1] == {"path": str(scope), "contents": SCOPE.decode(), "error": None}
    for method, status in [("POST", 404), ("PUT", 501), ("DELETE", 501)]:
        assert request("/api/scope", {"contents": "replacement"}, method=method)[0] == status
    assert request("/api/inventory", SITE | {"path": str(scope)})[0] == 400
    assert request("/api/inventory", SITE | {"id": "../challenge-scope.toml"})[0] == 400
    with pytest.raises(ValueError, match="scope"):
        build(tmp_path, config=scope)
    (tmp_path / "verify-audit.jsonl").hardlink_to(scope)
    with pytest.raises(ValueError, match="scope"):
        build(tmp_path)
    assert scope.read_bytes() == SCOPE


def test_challenge_refuses_missing_or_stale_confirmation(running, tmp_path, monkeypatch):
    scope = tmp_path / "challenge-scope.toml"
    scope.write_bytes(SCOPE)
    (tmp_path / "root.pem").touch()
    request = running()
    target = {"target_id": "lab"}
    status, cases, _ = request("/api/challenge-cases", target)
    assert status == 200
    binding = target | {"scope_digest": cases["scope_digest"], "cases": ["classical_only"]}
    monkeypatch.setattr(verification, "outcome", lambda *a, **k: pytest.fail("Challenge sent a connection"))
    assert request("/api/challenge-run", binding)[0] == 400
    assert request("/api/challenge-run", binding | {"confirmed": "true"})[0] == 400
    assert request("/api/challenge-run", binding | {"confirmed": True, "cases": []})[0] == 400
    scope.write_bytes(SCOPE + b"\n# Changed after the person read it.")
    assert request("/api/challenge-run", binding | {"confirmed": True})[0] == 400
    assert not (tmp_path / "challenge-audit.jsonl").exists()
    assert not (tmp_path / "challenge-last").exists()


def test_confirmed_challenge_uses_existing_audit_and_cooldown(running, tmp_path, monkeypatch):
    (tmp_path / "challenge-scope.toml").write_bytes(SCOPE)
    (tmp_path / "root.pem").touch()
    audit = tmp_path / "challenge-audit.jsonl"
    connections = []

    def outcome(*args, **kwargs):
        event = json.loads(audit.read_text(encoding="utf-8").splitlines()[-1])
        assert event["event"] == "send"
        connections.append(event["case"])
        return ("ACCEPTED" if len(connections) == 1 else "REFUSED"), None

    monkeypatch.setattr(verification, "outcome", outcome)
    request = running()
    listed = request("/api/challenge-cases", {"target_id": "lab"})[1]
    body = {"target_id": "lab", "confirmed": True, "cases": ["classical_only"], "scope_digest": listed["scope_digest"]}
    status, report, _ = request("/api/challenge-run", body)
    assert status == 200 and report["verdict"] == "PASS"
    assert request("/api/challenge-run", body)[0] == 400
    assert connections == ["positive_control", "classical_only"]
    assert request("/api/results")[1]["runs"][0]["run_id"] == report["run_id"]
    entries = request("/api/audit")[1]["entries"]
    challenge_entries = [event for event in entries if "case" in event]
    assert [event["event"] for event in challenge_entries] == ["result", "send", "result", "send"]


def test_first_run_resumes_and_requires_opening_a_saved_verdict(running, monkeypatch):
    def report(endpoint, policy):
        assert endpoint.host == SITE["host"] and policy == "transition"
        return verification.finish(policy, [verification.check("tls", "PASS", "Connected.")])

    monkeypatch.setattr(verification, "endpoint_report", report)
    request = running()
    assert request("/api/first-run")[1]["current"] == "add"
    assert request("/api/first-run", {"action": "done", "step": "add"})[0] == 400
    assert request("/api/inventory", SITE)[0] == 200
    assert running()("/api/first-run")[1]["current"] == "check"
    run = request("/api/endpoint", {"endpoint_id": "lab", "policy_id": "transition"})[1]
    assert running()("/api/first-run")[1]["current"] == "read"
    assert request("/api/first-run", {"action": "done", "step": "read"})[0] == 400
    assert request("/api/result", {"run_id": "../verify.toml"})[0] == 400
    assert request("/api/first-run")[1]["current"] == "read"
    assert request("/api/result", {"run_id": run["run_id"]})[1]["checks"][0]["reason"] == "Connected."
    assert running()("/api/first-run")[1]["open"] is False
    state = request("/api/first-run", {"action": "reopen"})[1]
    assert state["open"] and state["current"] == "read"


def test_audit_can_open_older_entries_across_both_logs(running, tmp_path):
    for offset, name in enumerate(("verify-audit.jsonl", "challenge-audit.jsonl")):
        (tmp_path / name).write_text(
            "".join(json.dumps({"time": index * 2 + offset}) + "\n" for index in range(110)), encoding="utf-8",
        )
    request = running()
    first = request("/api/audit")[1]
    assert first["next_offset"] == 200
    second = request("/api/audit", {"offset": first["next_offset"]})[1]
    assert second["next_offset"] is None
    assert [entry["time"] for entry in first["entries"] + second["entries"]] == list(range(219, -1, -1))


@pytest.mark.parametrize("host", ["https://example.com", "*.example.com", 'example.com"\n[targets.fake]', "a/b"])
def test_inventory_refuses_invalid_hosts(running, tmp_path, host):
    assert running()("/api/inventory", SITE | {"host": host})[0] == 400
    assert not (tmp_path / "verify.toml").exists()


def test_inventory_round_trip_and_edit_preserves_other_fields(running, tmp_path):
    request = running()
    path = tmp_path / "verify.toml"
    assert request("/api/inventory", SITE)[0] == 200
    original = path.read_text(encoding="utf-8")
    original = original.replace('addresses = ["::1"]', 'addresses = ["::1", "127.0.0.1"]')
    path.write_text(original + 'server_name = "sni.example"\nrequire_revocation = true\n'
                    '\n[endpoints.other]\nhost = "other.example"\n'
                    '\n[credentials.server]\npurpose = "server"\nidentity = "other.example"\n'
                    'cert = "chain.pem"\nca = "root.pem"\n', encoding="utf-8")
    assert request("/api/inventory", SITE)[0] == 400
    assert request("/api/inventory", SITE | {"edit": True, "port": 9443, "address": "::2"})[0] == 200
    endpoints, credentials, _ = load(path)
    assert set(endpoints) == {"lab", "other"} and set(credentials) == {"server"}
    lab = endpoints["lab"]
    assert (lab.host, lab.port, lab.addresses, lab.ca) == ("lab.example", 9443, ("::2", "127.0.0.1"), tmp_path / "lab-ca.pem")
    assert lab.server_name == "sni.example" and lab.require_revocation


def test_cli_names_missing_files_and_creates_home(tmp_path, capsys):
    home = tmp_path / "new"
    args = ["--home", str(home)]
    assert cli.main(args + ["endpoint", "lab"]) == 1
    error = capsys.readouterr().err
    assert str(home / "verify.toml") in error and "Add site" in error and home.is_dir()
    assert cli.main(args + ["challenge-cases", "lab"]) == 1
    error = capsys.readouterr().err
    assert str(home / "challenge-scope.toml") in error and "Challenge section" in error
    cli.main(args + ["doctor"])
    output = capsys.readouterr().out
    assert f"Missing: {home / 'verify.toml'}" in output
    assert f"Missing: {home / 'challenge-scope.toml'}" in output
    (home / "verify.toml").write_text("", encoding="utf-8")
    cli.main(args + ["doctor"])
    assert f"Found: {home / 'verify.toml'}" in capsys.readouterr().out


def test_cli_console_and_link(tmp_path, monkeypatch):
    def run(home, port, *, config, scope, no_browser):
        assert (home, port, no_browser) == (tmp_path, 8903, True)
        assert config == home / "verify.toml" and scope == home / "challenge-scope.toml"
        return 0

    def link(port, home):
        assert (port, home) == (8903, tmp_path)
        return "http://127.0.0.1:8903/#test-ticket"

    monkeypatch.setattr(console, "run", run)
    monkeypatch.setattr("acxelin_core.console.link_running", link)
    args = ["--home", str(tmp_path), "console"]
    assert cli.main(args + ["--no-browser"]) == 0
    assert cli.main(args + ["link"]) == 0
