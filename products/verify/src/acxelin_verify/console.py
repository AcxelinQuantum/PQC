"""QVerify's routes and state for the shared local console."""

import heapq
import json
import threading
import tomllib
from pathlib import Path

from acxelin_core import console, shell
from acxelin_core.files import locked, write
from acxelin_core.firstrun import FILE as FIRST_RUN_FILE
from acxelin_core.firstrun import FirstRun, Step

from . import challenge
from .service import Service, identifier, inventory_help, load, parse_inventory, read_inventory

PORT = 8903
AUDITS = ("verify-audit.jsonl", "challenge-audit.jsonl")
AUDIT_PAGE_SIZE = 200
STATE_FILES = (*AUDITS, FIRST_RUN_FILE, "console.token", "console.port", "console-launch.html", "verify-audit.rate",
               "verify-audit.reads.rate", ".mcp-audit.lock", ".verify-operation.lock", ".challenge.lock")
STATE_FOLDERS = ("reports", "challenge-reports", "challenge-last", "challenge-approvals")


def same_file(left, right):
    if left.resolve() == right.resolve():
        return True
    try:
        return left.samefile(right)
    except FileNotFoundError:
        return False


def state_path(path, home):
    return any(same_file(path, home / name) for name in STATE_FILES) or any(
        path.resolve().is_relative_to((home / name).resolve()) for name in STATE_FOLDERS
    )


def inventory_bytes(data):
    def encode(value):
        return json.dumps(value, ensure_ascii=False).replace("\x7f", r"\u007f")

    return "\n".join(
        "\n".join([f"[{section}.{key}]", *(f"{field} = {encode(value)}" for field, value in row.items()), ""])
        for section, records in data.items() for key, row in records.items()
    ).encode("utf-8")


class VerifyConsole:
    def __init__(self, home, config, scope):
        self.home = Path(home).resolve()
        self.config = Path(config or self.home / "verify.toml").absolute()
        self.scope = Path(scope or self.home / "challenge-scope.toml").absolute()
        self.validate_paths()
        self.first_run = FirstRun(self.home, "qverify", [
            Step("add", "Add the site you want to check", self.has_endpoint),
            Step("check", "Check it", lambda: bool(self.reader().recent_runs(1))),
            Step("read", "Read the verdict", lambda: False),
        ])
        self.progress_lock = threading.Lock()

    def validate_paths(self):
        lock = self.config.resolve().with_name(".inventory.lock")
        if same_file(self.config, self.scope) or same_file(lock, self.scope) or state_path(self.scope, self.home):
            raise ValueError(f"Choose a separate read-only Challenge scope file. {challenge.scope_help(self.scope)}")
        if same_file(self.config, lock) or state_path(self.config, self.home):
            raise ValueError(f"Choose a separate inventory file. {inventory_help(self.config)}")

    def reader(self):
        return Service({}, {}, self.home, challenge_scope=self.scope)

    def configured(self):
        try:
            endpoints, credentials, revision = load(self.config)
        except FileNotFoundError:
            raise ValueError(f"Missing {inventory_help(self.config)}") from None
        except (OSError, ValueError) as error:
            raise ValueError(f"Cannot read the {inventory_help(self.config)} ({error})") from None
        return Service(endpoints, credentials, self.home, revision, self.scope)

    def has_endpoint(self):
        try:
            return bool(load(self.config)[0])
        except (ValueError, OSError):
            return False

    def inventory(self, _):
        try:
            service, error = self.configured(), None
        except ValueError as problem:
            service, error = self.reader(), str(problem)
        return 200, {"endpoints": [
            {"id": key, "host": site.host, "port": site.port, "addresses": site.addresses, "ca": str(site.ca or "")}
            for key, site in sorted(service.endpoints.items())
        ], "error": error}

    def save_site(self, body):
        fields = {"id", "host", "port", "address", "ca", "edit"}
        if set(body) - fields or not identifier(body.get("id")) or type(body.get("edit", False)) is not bool:
            raise ValueError("Use a site ID of 1 to 64 letters, numbers, underscores or hyphens.")
        if not all(isinstance(body.get(field, ""), str) for field in ("host", "address", "ca")):
            raise ValueError("Enter the host, connect address and CA file as text.")
        port = body.get("port", 443)
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Choose a port between 1 and 65535.")
        key, path = body["id"], self.config.resolve()
        path.parent.mkdir(parents=True, exist_ok=True)
        with locked(path.parent, ".inventory.lock"):
            self.validate_paths()
            try:
                raw = read_inventory(path)
            except FileNotFoundError:
                raw = b""
            try:
                parse_inventory(path, raw)
            except (ValueError, OSError) as error:
                raise ValueError(f"Fix the inventory before saving a site. {inventory_help(path)} ({error})") from None
            data = tomllib.loads(raw.decode("utf-8-sig"))
            endpoints = data.setdefault("endpoints", {})
            if body.get("edit", False) != (key in endpoints):
                raise ValueError("Choose an existing site to edit or an unused ID for a new site.")
            record = endpoints.setdefault(key, {})
            record.update(host=body.get("host", ""), port=port)
            if body.get("ca"):
                record["ca"] = body["ca"]
            else:
                record.pop("ca", None)
            if body.get("address"):
                record["addresses"] = [body["address"], *record.get("addresses", [])[1:]]
            else:
                record.pop("addresses", None)
            updated = inventory_bytes(data)
            parse_inventory(path, updated)
            write(path, updated, secret=True)
        return 200, {"id": key}

    def scope_file(self, _):
        try:
            contents, error = challenge.scope_bytes(self.scope).decode("utf-8-sig"), None
        except (OSError, ValueError) as problem:
            contents, error = "", str(problem)
        return 200, {"path": str(self.scope), "contents": contents, "error": error}

    def targets(self, _):
        try:
            targets, _ = challenge.targets(self.scope)
        except (OSError, ValueError, TypeError) as error:
            raise ValueError(f"{challenge.scope_help(self.scope)} {error}") from None
        return 200, {"targets": sorted(targets)}

    def operation(self, tool, body, *, confirmation=None):
        service = self.configured() if tool == "verify_endpoint" else self.reader()
        report = service.gated(operator=True)(tool, body, confirmation=confirmation)
        status = {"DENIED": 400, "RATE_LIMITED": 429, "ERROR": 503}.get(report["verdict"], 200)
        return (status, {"error": report["summary"]}) if status != 200 else (200, report)

    def run_challenge(self, body):
        if set(body) != {"target_id", "confirmed", "scope_digest", "cases"} or body["confirmed"] is not True:
            raise ValueError("Confirm the named target and test cases before running Challenge.")
        digest, cases = body["scope_digest"], body["cases"]
        if not isinstance(digest, str) or not isinstance(cases, list) or not cases or any(
            not isinstance(case, str) or case not in challenge.CASES for case in cases
        ):
            raise ValueError("List the target's cases and confirm them before running Challenge.")
        return self.operation("challenge_run", {"target_id": body["target_id"]}, confirmation=(digest, tuple(cases)))

    def open_result(self, body):
        status, report = self.operation("verify_result", body)
        if status == 200 and report.get("checks"):
            with self.progress_lock:
                if self.first_run.state()["current"] == "read":
                    self.first_run.mark("read")
        return status, report

    def results(self, _):
        service = self.reader()
        rows = [row | {"kind": kind} for kind in ("verify", "challenge") for row in service.recent_runs(None, kind=kind)]
        return 200, {"runs": sorted(rows, key=lambda row: str(row["time"]), reverse=True)}

    def audit_entries(self):
        for name in AUDITS:
            path = self.home / name
            try:
                with path.open("rb") as stream:
                    for line in stream:
                        try:
                            event = json.loads(line)
                        except ValueError:
                            continue
                        if isinstance(event, dict) and type(event.get("time")) in (int, float):
                            yield event | {"log": name}
            except FileNotFoundError:
                continue

    def audit(self, body):
        offset = body.get("offset", 0)
        if set(body) - {"offset"} or type(offset) is not int or offset < 0:
            raise ValueError("Choose a valid audit page.")
        end = offset + AUDIT_PAGE_SIZE
        recent = heapq.nlargest(end + 1, self.audit_entries(), key=lambda row: row["time"])
        return 200, {"entries": recent[offset:end], "next_offset": end if len(recent) > end else None}

    def settings(self, _):
        return 200, {"Data folder": self.home, "Verify inventory": self.config, "Challenge scope": self.scope,
                     "Verify reports": self.home / "reports", "Challenge reports": self.home / "challenge-reports",
                     "Verify audit": self.home / AUDITS[0], "Challenge audit": self.home / AUDITS[1]}

    def routes(self):
        first_run = self.first_run.routes()

        def progress(body):
            with self.progress_lock:
                return first_run["POST", "/api/first-run"](body)

        def operator_route(handler):
            def handle(body):
                try:
                    self.validate_paths()
                    return handler(body)
                except OSError as error:
                    raise ValueError(f"QVerify cannot access {error.filename or self.home}. Check the path and permissions.") from None
            return handle

        routes = {**first_run, ("POST", "/api/first-run"): progress,
                  ("GET", "/api/inventory"): self.inventory, ("POST", "/api/inventory"): self.save_site,
                  ("GET", "/api/scope"): self.scope_file, ("GET", "/api/targets"): self.targets,
                  ("POST", "/api/challenge-run"): self.run_challenge,
                  ("POST", "/api/result"): self.open_result, ("GET", "/api/results"): self.results,
                  ("GET", "/api/audit"): self.audit, ("POST", "/api/audit"): self.audit,
                  ("GET", "/api/settings"): self.settings}
        for route, tool in {"endpoint": "verify_endpoint", "challenge-cases": "challenge_cases",
                            "challenge-result": "challenge_result"}.items():
            routes["POST", f"/api/{route}"] = lambda body, name=tool: self.operation(name, body)
        return {route: operator_route(handler) for route, handler in routes.items()}


def build(home, config=None, scope=None):
    model = VerifyConsole(home, config, scope)
    page = shell.render(Path(__file__).with_name("console.html").read_text(encoding="utf-8"))
    return console.App(page, model.routes(), body_limit=4096)


def run(home, port=PORT, *, config=None, scope=None, no_browser=False):
    app = build(home, config, scope)
    try:
        server = console.start(app, home, port)
    except console.AlreadyRunning as error:
        return console.reopen(error.port, home, not no_browser)
    port = server.server_address[1]
    address = f"http://127.0.0.1:{port}"
    try:
        if not no_browser and console.open_in_browser(f"{address}/#{app.sessions.ticket()}", home):
            print(f"QVerify is open in your browser ({address}).")
        elif console.link_running(port, home) is None:
            print(f"QVerify is running at {address}. Run acxelin-qverify console link from an interactive terminal to sign in.")
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
    return 0
