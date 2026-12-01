import argparse
import json
import sys
from importlib.metadata import version
from pathlib import Path

from . import challenge
from .service import TOOLS, Service, load


def tool_specs(names):
    from mcp.types import ToolAnnotations

    descriptions = {"verify_inventory": ("Find the operator-configured endpoint, credential, policy (with what each requires) and Challenge "
                                         "target IDs. Start here when the user has not supplied an ID."),
                    "verify_endpoint": "Check and save a TLS endpoint report. Get endpoint_id and policy_id from verify_inventory.",
                    "verify_credential": "Check and save a local credential report without contacting an endpoint. Get credential_id and policy_id from verify_inventory.",
                    "verify_result": "Read a saved Verify report by run ID.",
                    "challenge_cases": "List the negative tests the operator's scope allows for one Challenge target.",
                    "challenge_run": ("Send the scoped negative TLS tests to one operator-owned target and save the report. "
                                      "Needs a current approval from a person (acxelin-qverify challenge-approve)."),
                    "challenge_result": "Read a saved Challenge report by run ID."}
    titles = {"verify_inventory": "List what can be verified", "verify_endpoint": "Verify a TLS endpoint",
              "verify_credential": "Verify a certificate", "verify_result": "Read a verification report",
              "challenge_cases": "List Challenge tests", "challenge_run": "Run Challenge tests", "challenge_result": "Read a Challenge report"}
    specs = {}
    for tool in names:
        fields = TOOLS[tool]
        read = tool not in {"verify_endpoint", "verify_credential", "challenge_run"}
        specs[tool] = {"title": titles[tool], "description": descriptions[tool],
                       "input_schema": {"type": "object", "properties": {k: {"type": "string", "maxLength": 64} for k in fields},
                                        "required": list(fields), "additionalProperties": False},
                       "annotations": ToolAnnotations(title=titles[tool], read_only_hint=read, destructive_hint=tool == "challenge_run", idempotent_hint=read,
                                                      open_world_hint=tool in {"verify_endpoint", "challenge_run"})}
    return specs


INSTRUCTIONS = (
    "Acxelin QVerify checks whether TLS endpoints and certificates use post-quantum cryptography (hybrid ML-KEM key "
    "exchange, ML-DSA certificates) and whether they meet a policy: transition, strict or cnsa2 (CNSA 2.0). Use it when the "
    "user asks whether a site or certificate is post-quantum, quantum-safe or CNSA 2.0 compliant. It checks only the "
    "endpoints, credentials and Challenge targets the operator configured: verify_inventory lists their IDs, each policy and "
    "the newest reports. Text from certificates and servers is marked untrusted. challenge_run sends negative tests and "
    "needs a person's approval first.")
MCP_TOOLS = ("verify_inventory", "verify_endpoint", "verify_credential", "verify_result", "challenge_cases", "challenge_run",
             "challenge_result")


def mcp(service):
    from acxelin_core.mcp_support import run_stdio, stdio_server, verdict

    invoke = service.gated()

    def call(tool, args):
        if tool not in MCP_TOOLS:
            return verdict("DENIED", "Unknown Verify MCP tool.")
        return invoke(tool, args)

    run_stdio(stdio_server("QVerify", tool_specs(MCP_TOOLS), call, instructions=INSTRUCTIONS, version=version("acxelin-qverify"),
                           title="Acxelin QVerify", website_url="https://acxelinquantum.github.io/PQC/"))
    return 0


def remote(config):
    from acxelin_core import mcp_remote

    settings = mcp_remote.load(config)
    readers = {home: Service({}, {}, home).gated() for home in settings.workspaces.values()}
    specs = tool_specs(("verify_result", "challenge_cases", "challenge_result"))
    mcp_remote.serve(settings, "QVerify", specs, lambda home, tool, args: readers[home](tool, args), instructions=INSTRUCTIONS,
                     version=version("acxelin-qverify"), title="Acxelin QVerify")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="acxelin-qverify", description="Verify TLS endpoints and credentials against a policy.")
    parser.add_argument("--version", action="version", version=f"acxelin-qverify {version('acxelin-qverify')}")
    parser.add_argument("--home", type=Path, default=Path.home() / ".acxelin-qverify")
    parser.add_argument("--config", type=Path, help="operator inventory (default: HOME/verify.toml)")
    parser.add_argument("--scope", type=Path, help="operator Challenge scope (default: HOME/challenge-scope.toml)")
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("endpoint", "credential", "result"):
        action = commands.add_parser(command)
        action.add_argument("id")
        if command != "result":
            action.add_argument("--policy", default="observe")
        action.add_argument("--json", action="store_true")
    commands.add_parser("mcp")
    remote_parser = commands.add_parser("mcp-https")
    remote_parser.add_argument("--remote-config", type=Path, required=True)
    commands.add_parser("doctor")
    upd = commands.add_parser("update", help="install the newest release, after checking Acxelin's signature on it; --check only says whether there is one")
    upd.add_argument("--check", action="store_true", help="only say whether a newer release exists")
    upd.add_argument("--yes", action="store_true", help="do not ask before installing")
    for command in ("challenge-cases", "challenge-run", "challenge-approve"):
        action = commands.add_parser(command)
        action.add_argument("target")
        action.add_argument("--json", action="store_true")
    action.add_argument("--minutes", type=int, default=30, help="how long MCP may run this target (default 30)")
    action.add_argument("--runs", type=int, default=1, help="how many MCP runs the approval covers (default 1)")
    action = commands.add_parser("challenge-result")
    action.add_argument("run_id")
    action.add_argument("--json", action="store_true")
    ui = commands.add_parser("console")
    ui.add_argument("action", nargs="?", choices=["link"])
    ui.add_argument("--port", type=int, default=8915)
    ui.add_argument("--no-browser", action="store_true")
    ui.add_argument("--container", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "update":
        from acxelin_core import update
        return update.run("qverify", version("acxelin-qverify"), args.home, "acxelin-qverify", "verify", args.check, args.yes)
    if args.command == "doctor":
        from acxelin_core import openssl
        problem = openssl.available()
        print("QVerify is installed.")
        print(f"TLS endpoint checks unavailable: {problem}" if problem else openssl.lib().version)
        return int(bool(problem))
    try:
        if args.command == "mcp-https":
            return remote(args.remote_config)
        if args.command.startswith("challenge-"):
            scope = args.scope or args.home / "challenge-scope.toml"
            if args.command == "challenge-approve":
                record = challenge.approve(args.home, scope, args.target, args.minutes, args.runs)
                listed = challenge.cases(scope, args.target)
                if args.json:
                    print(json.dumps(record, indent=2))
                    return 0
                print(f"Approved {record['runs']} MCP run(s) of {args.target} ({', '.join(listed['addresses'])} port {listed['port']}) "
                      f"for {args.minutes} minutes: {', '.join(i['case_id'] for i in listed['items'])}.")
                return 0
            report = (challenge.cases(scope, args.target) if args.command == "challenge-cases" else
                      challenge.run(args.home, scope, args.target) if args.command == "challenge-run" else
                      challenge.read_result(args.home, args.run_id))
        else:
            if args.command == "console" and args.action == "link":
                from acxelin_core.console import link_running
                return 0 if link_running(args.port, args.home) is not None else 1
            try:
                endpoints, credentials, revision = load(args.config or args.home / "verify.toml")
            except FileNotFoundError:
                if args.command in ("endpoint", "credential"):
                    raise
                endpoints, credentials, revision = {}, {}, None
            service = Service(endpoints, credentials, args.home, revision, args.scope or args.home / "challenge-scope.toml")
            if args.command == "mcp":
                return mcp(service)
            if args.command == "console":
                from .console import run
                return run(service, args.port, args.no_browser, args.container)
            tool = "verify_" + args.command
            body = {TOOLS[tool][0]: args.id}
            if args.command != "result":
                body["policy_id"] = args.policy
            report = service.gated()(tool, body)
    except ModuleNotFoundError as error:
        if args.command not in {"mcp", "mcp-https"} or error.name != "mcp":
            raise
        print("MCP is not installed here: run the QVerify installer again, which includes it.", file=sys.stderr)
        return 1
    except ValueError as error:
        print(f"QVerify: {error}", file=sys.stderr)
        return 1
    except OSError:
        print("QVerify could not read its files or open the requested interface.", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report, ensure_ascii=True, indent=2))
    else:
        print(report["summary"])
        for check in report.get("checks", []):
            print(f"{check['check']}: {check['verdict']}. {check['reason']}" + (f" ({check['alert']})" if check.get("alert") else ""))
        for item in report.get("items", []):
            print(f"{item['case_id']}: {item['description']} Expected: {item['expected']}.")
        if report.get("run_id"):
            print("Run", report["run_id"])
    return {"OK": 0, "PASS": 0, "FAIL": 2, "INCONCLUSIVE": 3, "NOT_APPLICABLE": 3}.get(report["verdict"], 1)
