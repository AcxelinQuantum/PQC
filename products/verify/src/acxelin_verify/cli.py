import argparse
import json
import sys
from pathlib import Path

from .service import TOOLS, Service, load


def mcp(service):
    from mcp.types import ToolAnnotations
    from acxelin_core.mcp_support import run_stdio, stdio_server

    descriptions = {"verify_endpoint": "Check an operator-configured TLS endpoint and save the report.",
                    "verify_credential": "Check a configured local credential and save the report.",
                    "verify_result": "Read a saved Verify report by run ID."}
    specs = {}
    for tool, fields in TOOLS.items():
        read = tool == "verify_result"
        specs[tool] = {"description": descriptions[tool],
                       "input_schema": {"type": "object", "properties": {k: {"type": "string", "maxLength": 64} for k in fields},
                                        "required": list(fields), "additionalProperties": False},
                       "annotations": ToolAnnotations(read_only_hint=read, destructive_hint=False, idempotent_hint=read,
                                                      open_world_hint=tool == "verify_endpoint")}
    run_stdio(stdio_server("QVerify", specs, service.gated()))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="acxelin-qverify", description="Verify TLS endpoints and credentials against a policy.")
    parser.add_argument("--home", type=Path, default=Path.home() / ".acxelin-qverify")
    parser.add_argument("--config", type=Path, help="operator inventory (default: HOME/verify.toml)")
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("endpoint", "credential", "result"):
        action = commands.add_parser(command)
        action.add_argument("id")
        if command != "result":
            action.add_argument("--policy", default="observe")
        action.add_argument("--json", action="store_true")
    commands.add_parser("mcp")
    commands.add_parser("doctor")
    ui = commands.add_parser("console")
    ui.add_argument("action", nargs="?", choices=["link"])
    ui.add_argument("--port", type=int, default=8915)
    ui.add_argument("--no-browser", action="store_true")
    ui.add_argument("--container", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "doctor":
        from acxelin_core import openssl
        problem = openssl.available()
        print("QVerify is installed.")
        print(f"TLS endpoint checks unavailable: {problem}" if problem else openssl.lib().version)
        return int(bool(problem))
    try:
        if args.command == "console" and args.action == "link":
            from acxelin_core.console import link_running
            return 0 if link_running(args.port, args.home) is not None else 1
        endpoints, credentials, revision = load(args.config or args.home / "verify.toml")
        service = Service(endpoints, credentials, args.home, revision)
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
        if args.command != "mcp" or error.name != "mcp":
            raise
        print("Install acxelin-qverify[mcp] to use MCP.", file=sys.stderr)
        return 1
    except (OSError, ValueError):
        print("QVerify could not load the inventory or open the requested interface.", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report, ensure_ascii=True, indent=2))
    else:
        print(report["summary"])
        for check in report.get("checks", []):
            print(f"{check['check']}: {check['verdict']}. {check['reason']}")
        if report.get("run_id"):
            print("Run", report["run_id"])
    return {"PASS": 0, "FAIL": 2, "INCONCLUSIVE": 3, "NOT_APPLICABLE": 3}.get(report["verdict"], 1)
