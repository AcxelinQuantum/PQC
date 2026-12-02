import argparse
import json
import sys
from importlib.metadata import version
from pathlib import Path

from . import challenge
from .service import TOOLS, Service, inventory_help, load


START = """Acxelin QVerify: check that your sites and certificates meet a post-quantum policy, and that they refuse what they should.

Start here:
  acxelin-qverify console                            open the browser console and follow the guided first run
  acxelin-qverify endpoint ID --policy transition    check one site from ~/.acxelin-qverify/verify.toml (the manual shows the format)
  acxelin-qverify credential ID --policy strict      check a certificate and key offline
  acxelin-qverify challenge-cases ID                 see the refusal tests for a target in challenge-scope.toml
  acxelin-qverify mcp                                use it from an AI assistant
  acxelin-qverify doctor                             check what this machine can test
  acxelin-qverify --help                             every command"""


def tool_specs(names):
    from acxelin_core.mcp_support import Annotations as ToolAnnotations

    descriptions = {
        "verify_inventory": ("List configured TLS endpoint IDs, credential IDs with expected identities and policy IDs, and scoped Challenge "
                             "target IDs. Includes policy requirements and recent Verify run IDs."),
        "verify_endpoint": ("Check whether a configured site currently negotiates post-quantum TLS key exchange or meets a TLS policy. "
                            "Makes live handshakes and saves a report with the negotiated group (such as hybrid ML-KEM), trust, certificate "
                            "and classical-only fallback checks. Takes endpoint_id and policy_id from verify_inventory."),
        "verify_credential": ("Check a configured certificate and optional private key offline against a policy. Saves a verdict with "
                              "evidence on expected server identity or client purpose, trust chain, certificate key algorithm, issuer "
                              "signatures and private-key match when applicable. Takes credential_id and policy_id from "
                              "verify_inventory.credential_details."),
        "verify_result": ("Read the verdict and evidence from a saved endpoint or offline credential verification. Takes run_id from "
                          "verify_inventory.recent_runs, verify_endpoint or verify_credential."),
        "challenge_cases": ("List the scoped negative TLS tests and expected refusals for one Challenge target. Takes target_id from "
                            "verify_inventory.challenge_targets."),
        "challenge_run": ("Test whether one scoped Challenge target refuses disallowed TLS offers and save the report. Takes target_id "
                          "from verify_inventory.challenge_targets and requires current approval via acxelin-qverify challenge-approve."),
        "challenge_result": ("Read the verdict and per-case evidence from a saved Challenge report. Takes run_id from challenge_run "
                             "or a saved CLI Challenge report."),
    }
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
    "Acxelin QVerify checks operator-configured TLS sites and local certificate files. verify_endpoint measures current "
    "post-quantum key exchange (ML-KEM) and TLS policy with live handshakes. verify_credential checks local certificate "
    "identity, trust and key algorithm offline under a policy such as strict or cnsa2. verify_inventory lists configured "
    "IDs, policy requirements and recent run IDs. Its credential_details contains the expected identity and accepted "
    "policy IDs for each credential. verify_result reads saved evidence. challenge_run runs scoped TLS refusal tests "
    "with prior human approval. Certificate and server text is marked untrusted. Hosted access exposes saved reports "
    "and scoped Challenge cases.")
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
    commands = parser.add_subparsers(dest="command")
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
    browser = commands.add_parser("console", help="open the local browser console or print a fresh link with console link")
    browser.add_argument("--port", type=int, help="preferred loopback port (default: 8903)")
    browser.add_argument("--no-browser", action="store_true", help="start the console without opening a browser")
    browser.add_argument("action", choices=["link"], nargs="?")
    upd = commands.add_parser("update", help="install the newest release, after checking Acxelin's signature on it; --check only says whether there is one")
    upd.add_argument("--check", action="store_true", help="only say whether a newer release exists")
    upd.add_argument("--yes", action="store_true", help="do not ask before installing")
    challenge_parsers = {command: commands.add_parser(command) for command in ("challenge-cases", "challenge-run", "challenge-approve")}
    for action in challenge_parsers.values():
        action.add_argument("target")
        action.add_argument("--json", action="store_true")
    approve = challenge_parsers["challenge-approve"]
    approve.add_argument("--minutes", type=int, default=30, help="how long MCP may run this target (default 30)")
    approve.add_argument("--runs", type=int, default=1, help="how many MCP runs the approval covers (default 1)")
    action = commands.add_parser("challenge-result")
    action.add_argument("run_id")
    action.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    config = args.config or args.home / "verify.toml"
    scope = args.scope or args.home / "challenge-scope.toml"
    try:
        if args.command == "mcp-https":
            return remote(args.remote_config)
        args.home.mkdir(parents=True, exist_ok=True)
        if args.command is None:
            print(START)
            return 0
        if args.command == "update":
            from acxelin_core import update
            return update.run("qverify", version("acxelin-qverify"), args.home, "acxelin-qverify", "verify", args.check, args.yes)
        if args.command == "doctor":
            from acxelin_core import openssl
            problem = openssl.available()
            print("QVerify is installed.")
            print(f"TLS endpoint checks unavailable: {problem}" if problem else openssl.lib().version)
            for path in (config, scope):
                print(f"{'Found' if path.is_file() else 'Missing'}: {path}")
            return int(bool(problem))
        if args.command == "console":
            from acxelin_core.console import link_running

            from . import console

            args.port = console.PORT if args.port is None else args.port
            if not 0 <= args.port <= 65535:
                raise ValueError("Choose a loopback port between 0 and 65535.")
            if args.action == "link":
                try:
                    if link_running(args.port, args.home):
                        return 0
                except OSError:
                    print(f"QVerify: no console found for {args.home}. Start acxelin-qverify console first.", file=sys.stderr)
                    return 1
                print("QVerify: run console link in an interactive terminal so the sign-in link stays private.", file=sys.stderr)
                return 1
            return console.run(args.home, args.port, config=config, scope=scope, no_browser=args.no_browser)
        if args.command.startswith("challenge-"):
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
            try:
                endpoints, credentials, revision = load(config)
            except FileNotFoundError:
                if args.command in ("endpoint", "credential"):
                    raise ValueError(f"Missing {inventory_help(config)}") from None
                endpoints, credentials, revision = {}, {}, None
            except (OSError, ValueError) as error:
                raise ValueError(f"Cannot read the {inventory_help(config)} ({error})") from None
            service = Service(endpoints, credentials, args.home, revision, scope)
            if args.command == "mcp":
                return mcp(service)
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
        print(f"QVerify: {getattr(error, 'detail', None) or error}", file=sys.stderr)
        return 1
    except OSError as error:
        if args.command == "console" and not error.filename:
            print(f"QVerify cannot open the console on loopback port {args.port}. Try another port with --port.", file=sys.stderr)
        else:
            print(f"QVerify cannot access {error.filename or args.home}. Check the path and file permissions.", file=sys.stderr)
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
