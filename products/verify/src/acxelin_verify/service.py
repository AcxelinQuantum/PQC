"""Operator-owned inventory and shared Verify entry points."""

import hashlib
import ipaddress
import json
import re
import tomllib
import uuid
from pathlib import Path

from acxelin_core.files import locked, write
from acxelin_core.mcp_support import Gate, Refused, verdict
from acxelin_core.pki import general_names

from . import challenge, verification as verify

IDENT = re.compile(r"[A-Za-z0-9_-]{1,64}")
RUN_ID = re.compile(r"[0-9a-f]{32}")
DIGEST = re.compile(r"[0-9a-f]{96}")
TOOLS = {
    "verify_inventory": (),
    "verify_endpoint": ("endpoint_id", "policy_id"),
    "verify_credential": ("credential_id", "policy_id"),
    "verify_result": ("run_id",),
    "challenge_cases": ("target_id",),
    "challenge_run": ("target_id",),
    "challenge_result": ("run_id",),
}


def identifier(value):
    return isinstance(value, str) and IDENT.fullmatch(value) is not None


def name(value):
    if not isinstance(value, str) or "*" in value:
        raise ValueError("Use an exact DNS name or IP address.")
    general_names([value])
    return value


def load(path):
    path = Path(path).resolve()
    with path.open("rb") as stream:
        raw = stream.read(262145)
    if len(raw) > 262144:
        raise ValueError("Inventory exceeds 256 KiB.")
    data = tomllib.loads(raw.decode("utf-8-sig"))
    if set(data) - {"credentials", "endpoints"}:
        raise ValueError("Unknown inventory section.")

    def recordset(key):
        records = data.get(key, {})
        if not isinstance(records, dict) or len(records) > 100 or any(
            not identifier(k) or not isinstance(v, dict) for k, v in records.items()
        ):
            raise ValueError("Invalid inventory table.")
        return records

    def file(record, key):
        value = record.get(key)
        if value is None:
            return None
        if not isinstance(value, str) or not value:
            raise ValueError("Configure an ordinary file path.")
        return (path.parent / value).resolve()

    credentials = {}
    for key, record in recordset("credentials").items():
        if set(record) - {"purpose", "identity", "cert", "ca", "key"}:
            raise ValueError("Unknown credential option.")
        purpose, identity = record.get("purpose"), record.get("identity")
        cert, ca = file(record, "cert"), file(record, "ca")
        if not cert or not ca or purpose not in ("server", "client") or (purpose == "server") != (identity is not None):
            raise ValueError("Credentials need a chain, anchors, purpose and a server identity when applicable.")
        credentials[key] = verify.Credential(cert, ca, purpose, name(identity) if identity is not None else None, file(record, "key"))
    endpoints = {}
    for key, record in recordset("endpoints").items():
        if set(record) - {"host", "server_name", "port", "ca", "require_revocation", "client", "addresses"}:
            raise ValueError("Unknown endpoint option.")
        host = name(record.get("host"))
        port = record.get("port", 443)
        require = record.get("require_revocation", False)
        addresses = record.get("addresses", [])
        client_id = record.get("client")
        if type(port) is not int or not 1 <= port <= 65535 or type(require) is not bool:
            raise ValueError("Invalid endpoint port or revocation setting.")
        if not isinstance(addresses, list) or any(not isinstance(v, str) for v in addresses) or len(addresses) > 16:
            raise ValueError("Configure up to 16 exact endpoint addresses.")
        client = None
        if client_id is not None:
            if not identifier(client_id) or client_id not in credentials:
                raise ValueError("Unknown client credential.")
            client = credentials[client_id]
            if client.purpose != "client" or not client.key or not addresses:
                raise ValueError("A bound client credential needs a key and pinned endpoint addresses.")
        endpoints[key] = verify.Endpoint(host, port, name(record.get("server_name", host)), file(record, "ca"),
                                         require, client, tuple(str(ipaddress.ip_address(v)) for v in addresses))
    return endpoints, credentials, hashlib.sha384(raw).hexdigest()


class Service:
    def __init__(self, endpoints, credentials, home, revision=None, challenge_scope=None):
        self.endpoints, self.credentials = endpoints, credentials
        self.home, self.revision = Path(home).resolve(), revision
        self.challenge_scope = Path(challenge_scope) if challenge_scope else self.home / "challenge-scope.toml"

    def inventory(self):
        try:
            scoped = sorted(challenge.targets(self.challenge_scope)[0])
        except (OSError, ValueError, TypeError):
            scoped = []
        return {"endpoints": sorted(self.endpoints), "credentials": sorted(self.credentials), "policies": list(verify.POLICIES),
                "challenge_targets": scoped}

    def recent_runs(self, limit=10):
        """The newest saved reports, so an assistant can answer "what did the last check find?" without a run ID."""
        runs = []
        folder = self.home / "reports"
        paths = [p for p in folder.glob("*.json") if RUN_ID.fullmatch(p.stem) and p.is_file() and not p.is_symlink()] if folder.is_dir() else []
        for path in sorted(paths, key=lambda p: p.stat().st_mtime, reverse=True)[:limit]:
            try:
                report = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(report, dict) and report.get("run_id") == path.stem:
                runs.append({k: report.get(k) for k in ("run_id", "inventory_id", "policy", "verdict", "time")})
        return runs

    def call(self, tool, args, human=False):
        expected = None
        if human and tool == "challenge_run" and isinstance(args, dict) and "scope_digest" in args:
            args = dict(args)
            expected = args.pop("scope_digest")
            if not isinstance(expected, str) or not DIGEST.fullmatch(expected):
                raise ValueError("Use the scope digest the Challenge cases returned.")
        if tool not in TOOLS or not isinstance(args, dict) or set(args) != set(TOOLS[tool]):
            raise Refused("malformed", expected=TOOLS.get(tool, ()))
        if not all(identifier(v) for v in args.values()):
            raise Refused("unknown_id")
        if tool == "verify_inventory":
            scoped, state = {}, "not configured"
            if self.challenge_scope.exists():
                try:
                    scoped, state = challenge.targets(self.challenge_scope)[0], "ok"
                except (OSError, ValueError, TypeError):
                    state = "invalid"
            return verdict("OK", "Configured Verify endpoints, credentials, policies and Challenge targets.", challenge_scope=state,
                           endpoints=sorted(self.endpoints), credentials=sorted(self.credentials), policies=list(verify.POLICIES),
                           policy_descriptions=dict(verify.DESCRIPTIONS), recent_runs=self.recent_runs(),
                           challenge_targets=[{"target_id": k, "addresses": list(t.addresses), "port": t.port, "policy": t.policy,
                                               "cases": list(t.cases)} for k, t in sorted(scoped.items())])
        if tool == "challenge_cases":
            return challenge.cases(self.challenge_scope, args["target_id"])
        if tool == "challenge_run":
            return challenge.run(self.home, self.challenge_scope, args["target_id"], approved=human, expected=expected)
        if tool == "challenge_result":
            return challenge.read_result(self.home, args["run_id"])
        if tool == "verify_result":
            if not RUN_ID.fullmatch(args["run_id"]):
                raise Refused("unknown_id")
            path = self.home / "reports" / (args["run_id"] + ".json")
            if not path.is_file() or path.is_symlink():
                raise Refused("unknown_id")
            return json.loads(path.read_text(encoding="utf-8"))
        key, policy = args[TOOLS[tool][0]], args["policy_id"]
        table, run = ((self.endpoints, verify.endpoint_report) if tool == "verify_endpoint" else
                      (self.credentials, verify.credential_report))
        if key not in table or policy not in verify.POLICIES:
            raise Refused("unknown_id")
        self.home.mkdir(parents=True, exist_ok=True)
        with locked(self.home, ".verify-operation.lock"):
            report = run(table[key], policy)
            run_id = uuid.uuid4().hex
            report.update(run_id=run_id, inventory_id=key, inventory_revision=self.revision)
            write(self.home / "reports" / (run_id + ".json"), json.dumps(report, ensure_ascii=True).encode(), secret=True)
        return report

    def gated(self, human=False):
        gate = Gate(self.home / "verify-audit.jsonl", limit=12)

        def invoke(tool, args):
            if tool not in TOOLS:
                return verdict("DENIED", "Unknown Verify tool.")
            return gate.call(tool, lambda: self.call(tool, args, human))

        return invoke
