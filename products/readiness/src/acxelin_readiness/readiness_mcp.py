"""Local, operator-configured MCP tools for the QReadiness workspace."""

import hashlib
import json
import re
from pathlib import Path

from acxelin_core.files import locked
from acxelin_core.mcp_support import Gate, Pager, run_stdio, stdio_server, untrusted, verdict

from . import compliance, console, endpoints, workspace

ID = {"type": "string", "minLength": 1, "maxLength": 128}
PAGE = {"cursor": ID, "size": {"type": "integer", "minimum": 1, "maximum": 100}}
PROJECT = {"project_id": ID}
SNAPSHOT = PROJECT | {"snapshot_id": ID}
FIELDS = {
    "projects": ((), PAGE, "Start here to find registered projects and saved snapshot IDs. Use those IDs to read existing evidence without rescanning."),
    "scan": (("project_id",), PROJECT, "Scan a registered local project and save its assessment."),
    "grade": (("endpoint_id",), {"endpoint_id": ID}, "Grade one explicitly configured TLS endpoint and save its result."),
    "findings": (tuple(SNAPSHOT), SNAPSHOT | PAGE | {"severity": ID, "detector": ID, "status": ID},
                 "Read saved static findings and project-wide counts. Get IDs from projects. For the next page reuse the same filters and pass next_cursor as cursor."),
    "finding": (tuple(SNAPSHOT) + ("finding_id",), SNAPSHOT | {"finding_id": ID}, "Read one finding from the current snapshot."),
    "compliance": (tuple(SNAPSHOT) + ("framework_id",), SNAPSHOT | PAGE | {"framework_id": ID}, "Read observed compliance evidence for a supported profile."),
    "changes": (tuple(SNAPSHOT) + ("baseline_id",), SNAPSHOT | PAGE | {"baseline_id": ID}, "Compare the latest scan with its predecessor."),
    "cbom": (tuple(SNAPSHOT), SNAPSHOT | PAGE, "Read consecutive labelled text chunks of the saved CycloneDX CBOM."),
}


def digest(value):
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def snapshot(at):
    return digest(at) if at is not None else None


def schema(required, properties):
    return {"type": "object", "properties": properties, "required": list(required), "additionalProperties": False}


def finding_view(asset):
    return {"finding_id": asset["id"], "name": untrusted(asset["name"], "repository"), "severity": asset["tier"],
            "algorithm": untrusted(asset["algorithm"], "repository"), "status": asset["tracking"]["status"],
            "test_only": asset["test_only"],
            "locations": [{"path": untrusted(path, "repository"), "line": line} for path, line in asset["locations"][:10]]}


class Tools:
    def __init__(self, home, allowed=None):
        self.home = Path(home).resolve()
        self.gate = Gate(self.home / "mcp-audit.jsonl")
        self.pager = Pager()
        self.allowed = dict(allowed or {})

    def call(self, tool, arguments):
        from jsonschema import Draft202012Validator

        def work():
            if tool not in FIELDS:
                raise ValueError("Unknown tool")
            required, fields, _ = FIELDS[tool]
            if not Draft202012Validator(schema(required, fields)).is_valid(arguments):
                raise ValueError("Invalid arguments")
            self.home.mkdir(parents=True, exist_ok=True)
            with locked(self.home, ".mcp-operation.lock"):
                return getattr(self, "_" + tool)(**arguments)

        return self.gate.call(tool if tool in FIELDS else "unknown", work)

    def page(self, items, query, size=25, cursor=None, **data):
        return verdict("OK", "Page returned.", **data, **self.pager.page(items, query, cursor, size))

    def local_projects(self):
        page = console.Readiness(self.home, repair=False)
        roots = {}
        for index, path in enumerate(page.projects):
            if path.parent != page.folder:
                continue
            _, root = page.selected({"project": index})
            roots[digest(page.store.key(root))] = (index, root)
        return page, roots

    def _projects(self, size=25, cursor=None):
        page, roots = self.local_projects()
        records = page.store.read()["projects"]
        data = []
        for key, (_, root) in sorted(roots.items()):
            record = records.get(page.store.key(root), {})
            data.append({"project_id": key, "label": untrusted(root.name, "repository"),
                         "snapshot_id": snapshot(record.get("assessment", {}).get("finished"))})
        return self.page(data, ("projects", digest(data)), size, cursor)

    def _scan(self, project_id):
        page, roots = self.local_projects()
        if project_id not in roots:
            raise ValueError("Unknown project")
        index, root = roots[project_id]
        page.scan({"project": index}, background=False)
        saved = page.store.assessment(root)
        if page.job["error"] or not saved or saved["finished"] != (page.job["last"] or {}).get("finished"):
            return verdict("ERROR", "The assessment was not saved.")
        return verdict("OK", "Project assessment saved.", snapshot_id=snapshot(saved["finished"]), counts=saved["summary"]["headline"])

    def _grade(self, endpoint_id):
        target = self.allowed.get(endpoint_id)
        if not target:
            raise ValueError("Unknown endpoint")
        page = console.Readiness(self.home, repair=False)
        page.endpoint_scan({"targets": [target], "workers": 1}, background=False)
        view = page.endpoint_view()
        if page.ep["error"] or not view or view["targets"] != [target]:
            return verdict("ERROR", "The endpoint grade was unavailable.")
        row = view["endpoints"][0]
        if console.read_hosts(page.ep_hosts)["checked"] != page.ep["checked"]:
            return verdict("ERROR", "The endpoint grade was not saved.")
        cert = row.get("certificate") or {}
        return verdict("OK", "Endpoint grade returned.", endpoint_id=endpoint_id, grade=row["grade"], checked=row["checked"],
                       result_id=snapshot(row["checked"]), negotiated=untrusted(row.get("negotiated") or "", "endpoint"),
                       error=untrusted(row.get("error") or "", "endpoint"),
                       certificate={k: untrusted(cert[k], "certificate") for k in ("subject", "issuer", "key", "expires") if k in cert})

    def assessment(self, project_id, snapshot_id):
        page, roots = self.local_projects()
        if project_id not in roots:
            raise ValueError("Unknown project")
        root = roots[project_id][1]
        record = page.store.read()["projects"].get(page.store.key(root))
        if not record or snapshot(record["assessment"]["finished"]) != snapshot_id:
            raise ValueError("Unknown snapshot")
        return workspace.ProjectStore.view(record, graph=False)

    def _findings(self, project_id, snapshot_id, severity=None, detector=None, status=None, size=25, cursor=None):
        saved = self.assessment(project_id, snapshot_id)
        items = sorted((a for a in saved["assets"] if (not severity or a["tier"] == severity)
                        and (not detector or a["algorithm"].casefold() == detector.casefold())
                        and (not status or a["tracking"]["status"] == status)), key=lambda a: a["id"])
        views = [finding_view(a) for a in items]
        return self.page(views, ("findings", project_id, snapshot_id, severity, detector, status, digest(views)), size, cursor,
                         counts=saved["summary"]["headline"], counts_scope="entire snapshot",
                         evidence_boundary="Static source evidence does not establish runtime protection or deployment.")

    def _finding(self, project_id, snapshot_id, finding_id):
        saved = self.assessment(project_id, snapshot_id)
        for asset in saved["assets"]:
            if asset["id"] == finding_id:
                return verdict("OK", "Finding returned.", item=finding_view(asset))
        raise ValueError("Unknown finding")

    def _compliance(self, project_id, snapshot_id, framework_id, size=25, cursor=None):
        if framework_id not in compliance.PROFILES:
            raise ValueError("Unknown compliance profile")
        saved = self.assessment(project_id, snapshot_id)
        report = saved.get("mcp_evidence", {}).get("compliance", {}).get(framework_id)
        if report is None:
            return verdict("ERROR", "No saved compliance export. Scan again or use the command line for large reports.")
        items = [{k: untrusted(v, "repository") if isinstance(v, str) else
                  [untrusted(p, "repository") for p in v] if k == "files" else v for k, v in row.items()}
                 for row in report["violations"]]
        return self.page(items, ("compliance", project_id, snapshot_id, framework_id), size, cursor,
                         overdue=report["overdue"], upcoming=report["upcoming"], as_of=report["as_of"])

    def _changes(self, project_id, snapshot_id, baseline_id, size=25, cursor=None):
        saved = self.assessment(project_id, snapshot_id)
        comp = saved["comparison"]
        if snapshot(comp.get("previous_finished")) != baseline_id:
            raise ValueError("Unknown baseline")
        items = [{"change": change, "id": row["id"], "name": untrusted(row["name"], "repository"), "severity": row["tier"]}
                 for change, key in (("added", "new_findings"), ("resolved", "gone_findings"), ("changed", "changed_findings"))
                 for row in comp.get(key, [])]
        return self.page(items, ("changes", project_id, snapshot_id, baseline_id), size, cursor,
                         added=comp["new"], resolved=comp["not_observed"], changed=comp.get("changed"),
                         persisting=comp["persisting"], truncated=len(items) < comp["new"] + comp["not_observed"] + comp.get("changed", 0))

    def _cbom(self, project_id, snapshot_id, size=25, cursor=None):
        saved = self.assessment(project_id, snapshot_id)
        bom = saved.get("mcp_evidence", {}).get("cbom")
        if bom is None:
            return verdict("ERROR", "No saved CBOM export. Scan again or use the command line for large reports.")
        document = json.dumps(bom, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        chunks = [untrusted(document[i:i+256], "repository CBOM") for i in range(0, len(document), 256)]
        sha = digest(document)
        return self.page(chunks, ("cbom", project_id, snapshot_id, sha), size, cursor, sha256=sha, version=bom["specVersion"])


def tool_specs(names):
    from mcp.types import ToolAnnotations

    specs = {}
    for name in names:
        required, fields, description = FIELDS[name]
        specs[name] = {"description": description, "input_schema": schema(required, fields),
                       "annotations": ToolAnnotations(read_only_hint=name not in {"scan", "grade"}, destructive_hint=False,
                                                      idempotent_hint=name not in {"scan", "grade"}, open_world_hint=name == "grade")}
    return specs


def run(home, inventory):
    allowed = {}
    for entry in inventory:
        alias, sep, target = entry.partition("=")
        if not sep or alias in allowed or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", alias) or not re.fullmatch(r"[A-Za-z0-9.-]+(?::[0-9]{1,5})?", target):
            raise ValueError("Endpoint must be a unique ID=TLS_HOST[:PORT].")
        if ":" in target and not 1 <= int(target.rsplit(":", 1)[1]) <= 65535:
            raise ValueError("Endpoint port must be between 1 and 65535.")
        endpoints.endpoint(target)
        allowed[alias] = target
    run_stdio(stdio_server("QReadiness", tool_specs(FIELDS), Tools(home, allowed).call))


def remote(config):
    from acxelin_core import mcp_remote

    settings = mcp_remote.load(config)
    readers = {home: Tools(home) for home in settings.workspaces.values()}
    specs = tool_specs(name for name in FIELDS if name not in {"scan", "grade"})
    mcp_remote.serve(settings, "QReadiness", specs, lambda home, tool, args: readers[home].call(tool, args))
