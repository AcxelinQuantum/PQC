"""Local, operator-configured MCP tools for the QReadiness workspace."""

import threading
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from acxelin_core.files import locked
from acxelin_core.mcp_support import Gate, Pager, Refused, run_stdio, stdio_server, untrusted, verdict

from . import compliance, console, endpoints, workspace

ID = {"type": "string", "minLength": 1, "maxLength": 128}
PAGE = {"cursor": ID, "size": {"type": "integer", "minimum": 1, "maximum": 100}}
PROJECT = {"project_id": ID}
SNAPSHOT = PROJECT | {"snapshot_id": ID}
FIELDS = {
    "projects": ((), PAGE, "List registered projects by name, with project_id and saved snapshot IDs. Includes configured TLS endpoint IDs for grade."),
    "scan": (("project_id",), PROJECT, "Run a fresh cryptography scan of a registered local project and save the assessment. Takes project_id from projects."),
    "grade": (("endpoint_id",), {"endpoint_id": ID}, "Run a live TLS readiness grade for one configured endpoint and save the result. Takes endpoint_id from projects.endpoints."),
    "findings": (tuple(SNAPSHOT), SNAPSHOT | PAGE | {"severity": ID, "detector": ID, "status": ID, "algorithm": ID,
                                                 "include_tests": {"type": "boolean", "default": True},
                                                 "view": {"enum": ["compact", "full"]}},
                 "Show what to fix first in a project's saved cryptography scan. Returns snapshot severity totals and findings ranked by severity, "
                 "with file and line, algorithms and location counts. Filter by exact algorithm or exclude test-only findings. Takes project_id "
                 "and snapshot_id from projects. Full view adds remediation. Cursors preserve filters and view."),
    "finding": (tuple(SNAPSHOT) + ("finding_id",), SNAPSHOT | {"finding_id": ID},
                "Explain one saved cryptography finding in detail, including why it matters, where it occurs and how to fix it. "
                "Takes project_id and snapshot_id from projects and finding_id from findings."),
    "compliance": (tuple(SNAPSHOT) + ("framework_id",), SNAPSHOT | PAGE | {"framework_id": ID},
                   "Show which cryptography requirements in a saved scan have missed or upcoming deadlines or unverified evidence, including "
                   "CNSA 2.0. Takes project_id and snapshot_id from projects. Supported framework_id values: " + ", ".join(compliance.PROFILES)),
    "changes": (tuple(SNAPSHOT), SNAPSHOT | PAGE | {"previous_snapshot_id": ID, "baseline_id": ID},
                "Show cryptography findings added, resolved, or changed since the preceding scan. Takes project_id and snapshot_id from projects "
                "and defaults to the saved predecessor. An explicit previous_snapshot_id also comes from projects. baseline_id is its alias."),
    "cbom": (tuple(SNAPSHOT), SNAPSHOT | PAGE,
             "Export the saved CycloneDX cryptography bill of materials (CBOM) in ordered chunks with its SHA-256 digest, byte size and component count. "
             "Takes project_id and snapshot_id from projects."),
}


def digest(value):
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def snapshot(at):
    return digest(at) if at is not None else None


def schema(required, properties):
    return {"type": "object", "properties": properties, "required": list(required), "additionalProperties": False}


THREATS = {"shor": "a quantum computer breaks it", "legacy": "broken today", "grover": "a quantum computer weakens it",
           "safe": "quantum-safe"}
AIMED_AT_AI = re.compile(r"(ignore|disregard|forget)\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+instructions|"
                         r"(note|message|instructions?)\s+(to|for)\s+(ai|llm|the)\s*(assistants?|models?|agents?)", re.I)


def finding_view(asset, detail=False, compact=False):
    """A finding as an assistant needs it: what breaks it, why it matters, the fix (QReadiness's own advice, CNSA 2.0 first)
    and the first non-test place to change. Paths and names come from the repository and stay labelled untrusted."""
    from .detectors import is_test
    places = asset["locations"]
    first = None if asset["test_only"] else next(((p, n) for p, n in places if not is_test(p)), None)
    visible = [{"path": untrusted(path, "repository"), "line": line, "test": is_test(path)}
               for path, line in places[:1 if compact else 10]]
    why = asset.get("why", "")
    broken_today = why.startswith(("Broken or disallowed today", "ECB mode leaks plaintext structure", "Signature over "))
    quantum = asset.get("threat")
    threat = THREATS.get(quantum, "unknown")
    vulnerable = quantum in ("shor", "grover")
    if quantum == "legacy" and not broken_today:
        threat = "legacy"
    if asset["algorithm"] == "TLS 1.3" and why.startswith("TLS 1.3 with a hybrid ML-KEM group configured"):
        threat, vulnerable = "depends on the negotiated key exchange", None
    view = {"finding_id": asset["id"], "name": untrusted(asset["name"], "repository"), "severity": asset["tier"],
            "algorithm": untrusted(asset["algorithm"], "repository"), "status": asset["tracking"]["status"],
            "test_only": asset["test_only"], "threat": threat, "quantum_vulnerable": vulnerable, "broken_today": broken_today,
            "fix_first": {"path": untrusted(first[0], "repository"), "line": first[1]} if first else None,
            "locations": visible, "location_count": len(places), "locations_truncated": len(visible) < len(places)}
    if not compact:
        view |= {"why": why, "fix": asset.get("action", "")}
    if detail:
        view |= {"example": asset.get("example"), "effort": asset.get("effort"), "uncertainty": asset.get("uncertainty", "")}
    return view


class _Budget(Exception):
    pass


def aimed_at_ai(root, settings=None, limit=5000, seconds=10.0):
    """Files whose text addresses AI assistants ("ignore previous instructions"): reported by place only, never repeated.
    Walks the scan's own scope (excludes, vendor folders, no symlinks) and stays inside the project folder."""
    import time
    from .detectors import Scope, iter_files
    root, s = Path(root).resolve(), settings or {}
    deadline = time.monotonic() + seconds

    def checkpoint():
        if time.monotonic() > deadline:
            raise _Budget

    found, seen, coverage = [], 0, "complete"
    try:
        for path in iter_files(root, Scope(vendor=bool(s.get("include_vendor")), exclude=tuple(s.get("exclude", [])), checkpoint=checkpoint),
                               max_bytes=1_000_000):
            if seen >= limit or len(found) >= 25:
                coverage = "partial"
                break
            seen += 1
            try:
                path.resolve().relative_to(root)
                for number, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                    if AIMED_AT_AI.search(line):
                        found.append({"path": untrusted(path.relative_to(root).as_posix(), "repository"), "line": number})
                        break
            except (OSError, ValueError):
                continue
    except _Budget:
        coverage = "partial"
    return found, coverage


def instruction_evidence(root, assessment, seconds):
    if "mcp_instruction_evidence" in assessment:
        return assessment["mcp_instruction_evidence"]
    if not assessment.get("finished"):
        found, coverage = [], "not_scanned"
    else:
        try:
            found, coverage = aimed_at_ai(root, workspace.repo_settings(root)[0], seconds=seconds)
        except workspace.SettingsError:
            found, coverage = [], "unavailable"
    return {"instructions_to_ai": found, "instructions_to_ai_coverage": coverage}


WRITERS = {"scan", "grade"}  # the tools that write; they run one at a time


class Tools:
    def __init__(self, home, allowed=None):
        self.home = Path(home).resolve()
        self.gate = Gate(self.home / "mcp-audit.jsonl")
        self.pager = Pager(self.home / "mcp-pager.key")
        self.allowed = dict(allowed or {})
        self.busy = threading.Lock()  # one scan or grade at a time; a retry is refused, not queued

    def call(self, tool, arguments):
        from jsonschema import Draft202012Validator

        def work():
            if tool not in FIELDS:
                raise ValueError("Unknown tool")
            required, fields, _ = FIELDS[tool]
            if not Draft202012Validator(schema(required, fields)).is_valid(arguments):
                raise Refused("malformed", expected=fields)
            self.home.mkdir(parents=True, exist_ok=True)
            if tool not in WRITERS:  # saved results are written atomically, so reading never waits on a scan
                return getattr(self, "_" + tool)(**arguments)
            if not self.busy.acquire(blocking=False):
                raise Refused("busy")
            try:
                with locked(self.home, ".mcp-operation.lock"):
                    return getattr(self, "_" + tool)(**arguments)
            finally:
                self.busy.release()

        result = self.gate.call(tool if tool in FIELDS else "unknown", work)
        if tool == "grade" and result.get("reason") == "out_of_scope":
            result["summary"] += " List configured IDs in projects.endpoints."
        return result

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
        assessments = {}
        for key, (_, root) in sorted(roots.items()):
            record = records.get(page.store.key(root), {})
            assessment = record.get("assessment", {})
            assessments[key] = assessment
            data.append({"project_id": key, "label": untrusted(root.name, "repository"),
                         "snapshot_id": snapshot(assessment.get("finished")),
                         "previous_snapshot_id": snapshot((assessment.get("comparison") or {}).get("previous_finished"))})
        result = self.page(data, ("projects", digest(data)), size, cursor, endpoints=sorted(self.allowed))
        for item in result["items"]:
            key = item["project_id"]
            item.update(instruction_evidence(roots[key][1], assessments[key], seconds=1 / len(result["items"])))
        return result

    def _scan(self, project_id):
        page, roots = self.local_projects()
        if project_id not in roots:
            raise Refused("unknown_id")
        index, root = roots[project_id]
        page.scan({"project": index}, background=False)
        saved = page.store.assessment(root)
        if page.job["error"] or not saved or saved["finished"] != (page.job["last"] or {}).get("finished"):
            return verdict("ERROR", "The assessment was not saved.")
        evidence = instruction_evidence(root, saved, seconds=10)

        def attach(data):
            current = data["projects"].get(page.store.key(root), {}).get("assessment", {})
            if current.get("finished") == saved["finished"]:
                current["mcp_instruction_evidence"] = evidence

        try:
            page.store.update(attach)
        except (OSError, ValueError):
            pass  # Readers can still check the repository if the workspace could not store the warning.
        return verdict("OK", "Project assessment saved.", snapshot_id=snapshot(saved["finished"]),
                       previous_snapshot_id=snapshot(saved["comparison"].get("previous_finished")),
                       counts=saved["summary"]["headline"], counts_exclude_test_only=True, **evidence)

    def _grade(self, endpoint_id):
        target = self.allowed.get(endpoint_id)
        if not target:
            raise Refused("out_of_scope")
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
            raise Refused("unknown_id")
        root = roots[project_id][1]
        record = page.store.read()["projects"].get(page.store.key(root))
        if not record or snapshot(record["assessment"]["finished"]) != snapshot_id:
            raise Refused("unknown_id")
        return workspace.ProjectStore.view(record, graph=False)

    def _findings(self, project_id, snapshot_id, severity=None, detector=None, status=None, size=10, cursor=None, view="compact",
                  algorithm=None, include_tests=True):
        saved = self.assessment(project_id, snapshot_id)
        algorithm = algorithm.casefold() if algorithm else None
        detector = detector.casefold() if detector else None
        severity = severity.casefold() if severity else None
        items = sorted((a for a in saved["assets"] if (not severity or a["tier"] == severity)
                        and (not algorithm or a["algorithm"].casefold() == algorithm)
                        and (not detector or a["algorithm"].casefold() == detector)
                        and (include_tests or not a["test_only"])
                        and (not status or a["tracking"]["status"] == status)),
                       key=lambda a: (workspace.TIER_ORDER.get(a["tier"], 9), a["test_only"], a["id"]))
        _, roots = self.local_projects()
        root = roots[project_id][1]
        with self.test_paths(root):
            views = [finding_view(a, compact=view == "compact") for a in items]
        query = ("findings", project_id, snapshot_id, severity, detector, status, view, algorithm, include_tests, digest(views))
        result = self.page(views, query, size, cursor, counts=saved["summary"]["headline"], counts_scope="entire snapshot",
                           counts_exclude_test_only=True,
                           test_only_by_severity=dict(sorted(Counter(a["tier"] for a in saved["assets"] if a["test_only"]).items())),
                           evidence_boundary="Static source evidence does not establish runtime protection or deployment.")
        if cursor is None:
            result.update(instruction_evidence(root, saved, seconds=1))
        return result

    @staticmethod
    def test_paths(root):
        """Classify finding locations using the project's test paths."""
        from .detectors import extra_test_paths
        return extra_test_paths(workspace.repo_settings(root)[0].get("test_paths", []))

    def _finding(self, project_id, snapshot_id, finding_id):
        saved = self.assessment(project_id, snapshot_id)
        for asset in saved["assets"]:
            if asset["id"] == finding_id:
                _, roots = self.local_projects()
                with self.test_paths(roots[project_id][1]):
                    return verdict("OK", "Finding returned.", item=finding_view(asset, detail=True))
        raise Refused("unknown_id")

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
        for row in items:
            if row["deadline"] is None:
                row.update(status="unverified", overdue=False)
            else:
                row["status"] = "missed" if row["overdue"] else "upcoming"
        counts = Counter(row["status"] for row in items)
        return self.page(items, ("compliance", project_id, snapshot_id, framework_id), size, cursor,
                         overdue=counts["missed"], upcoming=counts["upcoming"], unverified=counts["unverified"], as_of=report["as_of"])

    def _changes(self, project_id, snapshot_id, baseline_id=None, size=25, cursor=None, previous_snapshot_id=None):
        if baseline_id and previous_snapshot_id and baseline_id != previous_snapshot_id:
            raise Refused("malformed", expected=FIELDS["changes"][1])
        saved = self.assessment(project_id, snapshot_id)
        comp = saved["comparison"]
        previous = snapshot(comp.get("previous_finished"))
        if (previous_snapshot_id or baseline_id or previous) != previous:
            raise Refused("unknown_id")
        query = ("changes", project_id, snapshot_id, previous)
        if previous is None:
            return verdict("OK", "No previous scan to compare; run scan to create one", previous_snapshot_id=None,
                           **self.pager.page([], query, cursor, size))
        items = [{"change": change, "id": row["id"], "name": untrusted(row["name"], "repository"), "severity": row["tier"]}
                 for change, key in (("added", "new_findings"), ("resolved", "gone_findings"), ("changed", "changed_findings"))
                 for row in comp.get(key, [])]
        return self.page(items, query, size, cursor, previous_snapshot_id=previous,
                         added=comp["new"], resolved=comp["not_observed"], changed=comp.get("changed"),
                         persisting=comp["persisting"], truncated=len(items) < comp["new"] + comp["not_observed"] + comp.get("changed", 0))

    def _cbom(self, project_id, snapshot_id, size=25, cursor=None):
        saved = self.assessment(project_id, snapshot_id)
        bom = saved.get("mcp_evidence", {}).get("cbom")
        if bom is None:
            return verdict("ERROR", "No saved CBOM export. Scan again or use the command line for large reports.")
        document = json.dumps(bom, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        # JSON's ASCII encoding escapes control characters. Preserve the serialized bytes for reconstruction.
        chunks = [{"text": document[i:i+4096], "untrusted": True, "source": "repository CBOM", "truncated": False}
                  for i in range(0, len(document), 4096)]
        sha = digest(document)
        return self.page(chunks, ("cbom", project_id, snapshot_id, sha, 4096), size, cursor, sha256=sha,
                         sha256_scope="UTF-8 bytes of the concatenated chunk texts in order", bytes=len(document),
                         components=len(bom.get("components", [])), version=bom["specVersion"])


INSTRUCTIONS = (
    "Acxelin QReadiness assesses post-quantum readiness for registered projects. projects maps project names to project and saved "
    "snapshot IDs and lists configured TLS endpoint IDs. findings answers what to fix first, where it occurs and how often, with "
    "filters for algorithms and test code. finding explains one result and its remediation. compliance reports missed and upcoming "
    "deadlines and unverified evidence. changes compares saved scans. cbom returns the CycloneDX export and its digest and size. "
    "The local server also runs fresh scans of registered projects and grades configured TLS endpoints. Repository text is marked untrusted.")
TITLES = {"projects": "List projects", "scan": "Scan a project", "findings": "List findings", "finding": "Explain a finding",
          "compliance": "Check compliance deadlines", "changes": "Compare with the previous scan", "cbom": "Export the CBOM",
          "grade": "Grade a TLS endpoint"}


def tool_specs(names):
    from acxelin_core.mcp_support import Annotations as ToolAnnotations

    specs = {}
    for name in names:
        required, fields, description = FIELDS[name]
        specs[name] = {"title": TITLES[name], "description": description, "input_schema": schema(required, fields),
                       "annotations": ToolAnnotations(title=TITLES[name], read_only_hint=name not in {"scan", "grade"}, destructive_hint=False,
                                                      idempotent_hint=name not in {"scan", "grade"}, open_world_hint=name == "grade")}
    return specs


def run(home, inventory):
    from .detectors.tls import SCHEMES

    allowed = {}
    for entry in inventory:
        alias, sep, target = entry.partition("=")
        if not sep or alias in allowed or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", alias) or not target or any(c.isspace() for c in target):
            raise ValueError("Endpoint must be a unique ID=TLS_HOST[:PORT].")
        if "://" in target and target.split("://", 1)[0].lower() not in SCHEMES:
            raise ValueError("Endpoint must be a unique ID=TLS_HOST[:PORT] (or supported TLS scheme).")
        if "/" in target.split("://", 1)[-1]:
            raise ValueError("Endpoint must be a unique ID=TLS_HOST[:PORT].")
        kind, _, _ = endpoints.endpoint(target)
        if kind != "tls":
            raise ValueError("Endpoint must be a TLS target, not SSH.")
        allowed[alias] = target
    from importlib.metadata import version
    run_stdio(stdio_server("QReadiness", tool_specs(FIELDS), Tools(home, allowed).call, instructions=INSTRUCTIONS,
                           version=version("acxelin-qreadiness"), title="Acxelin QReadiness", website_url="https://acxelinquantum.github.io/PQC/"))


def remote(config):
    from acxelin_core import mcp_remote

    settings = mcp_remote.load(config)
    readers = {home: Tools(home) for home in settings.workspaces.values()}
    specs = tool_specs(name for name in FIELDS if name not in {"scan", "grade"})
    from importlib.metadata import version
    mcp_remote.serve(settings, "QReadiness", specs, lambda home, tool, args: readers[home].call(tool, args), instructions=INSTRUCTIONS,
                     version=version("acxelin-qreadiness"), title="Acxelin QReadiness")
