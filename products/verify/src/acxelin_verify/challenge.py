"""Review operator-supplied evidence from controlled conformance fixtures."""

import hashlib
import hmac
import json
import os
import re
import stat
from pathlib import Path

from acxelin_core.files import locked, write
from acxelin_core.mcp_support import Gate, untrusted, verdict

from .verification import check, finish

CASES = {
    "classical_only": "Classical-only TLS 1.3 negotiation",
    "missing_client_certificate": "Missing client certificate",
    "revoked_client_certificate": "Revoked client certificate",
    "expired_client_certificate": "Expired client certificate",
    "substituted_certificate": "Substituted client credential",
    "wrong_client_identity": "Certificate outside the fixture identity policy",
    "forbidden_fallback": "Policy-prohibited group or signature profile",
}
DECISIONS = {"ACCEPTED", "REFUSED", "UNKNOWN"}
ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
RUN_ID = re.compile(r"[0-9a-f]{32}")


def id_valid(value, pattern=ID):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def read(path, *, scope=False):
    path = Path(path)
    if path.is_symlink():
        raise ValueError("Evidence and scope must be regular files.")
    metadata = path.stat()
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError("Evidence and scope must be regular files.")
    if scope and os.name != "nt" and (metadata.st_uid != os.getuid() or metadata.st_mode & 0o022):
        raise ValueError("The operator must own the scope file and be its only writer.")
    with path.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("Challenge files are limited to 64 KiB.")
    data = json.loads(raw)
    if not isinstance(data, dict) or type(data.get("version")) is not int or data["version"] != 1:
        raise ValueError("Unknown evidence format version.")
    return data, hashlib.sha256(raw).hexdigest()


def profiles(path):
    data, revision = read(path, scope=True)
    values = data.get("profiles")
    if set(data) != {"version", "profiles"} or not isinstance(values, dict) or not 1 <= len(values) <= 100:
        raise ValueError("Invalid Challenge scope.")
    for key, profile in values.items():
        if not id_valid(key) or not isinstance(profile, dict) or set(profile) != {"fixture", "cases"} or not id_valid(profile["fixture"]):
            raise ValueError("Invalid Challenge scope profile.")
        allowed = profile["cases"]
        if (not isinstance(allowed, list) or not allowed or not all(isinstance(case, str) and case in CASES for case in allowed)
                or len(allowed) != len(set(allowed))):
            raise ValueError("Invalid Challenge case list.")
    return values, revision


def cases(path, profile_id):
    values, revision = profiles(path)
    if profile_id not in values:
        raise ValueError("Unknown Challenge profile.")
    profile = values[profile_id]
    return verdict("OK", "Scoped Challenge case list returned.", profile_id=profile_id, scope_digest=revision,
                   fixture=profile["fixture"], items=[{"case_id": case, "name": CASES[case], "expected": "REFUSED"} for case in profile["cases"]])


def preview(scope, source):
    data, evidence_digest = read(source)
    values, scope_digest = profiles(scope)
    if set(data) - {"version", "profile_id", "fixture", "cases", "positive_control", "note"}:
        raise ValueError("Unexpected evidence fields.")
    profile_id = data.get("profile_id")
    if not id_valid(profile_id) or profile_id not in values or data.get("fixture") != values[profile_id]["fixture"]:
        raise ValueError("Evidence is outside the operator scope.")
    profile = values[profile_id]
    observed, control, note = data.get("cases"), data.get("positive_control"), data.get("note", "")
    if (not isinstance(observed, dict) or not set(observed) <= set(profile["cases"])
            or not all(isinstance(status, str) and status in DECISIONS for status in observed.values())
            or not isinstance(control, str) or control not in DECISIONS or not isinstance(note, str)):
        raise ValueError("Unknown case, control or decision.")
    checks = []
    for case in profile["cases"]:
        decision = observed.get(case, "UNKNOWN")
        if control != "ACCEPTED" or decision == "UNKNOWN":
            checks.append(check(case, "INCONCLUSIVE", "A successful positive control and a case decision are required.", decision=decision))
        else:
            status = "PASS" if decision == "REFUSED" else "FAIL"
            checks.append(check(case, status, "Compared the imported fixture decision to the expected refusal.", decision=decision))
    approval = hashlib.sha256(f"{scope_digest}:{evidence_digest}".encode()).hexdigest()
    return finish("challenge-evidence", checks, fixture=profile["fixture"], profile_id=profile_id, source="operator-supplied fixture evidence",
                  positive_control=control, scope_digest=scope_digest, evidence_digest=evidence_digest, approval=approval,
                  note=untrusted(note, "fixture evidence"))


def import_evidence(home, scope, source, approval):
    home = Path(home)

    def work():
        try:
            report = preview(scope, source)
        except OSError as error:
            raise ValueError("Challenge evidence is unavailable.") from error
        expected = report.pop("approval")
        if not id_valid(approval, re.compile(r"[0-9a-f]{64}")) or not hmac.compare_digest(approval, expected):
            raise ValueError("The approval does not match this scope and evidence.")
        run_id = expected[:32]
        path = home / "challenge-reports" / (run_id + ".json")
        with locked(home, ".challenge-import.lock"):
            if path.exists() or path.is_symlink():
                raise ValueError("This evidence was already imported.")
            report["run_id"] = run_id
            write(path, json.dumps(report, ensure_ascii=True).encode(), secret=True)
        return report

    return Gate(home / "challenge-audit.jsonl", limit=12).call("challenge_import", work)


def read_result(home, run_id):
    if not id_valid(run_id, RUN_ID):
        raise ValueError("Unknown run ID.")
    path = Path(home) / "challenge-reports" / (run_id + ".json")
    try:
        return read(path)[0]
    except (OSError, ValueError) as error:
        raise ValueError("Unknown Challenge report.") from error
