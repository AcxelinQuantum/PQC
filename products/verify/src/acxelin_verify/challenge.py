"""Challenge: negative TLS 1.3 tests against hosts the operator lists in a scope file."""

import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import socket
import tempfile
import time
import tomllib
import uuid
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from acxelin_core import openssl, tls
from acxelin_core.files import append, locked, write
from acxelin_core.mcp_support import Refused, verdict
from acxelin_core.pki import CAError, algorithm_of, general_names, generate, key_pem

from . import verification as verify
from .verification import check, finish

CASES = {
    "classical_only": "Offers only classical key exchange groups.",
    "forbidden_group": "Offers only post-quantum groups the policy does not allow.",
    "forbidden_signature": "Accepts only classical handshake signatures.",
    "missing_client_certificate": "Presents no client certificate.",
    "untrusted_client_certificate": "Presents the operator's client name from an issuer the server never trusted.",
    "expired_client_certificate": "Presents the operator's expired client certificate.",
    "revoked_client_certificate": "Presents the operator's revoked client certificate.",
    "wrong_client_identity": "Presents the operator's certificate for an identity the server should not admit.",
}
SUPPLIED = {"expired_client_certificate", "revoked_client_certificate", "wrong_client_identity"}
CLIENT = SUPPLIED | {"missing_client_certificate", "untrusted_client_certificate"}
CLASSICAL_SIGNATURES = ("ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:rsa_pss_rsae_sha256:"
                        "rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:ed25519:ed448")
FIELDS = {"host", "port", "server_name", "addresses", "policy", "ca", "cases", "client", "credentials", "probe"}
ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
RUN_ID = re.compile(r"[0-9a-f]{32}")
COOLDOWN = 60
SETTLE = 3.0


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    server_name: str
    addresses: tuple
    policy: str
    ca: Path | None
    cases: tuple
    client: tuple | None
    credentials: dict
    probe: str = "tls"


def name(value):
    if not isinstance(value, str) or "*" in value:
        raise ValueError("Use an exact DNS name or IP address.")
    try:
        general_names([value])
    except CAError:
        raise ValueError("Use an exact DNS name or IP address.") from None
    return value


def forbidden_groups(policy):
    return tuple(g for g in (*verify.HYBRID, "MLKEM1024") if g not in policy.groups)


def scope_help(path):
    return f"There is no Challenge scope file at {path}. Create it as the manual's Challenge section shows."


def read_scope(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError(scope_help(path) if not path.exists() else f"The Challenge scope at {path} must be a regular file, not a link or folder.")
    meta = path.stat()
    if os.name != "nt" and (meta.st_uid != os.getuid() or meta.st_mode & 0o022):
        raise ValueError("The operator must own the Challenge scope and be its only writer.")
    with path.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("The Challenge scope is limited to 64 KiB.")
    return tomllib.loads(raw.decode("utf-8-sig")), hashlib.sha384(raw).hexdigest()


def targets(path):
    data, digest = read_scope(path)
    found = data.get("targets")
    if set(data) != {"targets"} or not isinstance(found, dict) or not 1 <= len(found) <= 100:
        raise ValueError("The Challenge scope needs a [targets.ID] table for each host.")
    base = Path(path).resolve().parent

    def file(value):
        if not isinstance(value, str) or not value:
            raise ValueError("Configure certificate and key files by path.")
        found = (base / value).resolve()
        if not found.is_file():
            raise ValueError(f"The Challenge scope names a file that does not exist: {Path(value).name}")
        return found

    def pair(value, what):
        if not isinstance(value, dict) or set(value) != {"cert", "key"}:
            raise ValueError(f"Configure the {what} credential as a cert and key.")
        return file(value["cert"]), file(value["key"])

    out = {}
    for key, t in found.items():
        if not ID.fullmatch(key) or not isinstance(t, dict):
            raise ValueError(f"Invalid Challenge target {key!r}.")
        unknown = sorted(set(t) - FIELDS)
        if unknown:
            raise ValueError(f"Unknown Challenge option in [targets.{key}]: {', '.join(unknown)}.")
        host = name(t.get("host"))
        port = t.get("port", 443)
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError(f"Configure a TCP port between 1 and 65535 in [targets.{key}].")
        addresses = t.get("addresses")
        try:
            if not isinstance(addresses, list) or not 1 <= len(addresses) <= 16:
                raise ValueError
            addresses = tuple(str(ipaddress.ip_address(a)) for a in addresses)
        except (TypeError, ValueError):
            raise ValueError(f"List the exact IP addresses [targets.{key}] may be reached at.") from None
        policy = t.get("policy")
        if policy not in verify.POLICIES or not verify.POLICIES[policy].groups:
            raise ValueError(f"Choose a restricting policy in [targets.{key}]: transition, strict or cnsa2.")
        cases = t.get("cases")
        if not isinstance(cases, list) or not cases:
            raise ValueError(f"List at least one Challenge case in [targets.{key}].")
        bad_cases = [c for c in cases if not isinstance(c, str) or c not in CASES]
        if bad_cases:
            raise ValueError(f"Unknown Challenge case in [targets.{key}]: {', '.join(map(str, bad_cases))} (valid: {', '.join(CASES)}).")
        if len(cases) != len(set(cases)):
            raise ValueError(f"Repeated Challenge case in [targets.{key}].")
        client = pair(t["client"], "client") if "client" in t else None
        credentials = t.get("credentials", {})
        if not isinstance(credentials, dict) or set(credentials) - SUPPLIED:
            raise ValueError(f"Supplied credentials in [targets.{key}] are only for expired, revoked and wrong identity cases.")
        credentials = {case: pair(value, case) for case, value in credentials.items()}
        rules = verify.POLICIES[policy]
        for case in cases:
            if case in CLIENT and not client:
                raise ValueError(f"Client certificate case {case!r} in [targets.{key}] needs a working client credential.")
            if case in SUPPLIED and case not in credentials:
                raise ValueError(f"The {case} case in [targets.{key}] needs its credential.")
            if (case == "classical_only" and not rules.forbid_classical or case == "forbidden_group" and not forbidden_groups(rules)
                    or case == "forbidden_signature" and not rules.schemes):
                raise ValueError(f"The {policy} policy in [targets.{key}] permits what {case} offers.")
        probe = t.get("probe", "tls")
        if probe not in ("tls", "http"):
            raise ValueError(f"Choose probe = \"tls\" or probe = \"http\" in [targets.{key}] for servers that refuse in HTTP.")
        ca = file(t["ca"]) if "ca" in t else None
        out[key] = Target(host, port, name(t.get("server_name", host)), addresses, policy, ca, tuple(cases), client, credentials, probe)
    return out, digest


def _missing_target(target_id, found, path):
    configured = ", ".join(sorted(found)) or "none"
    return f"Unknown Challenge target {target_id!r} in {path} (configured: {configured})."


def cases(path, target_id):
    found, digest = scoped(path)
    if target_id not in found:
        raise Refused("out_of_scope", detail=_missing_target(target_id, found, path))
    t = found[target_id]
    return verdict("OK", "Scoped Challenge cases returned.", target_id=target_id, scope_digest=digest, policy=t.policy,
                   port=t.port, addresses=list(t.addresses),
                   items=[{"case_id": c, "description": CASES[c], "expected": "REFUSED"} for c in t.cases])


def approve(home, scope, target_id, minutes=30, runs=1, now=None):
    found, digest = targets(scope)
    if target_id not in found:
        raise ValueError(_missing_target(target_id, found, scope))
    if type(minutes) is not int or not 1 <= minutes <= 1440 or type(runs) is not int or not 1 <= runs <= 20:
        raise ValueError("Approve 1 to 1440 minutes and 1 to 20 runs.")
    record = {"target": target_id, "scope_digest": digest, "expires": (time.time() if now is None else now) + minutes * 60, "runs": runs}
    Path(home).mkdir(parents=True, exist_ok=True)
    with locked(home, ".challenge-approvals.lock"):
        write(Path(home) / "challenge-approvals" / f"{target_id}.json", json.dumps(record).encode(), secret=True)
    return record


def consume(home, target_id, digest):
    path = Path(home) / "challenge-approvals" / f"{target_id}.json"
    with locked(home, ".challenge-approvals.lock"):  # a new approval written between the read and the write is not lost
        try:
            record = json.loads(path.read_bytes()) if path.is_file() and not path.is_symlink() else None
        except (OSError, ValueError):
            record = None
        if (not isinstance(record, dict) or record.get("target") != target_id or record.get("scope_digest") != digest
                or not isinstance(record.get("expires"), (int, float)) or record["expires"] <= time.time()
                or type(record.get("runs")) is not int or record["runs"] < 1):
            raise Refused("needs_approval")
        if record["runs"] == 1:
            path.unlink()
        else:
            write(path, json.dumps(record | {"runs": record["runs"] - 1}).encode(), secret=True)


def stranger(control, folder):
    """A client credential with the operator's subject, from a throwaway issuer the server has never seen."""
    subject = x509.load_pem_x509_certificate(control.read_bytes()).subject
    algorithm = algorithm_of(x509.load_pem_x509_certificate(control.read_bytes()).public_key())
    key = generate(algorithm) if algorithm else ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    issuer = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "QVerify untrusted issuer")])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.CLIENT_AUTH]), False)
            .sign(key, None if algorithm else hashes.SHA256()))
    (folder / "stranger.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder / "stranger.key").write_bytes(key_pem(key))
    return folder / "stranger.pem", folder / "stranger.key"


def offer(target, case, rules, folder):
    if case == "classical_only":
        return verify.CLASSICAL, None, target.client
    if case == "forbidden_group":
        return forbidden_groups(rules), None, target.client
    if case == "forbidden_signature":
        return rules.groups, CLASSICAL_SIGNATURES, target.client
    if case == "missing_client_certificate":
        return rules.groups, None, None
    if case == "untrusted_client_certificate":
        return rules.groups, None, stranger(target.client[0], folder)
    return rules.groups, None, target.credentials[case]


def scoped(scope):
    """The scope's targets, with a scope that cannot be read or used refused in words an assistant can pass on."""
    try:
        return targets(scope)
    except Refused:
        raise
    except (OSError, ValueError, TypeError) as error:
        raise Refused("scope_invalid", detail=str(error)) from None


def preflight(target):
    """Load every credential the run will present and the trust anchors, so an unusable one stops it before the first test."""
    pairs = ([target.client] if target.client else []) + list(target.credentials.values())
    for cert, key in pairs:
        try:
            openssl.Context(False, "X25519MLKEM768", cert=cert, key=key).close()
        except (openssl.TLSError, OSError, ValueError) as error:
            raise Refused("scope_invalid", detail=f"QVerify cannot load {Path(cert).name} with {Path(key).name}: {error}") from None
    if target.ca:
        try:
            openssl.Context(False, "X25519MLKEM768", ca=target.ca).close()
        except (openssl.TLSError, OSError, ValueError) as error:
            raise Refused("scope_invalid", detail=f"QVerify cannot load the trust anchors in {target.ca.name}: {error}") from None


def run(home, scope, target_id, approved=True):
    """Run every scoped case against one target. Each test is audited before it is sent; a failed audit write stops the run."""
    home = Path(home)
    home.mkdir(parents=True, exist_ok=True)
    with locked(home, ".challenge.lock"):
        found, digest = scoped(scope)
        if target_id not in found:
            raise Refused("out_of_scope", detail=_missing_target(target_id, found, scope))
        t = found[target_id]
        marker = home / "challenge-last" / target_id
        if marker.is_file() and time.time() - marker.stat().st_mtime < COOLDOWN:
            raise Refused("cooldown", detail=f"Wait for the {COOLDOWN} second per-target cooldown.")
        if openssl.available() is not None:
            return finish(t.policy, [check("tls", "UNSUPPORTED", "OpenSSL 3.5 or newer is required.")], mode="challenge",
                          target_id=target_id, address=t.addresses[0], port=t.port, server_name=t.server_name, scope_digest=digest)
        preflight(t)  # before an approval is spent, the cooldown starts or anything is logged as sent
        with tempfile.TemporaryDirectory(prefix="qverify-challenge-") as temp:
            folder = Path(temp)
            try:
                ca = t.ca or tls.public_roots(folder / "roots.pem")
            except (OSError, openssl.TLSError, ValueError):
                return finish(t.policy, [check("trust", "INCONCLUSIVE", "Configured trust anchors are unavailable.")], mode="challenge",
                              target_id=target_id, address=t.addresses[0], port=t.port, server_name=t.server_name, scope_digest=digest)
            if not approved:
                consume(home, target_id, digest)
            write(marker, b"")
            run_id = uuid.uuid4().hex
            rules, address = verify.POLICIES[t.policy], t.addresses[0]
            ip = ipaddress.ip_address(address)
            route = (socket.AF_INET6 if ip.version == 6 else socket.AF_INET, socket.SOCK_STREAM, 0, (address, t.port))
            endpoint = verify.Endpoint(t.host, t.port, t.server_name, t.ca, addresses=t.addresses)
            settle = SETTLE if t.client else 0.0
            audit = home / "challenge-audit.jsonl"

            def send(case, groups, schemes, credential):
                event = {"run_id": run_id, "target": target_id, "address": address, "port": t.port, "case": case, "scope_digest": digest}
                append(audit, json.dumps(event | {"event": "send", "time": time.time()}))
                decision, alert = verify.outcome(endpoint, route, ca, groups, schemes, *(credential or (None, None)), settle=settle,
                                                 http=t.server_name if t.probe == "http" else None)
                append(audit, json.dumps(event | {"event": "result", "time": time.time(), "decision": decision}))
                return decision, alert

            decision, _ = send("positive_control", rules.groups, None, t.client)
            checks = [check("positive_control", "PASS" if decision == "ACCEPTED" else "INCONCLUSIVE",
                            "The policy's own offer must work before a refusal can be attributed.", decision=decision)]
            for case in t.cases:
                if decision != "ACCEPTED":
                    checks.append(check(case, "INCONCLUSIVE", "Not sent: the positive control did not complete."))
                    continue
                groups, schemes, credential = offer(t, case, rules, folder)
                result, alert = send(case, groups, schemes, credential)
                if credential and alert == "certificate required":
                    checks.append(check(case, "INCONCLUSIVE", "The certificate was not sent: a signature list rules out its key "
                                        "type, so the refusal says nothing about this case.", decision="UNKNOWN"))
                    continue
                status = {"REFUSED": "PASS", "ACCEPTED": "FAIL"}.get(result, "INCONCLUSIVE")
                reason = {"PASS": "The server refused the test with a TLS alert or a refusing HTTP status.",
                          "FAIL": "The server accepted the test.",
                          "INCONCLUSIVE": "The connection ended without an attributable TLS alert."}[status]
                checks.append(check(case, status, reason, decision=result, **({"alert": alert} if alert else {})))
        report = finish(t.policy, checks, mode="challenge", run_id=run_id, target_id=target_id, address=address, port=t.port,
                        server_name=t.server_name, scope_digest=digest)
        write(home / "challenge-reports" / f"{run_id}.json", json.dumps(report, ensure_ascii=True).encode(), secret=True)
        return report


def read_result(home, run_id):
    path = Path(home) / "challenge-reports" / f"{run_id}.json"
    if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id) or not path.is_file() or path.is_symlink():
        raise Refused("unknown_id", detail=f"No saved Challenge report for run ID {run_id!r} in {Path(home) / 'challenge-reports'}.")
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ValueError(f"Saved Challenge report {path.name} is damaged and cannot be read.") from None
    if not isinstance(report, dict) or not isinstance(report.get("verdict"), str) or not isinstance(report.get("summary"), str):
        raise ValueError(f"Saved Challenge report {path.name} is damaged and cannot be read.")
    return report
