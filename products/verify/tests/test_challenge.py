import datetime as dt
import json
import os
import socket
import threading
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from acxelin_core import openssl
from acxelin_verify import challenge
from acxelin_verify.service import Service

pytestmark = pytest.mark.skipif(openssl.available() is not None, reason="requires OpenSSL 3.5+")
NOW = dt.datetime.now(dt.timezone.utc)


def certificate(path, name, key, issuer, issuer_key, ca=False, usage=None, days=(-1, 2)):
    builder = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
               .issuer_name(issuer).public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(NOW + dt.timedelta(days=days[0])).not_valid_after(NOW + dt.timedelta(days=days[1]))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True))
    if usage == "server":
        builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False).add_extension(
            x509.SubjectAlternativeName([x509.DNSName("lab.test")]), False)
    elif usage == "client":
        builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False)
    cert = builder.sign(issuer_key, hashes.SHA256())
    path.with_suffix(".pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    path.with_suffix(".key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                           serialization.NoEncryption()))
    return cert


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")
    root_key = ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Lab root")])
    certificate(d / "ca", "Lab root", root_key, root_name, root_key, ca=True)
    certificate(d / "server", "lab.test", mldsa.MLDSA65PrivateKey.generate(), root_name, root_key, usage="server")
    certificate(d / "fallback", "lab.test", ec.generate_private_key(ec.SECP256R1()), root_name, root_key, usage="server")
    certificate(d / "client", "operator", ec.generate_private_key(ec.SECP256R1()), root_name, root_key, usage="client")
    certificate(d / "pqclient", "operator", mldsa.MLDSA65PrivateKey.generate(), root_name, root_key, usage="client")
    certificate(d / "expired", "operator", ec.generate_private_key(ec.SECP256R1()), root_name, root_key, usage="client", days=(-9, -2))
    return d


class Lab:
    """A TLS 1.3 server on loopback that answers every connection until closed."""

    def __init__(self, context, http=False):
        self.context, self.connections, self.http = context, 0, http
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                raw, _ = self.listener.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self.answer, args=(raw,), daemon=True).start()

    def answer(self, raw):
        try:
            with self.context.wrap(raw, timeout=4) as conn:
                request = conn.recv(timeout=challenge.SETTLE + 2)
                if self.http and request:
                    conn.sendall(b"HTTP/1.1 204 No Content\r\n\r\n" if conn.peer_certificate() else
                                 b"HTTP/1.1 400 Bad Request\r\n\r\nNo required SSL certificate was sent")
        except (OSError, openssl.TLSError):
            pass

    def close(self):
        self.listener.close()
        self.context.close()


@pytest.fixture
def correct(pki):
    lab = Lab(openssl.Context(True, "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024", cert=pki / "server.pem",
                              key=pki / "server.key", ca=pki / "ca.pem", require_client_cert=True))
    yield lab
    lab.close()


@pytest.fixture
def misconfigured(pki):
    lab = Lab(openssl.Context(True, "X25519MLKEM768:MLKEM1024:X25519", cert=pki / "server.pem", key=pki / "server.key",
                              fallback=(pki / "fallback.pem", pki / "fallback.key"), verify=False))
    yield lab
    lab.close()


CASES = ["classical_only", "forbidden_group", "forbidden_signature", "missing_client_certificate",
         "untrusted_client_certificate", "expired_client_certificate"]


def scope(path, pki, port, cases=CASES, client="client", **extra):
    lines = ["[targets.lab]", 'host = "lab.test"', f"port = {port}", 'addresses = ["127.0.0.1"]', 'policy = "strict"',
             f'ca = "{(pki / "ca.pem").as_posix()}"', f"cases = {json.dumps(cases)}",
             f'client = {{ cert = "{(pki / f"{client}.pem").as_posix()}", key = "{(pki / f"{client}.key").as_posix()}" }}']
    lines += [f"{k} = {v}" for k, v in extra.items()]
    lines += ["[targets.lab.credentials]",
              f'expired_client_certificate = {{ cert = "{(pki / "expired.pem").as_posix()}", key = "{(pki / "expired.key").as_posix()}" }}']
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    if os.name != "nt":
        path.chmod(0o600)
    return path


def run(tmp_path, pki, lab, cases=CASES):
    home = tmp_path / "home"
    return challenge.run(home, scope(tmp_path / "scope.toml", pki, lab.port, cases), "lab"), home


def verdicts(report):
    return {c["check"]: c["verdict"] for c in report["checks"]}


def test_a_correct_server_refuses_every_case(tmp_path, pki, correct):
    report, home = run(tmp_path, pki, correct)
    assert verdicts(report) == {"positive_control": "PASS", **dict.fromkeys(CASES, "PASS")}, report
    assert report["verdict"] == "PASS"
    refused = {c["check"]: c for c in report["checks"]}
    assert refused["classical_only"]["decision"] == "REFUSED" and refused["classical_only"]["alert"] == "handshake failure"
    assert refused["missing_client_certificate"]["alert"] == "certificate required"
    assert refused["expired_client_certificate"]["alert"] == "certificate expired"
    assert challenge.read_result(home, report["run_id"]) == report


def test_a_misconfigured_server_fails_every_case(tmp_path, pki, misconfigured):
    report, _ = run(tmp_path, pki, misconfigured)
    assert verdicts(report) == {"positive_control": "PASS", **dict.fromkeys(CASES, "FAIL")}, report
    assert report["verdict"] == "FAIL"
    assert all(c["decision"] == "ACCEPTED" for c in report["checks"] if c["check"] != "positive_control")


def test_without_a_working_positive_control_no_case_is_attributed(tmp_path, pki):
    with socket.socket() as closed:
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
    report = challenge.run(tmp_path / "home", scope(tmp_path / "scope.toml", pki, port), "lab")
    assert report["verdict"] == "INCONCLUSIVE"
    assert set(verdicts(report).values()) == {"INCONCLUSIVE"}


def test_every_test_is_audited_before_it_is_sent(tmp_path, pki, correct):
    report, home = run(tmp_path, pki, correct, ["classical_only"])
    events = [json.loads(line) for line in (home / "challenge-audit.jsonl").read_text(encoding="utf-8").splitlines()]
    sent = [e for e in events if e["event"] == "send"]
    assert [e["case"] for e in sent] == ["positive_control", "classical_only"]
    assert all(e["address"] == "127.0.0.1" and e["target"] == "lab" and e["run_id"] == report["run_id"] for e in sent)
    assert [e["event"] for e in events] == ["send", "result", "send", "result"]


def test_an_unwritable_audit_log_stops_the_run_before_any_connection(tmp_path, pki, correct):
    home = tmp_path / "home"
    (home / "challenge-audit.jsonl").mkdir(parents=True)
    with pytest.raises(OSError):
        challenge.run(home, scope(tmp_path / "scope.toml", pki, correct.port), "lab")
    assert correct.connections == 0


def test_a_run_too_soon_after_the_last_is_refused(tmp_path, pki, correct):
    run(tmp_path, pki, correct, ["classical_only"])
    before = correct.connections
    with pytest.raises(ValueError, match="cooldown"):
        challenge.run(tmp_path / "home", tmp_path / "scope.toml", "lab")
    assert correct.connections == before


@pytest.mark.parametrize("change,message", [
    ({"addresses": "[]"}, "addresses"),
    ({"cases": '["drop_tables"]'}, "case"),
    ({"policy": '"observe"'}, "policy"),
    ({"host": '"*.lab.test"'}, "name"),
])
def test_scope_must_be_exact(tmp_path, pki, change, message):
    path = scope(tmp_path / "scope.toml", pki, 443)
    text = path.read_text(encoding="utf-8")
    for key, value in change.items():
        text = "\n".join(f"{key} = {value}" if line.startswith(key + " =") else line for line in text.splitlines())
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        challenge.targets(path)


def test_supplied_credential_cases_need_the_credential(tmp_path, pki):
    path = scope(tmp_path / "scope.toml", pki, 443, ["revoked_client_certificate"])
    with pytest.raises(ValueError, match="credential"):
        challenge.targets(path)


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_a_scope_others_can_write_is_refused(tmp_path, pki):
    path = scope(tmp_path / "scope.toml", pki, 443)
    path.chmod(0o666)
    with pytest.raises(ValueError, match="only writer"):
        challenge.targets(path)


def test_an_address_outside_the_scope_is_never_contacted(tmp_path, pki, correct):
    path = scope(tmp_path / "scope.toml", pki, correct.port)
    path.write_text(path.read_text(encoding="utf-8").replace('["127.0.0.1"]', '["127.0.0.2"]'), encoding="utf-8")
    report = challenge.run(tmp_path / "home", path, "lab")
    assert report["verdict"] == "INCONCLUSIVE" and correct.connections == 0


def mcp(tmp_path, pki, lab):
    home = tmp_path / "home"
    scope(home.parent / "scope.toml", pki, lab.port, ["classical_only"])
    return Service({}, {}, home, challenge_scope=home.parent / "scope.toml"), home


def test_mcp_runs_need_a_human_approval(tmp_path, pki, correct):
    service, home = mcp(tmp_path, pki, correct)
    denied = service.gated()("challenge_run", {"target_id": "lab"})
    assert denied["verdict"] == "DENIED" and correct.connections == 0
    challenge.approve(home, service.challenge_scope, "lab", minutes=10, runs=1)
    assert service.gated()("challenge_run", {"target_id": "lab"})["verdict"] == "PASS"
    assert not list((home / "challenge-approvals").iterdir()), "an approval covers the runs it names and no more"


def test_an_approval_lapses_with_time_or_a_changed_scope(tmp_path, pki, correct):
    service, home = mcp(tmp_path, pki, correct)
    challenge.approve(home, service.challenge_scope, "lab", minutes=10, runs=5)
    service.challenge_scope.write_text(service.challenge_scope.read_text(encoding="utf-8").replace("strict", "cnsa2"), encoding="utf-8")
    assert service.gated()("challenge_run", {"target_id": "lab"})["verdict"] == "DENIED"
    scope(service.challenge_scope, pki, correct.port, ["classical_only"])
    challenge.approve(home, service.challenge_scope, "lab", minutes=10, runs=5, now=time.time() - 3600)
    assert service.gated()("challenge_run", {"target_id": "lab"})["verdict"] == "DENIED"
    assert correct.connections == 0


def test_tools_cannot_name_hosts_or_widen_scope(tmp_path, pki, correct):
    service, home = mcp(tmp_path, pki, correct)
    challenge.approve(home, service.challenge_scope, "lab", minutes=10, runs=5)
    invoke = service.gated()
    for args in ({"target_id": "lab", "host": "10.0.0.1"}, {"target_id": "../scope"}, {"target_id": "evil.example.com"}, {}):
        assert invoke("challenge_run", args)["verdict"] == "DENIED"
    assert correct.connections == 0


def test_challenge_run_is_announced_as_destructive():
    from acxelin_verify.cli import tool_specs

    specs = tool_specs(("challenge_run", "challenge_cases", "challenge_result"))
    assert specs["challenge_run"]["annotations"].destructive_hint is True
    assert specs["challenge_run"]["annotations"].read_only_hint is False
    assert specs["challenge_cases"]["annotations"].read_only_hint is True


def test_the_command_line_runs_without_an_mcp_approval(tmp_path, pki, correct, capsys):
    from acxelin_verify.cli import main

    service, home = mcp(tmp_path, pki, correct)
    assert main(["--home", str(home), "--scope", str(service.challenge_scope), "challenge-run", "lab", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "PASS"


@pytest.fixture
def application_mtls(pki):
    """Checks client certificates in the application, as nginx does: the TLS handshake completes and HTTP says 400."""
    lab = Lab(openssl.Context(True, "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024", cert=pki / "server.pem",
                              key=pki / "server.key", ca=pki / "ca.pem", request_client_cert=True), http=True)
    yield lab
    lab.close()


def test_application_level_refusal_counts_only_with_the_http_probe(tmp_path, pki, application_mtls):
    client = ["missing_client_certificate"]
    plain = challenge.run(tmp_path / "a", scope(tmp_path / "a.toml", pki, application_mtls.port, client), "lab")
    assert verdicts(plain)["missing_client_certificate"] == "FAIL"
    probed = challenge.run(tmp_path / "b", scope(tmp_path / "b.toml", pki, application_mtls.port, client, probe='"http"'), "lab")
    assert verdicts(probed) == {"positive_control": "PASS", "missing_client_certificate": "PASS"}, probed
    assert probed["checks"][1]["alert"] == "http 400"


def test_probe_must_be_known(tmp_path, pki):
    with pytest.raises(ValueError, match="probe"):
        challenge.targets(scope(tmp_path / "scope.toml", pki, 443, probe='"smtp"'))


def test_a_certificate_the_server_never_received_is_not_counted_as_refused(tmp_path, pki):
    """A strict server's signature list can rule out the client's key type, so the client sends no certificate at all."""
    lab = Lab(openssl.Context(True, "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024", "mldsa65:mldsa87:ecdsa_secp256r1_sha256",
                              cert=pki / "server.pem", key=pki / "server.key", ca=pki / "ca.pem", require_client_cert=True))
    try:
        report = challenge.run(tmp_path / "home", scope(tmp_path / "scope.toml", pki, lab.port, ["missing_client_certificate",
                                                                                                  "expired_client_certificate"]), "lab")
        assert verdicts(report)["missing_client_certificate"] == "PASS"
        assert verdicts(report)["expired_client_certificate"] == "PASS"
    finally:
        lab.close()
    lab = Lab(openssl.Context(True, "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024", "mldsa65:mldsa87",
                              cert=pki / "server.pem", key=pki / "server.key", ca=pki / "ca.pem", require_client_cert=True))
    try:
        report = challenge.run(tmp_path / "home2", scope(tmp_path / "scope2.toml", pki, lab.port, ["expired_client_certificate"],
                                                         client="pqclient"), "lab")
        assert report["checks"][0]["verdict"] == "PASS", report
        expired = report["checks"][1]
        assert expired["verdict"] == "INCONCLUSIVE" and "not sent" in expired["reason"], report
    finally:
        lab.close()


def test_a_signature_case_whose_certificate_was_never_sent_is_not_a_pass(tmp_path, pki):
    """Classical-only signatures stop an ML-DSA client signing, so the server's certificate required refuses nothing tested."""
    lab = Lab(openssl.Context(True, "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024", cert=pki / "fallback.pem",
                              key=pki / "fallback.key", ca=pki / "ca.pem", require_client_cert=True))
    try:
        report = challenge.run(tmp_path / "home", scope(tmp_path / "scope.toml", pki, lab.port, ["forbidden_signature"],
                                                        client="pqclient"), "lab")
    finally:
        lab.close()
    assert report["checks"][0]["verdict"] == "PASS", report
    signature = report["checks"][1]
    assert signature["verdict"] == "INCONCLUSIVE" and "not sent" in signature["reason"], report


def test_mcp_cannot_supply_its_own_scope_digest(tmp_path, pki, correct):
    from acxelin_verify.cli import tool_specs

    service, home = mcp(tmp_path, pki, correct)
    challenge.approve(home, service.challenge_scope, "lab", minutes=10, runs=5)
    current = challenge.cases(service.challenge_scope, "lab")["scope_digest"]
    assert list(tool_specs(("challenge_run",))["challenge_run"]["input_schema"]["properties"]) == ["target_id"]
    assert service.gated()("challenge_run", {"target_id": "lab", "scope_digest": current})["verdict"] == "DENIED"
    with pytest.raises(ValueError, match="declared"):
        service.call("challenge_run", {"target_id": "lab", "scope_digest": current})
    assert correct.connections == 0


def test_an_approval_is_bound_to_the_scope_by_sha384(tmp_path, pki):
    import hashlib
    path = scope(tmp_path / "scope.toml", pki, 443)
    record = challenge.approve(tmp_path / "home", path, "lab")
    assert record["scope_digest"] == hashlib.sha384(path.read_bytes()).hexdigest()


def test_the_inventory_explains_policies_and_lists_challenge_targets(tmp_path, pki, correct):
    service, _ = mcp(tmp_path, pki, correct)
    out = service.gated()("verify_inventory", {})
    assert set(out["policy_descriptions"]) == {"observe", "transition", "strict", "cnsa2"} and "ML-KEM-1024" in out["policy_descriptions"]["cnsa2"]
    target, = out["challenge_targets"]
    assert (target["target_id"], target["addresses"], target["port"], target["policy"]) == ("lab", ["127.0.0.1"], correct.port, "strict")


def test_challenge_run_is_offered_over_mcp_and_refusals_say_why(tmp_path, pki, correct):
    from acxelin_verify.cli import MCP_TOOLS, tool_specs
    assert "challenge_run" in MCP_TOOLS and tool_specs(MCP_TOOLS)["challenge_run"]["annotations"].destructive_hint is True
    service, home = mcp(tmp_path, pki, correct)
    invoke = service.gated()
    assert invoke("challenge_run", {"target_id": "lab"})["reason"] == "needs_approval"
    assert invoke("challenge_run", {"target_id": "elsewhere"})["reason"] == "out_of_scope"
    assert invoke("challenge_run", {"target_id": "lab", "host": "8.8.8.8"})["reason"] == "malformed"
    assert invoke("verify_endpoint", {"endpoint_id": "nope", "policy_id": "strict"})["reason"] == "unknown_id"
    assert correct.connections == 0


def test_policy_descriptions_follow_the_policies_and_a_broken_scope_is_reported(tmp_path, pki, correct):
    service, _ = mcp(tmp_path, pki, correct)
    out = service.gated()("verify_inventory", {})
    assert "pure ML-KEM" not in out["policy_descriptions"]["strict"] and "X25519MLKEM768" in out["policy_descriptions"]["strict"]
    assert out["challenge_scope"] == "ok"
    service.challenge_scope.write_text("[targets.lab]\npolicy = ['strict']\n", encoding="utf-8")
    broken = service.gated()("verify_inventory", {})
    assert broken["verdict"] == "OK" and broken["challenge_scope"] == "invalid" and broken["challenge_targets"] == []
    missing = Service({}, {}, tmp_path / "other").gated()("verify_inventory", {})
    assert missing["challenge_scope"] == "not configured"


def test_what_the_battery_asked_for(tmp_path, pki, correct):
    """From the prompt battery: unconfigured hosts and unknown runs say unknown_id, past runs can be found, refusals guide."""
    service, home = mcp(tmp_path, pki, correct)
    invoke = service.gated()
    assert invoke("verify_endpoint", {"endpoint_id": "example.org", "policy_id": "transition"})["reason"] == "unknown_id"
    assert invoke("verify_result", {"run_id": "cloudflare"})["reason"] == "unknown_id"
    assert invoke("challenge_result", {"run_id": "f" * 32})["reason"] == "unknown_id"
    extra = invoke("verify_endpoint", {"endpoint_id": "google", "policy_id": "transition", "host": "8.8.8.8"})
    assert extra["reason"] == "malformed" and extra["expected_fields"] == ["endpoint_id", "policy_id"] and "8.8.8.8" not in str(extra)
    assert "challenge-approve" in invoke("challenge_run", {"target_id": "lab"})["summary"]
    report = {"verdict": "FAIL", "run_id": "a" * 32, "inventory_id": "cloudflare", "policy": "cnsa2", "time": "2026-12-01T10:00:00+00:00"}
    (home / "reports").mkdir(parents=True, exist_ok=True)
    (home / "reports" / ("a" * 32 + ".json")).write_text(json.dumps(report), encoding="utf-8")
    recent = invoke("verify_inventory", {})
    assert recent["recent_runs"] == [{k: report[k] for k in ("run_id", "inventory_id", "policy", "verdict", "time")}]
    assert "classical-only clients allowed" in recent["policy_descriptions"]["transition"]


def test_a_host_that_is_no_dns_name_makes_the_scope_invalid_not_an_error(tmp_path, pki, correct):
    """A typo in the scope's host must be a refusal an operator can read, never an exception that hides the whole inventory."""
    service, home = mcp(tmp_path, pki, correct)
    service.challenge_scope.write_text(service.challenge_scope.read_text(encoding="utf-8").replace('"lab.test"', '"bad_name"'),
                                       encoding="utf-8")
    with pytest.raises(ValueError):
        challenge.targets(service.challenge_scope)
    invoke = service.gated()
    out = invoke("verify_inventory", {})
    assert out["verdict"] == "OK" and out["challenge_scope"] == "invalid"
    assert invoke("challenge_cases", {"target_id": "lab"})["reason"] == "scope_invalid"


@pytest.mark.parametrize("broken", ["missing", "garbage"])
def test_an_unusable_credential_stops_a_run_before_any_test_audit_line_or_approval(tmp_path, pki, correct, broken):
    """A scope naming a key that is missing or cannot be loaded is refused before anything is sent, audited as sent, or spent."""
    service, home = mcp(tmp_path, pki, correct)
    bad = tmp_path / "bad.key"
    if broken == "garbage":
        bad.write_text("not a key", encoding="utf-8")
    service.challenge_scope.write_text(service.challenge_scope.read_text(encoding="utf-8").replace(
        (pki / "client.key").as_posix(), bad.as_posix()), encoding="utf-8")
    if broken == "missing":
        with pytest.raises(ValueError, match="does not exist"):  # the operator learns at approval time
            challenge.approve(home, service.challenge_scope, "lab", minutes=10, runs=1)
    else:
        challenge.approve(home, service.challenge_scope, "lab", minutes=10, runs=1)
    out = service.gated()("challenge_run", {"target_id": "lab"})
    assert out["verdict"] == "DENIED" and out["reason"] == "scope_invalid"
    assert correct.connections == 0
    assert not (home / "challenge-audit.jsonl").exists(), "nothing may be logged as sent"
    if broken == "garbage":
        assert list((home / "challenge-approvals").iterdir()), "the approval is still there for the fixed scope"


def test_a_run_inside_the_cooldown_says_so_and_keeps_the_approval(tmp_path, pki, correct):
    service, home = mcp(tmp_path, pki, correct)
    challenge.approve(home, service.challenge_scope, "lab", minutes=10, runs=2)
    invoke = service.gated()
    assert invoke("challenge_run", {"target_id": "lab"})["verdict"] == "PASS"
    again = invoke("challenge_run", {"target_id": "lab"})
    assert again["verdict"] == "DENIED" and again["reason"] == "cooldown"
    assert json.loads((home / "challenge-approvals" / "lab.json").read_text())["runs"] == 1


def test_reads_are_not_held_back_by_the_budget_for_tools_that_send_traffic(tmp_path, pki, correct):
    """Tools that contact hosts share a small per-minute budget; reading the inventory and saved results does not spend it."""
    service, _ = mcp(tmp_path, pki, correct)
    invoke = service.gated()
    sending = [invoke("verify_endpoint", {"endpoint_id": "nope", "policy_id": "strict"}) for _ in range(13)]
    assert [s["verdict"] for s in sending[:12]] == ["DENIED"] * 12
    assert sending[12]["verdict"] == "RATE_LIMITED" and 0 < sending[12]["retry_after"] <= 60
    assert all(invoke("verify_inventory", {})["verdict"] == "OK" for _ in range(20))
    assert invoke("verify_result", {"run_id": "0" * 32})["reason"] == "unknown_id"


def test_an_argument_of_the_wrong_type_is_malformed(tmp_path, pki, correct):
    service, _ = mcp(tmp_path, pki, correct)
    out = service.gated()("verify_endpoint", {"endpoint_id": 5, "policy_id": "strict"})
    assert out["reason"] == "malformed" and out["expected_fields"] == ["endpoint_id", "policy_id"]
