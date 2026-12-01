import datetime as dt
import asyncio
import http.client
import importlib.util
import json
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from acxelin_core import openssl, tls
from acxelin_core.pki import CA
from acxelin_core.pki.ocsp import respond
from acxelin_verify import verification as verify


def test_stdio_exposes_inventory_and_blocks_unlisted_calls(tmp_path, monkeypatch):
    pytest.importorskip("mcp")
    from acxelin_core import mcp_support
    from acxelin_verify import cli
    from acxelin_verify.service import Service

    service = Service({"operator-endpoint": object()}, {"operator-credential": object()}, tmp_path)

    def capture(name, specs, invoke, **server):
        assert specs["challenge_run"]["annotations"].destructive_hint is True
        assert server["instructions"] == cli.INSTRUCTIONS and server["title"] == "Acxelin QVerify"
        inventory = invoke("verify_inventory", {})
        assert inventory["endpoints"] == ["operator-endpoint"]
        assert inventory["credentials"] == ["operator-credential"]
        assert inventory["policies"] == list(verify.POLICIES)
        assert invoke("verify_inventory", {"host": "other.invalid"})["verdict"] == "DENIED"
        assert invoke("challenge_run", {"target_id": "lab"})["verdict"] == "DENIED"

    monkeypatch.setattr(mcp_support, "stdio_server", capture)
    monkeypatch.setattr(mcp_support, "run_stdio", lambda _: None)
    assert cli.mcp(service) == 0


@pytest.fixture
def credentials(tmp_path):
    now = dt.datetime.now(dt.timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    ca_key = ec.generate_private_key(ec.SECP256R1())
    san = x509.DNSName("localhost")
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "root")])
    def builder(subject, public_key):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(name).public_key(public_key)
                .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=2))
                .not_valid_after(now + dt.timedelta(days=2)))
    root = (builder(name, ca_key.public_key()).add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
            .sign(ca_key, hashes.SHA256()))
    leaf = (builder(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]), key.public_key())
            .add_extension(x509.SubjectAlternativeName([san]), False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
            .sign(ca_key, hashes.SHA256()))
    ca, cert, private = [tmp_path / f for f in ("ca.pem", "cert.pem", "key.pem")]
    ca.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    cert.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return ca, cert, private


@pytest.mark.skipif(openssl.available() is not None, reason="requires OpenSSL 3.5+")
def test_ordinary_hybrid_and_classical_observations(credentials):
    ca, cert, key = credentials
    policy = tls.Policy("fixture", "X25519MLKEM768:X25519", None, "TLS_AES_128_GCM_SHA256")
    ctx = tls.server_context(policy, cert, key)
    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as pool:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(8)
        def serve():
            for _ in range(3):
                raw, _ = listener.accept()
                try:
                    with ctx.wrap(raw, timeout=4):
                        pass
                except openssl.TLSError:
                    pass  # a client that hangs up after its Finished can reset the socket first on Windows
        server = pool.submit(serve)
        try:
            target = verify.Endpoint("127.0.0.1", listener.getsockname()[1], "localhost", ca, addresses=("127.0.0.1",))
            report = verify.endpoint_report(target, "transition")
            checks = {c["check"]: c for c in report["checks"]}
            assert checks["trust"]["verdict"] == "PASS"
            assert checks["group"]["verdict"] == "PASS"
            assert checks["classical_exposure"]["accepted"] is True
            assert report["tls"]["signature"].lower() == "ecdsa_secp256r1_sha256"
            assert report["verdict"] == "PASS"
        finally:
            listener.close()
            ctx.close()
        server.result()


def test_offline_credentials_check_identity_and_match(credentials):
    ca, cert, key = credentials
    bundle = verify.Credential(cert, ca, "server", "localhost", key)
    assert verify.credential_report(bundle, "observe")["verdict"] == "PASS"
    bad = verify.Credential(cert, ca, "server", "elsewhere.example", key)
    assert verify.credential_report(bad, "observe")["verdict"] == "FAIL"
    private = ec.generate_private_key(ec.SECP256R1())
    other = cert.with_name("other-key.pem")
    other.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    mismatched = verify.credential_report(verify.Credential(cert, ca, "server", "localhost", other), "observe")
    assert next(c for c in mismatched["checks"] if c["check"] == "key_match")["verdict"] == "FAIL"


def test_revocation_evidence_must_be_authenticated_and_fresh(tmp_path):
    ca = CA.init(tmp_path / "ca", "Verify scenario root")
    directory, record = ca.issue("fixture.example", "server")
    leaf = x509.load_pem_x509_certificate((directory / "cert.pem").read_bytes())
    result = {"chain": [leaf, ca.cert], "staple": None}
    assert verify.revocation(result, True)["verdict"] == "INCONCLUSIVE"
    result["staple"] = respond(ca, leaf)
    assert verify.revocation(result, True)["verdict"] == "PASS"
    ca.revoke(record.serial)
    result["staple"] = respond(ca, leaf)
    assert verify.revocation(result, True)["verdict"] == "FAIL"


def test_inventory_rejects_path_and_host_overrides(tmp_path, monkeypatch):
    from acxelin_verify.service import Service

    app = Service({}, {}, tmp_path)
    monkeypatch.setattr(verify, "endpoint_report", lambda *a: pytest.fail("unauthorized network access"))
    with pytest.raises(ValueError):
        app.call("verify_endpoint", {"endpoint_id": "host.invalid", "policy_id": "observe"})
    with pytest.raises(ValueError):
        app.call("verify_endpoint", {"endpoint_id": "host.invalid", "policy_id": "observe", "host": "localhost"})
    with pytest.raises(ValueError):
        app.call("verify_result", {"run_id": str(Path("..") / "private")})


def test_dns_change_to_private_address_is_refused(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [
        (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", 443)),
    ])
    with pytest.raises(ValueError):
        verify.resolve(verify.Endpoint("public.example", 443, "public.example"))


def test_console_and_stdio_agree_and_enforce_separate_access(credentials, tmp_path):
    from acxelin_core.console import serve
    from acxelin_verify.console import build
    from acxelin_verify.service import Service, load

    ca, cert, key = credentials
    config = tmp_path / "verify.toml"
    config.write_text(f"""[credentials.fixture]
purpose = "server"
identity = "localhost"
ca = "{ca.name}"
cert = "{cert.name}"
key = "{key.name}"
""", encoding="utf-8")
    home = tmp_path / "home"
    endpoints, creds, revision = load(config)
    app = build(Service(endpoints, creds, home, revision))
    assert b"brandbar" in app.html and b"Host Grotesk" in app.html and b"<!--LOGO-->" not in app.html
    server = serve(app)
    port = server.server_address[1]

    def request(method, path, body=None, **headers):
        with_headers = {"Content-Type": "application/json"} | headers
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request(method, "/api/" + path, json.dumps(body) if body is not None else None, with_headers)
            answer = conn.getresponse()
            assert answer.getheader("Set-Cookie") is None
            return answer.status, json.loads(answer.read())
        finally:
            conn.close()

    try:
        assert request("GET", "inventory")[0] == 401
        ticket = app.sessions.ticket()
        assert request("POST", "session", {"ticket": ticket}, Origin="https://elsewhere.example")[0] == 403
        assert request("GET", "inventory", Host="elsewhere.example")[0] == 421
        status, session = request("POST", "session", {"ticket": ticket})
        assert status == 200
        assert request("POST", "session", {"ticket": ticket})[0] == 401
        status, saved = request("POST", "credential", {"credential_id": "fixture", "policy_id": "observe"},
                                Authorization="Bearer " + session["token"])
        assert status == 200 and saved["verdict"] == "PASS"
    finally:
        server.shutdown()
        server.server_close()

    pytest.importorskip("mcp")
    from mcp import Client
    from mcp.client.stdio import StdioServerParameters

    async def exercise():
        args = ["-m", "acxelin_verify", "--home", str(home), "--config", str(config), "mcp"]
        async with Client(StdioServerParameters(command=sys.executable, args=args), read_timeout_seconds=20) as client:
            allowed = await client.call_tool("verify_result", {"run_id": saved["run_id"]})
            assert not allowed.is_error and allowed.structured_content["checks"] == saved["checks"]
            refused = await client.call_tool("verify_result", {"run_id": saved["run_id"], "token": session["token"]})
            assert refused.is_error and refused.structured_content["verdict"] == "DENIED"
            denied = await client.call_tool("verify_endpoint", {"endpoint_id": "unconfigured", "policy_id": "observe"})
            assert denied.is_error and denied.structured_content["verdict"] == "DENIED"

    asyncio.run(exercise())


def test_browser_console_uses_shared_style_and_renders_a_report(credentials, tmp_path):
    playwright = pytest.importorskip("playwright.sync_api")
    from acxelin_core.console import serve
    from acxelin_verify.console import build
    from acxelin_verify.service import Service

    ca, cert, key = credentials
    app = build(Service({}, {"fixture": verify.Credential(cert, ca, "server", "localhost", key)}, tmp_path / "home"))
    server = serve(app)
    try:
        with playwright.sync_playwright() as runtime:
            try:
                browser = runtime.chromium.launch()
            except playwright.Error as error:
                pytest.skip(f"Chromium unavailable: {str(error).splitlines()[0]}")
            with browser:
                for width in (1200, 390):
                    page = browser.new_page(viewport={"width": width, "height": 820})
                    page.goto(f"http://127.0.0.1:{server.server_address[1]}/#{app.sessions.ticket()}")
                    page.get_by_text("Choose an inventory item.", exact=True).wait_for()
                    page.locator("#mode").select_option("credential")
                    page.get_by_role("button", name="Run Verify").click()
                    page.get_by_role("heading", name="Verification report").wait_for()
                    assert page.locator(".brandbar .logo svg").is_visible()
                    assert page.locator("body").evaluate("el => getComputedStyle(el).fontFamily").startswith('"Host Grotesk"')
                    assert page.locator("#checks .pill.ok").count() >= 2
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.close()
    finally:
        server.shutdown()
        server.server_close()


def free_port():
    with socket.create_server(("127.0.0.1", 0)) as net:
        return net.getsockname()[1]


def ready(process, port):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and process.poll() is None:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)
    pytest.fail("Fixture did not open its loopback listener.")


def evidence(command, target, policy, path):
    with path.open("wb") as output, subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT) as process:
        try:
            ready(process, target.port)
            return verify.endpoint_report(target, policy)
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


@pytest.mark.skipif(openssl.available() is not None, reason="requires OpenSSL 3.5+")
@pytest.mark.skipif(importlib.util.find_spec("acxelin_tls") is None, reason="QGuard external fixture is not installed")
@pytest.mark.parametrize("policy,expected,group", [
    ("strict", "PASS", "X25519MLKEM768"),
    ("transition", "PASS", "X25519MLKEM768"),
    ("cnsa2", "PASS", "MLKEM1024"),
])
def test_qguard_verify_profiles(tmp_path, policy, expected, group):
    ca = CA.init(tmp_path / "ca", "Verify scenario root")
    cert, _ = ca.issue("fixture.example", "server", algorithm="ML-DSA-87")
    port = free_port()
    config = tmp_path / "edge.toml"
    config.write_text(f'''[[edge]]
name = "verify-fixture"
mode = "terminate"
listen = "127.0.0.1:{port}"
target = "127.0.0.1:{free_port()}"
policy = "{policy}"
cert = "{(cert / 'chain.pem').as_posix()}"
key = "{(cert / 'key.pem').as_posix()}"
''', encoding="utf-8")
    target = verify.Endpoint("127.0.0.1", port, "fixture.example", ca.root / "ca.crt", addresses=("127.0.0.1",))
    report = evidence([sys.executable, "-m", "acxelin_tls", "edge", "--config", str(config)],
                      target, policy, tmp_path / "guard.log")
    print(report["verdict"], report.get("tls"))
    assert report["verdict"] == expected, report
    assert report["tls"]["group"].casefold() == group.casefold()
    classical = next(c for c in report["checks"] if c["check"] == "classical_exposure")
    if policy != "transition":
        assert classical["accepted"] is False and classical["alert"] == "handshake failure", classical


@pytest.mark.skipif(openssl.available() is not None or shutil.which("nginx") is None, reason="requires nginx and OpenSSL 3.5+")
@pytest.mark.parametrize("groups,verdict", [("X25519MLKEM768:X25519", "PASS"), ("X25519", "FAIL")])
def test_nginx_hybrid_policy(credentials, tmp_path, groups, verdict):
    ca, cert, key = credentials
    port = free_port()
    config = tmp_path / "nginx.conf"
    temp = " ".join(f"{n}_temp_path '{tmp_path.as_posix()}/{n}';" for n in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    config.write_text(f"""daemon off; master_process off; pid '{tmp_path.as_posix()}/nginx.pid';
error_log stderr; events {{}} http {{ access_log off; {temp}
server {{ listen 127.0.0.1:{port} ssl; server_name localhost;
ssl_protocols TLSv1.3; ssl_certificate '{cert.as_posix()}'; ssl_certificate_key '{key.as_posix()}';
ssl_ecdh_curve {groups}; return 204; }} }}""", encoding="utf-8")
    target = verify.Endpoint("127.0.0.1", port, "localhost", ca, addresses=("127.0.0.1",))
    report = evidence(["nginx", "-p", str(tmp_path), "-c", str(config)], target, "transition", tmp_path / "nginx.log")
    print(report["verdict"], report.get("tls"))
    assert report["verdict"] == verdict, report


@pytest.mark.skipif(openssl.available() is not None, reason="requires OpenSSL 3.5+")
def test_pinned_addresses_need_no_dns(credentials):
    ca, cert, key = credentials
    ctx = tls.server_context(tls.Policy("fixture", "X25519MLKEM768", None, "TLS_AES_128_GCM_SHA256"), cert, key)
    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as pool:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(8)
        def serve():
            for _ in range(3):
                raw, _ = listener.accept()
                try:
                    with ctx.wrap(raw, timeout=4):
                        pass
                except openssl.TLSError:
                    pass
        pool.submit(serve)
        target = verify.Endpoint("lab.invalid", listener.getsockname()[1], "localhost", ca, addresses=("127.0.0.1",))
        report = verify.endpoint_report(target, "transition")
        assert report["address"] == "127.0.0.1" and report["checks"][0]["verdict"] == "PASS", report
        listener.close()
    ctx.close()


def test_client_certificates_without_subject_alt_name_validate(tmp_path):
    now = dt.datetime.now(dt.timezone.utc)
    ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "root")])
    root = (x509.CertificateBuilder().subject_name(root_name).issuer_name(root_name).public_key(ca_key.public_key())
            .serial_number(1).not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False).sign(ca_key, hashes.SHA256()))
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "operator")]))
            .issuer_name(root_name).public_key(key.public_key()).serial_number(2)
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=2))
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False).sign(ca_key, hashes.SHA256()))
    (tmp_path / "ca.pem").write_bytes(root.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "leaf.pem").write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    report = verify.credential_report(verify.Credential(tmp_path / "leaf.pem", tmp_path / "ca.pem", "client"), "observe")
    assert {c["check"]: c["verdict"] for c in report["checks"]}["trust"] == "PASS", report


SCOPE = '[targets.lab]\nhost = "lab.test"\naddresses = ["127.0.0.1"]\npolicy = "strict"\ncases = ["classical_only"]\n'


def test_cli_reads_bom_files_and_exits_zero_on_success(tmp_path, capsys):
    from acxelin_verify import cli
    from acxelin_verify.service import load

    (tmp_path / "challenge-scope.toml").write_text(SCOPE, encoding="utf-8-sig")
    (tmp_path / "verify.toml").write_text('[endpoints.public]\nhost = "example.com"\n', encoding="utf-8-sig")
    assert load(tmp_path / "verify.toml")[0]["public"].host == "example.com"
    assert cli.main(["--home", str(tmp_path), "challenge-cases", "lab"]) == 0
    assert "classical_only" in capsys.readouterr().out
    assert cli.main(["--home", str(tmp_path), "challenge-approve", "lab", "--runs", "2", "--json"]) == 0
    record = json.loads(capsys.readouterr().out)
    assert record["target"] == "lab" and record["runs"] == 2


def test_saved_reports_open_without_an_inventory_but_not_with_a_broken_one(tmp_path, capsys):
    from acxelin_verify import cli

    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / ("a" * 32 + ".json")).write_text(json.dumps({"verdict": "PASS", "summary": "PASS: saved", "checks": []}))
    assert cli.main(["--home", str(tmp_path), "result", "a" * 32]) == 0
    assert "PASS: saved" in capsys.readouterr().out
    assert cli.main(["--home", str(tmp_path), "endpoint", "public"]) == 1
    (tmp_path / "verify.toml").write_text("not [toml", encoding="utf-8")
    assert cli.main(["--home", str(tmp_path), "result", "a" * 32]) == 1


@pytest.mark.skipif(openssl.available() is not None, reason="requires OpenSSL 3.5+")
def test_a_failed_group_check_names_what_the_policy_wanted_and_what_was_negotiated(credentials):
    ca, cert, key = credentials
    ctx = tls.server_context(tls.Policy("classical", "X25519", None, "TLS_AES_128_GCM_SHA256"), cert, key)
    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as pool:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(8)

        def serve():
            for _ in range(3):
                try:
                    raw, _ = listener.accept()
                    with ctx.wrap(raw, timeout=4):
                        pass
                except (OSError, openssl.TLSError):
                    pass
        pool.submit(serve)
        target = verify.Endpoint("127.0.0.1", listener.getsockname()[1], "localhost", ca, addresses=("127.0.0.1",))
        group = next(c for c in verify.endpoint_report(target, "transition")["checks"] if c["check"] == "group")
        listener.close()
    ctx.close()
    assert group["verdict"] == "FAIL" and group["negotiated"].lower() == "x25519" and "X25519MLKEM768" in group["required"]
    assert "did not complete a handshake" in group["reason"]


def test_every_tool_is_ready_for_a_connector_directory():
    """Claude's and OpenAI's directories need a title and explicit read-only, destructive and open-world flags on every tool."""
    pytest.importorskip("mcp")
    from acxelin_verify import cli
    specs = cli.tool_specs(cli.MCP_TOOLS)
    for name, spec in specs.items():
        notes = spec["annotations"]
        assert len(name) <= 64 and spec["title"] and notes.title == spec["title"], name
        assert all(isinstance(getattr(notes, k), bool) for k in ("read_only_hint", "destructive_hint", "open_world_hint", "idempotent_hint")), name
        assert 20 <= len(spec["description"]) <= 400, name


def test_reports_name_classical_algorithms_not_just_their_oids(credentials):
    ca, cert, key = credentials
    checks = {c["check"]: c for c in verify.credential_report(verify.Credential(cert, ca, "server", "localhost", key), "cnsa2")["checks"]}
    assert checks["certificate_profile"]["key_name"] == "ECDSA (EC public key)"
    assert checks["issuer_signatures"]["verdict"] == "FAIL" and checks["issuer_signatures"]["signatures"] == ["ecdsa-with-SHA256"]


def test_the_mcp_server_says_what_it_checks():
    pytest.importorskip("mcp")
    from acxelin_verify import cli
    text = cli.INSTRUCTIONS
    assert "post-quantum" in text and "verify_inventory" in text and len(text) < 800
