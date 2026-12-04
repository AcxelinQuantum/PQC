import functools
import json
import threading
from datetime import timedelta
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from acxelin_core.pki import CA, cert_pem, key_pem, now
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from acxelin_certificate import acme, acme_renew, cli


@pytest.fixture
def renewal(tmp_path):
    ca = CA.init(tmp_path / "ca", "ACME Root")
    folder, _ = ca.issue("localhost", "server", ["localhost"], days=2, out=tmp_path / "leaf")
    bundle = folder / "tls.pem"
    bundle.write_bytes((folder / "chain.pem").read_bytes() + (folder / "key.pem").read_bytes())
    account_key = ec.generate_private_key(ec.SECP256R1())
    account = tmp_path / "account.pem"
    account.write_bytes(key_pem(account_key))
    webroot = tmp_path / "web"
    webroot.mkdir()
    handler = functools.partial(SimpleHTTPRequestHandler, directory=webroot)
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as web:
        service = acme.Service(ca, "http://placeholder", allow=["localhost"],
                               allow_local=True, http_port=web.server_port)
        with acme.serve(service, "127.0.0.1:0") as server:
            service.base = f"http://127.0.0.1:{server.server_port}"
            public = account_key.public_key().public_numbers()
            jwk = {"kty": "EC", "crv": "P-256", "x": acme.b64u(public.x.to_bytes(32, "big")),
                   "y": acme.b64u(public.y.to_bytes(32, "big"))}
            _, _, headers = service.new_account({}, jwk, None)
            account_id = headers["Location"].rsplit("/", 1)[1]
            for httpd in (web, server):
                threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                yield bundle, ["acme-renew", "--dir", str(folder), "--server", service.base + "/directory",
                               "--account", str(account), "--webroot", str(webroot)], service, account_id, webroot
            finally:
                server.shutdown()
                web.shutdown()


def run(args):
    with pytest.raises(SystemExit) as e:
        cli.main(args)
    return e.value.code


@pytest.mark.parametrize("certbot_key", [False, True])
def test_due_certificate_renews_through_http01_and_replaces_the_key(renewal, certbot_key):
    bundle, args, service, account_id, webroot = renewal
    if certbot_key:
        account = Path(args[args.index("--account") + 1])
        scalar = serialization.load_pem_private_key(account.read_bytes(), None).private_numbers().private_value
        key = service.state["accounts"][account_id]["jwk"] | {"d": acme.b64u(scalar.to_bytes(32, "big"))}
        account.write_text(json.dumps(key), encoding="utf-8")
    old = x509.load_pem_x509_certificate(bundle.read_bytes())
    assert run(args) == 0
    data = bundle.read_bytes()
    leaf = x509.load_pem_x509_certificate(data)
    leaf.verify_directly_issued_by(service.ca.cert)
    key = serialization.load_pem_private_key(data, None)
    def spki(public):
        return public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    assert spki(key.public_key()) == spki(leaf.public_key())
    assert spki(leaf.public_key()) != spki(old.public_key())
    assert leaf.not_valid_after_utc > old.not_valid_after_utc
    assert len(service.state["orders"]) == 1
    assert not list((webroot / ".well-known/acme-challenge").iterdir())
    assert run(args) == 0 and bundle.read_bytes() == data
    assert len(service.state["orders"]) == 1


@pytest.mark.parametrize("status", ["expired", "revoked", "deactivated"])
def test_inactive_account_is_refused_before_any_order(renewal, status):
    bundle, args, service, account_id, _ = renewal
    old = bundle.read_bytes()
    service.state["accounts"][account_id]["status"] = status
    assert run(args) == 1
    assert bundle.read_bytes() == old and not service.state["orders"]


def test_a_failed_atomic_write_leaves_the_old_bundle(renewal, monkeypatch):
    bundle, args, _, _, _ = renewal
    old = bundle.read_bytes()

    def fail(*args, **kwargs):
        raise OSError("simulated write failure")

    monkeypatch.setattr(acme_renew, "write", fail)
    assert run(args) == 1
    assert bundle.read_bytes() == old


def test_tls_server_name_mismatch_is_refused(renewal, tmp_path, capsys):
    bundle, args, service, _, _ = renewal
    old = bundle.read_bytes()
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "wrong.test")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now() - timedelta(days=1))
            .not_valid_after(now() + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("wrong.test")]), False)
            .sign(key, hashes.SHA256()))
    trusted, private = tmp_path / "https.crt", tmp_path / "https.key"
    trusted.write_bytes(cert_pem(cert))
    private.write_bytes(key_pem(key))
    with acme.serve(service, "127.0.0.1:0", str(trusted), str(private)) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        args[args.index("--server") + 1] = f"https://127.0.0.1:{server.server_port}/directory"
        try:
            assert run(args + ["--server-ca", str(trusted)]) == 1
            assert "IP address mismatch" in capsys.readouterr().err
        finally:
            server.shutdown()
    assert bundle.read_bytes() == old and not service.state["orders"]


def test_zero_renewal_window_is_usage_error(renewal):
    bundle, args, service, _, _ = renewal
    old = bundle.read_bytes()
    assert run(args + ["--within-days", "0"]) == 2
    assert bundle.read_bytes() == old and not service.state["orders"]


def test_cross_origin_acme_resource_is_refused(renewal, monkeypatch):
    bundle, args, service, _, _ = renewal
    old = bundle.read_bytes()
    directory = service.directory() | {"newAccount": "http://127.0.0.2/acct"}
    monkeypatch.setattr(service, "directory", lambda: directory)
    assert run(args) == 1
    assert bundle.read_bytes() == old and not service.state["orders"]


def test_unsafe_http01_token_is_refused(renewal, monkeypatch):
    bundle, args, service, _, webroot = renewal
    old = bundle.read_bytes()
    challenge = service.challenge_view
    monkeypatch.setattr(service, "challenge_view", lambda aid: challenge(aid) | {"token": "../../../tls.pem"})
    assert run(args) == 1
    assert bundle.read_bytes() == old
    assert not (webroot / ".well-known").exists()


def test_an_untrusted_issued_chain_cannot_replace_the_active_bundle(renewal, tmp_path, monkeypatch):
    bundle, args, service, _, _ = renewal
    old = bundle.read_bytes()
    other = CA.init(tmp_path / "other", "Untrusted Root")
    monkeypatch.setattr(service, "ca", other)
    assert run(args) == 1
    assert bundle.read_bytes() == old


def test_not_due_does_not_need_the_account_or_contact_the_server(renewal):
    bundle, args, service, _, _ = renewal
    old = bundle.read_bytes()
    Path(args[args.index("--account") + 1]).unlink()
    assert run(args + ["--within-days", "1"]) == 0
    assert bundle.read_bytes() == old and not service.state["orders"]
