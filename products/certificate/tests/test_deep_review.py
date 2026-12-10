"""Deep review of QCertificate 1.0: console counts and renewal races, enrolment, ACME input handling and names."""
import fnmatch
import json
import posixpath
import shlex
import threading
import time
import types
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from acxelin_certificate import acme, checks, cli, console
from acxelin_core.pki import CA, est, generate, general_names, locked


def _route(app, method, path, body=None):
    return app.routes[(method, path)](body or {})


def test_console_does_not_count_expired_or_replaced_certificates_as_valid_or_expiring(tmp_path):
    ca = CA.init(tmp_path / "ca", "Root")
    _, gone = ca.issue("expired.example", "server")
    _, old = ca.issue("web.example", "server", days=10, out=tmp_path / "web")
    ca.renew(old.serial, out=tmp_path / "web")
    ca.issue("soon.example", "server", days=10)
    index = tmp_path / "ca" / "index.json"
    rows = json.loads(index.read_text(encoding="utf-8"))
    for r in rows:
        if r["serial"] == gone.serial:
            r["not_after"] = "2020-01-01T00:00:00+00:00"
    index.write_text(json.dumps(rows), encoding="utf-8")
    counts = _route(console.build(tmp_path, tmp_path / "ca"), "GET", "/api/status")[1]["counts"]
    assert counts == {"valid": 3, "revoked": 0, "expiring": 1}


def test_console_renew_refuses_a_folder_another_renewal_replaced_while_it_waited(tmp_path):
    ca = CA.init(tmp_path / "ca", "Root")
    _, rec = ca.issue("web.example", "server", out=tmp_path / "web")
    app = console.build(tmp_path, tmp_path / "ca")
    result = {}

    def renew():
        try:
            result["answer"] = _route(app, "POST", "/api/certificates/renew", {"serial": rec.serial})
        except ValueError as e:
            result["error"] = str(e)

    with locked(tmp_path / "ca"):  # `maintain`, in another process, holds the CA and renews the folder first
        worker = threading.Thread(target=renew)
        worker.start()
        time.sleep(0.5)
        ca.renew(rec.serial, out=tmp_path / "web")
    worker.join(30)
    assert "newer certificate" in result.get("error", ""), result
    assert len(ca.records()) == 2


def test_enrolling_into_a_folder_that_holds_a_key_leaves_its_ca_certificate_alone(tmp_path, monkeypatch):
    (tmp_path / "key.pem").write_text("the device's key", encoding="utf-8")
    (tmp_path / "ca.crt").write_text("the CA it renews with", encoding="utf-8")
    monkeypatch.setenv("ACXELIN_TLS_ENROLL_TOKEN", "id.secret")
    monkeypatch.setattr(est, "fetch_ca", lambda url, pin, out, name=None: Path(out).write_text("another CA", encoding="utf-8"))
    with pytest.raises(SystemExit) as e:
        cli.main(["enroll", "https://ca.example:9443", "--cn", "device", "--ca-fingerprint", "ab" * 48, "--out", str(tmp_path)])
    assert e.value.code == 1
    assert (tmp_path / "ca.crt").read_text(encoding="utf-8") == "the CA it renews with"


def _jwk(key):
    n = key.public_key().public_numbers()
    return {"kty": "EC", "crv": "P-256", "x": acme.b64u(n.x.to_bytes(32, "big")), "y": acme.b64u(n.y.to_bytes(32, "big"))}


def _jws(svc, url, payload, key, **protected):
    p = acme.b64u(json.dumps({"alg": "ES256", "nonce": svc.nonce(), "url": url, "jwk": _jwk(key)} | protected).encode())
    body = acme.b64u(json.dumps(payload).encode())
    r, s = decode_dss_signature(key.sign(f"{p}.{body}".encode(), ec.ECDSA(hashes.SHA256())))
    return json.dumps({"protected": p, "payload": body, "signature": acme.b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))}).encode()


@pytest.mark.parametrize("bad", ["nonce", "alg", "crv", "eab-kid"])
def test_acme_requests_with_fields_of_the_wrong_type_are_malformed_not_server_errors(tmp_path, bad):
    svc = acme.Service(CA.init(tmp_path / "ca", "Root"), "http://ca.test")
    key, url = ec.generate_private_key(ec.SECP256R1()), "http://ca.test/new-account"
    extra = {"nonce": ["n"]} if bad == "nonce" else {"alg": ["ES256"]} if bad == "alg" else {"jwk": _jwk(key) | {"crv": ["P-256"]}} if bad == "crv" else {}
    payload = {}
    if bad == "eab-kid":
        eab = acme.b64u(json.dumps({"alg": "HS256", "kid": ["kid-1"], "url": url}).encode())
        payload = {"externalAccountBinding": {"protected": eab, "payload": acme.b64u(json.dumps(_jwk(key)).encode()), "signature": ""}}
    with pytest.raises(acme.Problem) as e:
        svc.handle("POST", "/new-account", _jws(svc, url, payload, key, **extra))
    assert 400 <= e.value.status < 500


def _ready_order(svc, names):
    _, _, headers = svc.new_order({"identifiers": [{"type": "dns", "value": n} for n in names]}, "owner")
    oid = headers["Location"].rsplit("/", 1)[1]
    for aid in svc.state["orders"][oid]["authorizations"]:
        svc.state["authz"][aid]["status"] = "valid"
    return oid


def test_acme_issues_for_a_name_longer_than_a_common_name_can_be(tmp_path):
    svc = acme.Service(CA.init(tmp_path / "ca", "Root"), "http://ca.test")
    long_name = "x" * 60 + ".long.example"
    oid = _ready_order(svc, [long_name, "short.example"])
    csr = (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([]))  # as ACME clients send it: names only in the SAN
           .add_extension(x509.SubjectAlternativeName(general_names([long_name, "short.example"])), critical=False).sign(generate("ML-DSA-87"), None))
    order = svc.finalize(oid, {"csr": acme.b64u(csr.public_bytes(serialization.Encoding.DER))}, "owner")[1]
    assert order["status"] == "valid"
    assert [r.common_name for r in svc.ca.records()] == ["short.example"]


def test_acme_allow_patterns_ignore_case_on_posix_as_on_windows(tmp_path, monkeypatch):
    svc = acme.Service(CA.init(tmp_path / "ca", "Root"), "http://ca.test", allow=["*.Corp.Example"])
    monkeypatch.setattr(fnmatch, "os", types.SimpleNamespace(path=posixpath))  # Linux and macOS: fnmatch keeps case
    assert svc.new_order({"identifiers": [{"type": "dns", "value": "web.corp.example"}]}, "owner")[0] == 201
    with pytest.raises(acme.Problem, match="does not issue"):
        svc.new_order({"identifiers": [{"type": "dns", "value": "web.other.example"}]}, "owner")


def test_the_enrolment_command_keeps_a_name_with_spaces_together(tmp_path):
    CA.init(tmp_path / "ca", "Root")
    answer = _route(console.build(tmp_path, tmp_path / "ca"), "POST", "/api/enrollment/token", {"kind": "client", "common_name": "Alice Smith"})[1]
    argv = shlex.split(answer["command"].split("then: ", 1)[1])
    assert argv[argv.index("--cn") + 1] == "Alice Smith" and argv[argv.index("--out") + 1] == "Alice Smith"


def test_doctor_does_not_judge_certificates_by_a_cert_pem_in_the_current_folder(tmp_path, monkeypatch):
    ca = CA.init(tmp_path / "ca", "Root")
    ca.issue("web.example", "server", out=tmp_path / "web")
    ca.sign(generate("ML-DSA-87").public_key(), "est.example", "server", [], 300)  # signed from a request: its key and files are elsewhere
    CA.init(tmp_path / "other", "Other").issue("tiny.example", "server", hours=3, out=tmp_path / "here")
    monkeypatch.chdir(tmp_path / "here")
    found = [m for _, m in checks.ca(tmp_path / "ca")]
    assert "no certificate is due for renewal" in found
    assert not any("shortest-lived" in m for m in found), found
