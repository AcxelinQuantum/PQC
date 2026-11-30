"""Core 2.0 is CNSA 2.0 first: ML-DSA-87 keys, ML-KEM-1024 and AES-256 between 2.0 peers, SHA-384 wherever a hash protects
something. 1.x peers and their files keep working, as quantum-safe but not CNSA 2.0, unless an operator asks for CNSA 2.0 only."""
import hashlib
import inspect
import json
import logging

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509 import ocsp

from acxelin_core import console, evidence, mcp_support
from acxelin_core.pki import CA, CAError, algorithm_of, est
from acxelin_core.pki import ocsp as acxelin_ocsp


@pytest.fixture
def ca(tmp_path):
    return CA.init(tmp_path / "pki", "CNSA Root")


def test_certificates_default_to_ml_dsa_87(ca, tmp_path):
    folder, record = ca.issue("web1.example", "server", ["web1.example"], out=tmp_path / "web1")
    cert = x509.load_pem_x509_certificate((folder / "cert.pem").read_bytes())
    assert algorithm_of(cert.public_key()) == "ML-DSA-87" and algorithm_of(ca.cert.public_key()) == "ML-DSA-87"
    assert inspect.signature(est.enroll).parameters["algorithm"].default == "ML-DSA-87"


def test_est_puts_cnsa_first_admits_1x_and_offers_a_cnsa_only_mode():
    for policy in (est.PROFILE, est.CLIENT):
        assert policy.groups.split(":")[0] == "MLKEM1024" and "X25519MLKEM768" in policy.groups
        assert policy.sigalgs.split(":")[0] == "mldsa87" and policy.ciphersuites.split(":")[0] == "TLS_AES_256_GCM_SHA384"
    assert (est.STRICT.groups, est.STRICT.sigalgs, est.STRICT.ciphersuites) == ("MLKEM1024", "mldsa87", "TLS_AES_256_GCM_SHA384")


def test_est_tokens_are_kept_as_sha384_and_1x_tokens_still_verify(ca):
    token = est.create_token(ca, "web1.example", "server")
    secret = token.partition(".")[2]
    stored = json.loads((ca.root / "tokens.json").read_text(encoding="utf-8"))[0]["hash"]
    assert stored == hashlib.sha384(secret.encode()).hexdigest()
    assert est.token_matches(stored, secret) and est.token_matches(hashlib.sha256(secret.encode()).hexdigest(), secret)
    assert not est.token_matches(stored, secret + "x")


def test_the_ca_fingerprint_is_sha384_and_a_1x_sha256_pin_still_works_with_a_warning(ca, caplog):
    der = ca.cert.public_bytes(Encoding.DER)
    assert est.fingerprint(ca.cert) == hashlib.sha384(der).hexdigest()
    assert est.pin_matches(ca.cert, est.fingerprint(ca.cert))
    with caplog.at_level(logging.WARNING):
        assert est.pin_matches(ca.cert, hashlib.sha256(der).hexdigest())
    assert "SHA-256" in caplog.text
    assert not est.pin_matches(ca.cert, "00" * 48)
    with pytest.raises(CAError, match="SHA-384"):
        est.check_fingerprint("abc")


def test_ocsp_answers_identify_the_certificate_with_sha384(ca, tmp_path):
    folder, _ = ca.issue("web1.example", "server", ["web1.example"], out=tmp_path / "web1")
    cert = x509.load_pem_x509_certificate((folder / "cert.pem").read_bytes())
    answer = ocsp.load_der_ocsp_response(acxelin_ocsp.respond(ca, cert, hours=1))
    assert isinstance(answer.hash_algorithm, hashes.SHA384)


def test_page_cursors_are_signed_with_hmac_sha384():
    pager = mcp_support.Pager()
    cursor = pager.page(list(range(5)), "q", size=2)["next_cursor"]
    assert len(cursor.partition(".")[2]) == 96
    with pytest.raises(ValueError):
        pager.page(list(range(5)), "q", cursor="2." + "0" * 64)


def test_evidence_is_made_with_sha384_and_1x_bundles_still_verify():
    bundle = evidence.create("core", {"a.txt": "hello"})
    result = evidence.verify(bundle)
    assert result["ok"] and result["files"]["a.txt"] == hashlib.sha384(b"hello").hexdigest()
    assert evidence.FORMAT == "acxelin-evidence/2"
    import io
    import zipfile
    manifest = json.dumps({"format": "acxelin-evidence/1", "product": "core", "created": "2026-01-01T00:00:00+00:00",
                           "files": {"a.txt": hashlib.sha256(b"hello").hexdigest()}}).encode()
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("manifest.json", manifest)
        z.writestr("a.txt", b"hello")
    result = evidence.verify(out.getvalue())
    assert result["ok"] and result["files"]["a.txt"] == hashlib.sha256(b"hello").hexdigest()
    assert any("acxelin-evidence/1" in note for note in result["notes"])


def test_console_scripts_are_pinned_with_sha384():
    policy = console.policy(b"<script>run();</script>")
    assert "'sha384-" in policy and "sha256-" not in policy
