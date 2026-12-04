"""Tests for QCertificate review fixes: damaged CRL handling, external signer status, SHA-384 fingerprint, CLI validation and handoff."""
import json
from pathlib import Path

import pytest

from acxelin_certificate import cli, console
from acxelin_core.pki import CA, est


def _call(app, method, path, body=None):
    status, data = app.routes[(method, path)](body or {})
    assert status == 200
    return data


def test_damaged_crl_does_not_crash_console_status_or_authority(tmp_path):
    ca_dir = tmp_path / "ca"
    CA.init(ca_dir, "Test Root CA")
    (ca_dir / "crl.pem").write_text("not a valid crl", encoding="utf-8")
    app = console.build(tmp_path, ca_dir)

    st = _call(app, "GET", "/api/status")
    assert st["configured"] is True
    assert st["crl"]["damaged"] is True

    auth = _call(app, "GET", "/api/authority")
    assert auth["configured"] is True
    assert auth["crl"]["damaged"] is True


def test_external_signer_is_reported_accurately_in_status_and_authority(tmp_path):
    ca_dir = tmp_path / "ca"
    CA.init(ca_dir, "HSM Root CA")
    (ca_dir / "ca.key").unlink()
    (ca_dir / "signer.json").write_text(json.dumps({"type": "aws-kms", "key_id": "arn:aws:kms:us-east-1:123:key/abc"}), encoding="utf-8")
    app = console.build(tmp_path, ca_dir)

    st = _call(app, "GET", "/api/status")
    assert st["external_signer"] is True and st["encrypted"] is False and st["unlocked"] is True
    auth = _call(app, "GET", "/api/authority")
    assert auth["external_signer"] is True and auth["encrypted"] is False and auth["unlocked"] is True


def test_authority_returns_sha384_fingerprint_and_console_html_supports_qguard_handoff(tmp_path):
    ca_dir = tmp_path / "ca"
    ca = CA.init(ca_dir, "Example Root CA")
    app = console.build(tmp_path, ca_dir)

    auth = _call(app, "GET", "/api/authority")
    assert auth["fingerprint_sha384"] == est.fingerprint(ca.cert)
    assert len(auth["fingerprint_sha384"]) == 96

    html = (Path(console.__file__).parent / "console.html").read_text(encoding="utf-8")
    assert "fingerprint_sha384" in html
    assert "Fingerprint (SHA-384)" in html
    assert "copyable(r.chain" in html and "copyable(r.key" in html
    assert "(`acxelin-qcertificate publish`)" not in html
    assert "e.status === 401" in html[html.index("async function load()"):]


def test_enroll_error_names_sha384_and_cli_validates_within_days_and_http_port(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["enroll", "https://ca.example:9443", "--cn", "web.example", "--token", "tok"])
    assert e.value.code == 1
    assert "SHA384" in capsys.readouterr().err

    for bad in (["acme", "--http-port", "0"], ["acme", "--http-port", "70000"],
                ["enroll", "https://ca.example:9443", "--renew", "out", "--within-days", "0"],
                ["enroll", "https://ca.example:9443", "--renew", "out", "--within-days", "-5"]):
        with pytest.raises(SystemExit) as e:
            cli.main(bad)
        assert e.value.code == 2


def test_update_honours_acxelin_qcertificate_home(monkeypatch, tmp_path):
    from acxelin_core import update

    seen = {}

    def fake_run(product, version, home, *rest):
        seen["home"] = home
        return 0

    monkeypatch.setenv("ACXELIN_QCERTIFICATE_HOME", str(tmp_path / "custom-home"))
    monkeypatch.setattr(update, "run", fake_run)
    with pytest.raises(SystemExit) as e:
        cli.main(["update", "--check"])
    assert e.value.code == 0
    assert seen["home"] == tmp_path / "custom-home"


def test_manual_documents_install_cmd_windows_openssl_and_sha384():
    manual = (Path(cli.__file__).resolve().parents[2] / "docs" / "manual.md").read_text(encoding="utf-8")
    assert "install.cmd" in manual
    assert "Unblock-File" not in manual
    assert "--ca-fingerprint SHA256" not in manual
    assert "--ca-fingerprint SHA384" in manual
