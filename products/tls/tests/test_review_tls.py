"""Tests for QGuard review fixes: QCertificate handoff validation, quoted paths, IP SAN bundles, damaged edges.json and docs."""
from pathlib import Path

import pytest

from acxelin_core.pki import CA, CAError
from acxelin_tls import bundles, cli, console


def _call(app, method, path, body=None):
    status, data = app.routes[(method, path)](body or {})
    assert status == 200
    return data


def test_console_path_strips_quotes_and_validates_cert_key_and_mtls_files(tmp_path):
    ca = CA.init(tmp_path / "pki", "Review Root CA")
    svc, _ = ca.issue("shop.example", "server", ["shop.example"], out=tmp_path / "shop")
    other, _ = ca.issue("other.example", "server", ["other.example"], out=tmp_path / "other")
    enc, _ = ca.issue("enc.example", "server", ["enc.example"], out=tmp_path / "enc", passphrase=b"secret123")
    app = console.build(tmp_path / "home")
    base = {"kind": "app", "host": "shop.example", "port": 8443, "target": "127.0.0.1:8080"}

    # Swapped cert and key refused immediately
    with pytest.raises(ValueError, match="certificate"):
        app.routes[("POST", "/api/services/save")](base | {"cert": str(svc / "key.pem"), "key": str(svc / "chain.pem")})
    # Mismatched key refused immediately
    with pytest.raises(ValueError, match="match"):
        app.routes[("POST", "/api/services/save")](base | {"cert": str(svc / "chain.pem"), "key": str(other / "key.pem")})
    # Encrypted key without key_passphrase_env refused immediately
    with pytest.raises(ValueError, match="encrypted"):
        app.routes[("POST", "/api/services/save")](base | {"cert": str(enc / "chain.pem"), "key": str(enc / "key.pem")})
    # Damaged client_ca or client_crl refused immediately
    bad = tmp_path / "bad.pem"
    bad.write_text("not pem", encoding="utf-8")
    with pytest.raises(ValueError, match="authority"):
        app.routes[("POST", "/api/services/save")](base | {"cert": str(svc / "chain.pem"), "key": str(svc / "key.pem"),
                                                           "mtls": True, "client_ca": str(bad), "client_crl": str(tmp_path / "pki" / "crl.pem")})
    with pytest.raises(ValueError, match="revocation list"):
        app.routes[("POST", "/api/services/save")](base | {"cert": str(svc / "chain.pem"), "key": str(svc / "key.pem"),
                                                           "mtls": True, "client_ca": str(ca.anchor), "client_crl": str(bad)})
    # Quoted paths (as Windows Explorer "Copy as path" produces) are accepted and unquoted
    res = _call(app, "POST", "/api/services/save",
                base | {"cert": f'"{svc / "chain.pem"}"', "key": f'"{svc / "key.pem"}"'})
    assert res["services"][0]["cert"] == str(svc / "chain.pem")
    assert res["services"][0]["key"] == str(svc / "key.pem")


def test_console_edges_tolerates_damaged_edges_json(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    (home / "edges.json").write_text("{corrupt", encoding="utf-8")
    app = console.build(home)
    assert _call(app, "GET", "/api/edges") == {"edges": []}


def test_bundle_accepts_ip_san_and_rejects_missing_or_mismatched_key(tmp_path):
    ca = CA.init(tmp_path / "pki", "Bundle Root CA")
    ip_cert, _ = ca.issue("127.0.0.1", "server", ["127.0.0.1"], out=tmp_path / "ip")
    other, _ = ca.issue("other.example", "server", ["other.example"], out=tmp_path / "other")

    with pytest.raises(CAError, match="private key"):
        bundles.create("nginx", tmp_path / "b-missing", "127.0.0.1", ip_cert / "chain.pem", tmp_path / "no-key.pem")
    with pytest.raises(CAError, match="match"):
        bundles.create("nginx", tmp_path / "b-mismatch", "127.0.0.1", ip_cert / "chain.pem", other / "key.pem")

    out = bundles.create("nginx", tmp_path / "b-ok", "127.0.0.1", ip_cert / "chain.pem", ip_cert / "key.pem")
    assert (out / "docker-compose.yml").is_file()


def test_update_honours_acxelin_tls_home(monkeypatch, tmp_path):
    from acxelin_core import update

    seen = {}

    def fake_run(product, version, home, *rest):
        seen["home"] = home
        return 0

    monkeypatch.setenv("ACXELIN_TLS_HOME", str(tmp_path / "tls-home"))
    monkeypatch.setattr(update, "run", fake_run)
    with pytest.raises(SystemExit) as e:
        cli.main(["update", "--check"])
    assert e.value.code == 0
    assert seen["home"] == tmp_path / "tls-home"


def test_qguard_dockerfile_readme_and_manual_are_accurate():
    root = Path(cli.__file__).resolve().parents[2]
    dockerfile = (root / "deploy" / "Dockerfile").read_text(encoding="utf-8")
    assert "8902" in dockerfile
    readme = (root / "README.md").read_text(encoding="utf-8")
    assert "QGuard does not serve HTTP/2." not in readme
    manual = (root / "docs" / "manual.md").read_text(encoding="utf-8")
    assert "install.cmd" in manual
    assert "Unblock-File" not in manual
    assert "The CA key is locked" not in manual
