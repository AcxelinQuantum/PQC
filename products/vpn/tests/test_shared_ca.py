"""QIPVPN on QGuard's QCertificate authority: a CA made the way `acxelin-qguard ca init` makes it (acxelin-core's CA.init, an
ML-DSA-87 root with an encrypted key) serves `setup --ca`, `invite`, enrollment, `join` and the OpenVPN gateway, and the two
products then share one revocation list. No QGuard code is imported (rule 1): only the CA format they both get from core."""
import contextlib
import io
import tomllib
from pathlib import Path
from unittest import mock

import pytest
from cryptography import x509

from acxelin_core.pki import CA, encrypted, est
from acxelin_vpn import cli, console, openvpn
from test_openvpn import Wire, needs_openssl

PASSPHRASE = "the QCertificate passphrase"


def run(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), pytest.raises(SystemExit) as e:
        cli.main([str(a) for a in argv])
    return e.value.code, out.getvalue()


@pytest.fixture
def qcertificate(tmp_path, monkeypatch):
    """`acxelin-qguard ca init --dir qcert --name "Acme Root"` with its passphrase: CA.init(dir, name, "ML-DSA-87", 3650, passphrase)."""
    root = CA.init(tmp_path / "qcert", "Acme Root", "ML-DSA-87", 3650, PASSPHRASE.encode(), None, None).root
    monkeypatch.setenv("ACXELIN_VPN_CA_PASSPHRASE", PASSPHRASE)
    return root


@needs_openssl
def test_setup_invite_join_and_the_gateway_run_on_the_qcertificate_authority(tmp_path, qcertificate, monkeypatch):
    assert encrypted(qcertificate / "ca.key")
    code, text = run("setup", "vpn.acme.example", "--dir", tmp_path / "vpn", "--ca", qcertificate)
    assert code == 0, text
    assert not (tmp_path / "vpn" / "pki").exists(), "no second CA is made"
    assert "shared: its revocation list and passphrase now serve this VPN too" in text
    assert f"invite alice --dir {qcertificate}" in text.replace('"', "")
    conf = tmp_path / "vpn" / "gateway.toml"
    settings = tomllib.loads(conf.read_text())["openvpn"]
    assert (Path(settings["ca"]), Path(settings["crl"])) == (qcertificate / "ca.crt", qcertificate / "crl.pem")

    ca = CA(qcertificate, PASSPHRASE.encode())
    ca.issue("localhost", "server", ["localhost"], out=tmp_path / "enroll")
    srv = est.serve(qcertificate, "127.0.0.1:0", tmp_path / "enroll" / "chain.pem", tmp_path / "enroll" / "key.pem", PASSPHRASE.encode())
    srv.start()
    invite = tmp_path / "laptop.acxinvite"
    monkeypatch.setenv("ACXELIN_TEST_PW", "device pass")
    try:
        code, text = run("invite", "alice", "--dir", qcertificate, "--enroll", f"https://localhost:{srv.port}",
                         "--gateway", "vpn.acme.example:1194", "--out", invite)
        assert code == 0, text
        code, text = run("join", invite, "--no-apply", "--key-passphrase-env", "ACXELIN_TEST_PW")
        assert code == 0 and "Enrolled" in text, text
    finally:
        srv.stop(1)
    device = x509.load_pem_x509_certificate((tmp_path / "laptop" / "cert.pem").read_bytes())
    device.verify_directly_issued_by(ca.cert)

    cfg = openvpn.load_gateway(conf)
    server = openvpn.server_config(cfg, tmp_path / "management.pw")
    assert f'ca "{(qcertificate / "ca.crt").as_posix()}"' in server.splitlines() or f'ca {(qcertificate / "ca.crt").as_posix()}' in server.splitlines()
    gw = openvpn.Gateway(cfg)
    gw.start_revocation()
    wire = Wire(gw)
    assert wire.connect(0, "alice", device.serial_number).startswith("client-auth 0 1")

    ca.revoke(format(device.serial_number, "x"))  # what `acxelin-qguard ca revoke` does to the shared CA
    ca.crl()
    gw.expire(gw.revocation)
    assert wire.connect(1, "alice", device.serial_number).startswith('client-deny 1 1 "revoked"'), "QGuard's revocation cuts the VPN too"


def test_a_qguard_certificate_from_the_shared_ca_is_not_admitted_when_the_gateway_lists_its_people(tmp_path, qcertificate):
    ca = CA(qcertificate, PASSPHRASE.encode())
    _, web = ca.issue("www.acme.example", "client", out=tmp_path / "web")  # an mTLS client certificate QGuard issued
    code, text = run("setup", "vpn.acme.example", "--dir", tmp_path / "vpn", "--ca", qcertificate)
    assert code == 0, text
    conf = tmp_path / "vpn" / "gateway.toml"
    conf.write_text(conf.read_text().replace("[openvpn]", '[openvpn]\nusers = ["alice"]'))
    ca.crl()
    gw = openvpn.Gateway(openvpn.load_gateway(conf))
    gw.start_revocation()
    assert Wire(gw).connect(0, "www.acme.example", int(web.serial, 16)).startswith('client-deny 0 1 "not allowed"')


def test_setup_refuses_a_ca_folder_with_no_ca(tmp_path):
    (tmp_path / "empty").mkdir()
    code, text = run("setup", "vpn.acme.example", "--dir", tmp_path / "vpn", "--ca", tmp_path / "empty")
    assert code == 1 and "there is no certificate authority in" in text, text
    assert not (tmp_path / "vpn" / "gateway.toml").exists() and not (tmp_path / "empty" / "ca.key").exists()


def test_the_console_opens_on_the_qcertificate_folder(qcertificate):
    args = mock.Mock(home=str(qcertificate.parent), action="", ca=str(qcertificate), port=0, no_browser=True, container=False)
    with mock.patch.object(console, "run") as started:
        console.cmd_console(args)
    assert Path(started.call_args.kwargs["ca_dir"]) == qcertificate
