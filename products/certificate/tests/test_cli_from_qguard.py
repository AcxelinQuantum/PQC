import os
import subprocess
import sys

import pytest
from acxelin_core import openssl
from acxelin_core.pki import CA

from acxelin_certificate import common

needs_openssl = pytest.mark.skipif(openssl.available() is not None, reason="needs OpenSSL 3.5+ (set ACXELIN_OPENSSL)")


def run(*args, env=None):
    p = subprocess.run([sys.executable, "-m", "acxelin_certificate", *args], capture_output=True, text=True, env={**os.environ, **(env or {})}, timeout=120)
    return p.returncode, p.stdout, p.stderr




def test_ca_lifecycle_from_the_command_line(tmp_path):
    d = str(tmp_path / "pki")
    assert run("init", "--name", "Test Root", "--dir", d, "--no-encrypt")[0] == 0
    assert run("issue", "server", "web.example.invalid", "--dir", d, "--out", str(tmp_path / "web"))[0] == 0
    code, out, _ = run("list", "--dir", d)
    assert code == 0 and "web.example.invalid" in out
    serial = out.split()[0] if out.split() else ""
    assert run("revoke", serial, "--dir", d)[0] == 0
    assert (tmp_path / "pki/crl.pem").exists()


def test_the_passphrase_comes_from_its_variable(tmp_path):
    CA.init(tmp_path / "ca", "Root", passphrase=b"secret")
    os.environ["ACXELIN_TLS_CA_PASSPHRASE"] = "secret"
    try:
        assert common.ca_passphrase(tmp_path / "ca") == b"secret"
    finally:
        os.environ.pop("ACXELIN_TLS_CA_PASSPHRASE", None)
















