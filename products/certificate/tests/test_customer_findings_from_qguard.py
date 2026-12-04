"""Problems found by using Acxelin QGuard as a first-time customer would; each test shows the problem fixed."""
import os
import subprocess
import sys

import pytest
from acxelin_core import openssl


pytestmark = pytest.mark.skipif(openssl.available() is not None, reason="needs OpenSSL 3.5+ (set ACXELIN_OPENSSL)")


def run(*a, env=None):
    return subprocess.run([sys.executable, "-m", "acxelin_certificate", *map(str, a)], capture_output=True, text=True, timeout=120,
                          env={**os.environ, **(env or {})})






def test_renew_says_where_the_new_certificate_is_and_that_the_old_folder_still_holds_the_old_one(tmp_path):
    env = {"ACXELIN_TLS_CA_PASSPHRASE": "pass phrase 1"}
    assert run("init", "--name", "Root", "--dir", tmp_path / "pki", env=env).returncode == 0
    r = run("issue", "server", "pay.test", "--dir", tmp_path / "pki", "--out", tmp_path / "pay", env=env)
    serial = r.stdout.split("certificate ")[1].split()[0]
    r = run("renew", serial[:12], "--dir", tmp_path / "pki", env=env)
    assert r.returncode == 0, r.stderr
    assert str(tmp_path / "pay") in r.stdout and "--out" in r.stdout, r.stdout








