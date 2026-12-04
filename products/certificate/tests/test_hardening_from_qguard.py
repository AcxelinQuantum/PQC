"""Settings that looked fine but were not: an originate tunnel open to the network, a CRL that checked nothing, numbers that
stopped every connection, paths read from the wrong folder, a renewal that dropped a key's encryption, and a client report that
said yes when the server had said no."""
import os
import subprocess
import sys

import pytest


from support_certificate import REASON










def run(*args, env=None):
    return subprocess.run([sys.executable, "-m", "acxelin_certificate", *args], capture_output=True, text=True, timeout=60, env=env)




@pytest.mark.skipif(bool(REASON), reason=REASON or "")
def test_an_encrypted_key_is_not_renewed_into_an_unencrypted_one(tmp_path):
    env = os.environ | {"ACXELIN_TLS_CA_PASSPHRASE": "ca-pass", "KP": "key-pass"}
    assert run("init", "--dir", str(tmp_path / "pki"), "--name", "Root", env=env).returncode == 0
    assert run("issue", "server", "web", "--dir", str(tmp_path / "pki"), "--out", str(tmp_path / "web"), "--key-passphrase-env", "KP", env=env).returncode == 0
    serial = run("list", "--dir", str(tmp_path / "pki"), env=env).stdout.split()
    serial = next(s for s in serial if len(s) >= 16 and all(c in "0123456789abcdef" for c in s))
    r = run("renew", serial, "--dir", str(tmp_path / "pki"), env=env)
    assert r.returncode != 0 and "encrypted" in r.stderr + r.stdout
    assert b"ENCRYPTED" in (tmp_path / "web" / "key.pem").read_bytes()
    r = run("renew", serial, "--dir", str(tmp_path / "pki"), "--out", str(tmp_path / "web2"), env=env)
    assert r.returncode != 0 and "encrypted" in r.stderr + r.stdout and not (tmp_path / "web2" / "key.pem").exists()






