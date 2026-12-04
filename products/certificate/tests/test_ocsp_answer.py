"""`acxelin-qcertificate ocsp` writes a signed OCSP answer for one certificate, for a server to staple."""
import subprocess
import sys

import pytest
from acxelin_core.pki import CA, CAError
from acxelin_core.pki import ocsp as ocsp_
from cryptography import x509
from cryptography.x509 import ocsp


def test_the_command_writes_the_answer_for_a_certificate(tmp_path):
    ca = CA.init(tmp_path / "pki", "Staple Root")
    out, _ = ca.issue("shop.test", "server", ["shop.test"], out=tmp_path / "shop")
    run = lambda *a: subprocess.run([sys.executable, "-m", "acxelin_certificate", *map(str, a)], capture_output=True, text=True, timeout=60)
    done = run("ocsp", "--dir", tmp_path / "pki", "--cert", out / "chain.pem", "--out", tmp_path / "ans.der", "--hours", "12")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "good" in done.stdout and "12 hours" in done.stdout
    cert = x509.load_pem_x509_certificate((out / "cert.pem").read_bytes())
    assert ocsp_.check((tmp_path / "ans.der").read_bytes(), cert, ca.cert) == ocsp.OCSPCertStatus.GOOD
    bad = run("ocsp", "--dir", tmp_path / "pki", "--cert", out / "chain.pem", "--out", tmp_path / "x.der", "--hours", "500")
    assert bad.returncode != 0 and "between 1 and 168" in bad.stdout + bad.stderr
    assert not (tmp_path / "x.der").exists()
    with pytest.raises(CAError):
        ocsp_.check(b"junk", cert, ca.cert)
