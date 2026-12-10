"""A 1.x site gateway and a 2.0 one agree keys (rule 5): the released QVPN 1.3.0, installed from its GitHub release into a
venv of its own, against this branch, in both directions. They agree a hybrid ML-KEM group and the same PSK and PPK, and 2.0
reports the session as not CNSA 2.0; a 2.0 site with a CNSA 2.0 profile refuses the 1.x gateway. Needs the network the first
time (the release is cached in the temp folder) and skips cleanly without it."""
import hashlib
import json
import logging
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path
from unittest.mock import Mock

import pytest

from acxelin_core import tls
from acxelin_core.pki import CA
from acxelin_vpn import Peer, Site, agreement, controller
from acxelin_vpn.policies import policy_for
from support_vpn import REASON

RELEASE, WHEELHOUSE = "qvpn-v1.3.0", "acxelin-qvpn-1.3.0-wheelhouse.tar.gz"  # the 1.3.0 release's own asset name
CACHE = Path(tempfile.gettempdir()) / "acxelin-test-qvpn-1.3.0"
OLD = r'''
import json, sys
from pathlib import Path
from unittest.mock import Mock
import acxelin_vpn
from acxelin_core.pki import CA, algorithm_of
from acxelin_vpn import Peer, Site, agreement, controller

mode, d = sys.argv[1], Path(sys.argv[2])
if mode == "ca":
    CA.init(d / "pki", "Acme VPN Root")
    CA(d / "pki").issue("branch.acme", "site", ["127.0.0.1"], out=d / "branch.acme")
    print(json.dumps({"version": acxelin_vpn.__version__, "certificate": algorithm_of(CA(d / "pki").cert.public_key())}))
    sys.exit()
files = [str(d / "branch.acme" / "chain.pem"), str(d / "branch.acme" / "key.pem"), str(d / "pki" / "ca.crt")]
peer = Peer("hq.acme", "127.0.0.1", ["10.2.0.0/16"], ["10.1.0.0/16"], initiate=mode == "dial",
            keyring=f"127.0.0.1:{sys.argv[3]}" if mode == "dial" else "")
ctl = controller.Controller(Site("branch.acme", "127.0.0.1", *files, peers=[peer]), charon=Mock())
if mode == "dial":
    try:
        ctl.agree(peer)
    except Exception as e:
        print(json.dumps({"error": str(e)}))
        sys.exit()
else:
    srv = agreement.keyring("127.0.0.1:0", *files, ctl.respond)
    print(json.dumps({"port": srv.port}), flush=True)
    sys.stdin.readline()
    srv.stop(1)
args = ctl.charon.load_keys.call_args.args if ctl.charon.load_keys.called else None
print(json.dumps({"psk": args[2].hex(), "ppk": args[3].hex()} if args else {"error": "no keys"}))
'''


def fetch():
    """The 1.3.0 wheelhouse, from the release (gh when it is there, else the public download), checked against its SHA256SUMS."""
    CACHE.mkdir(exist_ok=True)
    for name in ("SHA256SUMS", WHEELHOUSE):
        if (CACHE / name).exists():
            continue
        if shutil.which("gh") and not subprocess.run(["gh", "release", "download", RELEASE, "-R", "AcxelinQuantum/PQC", "-p", name, "-D", str(CACHE),
                                                      "--clobber"], capture_output=True, timeout=600).returncode:
            continue
        url = f"https://github.com/AcxelinQuantum/PQC/releases/download/{RELEASE}/{name}"
        with urllib.request.urlopen(url, timeout=300) as r:
            (CACHE / name).write_bytes(r.read())
    sums = dict(line.split()[::-1] for line in (CACHE / "SHA256SUMS").read_text().splitlines() if line.strip())
    if hashlib.sha256((CACHE / WHEELHOUSE).read_bytes()).hexdigest() != sums[WHEELHOUSE].lstrip("*"):
        (CACHE / WHEELHOUSE).unlink()
        raise AssertionError(f"{WHEELHOUSE} does not match the release's SHA256SUMS")
    return CACHE / WHEELHOUSE


def environment():
    """The 1.x venv's environment: none of this branch's sources on its path, and the same OpenSSL 3.5 this process loaded."""
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    if platform.system() == "Windows" and not env.get("ACXELIN_OPENSSL"):
        from acxelin_core import openssl
        env["ACXELIN_OPENSSL"] = os.path.dirname(openssl._names("crypto")[0])
    return env


@pytest.fixture(scope="module")
def old():
    if REASON:
        pytest.skip(REASON)
    venv = CACHE / "venv"
    python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not python.exists():
        try:
            wheelhouse = fetch()
        except (OSError, subprocess.SubprocessError) as e:
            pytest.skip(f"needs the network once, to download QVPN 1.3.0 from its GitHub release: {e}")
        with tarfile.open(wheelhouse) as t:
            t.extractall(CACHE, filter="data")
        subprocess.run([sys.executable, "-m", "venv", "--clear", str(venv)], check=True, timeout=300)
        subprocess.run([str(python), "-m", "pip", "install", "-q", "--no-index", "--find-links", str(CACHE / WHEELHOUSE.removesuffix(".tar.gz")),
                        "acxelin-qvpn==1.3.0"], check=True, timeout=600, env=environment())
    return python


def run_old(python, *argv, **kw):
    return subprocess.Popen([str(python), "-I", "-c", OLD, *map(str, argv)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, env=environment(), **kw)


def answer(proc, timeout=120):
    out, err = proc.communicate(timeout=timeout)
    lines = [line for line in out.splitlines() if line.startswith("{")]
    assert lines, f"QVPN 1.3.0 said nothing useful: {out}{err[-2000:]}"
    return json.loads(lines[-1])


def hq(d, port=None, profile="standard"):
    peer = Peer("branch.acme", "127.0.0.1", ["10.1.0.0/16"], ["10.2.0.0/16"], initiate=port is not None,
                keyring=f"127.0.0.1:{port}" if port else "", profile=profile)
    return controller.Controller(Site("hq.acme", "127.0.0.1", str(d / "hq.acme/chain.pem"), str(d / "hq.acme/key.pem"), str(d / "pki/ca.crt"),
                                      peers=[peer]), charon=Mock(**{"tunnels.return_value": []}))


@pytest.fixture
def sites(old, tmp_path):
    made = answer(run_old(old, "ca", tmp_path))
    assert made["version"] == "1.3.0"
    CA(tmp_path / "pki").issue("hq.acme", "site", ["127.0.0.1"], out=tmp_path / "hq.acme")  # 2.0's `ca issue` on the 1.x CA
    return tmp_path


def keys(ctl):
    args = ctl.charon.load_keys.call_args.args
    return {"psk": args[2].hex(), "ppk": args[3].hex()}


def reported(ctl):
    session = ctl.status()["branch.acme"]["key_agreement"]
    assert "MLKEM" in session["group"].upper() and session["group"] != "MLKEM1024", session  # hybrid ML-KEM: what 1.x offers
    assert session["certificate"] == "ML-DSA-65" and session["cnsa2"] is False, session
    return session


def test_a_1x_gateway_dials_a_2_0_gateway_and_they_agree(sites, old, caplog):
    ctl = hq(sites)
    server = agreement.keyring("127.0.0.1:0", ctl.site.cert, ctl.site.key, ctl.site.ca, ctl.respond, policy=policy_for(ctl.site))
    try:
        with caplog.at_level(logging.INFO, logger="acxelin_vpn.controller"):
            got = answer(run_old(old, "dial", sites, server.port))
    finally:
        server.stop(1)
    assert "error" not in got, got
    assert got == keys(ctl), "both gateways hold the same PSK and PPK"
    reported(ctl)
    assert "not CNSA 2.0" in caplog.text


def test_a_2_0_gateway_dials_a_1x_gateway_and_they_agree(sites, old):
    proc = run_old(old, "respond", sites)
    try:
        port = json.loads(proc.stdout.readline())["port"]
        ctl = hq(sites, port)
        ctl.agree(ctl.site.peers[0])
        proc.stdin.write("done\n")
        proc.stdin.flush()
        got = answer(proc)
    finally:
        if proc.poll() is None:
            proc.kill()
    assert got == keys(ctl)
    reported(ctl)


def test_a_2_0_site_with_a_cnsa_2_0_profile_refuses_the_1x_gateway(sites, old):
    proc = run_old(old, "respond", sites)
    try:
        port = json.loads(proc.stdout.readline())["port"]
        ctl = hq(sites, port, profile="cnsa2-rfc9370")
        with pytest.raises(tls.TLSError):
            ctl.agree(ctl.site.peers[0])
        proc.stdin.write("done\n")
        proc.stdin.flush()
        assert "error" in answer(proc)
    finally:
        if proc.poll() is None:
            proc.kill()
    assert not ctl.charon.load_keys.called
