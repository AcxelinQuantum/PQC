"""Demo Bank VPN: a branch office joined to headquarters over a post-quantum IPsec VPN, on one Linux machine.

Headquarters and a branch each get a network namespace (a small private network stack), joined by a virtual cable. The
branch reaches headquarters over IPsec with a hybrid ML-KEM key exchange and a post-quantum PPK. Revoking a certificate
cuts it off. (People's computers connect over OpenVPN; the OpenVPN tests show that with real traffic.)

    sudo python products/vpn/demo.py            # pauses before each step; press Enter to go on
    sudo python products/vpn/demo.py --auto     # runs straight through and checks every result

Needs Linux, root, iproute2, acxelin-qipvpn with OpenSSL 3.5+ and strongSwan 6.0.2+ (set ACXELIN_STRONGSWAN to its install
prefix if charon is not in /usr/lib/ipsec).
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

# The certificate authority's commands come with Acxelin QIPVPN.
CA = "acxelin-qipvpn"

HQ, BRANCH = "dbk-hq", "dbk-branch"
PLACES = {HQ: "headquarters", BRANCH: "branch 0417", None: "CA"}


def sh(*cmd, check=True):
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


def charon_path():
    prefix = os.environ.get("ACXELIN_STRONGSWAN")
    places = [Path(prefix) / "libexec/ipsec/charon"] if prefix else [Path("/usr/lib/ipsec/charon"), Path("/usr/libexec/ipsec/charon"),
                                                                     Path("/usr/libexec/strongswan/charon")]
    return next((p for p in places if p.exists()), None)


class Demo:
    def __init__(self, work, auto):
        self.work, self.auto, self.procs, self.n = work, auto, [], 0

    def step(self, title, story):
        self.n += 1
        print(f"\n{'=' * 78}\n{self.n}. {title}\n{'=' * 78}")
        print(textwrap.fill(story, 78))
        if not self.auto:
            self.pause("\n  [Enter] to run it ")

    def attempt(self, go, expect, contains):
        """Run a command until it does what the step expects. With --auto a miss stops the demo; live, the presenter can run it
        again or go on, so one surprise does not end the meeting."""
        while True:
            r = go()
            out = (r.stdout + r.stderr).rstrip()
            print(textwrap.indent(out, "  ") if out else "  (no output)")
            if (expect is None or r.returncode == expect) and all(c in out for c in contains):
                return out
            why = f"exit {r.returncode}, expected {expect}; wanted {list(contains)}"
            if self.auto:
                raise SystemExit(f"\ndemo: step {self.n} did not go as planned ({why})")
            print(f"\n  This did not go as planned ({why}).")
            try:
                choice = input("  [Enter] run it again, s + Enter to go on, q + Enter to stop: ").strip().lower()
            except EOFError:
                choice = "q"
            if choice == "q":
                raise SystemExit(f"\ndemo: stopped at step {self.n}")
            if choice == "s":
                return out

    def pause(self, prompt):
        try:
            input(prompt)
        except EOFError:
            self.auto = True

    def serial(self, name):
        """The serial of the valid certificate called `name`, looked up without printing the whole list."""
        r = subprocess.run([sys.executable, "-m", "acxelin_vpn", "ca", "list", "--json"], cwd=self.work, capture_output=True, text=True)
        return next(c["serial"] for c in json.loads(r.stdout) if c["common_name"] == name)

    def stop(self):
        for p in self.procs:
            p.terminate()
        for p in self.procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()


class VPNDemo(Demo):
    def at(self, ns, *args, expect=0, contains=(), tool="acxelin-qipvpn"):
        """Run a command at one place, printed as the person there would type it."""
        tool = CA if args[:1] == ("ca",) else tool
        cmd = [sys.executable, "-m", "acxelin_vpn", *map(str, args)] if tool == "acxelin-qipvpn" else [tool, *map(str, args)]
        shown = " ".join(f'"{a}"' if " " in str(a) else str(a) for a in args)
        print(f"\n[{PLACES[ns]}] $ {tool} {shown}")
        return self.attempt(lambda: subprocess.run(["ip", "netns", "exec", ns, *cmd] if ns else cmd, cwd=self.work, capture_output=True,
                                                   text=True, encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL), expect, contains)

    def spawn(self, ns, name, *cmd):
        log = open(self.work / f"{name}.log", "w", encoding="utf-8")
        self.procs.append(subprocess.Popen(["ip", "netns", "exec", ns, *cmd], cwd=self.work, stdout=log, stderr=subprocess.STDOUT,
                                           stdin=subprocess.DEVNULL))

    def wait(self, cond, what, seconds=40):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                if cond():
                    return
            except Exception:
                pass
            time.sleep(0.5)
        logs = "\n".join(f"--- {f.name}\n{f.read_text(errors='replace')[-1500:]}" for f in sorted(self.work.glob("*.log")))
        raise SystemExit(f"\ndemo: {what} (step {self.n})\n{logs}")

    def pings(self, ns, target, source=None):
        return sh("ip", "netns", "exec", ns, "ping", "-c", "1", "-W", "1", *(["-I", source] if source else []), target, check=False).returncode == 0

    def pings_within(self, ns, target, source=None, seconds=10):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if self.pings(ns, target, source):
                return True
            time.sleep(0.5)
        return False


def teardown():
    """Remove the demo's networks."""
    for ns in (HQ, BRANCH):
        sh("ip", "netns", "del", ns, check=False)


def network():
    """HQ (LAN 192.168.10.1) with a cable to the branch (LAN 192.168.20.1)."""
    teardown()
    for ns in (HQ, BRANCH):
        sh("ip", "netns", "add", ns)
        sh("ip", "-n", ns, "link", "set", "lo", "up")
    for a, b, a_ip, b_ip, peer_ns in (("dbk-hq-br", "dbk-br-hq", "10.30.0.1", "10.30.0.2", BRANCH),):
        sh("ip", "link", "add", a, "type", "veth", "peer", "name", b)
        for dev, ns, ip in ((a, HQ, a_ip), (b, peer_ns, b_ip)):
            sh("ip", "link", "set", dev, "netns", ns)
            sh("ip", "-n", ns, "addr", "add", f"{ip}/24", "dev", dev)
            sh("ip", "-n", ns, "link", "set", dev, "up")
    sh("ip", "-n", HQ, "addr", "add", "192.168.10.1/32", "dev", "lo")
    sh("ip", "-n", BRANCH, "addr", "add", "192.168.20.1/32", "dev", "lo")
    sh("ip", "-n", HQ, "route", "add", "192.168.20.0/24", "via", "10.30.0.2")
    sh("ip", "-n", BRANCH, "route", "add", "192.168.10.0/24", "via", "10.30.0.1")


def site_config(work, name, address, peer, peer_address, local, remote, initiate):
    """The headquarters side listens for key agreement; the branch side dials it and starts the tunnel."""
    listen = [] if initiate else [f'keyring_listen = "{address}:7443"']
    dial = ["initiate = true", f'keyring = "{peer_address}:7443"'] if initiate else []
    return "\n".join(["[site]", f'name = "{name}"', f'address = "{address}"', f'cert = "{work}/certs/{name}/chain.pem"',
                      f'key = "{work}/certs/{name}/key.pem"', f'ca = "{work}/pki/ca.crt"', f'crl = "{work}/pki/crl.pem"',
                      f'vici = "unix://{work}/{name}.vici"', *listen, "", "[[peer]]", f'name = "{peer}"', f'address = "{peer_address}"',
                      f'local_subnets = ["{local}"]', f'remote_subnets = ["{remote}"]', "rotate_minutes = 1", *dial, ""])


def branch_part(d, charon):
    work = d.work
    d.step("Branch 0417 joins headquarters over a post-quantum IPsec VPN",
           "Each gateway gets a site certificate from the bank's CA. strongSwan does the IPsec, with a hybrid key exchange: "
           "X25519 and ML-KEM-768 together. On top, the two gateways agree a post-quantum pre-shared key (a PPK) over ML-DSA "
           "mutual TLS and give it to strongSwan, so the tunnel stays safe even if one of the two algorithms falls.")
    for name, addr in (("hq.demobank.example", "10.30.0.1"), ("branch-0417.demobank.example", "10.30.0.2")):
        d.at(None, "ca", "issue", "site", name, "--san", addr, "--out", f"certs/{name}", contains=["issued site certificate"])
    (work / "hq.toml").write_text(site_config(work, "hq.demobank.example", "10.30.0.1", "branch-0417.demobank.example", "10.30.0.2",
                                              "192.168.10.0/24", "192.168.20.0/24", False), encoding="utf-8")
    (work / "branch.toml").write_text(site_config(work, "branch-0417.demobank.example", "10.30.0.2", "hq.demobank.example", "10.30.0.1",
                                                  "192.168.20.0/24", "192.168.10.0/24", True), encoding="utf-8")
    for ns, name in ((HQ, "hq.demobank.example"), (BRANCH, "branch-0417.demobank.example")):
        conf = work / f"{name}.conf"
        conf.write_text(f"charon {{\n plugins {{ vici {{ socket = unix://{work}/{name}.vici }} }}\n"
                        f" filelog {{ log {{ path = {work}/charon-{name}.log\n flush_line = yes\n default = 1\n }} }}\n}}\n", encoding="utf-8")
        d.spawn(ns, f"strongswan-{name}", "unshare", "-m", "sh", "-c", f"mount -t tmpfs tmpfs /run && STRONGSWAN_CONF={conf} exec {charon}")
    d.wait(lambda: (work / "hq.demobank.example.vici").exists() and (work / "branch-0417.demobank.example.vici").exists(), "strongSwan did not start")
    kems = d.at(HQ, "check", "--config", "hq.toml", expect=None)
    if "ML_KEM_768" not in kems:
        print("\n  This strongSwan has no ML-KEM (it needs 6.0.2+ with OpenSSL 3.5+ or the ml plugin), so the branch part stops here.")
        return
    print("\n  Start the controller at each site; the branch dials headquarters.")
    d.spawn(HQ, "vpn-hq", sys.executable, "-m", "acxelin_vpn", "up", "--config", "hq.toml")
    d.spawn(BRANCH, "vpn-branch", sys.executable, "-m", "acxelin_vpn", "up", "--config", "branch.toml")
    print("\n[headquarters] $ acxelin-qipvpn up --config hq.toml\n[branch 0417] $ acxelin-qipvpn up --config branch.toml")
    status = lambda: sh("ip", "netns", "exec", HQ, sys.executable, "-m", "acxelin_vpn", "status", "--config", str(work / "hq.toml")).stdout
    d.wait(lambda: "ESTABLISHED" in status() and "PPK yes" in status(), "the tunnel did not come up with a PPK")

    d.step("Is it really post-quantum?", "strongSwan itself reports the key exchange of the live tunnel, and that the PPK is in use.")
    d.at(HQ, "status", "--config", "hq.toml", contains=["ML_KEM_768", "PPK yes"])
    print("\n  Say: CURVE_25519 and ML_KEM_768 together, and PPK yes. Both halves would have to be broken to read this link.")
    d.pings_within(BRANCH, "192.168.10.1", "192.168.20.1")
    if "INSTALLED" in status():
        d.at(BRANCH, "-c", "3", "-I", "192.168.20.1", "192.168.10.1", tool="ping", contains=["3 received"])
        d.at(HQ, "status", "--config", "hq.toml", contains=["INSTALLED"])
        print("\n  Say: the branch's network reaches headquarters' network, and the byte counters show it went through the tunnel.")
    else:
        print("\n  This machine's kernel could not install the encrypted path (no AES-GCM for IPsec; see "
              "charon-hq.demobank.example.log), so the traffic part is left out. The key exchange above is the real one; on a "
              "standard Linux kernel the tunnel line is followed by an INSTALLED line with byte counters.")

    d.step("Branch 0417 is compromised: cut it off",
           "One command at the CA. The headquarters gateway reads the new revocation list and drops the tunnel within 15 seconds; "
           "the branch cannot agree new keys either.")
    d.at(None, "ca", "revoke", d.serial("branch-0417.demobank.example"), "--reason", "keyCompromise", contains=["revoked"])
    d.wait(lambda: "branch-0417" not in status(), "headquarters kept the revoked branch's tunnel", 45)
    d.at(HQ, "status", "--config", "hq.toml", contains=["no tunnels"])
    print("\n  Say: no tunnel. Nobody touched the gateways.")


def main():
    sys.stdout.reconfigure(line_buffering=True)
    os.environ.setdefault("ACXELIN_VPN_CA_PASSPHRASE", "demo-only-passphrase")  # CA keys are encrypted; scripts pass the passphrase
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--auto", action="store_true", help="run without pauses and check every result")
    ap.add_argument("--dir", help="work folder (default: a new temporary folder)")
    a = ap.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0 or not shutil.which("ip"):
        raise SystemExit("the VPN demo needs Linux, root (sudo) and iproute2: it builds two small networks on this machine")
    charon = charon_path()
    if not charon:
        raise SystemExit("install strongSwan 6.0.2+ (or set ACXELIN_STRONGSWAN), so there is a VPN to show")
    work = Path(a.dir or tempfile.mkdtemp(prefix="demobank-vpn-")).resolve()
    work.mkdir(parents=True, exist_ok=True)
    d = VPNDemo(work, a.auto)
    print(f"Demo Bank VPN, working in {work}\n  branch over IPsec: {charon}")
    try:
        network()
        d.at(None, "ca", "init", "--name", "Demo Bank Root", contains=["created"])
        branch_part(d, charon)
        print(f"\n{'=' * 78}\nDone. Logs and certificates are in {work}")
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        d.stop()
        teardown()


if __name__ == "__main__":
    main()
