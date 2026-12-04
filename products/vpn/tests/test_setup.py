"""`acxelin-qipvpn setup`: one command leaves an OpenVPN gateway that admits a laptop with the right routes; running it again does not
overwrite anything unless asked, and never replaces the certificate authority."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from acxelin_core.pki import CA
from acxelin_vpn import setup
from acxelin_vpn.openvpn import Gateway, load_gateway
from support_vpn import REASON


@unittest.skipIf(REASON, REASON)
class SetupTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name) / "vpn"

    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "acxelin_vpn", "setup", "localhost", "--dir", str(self.d), "--no-encrypt", *args],
                              capture_output=True, text=True, timeout=120)

    def test_one_command_gives_a_gateway_that_works(self):
        r = self.run_cli("--route", "192.168.10.0/24", "--dns", "192.168.10.53")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("acxelin-qipvpn invite alice", r.stdout)
        cfg = load_gateway(self.d / "gateway.toml")
        self.assertEqual((cfg.routes, cfg.dns, cfg.name, cfg.cnsa2_only), (["192.168.10.0/24"], ["192.168.10.53"], "localhost", False))
        self.assertTrue(Gateway(cfg).own_chain, "setup makes an ML-DSA-87 CA and gateway certificate")
        sent = []
        gw = Gateway(cfg, send=sent.append)
        _, rec = CA(self.d / "pki").issue("alice", "client", out=self.d / "alice")
        for line in (">CLIENT:CONNECT,0,1", ">CLIENT:ENV,common_name=alice", f">CLIENT:ENV,tls_serial_0={int(rec.serial, 16)}", ">CLIENT:ENV,END"):
            gw.handle(line)
        self.assertTrue(sent[-1].startswith("client-auth 0 1"), sent)
        self.assertIn('push "route 192.168.10.0 255.255.255.0"', sent[-1])
        self.assertIn('push "dhcp-option DNS 192.168.10.53"', sent[-1])

    def test_the_gateway_uses_the_remote_access_ports_so_it_can_share_a_machine_with_a_site(self):
        r = self.run_cli()
        self.assertEqual(r.returncode, 0, r.stderr)
        cfg = load_gateway(self.d / "gateway.toml")
        self.assertEqual((cfg.endpoint, cfg.listen, cfg.metrics), ("localhost:1194", "0.0.0.0:1194", "127.0.0.1:9102"))
        self.assertIn("--gateway localhost:1194\n", r.stdout)
        self.assertNotIn("--transport", r.stdout)
        self.assertIn("UDP 1194 and TCP 9443", r.stdout)
        self.assertIn("http://127.0.0.1:9102", r.stdout)
        self.assertNotIn("7443", r.stdout)

    def test_running_it_again_keeps_everything_unless_forced_and_never_replaces_the_ca(self):
        self.assertEqual(self.run_cli().returncode, 0)
        root = (self.d / "pki" / "ca.crt").read_bytes()
        again = self.run_cli()
        self.assertNotEqual(again.returncode, 0)
        self.assertIn("--force", again.stderr)
        self.assertEqual(self.run_cli("--force").returncode, 0)
        self.assertEqual((self.d / "pki" / "ca.crt").read_bytes(), root)

    def test_a_name_that_is_not_a_host_name_is_refused(self):
        with self.assertRaisesRegex(ValueError, "host name"):
            setup.gateway(self.d, "vpn acme", passphrase=None)
