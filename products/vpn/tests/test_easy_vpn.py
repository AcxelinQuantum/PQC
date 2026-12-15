"""Tests for simplified QIPVPN setup, one-command `serve`, zero-flag & batch `invite`, and console invite sharing."""
import io
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from acxelin_vpn import cli, console, join, setup
from support_vpn import REASON


@unittest.skipIf(REASON, REASON)
class EasyVPNTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.gw_dir = self.root / "acxelin-vpn"
        self.conf = setup.gateway(self.gw_dir, "vpn.acme.example", routes=["192.168.10.0/24"], passphrase=None)

    def run_cli(self, *args, cwd=None):
        return subprocess.run([sys.executable, "-m", "acxelin_vpn", *args], cwd=cwd or self.root,
                              capture_output=True, text=True, timeout=60)

    # --- gateway auto-discovery

    def test_find_gateway_discovers_local_setup(self):
        self.assertEqual(setup.find_gateway(cwd=self.root), self.conf.resolve())
        self.assertEqual(setup.find_gateway(cwd=self.gw_dir), self.conf.resolve())
        self.assertEqual(setup.find_gateway(str(self.conf)), self.conf.resolve())

    def test_find_gateway_missing_gives_clear_next_step(self):
        empty = self.root / "empty"
        empty.mkdir()
        with self.assertRaisesRegex(ValueError, "acxelin-qipvpn setup"):
            setup.find_gateway(cwd=empty, system_paths=())

    # --- zero-flag and batch CLI invitations

    def test_invite_auto_detects_gateway_without_flags(self):
        r = self.run_cli("invite", "alice")
        self.assertEqual(r.returncode, 0, r.stderr)
        inv = join.read(self.root / "alice.acxinvite")
        self.assertEqual(inv["name"], "alice")
        self.assertEqual(inv["gateway"], "vpn.acme.example:1194")
        self.assertEqual(inv["gateway_name"], "vpn.acme.example")
        self.assertEqual(inv["enroll"], "https://vpn.acme.example:9443")
        self.assertIn("token", inv)

    def test_invite_batch_writes_separate_unique_files(self):
        out = self.root / "invites"
        r = self.run_cli("invite", "alice", "bob", "carol", "--out-dir", str(out))
        self.assertEqual(r.returncode, 0, r.stderr)
        tokens = set()
        for name in ("alice", "bob", "carol"):
            inv = join.read(out / f"{name}.acxinvite")
            self.assertEqual(inv["name"], name)
            tokens.add(inv["token"])
        self.assertEqual(len(tokens), 3, "every person must get a distinct one-time token")

    def test_invite_refuses_out_with_multiple_names(self):
        r = self.run_cli("invite", "alice", "bob", "--out", str(self.root / "one.acxinvite"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--out-dir", r.stderr)

    def test_invite_refuses_path_traversal_and_existing_file_before_issuing(self):
        bad = self.run_cli("invite", "../evil")
        self.assertNotEqual(bad.returncode, 0)
        self.assertFalse((self.root.parent / "evil.acxinvite").exists())

        existing = self.root / "bob.acxinvite"
        existing.write_text("keep", encoding="utf-8")
        r = self.run_cli("invite", "alice", "bob")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(existing.read_text(encoding="utf-8"), "keep")
        self.assertFalse((self.root / "alice.acxinvite").exists(), "must not partially write when a later target exists")

    def test_invite_checks_every_name_against_the_gateway_rule_before_issuing_any(self):
        out = self.root / "invites"
        for bad in (".hidden", "x" * 65):  # pass a loose name check, but the gateway would never admit them
            r = self.run_cli("invite", "carol", bad, "--out-dir", str(out))
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("gateway admits", r.stderr)
            self.assertFalse((out / "carol.acxinvite").exists(), "a later bad name must not leave carol's invitation issued")

    # --- one-command `serve`

    def test_serve_starts_enrollment_and_gateway_and_stops_both(self):
        events = []

        class FakeGateway:
            def __init__(self, cfg):
                self.cfg = cfg
                self.stop = mock.MagicMock()

            def start(self):
                events.append(("gw_start", self.cfg.name))
                return self

            def shutdown(self):
                events.append(("gw_stop", self.cfg.name))

            def metrics(self):
                return ""

            def status(self):
                return {}

        class FakeEnroll:
            def serve_forever(self):
                events.append(("enroll_serve",))

            def stop(self):
                events.append(("enroll_stop",))

        def immediate_signal(wait, on_stop, *_):
            on_stop()

        args = cli.parser().parse_args(["serve", "--config", str(self.conf), "--enroll-listen", "127.0.0.1:0"])
        with mock.patch("acxelin_vpn.openvpn.Gateway", FakeGateway), \
             mock.patch("acxelin_core.pki.est.serve", return_value=FakeEnroll()) as serve_est, \
             mock.patch("acxelin_vpn.cli.serve_http"), \
             mock.patch("acxelin_vpn.cli.run_until_signal", side_effect=immediate_signal):
            rc = cli.cmd_serve(args)
        self.assertEqual(rc, 0)
        self.assertEqual(serve_est.call_count, 1)
        self.assertIn(("gw_start", "vpn.acme.example"), events)
        self.assertIn(("gw_stop", "vpn.acme.example"), events)
        self.assertIn(("enroll_stop",), events)

    def test_serve_refuses_wireguard_config(self):
        wg = self.root / "wg.toml"
        wg.write_text('[wireguard]\nname = "old"\n', encoding="utf-8")
        args = cli.parser().parse_args(["serve", "--config", str(wg)])
        with self.assertRaisesRegex(ValueError, "WireGuard"):
            cli.cmd_serve(args)

    # --- console CA auto-discovery and batch invite

    def test_console_find_ca_discovers_setup_folder(self):
        self.assertEqual(console.find_ca(cwd=self.root), (self.gw_dir / "pki").resolve())

    def test_console_batch_invite_returns_zip_and_refuses_bad_names(self):
        app = console.build(self.root / "console", ca_dir=self.gw_dir / "pki")
        invite = app.routes[("POST", "/api/people/invite")]

        # Single invite stays backwards-compatible (.acxinvite JSON)
        code, dl = invite({"name": "alice", "hours": 24})
        self.assertEqual(code, 200)
        self.assertEqual(dl.name, "alice.acxinvite")
        self.assertEqual(json.loads(dl.data)["name"], "alice")

        # Multiple names return a zip with one .acxinvite per person
        code, zdl = invite({"name": "bob, carol\ndave", "hours": 12})
        self.assertEqual(code, 200)
        self.assertEqual(zdl.name, "acxelin-invitations.zip")
        with zipfile.ZipFile(io.BytesIO(zdl.data)) as z:
            self.assertEqual(sorted(z.namelist()), ["bob.acxinvite", "carol.acxinvite", "dave.acxinvite"])
            tokens = {json.loads(z.read(n))["token"] for n in z.namelist()}
            self.assertEqual(len(tokens), 3)

        # Attack: path traversal or duplicate or oversized batch refused before issuing
        for bad in ("../evil", "alice, alice", ", ".join(f"u{i}" for i in range(55))):
            with self.assertRaises(ValueError):
                invite({"name": bad, "hours": 24})

        # A name the gateway would not admit stops the whole batch before any invitation is made
        for bad in ("erin, .frank", "erin, " + "x" * 65):
            with self.assertRaisesRegex(ValueError, "gateway admits"):
                invite({"name": bad, "hours": 24})

    def test_console_mailto_never_embeds_token(self):
        html = (Path(__file__).resolve().parents[1] / "src/acxelin_vpn/console.html").read_text(encoding="utf-8")
        self.assertIn("Copy instructions", html)
        self.assertIn("mailto:", html)
        self.assertNotIn("token", html[html.index("mailto:"):html.index("mailto:") + 300])


if __name__ == "__main__":
    unittest.main()
