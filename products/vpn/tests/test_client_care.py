"""What keeps a laptop working without help: a new invitation after a revocation replaces the old certificate, the certificate
renews before it runs out, `disconnect` stops the running window instead of being undone, and the kill switch keeps using the
gateway's addresses resolved before DNS was blocked."""
import datetime as dt
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from acxelin_core.pki import CA
from acxelin_vpn import app, cli, join, platforms
from acxelin_vpn.openvpn import Client
from support_vpn import REASON

SOON = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=2)).isoformat()
PAST = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=2)).isoformat()


class InvitationTest(unittest.TestCase):
    def test_a_new_invitation_replaces_the_old_certificate_but_a_used_one_does_not(self):
        with tempfile.TemporaryDirectory() as d:
            device = Path(d)
            self.assertTrue(join.must_enroll({"token": "t", "expires": SOON}, device))
            (device / "cert.pem").write_text("old")
            self.assertTrue(join.must_enroll({"token": "t", "expires": SOON}, device), "a new invitation after a revocation")
            self.assertFalse(join.must_enroll({"expires": SOON}, device), "the used invitation keeps the current certificate")
            self.assertFalse(join.must_enroll({"token": "t", "expires": PAST}, device))
            (device / "cert.pem").unlink()
            with self.assertRaisesRegex(ValueError, "expired"):
                join.must_enroll({"token": "t", "expires": PAST}, device)

    def test_the_app_takes_a_new_invitation_for_the_same_person(self):
        inv = lambda **k: json.dumps({"acxelin_invite": 1, "name": "alice", "enroll": "https://ca.example:9443", "ca_fingerprint": "0" * 64,
                                      "gateway": "vpn.example:1194", "transport": "openvpn", "gateway_name": "vpn.example",
                                      "expires": SOON} | k)
        with tempfile.TemporaryDirectory() as d:
            window = app.App(folder=d, apply=False)
            window.load("alice.acxinvite", inv())  # the used one, without a token
            window.load("alice.acxinvite", inv(token="fresh"))
            self.assertEqual(json.loads((Path(d) / "alice.acxinvite").read_text())["token"], "fresh")


@unittest.skipIf(REASON, REASON)
class ClientCareTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = Path(self.tmp.name)
        CA.init(d / "pki", "VPN Root").issue("alice", "client", out=d / "alice")
        (d / "alice" / "ca.crt").write_bytes((d / "pki" / "ca.crt").read_bytes())
        self.d = d

    def client(self, **kw):
        return Client("vpn.example", "vpn.example:1194", self.d / "alice", kill_switch=mock.Mock(), **kw)

    def test_disconnect_stops_the_running_window_and_lifts_the_kill_switch(self):
        kill = mock.Mock()
        with mock.patch.object(cli, "running_window", return_value={"state": "disconnected"}) as window, \
                mock.patch.object(platforms, "kill_switch", return_value=kill):
            self.assertEqual(cli.cmd_disconnect(mock.Mock(interface="qvpn")), 0)
        window.assert_called_once_with("qvpn", "POST", "/api/disconnect")
        kill.off.assert_called_once_with()

    def test_the_certificate_renews_twice_a_day_at_most(self):
        (self.d / "alice" / "enroll.url").write_text("https://ca.example:9443\n")
        c = self.client()
        with mock.patch("acxelin_core.pki.est.renew", return_value=None) as renew:
            c.renew()
            c.renew()
        renew.assert_called_once_with("https://ca.example:9443", self.d / "alice", within_days=30, passphrase=None)

    def test_under_the_kill_switch_the_gateway_is_reached_at_its_pinned_address(self):
        c = self.client()
        c.adapter = lambda: "tun0"
        c.feed("PUSH: Received control message: 'PUSH_REPLY,redirect-gateway def1,ifconfig 10.99.0.2 255.255.255.0'")
        with mock.patch("acxelin_vpn.openvpn.socket.getaddrinfo", return_value=[(2, 2, 17, "", ("203.0.113.9", 1194))]):
            c.feed("Initialization Sequence Completed")
        with mock.patch("acxelin_vpn.openvpn.socket.getaddrinfo", side_effect=OSError("DNS blocked by the kill switch")):
            c.feed("Initialization Sequence Completed")
        self.assertEqual(c.kill_switch.on.call_args.args, ("tun0", (("203.0.113.9",), 1194)))
        self.assertEqual(c.status()["state"], "protected")

    def test_a_restart_under_the_kill_switch_connects_to_the_pinned_address_without_dns(self):
        c = self.client()
        c.adapter = lambda: "tun0"
        self.assertIn("remote vpn.example 1194", c.profile(), "before the kill switch: the gateway's name")
        c.feed("PUSH: Received control message: 'PUSH_REPLY,redirect-gateway def1,ifconfig 10.99.0.2 255.255.255.0'")
        found = [(2, 2, 17, "", ("203.0.113.9", 1194)), (23, 2, 17, "", ("2001:db8::9", 1194, 0, 0))]
        with mock.patch("acxelin_vpn.openvpn.socket.getaddrinfo", return_value=found):
            c.feed("Initialization Sequence Completed")
        with mock.patch("acxelin_vpn.openvpn.socket.getaddrinfo", side_effect=OSError("DNS blocked by the kill switch")) as dns:
            profile = c.profile()
        dns.assert_not_called()
        pinned, port = c.kill_switch.on.call_args.args[1]
        remotes = [line for line in profile.splitlines() if line.startswith("remote ")]
        self.assertEqual(remotes, [f"remote {a} {port}" for a in pinned])
        self.assertEqual(set(pinned), {"203.0.113.9", "2001:db8::9"})
        self.assertIn("verify-x509-name vpn.example name", profile, "the gateway's certificate name is still pinned")
        c.feed("PUSH: Received control message: 'PUSH_REPLY,route 10.99.0.0 255.255.255.0,ifconfig 10.99.0.2 255.255.255.0'")
        c.feed("Initialization Sequence Completed")
        self.assertIn("remote vpn.example 1194", c.profile(), "a split tunnel lifts the kill switch, so the name is used again")


class ConsoleDefaultTest(unittest.TestCase):
    def test_the_console_uses_the_manuals_pki_folder_when_it_exists(self):
        from acxelin_vpn import console
        here = os.getcwd()
        with tempfile.TemporaryDirectory() as d:
            os.chdir(d)
            try:
                Path("pki").mkdir()
                Path("pki/ca.crt").write_text("x")
                args = mock.Mock(home=d, action="", ca=None, port=0, no_browser=True, container=False)
                with mock.patch.object(console, "run") as run:
                    console.cmd_console(args)
                self.assertEqual(run.call_args.kwargs["ca_dir"], "pki")
            finally:
                os.chdir(here)  # Windows cannot delete the folder it is standing in
