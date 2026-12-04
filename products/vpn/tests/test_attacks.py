"""Attacks an adversarial review reproduced, each now refused: a gateway that pushes, or an invitation that carries, something
that would add a command to the computer's OpenVPN configuration, a renewal racing a revocation, one failed QKD call ending a
site's key agreement for good, `sudo join` handing a planted link's target to the person, and a peer that holds the key
agreement service by sending a byte at a time."""
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from acxelin_core import tls
from acxelin_core.pki import CA, CAError, check_revocation, est
from acxelin_vpn import agreement, join, openvpn, qkd
from support_vpn import REASON


class PushTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        CA.init(self.tmp / "ca", "Root").issue("alice", "client", [], out=self.tmp / "dev")

    def test_what_the_gateway_pushes_is_believed_only_when_it_is_what_it_claims_to_be(self):
        c = openvpn.Client("vpn.example", "vpn.example:1194", self.tmp / "dev", apply=False)
        c.feed("PUSH: Received control message: 'PUSH_REPLY,route 10.8.0.0 255.255.255.0,ifconfig 10.8.0.2 255.255.255.0'")
        self.assertEqual((c.address, c.routes), ("10.8.0.2/24", ["10.8.0.0/24"]))
        injected = "PUSH: Received control message: 'PUSH_REPLY,route 10.9.0.0;id 255.0.0.0,route 10.10.0.0 255.255.0.0,ifconfig 10.8.0.9 x\nup /bin/sh'"
        c.feed(injected)
        self.assertEqual((c.address, c.routes), ("10.8.0.2/24", ["10.10.0.0/16"]), "a value that is not an address changes nothing")
        self.assertEqual(c.status()["state"], "connecting", "and the client keeps running")

    def test_a_gateway_that_injects_a_command_configures_nothing(self):
        ca = CA(self.tmp / "ca")
        good, _ = join.make(ca, "bob", "https://vpn.example:9443", "vpn.example:1194")
        for field, value in (("gateway_name", "vpn.example\nup /bin/sh"), ("gateway", "vpn.example:1194\nscript-security 2"),
                             ("gateway_name", 'vpn"example')):
            with self.subTest(field=field), self.assertRaises(ValueError):
                join.parse(json.dumps(json.loads(good) | {field: value}))
        shutil.copy(ca.anchor, self.tmp / "dev" / "ca.crt")
        for bad in (("vpn.example\nup /bin/sh", "vpn.example:1194"), ("vpn.example", "vpn.example:1194\nup /bin/sh")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                openvpn.client_profile(*bad, self.tmp / "dev")
        self.assertFalse((self.tmp / "dev" / "qvpn.ovpn").exists())


@unittest.skipIf(REASON, REASON)
class LiveAttackTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_a_renewal_racing_a_revocation_never_leaves_a_valid_certificate(self):
        from acxelin_vpn.console import VPNConsole
        ca = CA.init(self.tmp / "ca", "Root")
        ca.crl()
        ca.issue("est.local", "server", ["127.0.0.1"], out=self.tmp / "est")
        ca.issue("mallory", "client", [], out=self.tmp / "mallory")
        shutil.copy(self.tmp / "ca/ca.crt", self.tmp / "mallory/ca.crt")
        srv = est.serve(self.tmp / "ca", "127.0.0.1:0", self.tmp / "est/chain.pem", self.tmp / "est/key.pem")
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.stop, 1)
        url, stop = f"https://127.0.0.1:{srv.port}", threading.Event()

        def keep_renewing():
            n = 0
            while not stop.is_set():
                d = self.tmp / f"loop{n}"
                n += 1
                shutil.copytree(self.tmp / "mallory", d)
                try:
                    est.renew(url, d)
                except (CAError, tls.TLSError, OSError):
                    pass
        t = threading.Thread(target=keep_renewing, daemon=True)
        t.start()
        time.sleep(1.0)
        VPNConsole(self.tmp / "home", self.tmp / "ca").revoke({"name": "mallory"})
        stop.set()
        t.join(30)
        crl = (self.tmp / "ca/crl.pem").read_bytes()
        alive = []
        for r in CA(self.tmp / "ca").records():
            if r.common_name == "mallory":
                try:
                    check_revocation(int(r.serial, 16), crl, ca.cert, ca.cert.subject)
                    alive.append(r.serial)
                except CAError:
                    pass
        self.assertEqual(alive, [], "a certificate signed during the revocation escaped it")

    def test_a_peer_sending_a_byte_at_a_time_is_cut_off(self):
        class Drip:
            def recv(self, size, timeout):
                time.sleep(min(timeout, 0.1))
                return b" "
        start = time.monotonic()
        with self.assertRaisesRegex(tls.TLSError, "too slow"):
            agreement.read_line(Drip(), seconds=0.5)
        self.assertLess(time.monotonic() - start, 3)


class SiteTest(unittest.TestCase):
    def test_a_failed_qkd_call_does_not_end_the_sites_key_agreement(self):
        from acxelin_vpn.controller import Controller
        from test_vpn import site
        ctl = Controller(site(), charon=mock.Mock())
        calls = []

        def agree(peer):
            calls.append(1)
            if len(calls) == 1:
                raise qkd.QKDError("key server unreachable")
            ctl.stop.set()
        with mock.patch.object(ctl, "agree", side_effect=agree), mock.patch.object(ctl, "tunnel", return_value=None), \
                mock.patch("acxelin_vpn.controller.time.sleep"), mock.patch.object(ctl.stop, "wait", side_effect=lambda s=None: ctl.stop.is_set()):
            t = threading.Thread(target=ctl.initiator_loop, args=(ctl.site.peers[0],), daemon=True)
            t.start()
            t.join(10)
        self.assertEqual(len(calls), 2, "the loop tried again after the QKD error")


@unittest.skipIf(os.name == "nt" or os.geteuid() != 0, "needs root, as `sudo acxelin-qipvpn join` runs")
class GiveBackTest(unittest.TestCase):
    def test_sudo_join_never_hands_a_planted_links_target_to_the_person(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            victim = d / "victim"
            victim.write_text("root's")
            device = d / "device"
            device.mkdir()
            (device / "cert.pem").write_text("x")
            (device / "trap").symlink_to(victim)
            (d / "inv.acxinvite").write_text(json.dumps({}))
            with mock.patch.dict(os.environ, {"SUDO_UID": "4242", "SUDO_GID": "4242"}):
                join.give_back(d / "inv.acxinvite", device)
            self.assertEqual(victim.stat().st_uid, 0)
            self.assertEqual((device / "cert.pem").stat().st_uid, 4242)
