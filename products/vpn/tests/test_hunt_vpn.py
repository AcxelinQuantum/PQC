"""Bugs a correctness review reproduced, each now fixed: two shipped configurations on the same ports, doctor failing a fresh
gateway, and a failed setup that blocked the next one. (A full-tunnel laptop reaching its gateway with DNS blocked, and a pool
kept full by people who had left, are now OpenVPN tests: test_client_care and test_openvpn.)"""
import tempfile
import time
import tomllib
import unittest
import unittest.mock
from pathlib import Path

from acxelin_vpn import checks, setup
from support_vpn import REASON

CONFIG = Path(__file__).resolve().parents[1] / "config"


class SetupTest(unittest.TestCase):
    def test_a_bad_option_leaves_nothing_behind(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                setup.gateway(Path(d) / "s", "vpn.example.com", pool="10.0.0.0/30x", passphrase=None)
            self.assertFalse((Path(d) / "s").exists())

    @unittest.skipIf(REASON, REASON)
    def test_doctor_passes_a_gateway_setup_just_made(self):
        with tempfile.TemporaryDirectory() as d:
            conf = setup.gateway(Path(d) / "s", "localhost", passphrase=None)
            with unittest.mock.patch.object(checks.shutil, "which", lambda name: "/usr/sbin/" + name):  # the machine's OpenVPN is a separate check
                found = checks.config(conf)
            self.assertFalse([m for level, m in found if level == "fail"], found)

    def test_doctor_fails_a_gateway_machine_without_openvpn(self):
        with tempfile.TemporaryDirectory() as d:
            conf = setup.gateway(Path(d) / "s", "localhost", passphrase=None)
            with unittest.mock.patch.object(checks.shutil, "which", lambda name: None), unittest.mock.patch.object(checks.sys, "platform", "linux"):
                found = checks.config(conf)
            self.assertIn("OpenVPN was not found", " ".join(m for level, m in found if level == "fail"))


class ConfigTest(unittest.TestCase):
    def test_the_shipped_site_and_gateway_can_run_on_one_machine(self):
        site = tomllib.loads((CONFIG / "site-hq.toml").read_text())
        gw = tomllib.loads((CONFIG / "gateway.toml").read_text())["openvpn"]
        port = lambda a: a.rsplit(":", 1)[1]
        site_ports = {port(v) for v in _values(site, ("keyring_listen", "metrics"))}
        self.assertFalse(site_ports & {port(gw["listen"]), port(gw["management"]), port(gw["metrics"])})


def _values(doc, keys):
    if isinstance(doc, dict):
        for k, v in doc.items():
            if k in keys and isinstance(v, str):
                yield v
            yield from _values(v, keys)
    elif isinstance(doc, list):
        for v in doc:
            yield from _values(v, keys)


if __name__ == "__main__":
    time.sleep(0)
    unittest.main()
