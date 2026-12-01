"""The kill switch for OpenVPN's full tunnel on Linux, macOS and Windows, and removing QVPN 1.x's boot service. The unit tests check
what each platform is told to do, against a recording stand-in for its tools, and run everywhere. RealPfTest has macOS's pf check
the rules for real; it runs in CI on macOS as root (ACXELIN_REAL_KILLSWITCH=1)."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from acxelin_vpn import platforms
from acxelin_vpn.platforms import LinuxKillSwitch, MacKillSwitch, ToolError, WindowsKillSwitch


class Recorder:
    """Stands in for the platform's tools: records each command and answers from `replies`."""

    def __init__(self, replies=None, fail=()):
        self.calls, self.replies, self.fail = [], replies or {}, fail

    def __call__(self, cmd):
        words = [Path(c).stem if i == 0 else c for i, c in enumerate(cmd)]
        self.calls.append(words)
        if any(words[:len(f)] == list(f) for f in self.fail):
            raise ToolError(" ".join(words))
        return next((v for k, v in self.replies.items() if words[:len(k)] == list(k)), "")

    def commands(self):
        return self.calls


class KillSwitchTest(unittest.TestCase):
    ENDPOINT = (["203.0.113.1", "2001:db8::1"], 1194)

    def test_each_platform_gets_its_own_kill_switch(self):
        for kind, kill in (("Linux", LinuxKillSwitch), ("Darwin", MacKillSwitch), ("Windows", WindowsKillSwitch)):
            with self.subTest(kind=kind), mock.patch.object(platforms, "system", return_value=kind):
                self.assertIs(type(platforms.kill_switch(tempfile.mkdtemp())), kill)

    def test_linux_fails_closed_while_the_rules_change(self):
        run = Recorder(fail=[("iptables", "-D"), ("ip6tables", "-D")])
        ks = LinuxKillSwitch(tempfile.mkdtemp(), run)
        with mock.patch.object(platforms, "ipv6", return_value=True):
            ks.on("tun0", self.ENDPOINT)
        v4 = [c for c in run.commands() if c[0] == "iptables"]
        added = [c[3:] for c in v4 if c[1] == "-A"]
        self.assertEqual(added[-1], ["-j", "REJECT"])
        self.assertIn(["-o", "tun0", "-j", "ACCEPT"], added)
        self.assertIn(["-d", "203.0.113.1", "-p", "udp", "--dport", "1194", "-j", "ACCEPT"], added)
        self.assertFalse([r for r in added if "tcp" in r], "nothing but OpenVPN's UDP reaches the gateway outside the tunnel")
        self.assertNotIn(["-d", "2001:db8::1", "-p", "udp", "--dport", "1194", "-j", "ACCEPT"], added)
        order = [c[1] for c in v4 if c[1] in ("-A", "-I", "-E")]
        self.assertEqual(order[-2:], ["-I", "-E"], "the complete new chain is jumped to before the old one goes")
        self.assertIn(["-d", "2001:db8::1", "-p", "udp", "--dport", "1194", "-j", "ACCEPT"],
                      [c[3:] for c in run.commands() if c[0] == "ip6tables" and c[1] == "-A"])
        n = len(run.calls)
        ks.on("tun0", self.ENDPOINT)
        self.assertEqual(len(run.calls), n, "an unchanged kill switch is not rebuilt at every log line")
        ks.off()
        self.assertIn(["iptables", "-X", "ACXELIN-KILLSWITCH"], run.commands())

    def test_macos_uses_a_pf_anchor_and_releases_pf_afterwards(self):
        run = Recorder({("pfctl", "-E"): "pf enabled\nToken : 12345\n"})
        folder = Path(tempfile.mkdtemp())
        ks = MacKillSwitch(folder, run)
        ks.on("utun4", self.ENDPOINT)
        rules = (folder / "killswitch.pf").read_text().splitlines()
        self.assertEqual(rules[-1], "block drop out quick all")
        self.assertIn("pass out quick on utun4 all", rules)
        self.assertIn("pass out quick proto udp to 2001:db8::1 port 1194", rules)
        self.assertFalse([r for r in rules if "tcp" in r])
        self.assertEqual(run.commands()[:2], [["pfctl", "-a", "com.apple/acxelin-vpn", "-f", str(folder / "killswitch.pf")], ["pfctl", "-E"]])
        ks.on("utun5", self.ENDPOINT)
        self.assertEqual(run.commands().count(["pfctl", "-E"]), 1, "pf is enabled once, with one reference")
        ks.off()
        self.assertEqual(run.commands()[-2:], [["pfctl", "-a", "com.apple/acxelin-vpn", "-F", "all"], ["pfctl", "-X", "12345"]])

    def test_lifting_the_kill_switch_survives_rules_that_are_already_gone(self):
        folder = Path(tempfile.mkdtemp())
        run = Recorder(fail=[("iptables",), ("ip6tables",)])
        LinuxKillSwitch(folder, run).off()
        self.assertIn(["iptables", "-X", "ACXELIN-KILLSWITCH"], run.commands())
        mac = MacKillSwitch(folder, Recorder(fail=[("pfctl",)]))
        mac.token.write_text("1234")
        mac.off()
        self.assertFalse(mac.token.exists(), "a pf that already let go still forgets its token")

    def test_each_platform_keeps_its_state_in_a_system_folder(self):
        for kind, tail in (("Linux", "/run/acxelin-vpn"), ("Darwin", "/var/run/acxelin-vpn"), ("Windows", "Acxelin/vpn")):
            with self.subTest(kind=kind), mock.patch.object(platforms, "system", return_value=kind):
                self.assertTrue(platforms.folder().as_posix().endswith(tail))


class ToolTest(unittest.TestCase):
    def test_a_tool_that_is_missing_hangs_or_fails_is_reported_in_words(self):
        with self.assertRaisesRegex(ToolError, "acxelin-no-such-tool is not installed"):
            platforms.run(["acxelin-no-such-tool", "show"])
        with self.assertRaisesRegex(ToolError, "bad rule"):
            platforms.run([sys.executable, "-c", "import sys; sys.exit('bad rule')"])
        with mock.patch.object(platforms.subprocess, "run", side_effect=subprocess.TimeoutExpired("pfctl", 60)):
            with self.assertRaisesRegex(ToolError, "pfctl -E gave no answer within 60 s"):
                platforms.run(["pfctl", "-E"])
        self.assertIn("ok", platforms.run([sys.executable, "-c", "print('ok')"]))


class ServiceTest(unittest.TestCase):
    ARGV = [sys.executable, "-m", "acxelin_vpn", "connect", "vpn.acme:7443", "--cert-dir", "/etc/acxelin/alice & co"]

    def test_each_platform_names_the_1x_boot_service_and_how_to_stop_it(self):
        path, text, start, stop = platforms.service(self.ARGV, "Linux")
        self.assertIn("Restart=always", text)
        self.assertEqual(stop, [["systemctl", "disable", "--now", "acxelin-vpn"]])
        path, text, start, stop = platforms.service(self.ARGV, "Darwin")
        self.assertIn("<string>/etc/acxelin/alice &amp; co</string>", text)
        self.assertEqual(stop, [["launchctl", "bootout", "system/com.acxelin.vpn"]])
        path, text, start, stop = platforms.service(self.ARGV, "Windows")
        self.assertEqual(stop[-1], ["schtasks", "/delete", "/tn", "acxelin-vpn", "/f"])

    def test_uninstall_removes_the_1x_service_even_when_it_is_not_running(self):
        folder = Path(tempfile.mkdtemp())
        unit = folder / "acxelin-vpn.service"
        unit.write_text("x")
        with mock.patch.object(platforms, "service", lambda argv, kind=None, name=platforms.SERVICE: (unit, "", [], [["stop"], ["disable"]])):
            run = Recorder(fail=[("stop",)])
            platforms.uninstall(run)
        self.assertFalse(unit.exists())
        self.assertEqual(run.commands(), [["stop"], ["disable"]])


@unittest.skipUnless(sys.platform == "darwin" and os.environ.get("ACXELIN_REAL_KILLSWITCH") == "1",
                     "has pf check the rules: macOS, as root, with ACXELIN_REAL_KILLSWITCH=1")
class RealPfTest(unittest.TestCase):
    def test_pf_accepts_the_kill_switch_rules(self):
        folder = Path(tempfile.mkdtemp())
        (folder / "check.pf").write_text(MacKillSwitch(folder).rules("utun9", (["127.0.0.1", "::1"], 1194)))
        subprocess.run(["pfctl", "-nf", str(folder / "check.pf")], check=True, capture_output=True)


if __name__ == "__main__":
    unittest.main()
