"""Acxelin QGuard's commands fail with one clear line and exit code 1, never a traceback or a silent success."""
import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path

from acxelin_core.pki import CA

from acxelin_certificate.cli import main


class CommandTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)
        self.ca = CA.init(self.d / "pki", "Root")
        self.srv, _ = self.ca.issue("localhost", "server", ["localhost", "127.0.0.1"], out=self.d / "srv")

    def fails(self, *argv):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as e:
            main([str(a) for a in argv])
        self.assertEqual(e.exception.code, 1, err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())
        return err.getvalue()


    def test_passphrase_prompts_without_a_terminal_say_what_to_do(self):
        from unittest import mock
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.d)
        with mock.patch("sys.stdin", io.StringIO("")):
            for flags in ((), ("--encrypt",)):
                self.assertIn("--no-encrypt", self.fails("init", "--name", "T", "--dir", "ca2", *flags))
        self.assertFalse((self.d / "ops.key").exists() or (self.d / "ca2" / "ca.crt").exists())





    def test_the_ca_key_is_encrypted_unless_asked_not_to(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {"ACXELIN_TLS_CA_PASSPHRASE": "pw"}), contextlib.redirect_stdout(io.StringIO()):
            for argv in (["--dir", self.d / "enc"], ["--dir", self.d / "plain", "--no-encrypt"]):
                with self.assertRaises(SystemExit) as e:
                    main(["init", "--name", "T", *map(str, argv)])
                self.assertEqual(e.exception.code, 0)
        self.assertIn(b"ENCRYPTED", (self.d / "enc" / "ca.key").read_bytes())
        self.assertNotIn(b"ENCRYPTED", (self.d / "plain" / "ca.key").read_bytes())


class CommandProblemsTest(CommandTest):

    def test_numbers_that_must_be_positive_are_refused_in_words(self):
        for argv in (("crl", "--days", "0"), ("maintain", "--crl-days", "-1"), ("token", "server", "web", "--hours", "0")):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), self.assertRaises(SystemExit):
                main([*argv, "--dir", str(self.d / "nowhere")])
            self.assertIn("expected a number above 0", err.getvalue(), argv)



def test_guided_enrollment_keeps_secrets_out_of_output_and_requires_trust(tmp_path, capsys):
    import datetime as dt
    from types import SimpleNamespace
    from unittest.mock import patch

    import pytest
    args = ["enroll", "--guide", "--out", str(tmp_path / "device")]
    cert = SimpleNamespace(serial_number=1, not_valid_after_utc=dt.datetime.now(dt.timezone.utc))
    with patch("sys.stdin.isatty", return_value=True), patch("acxelin_certificate.checks.prerequisites", return_value=[]), \
            patch("builtins.input", side_effect=["https://ca.example:9443", "device-1", "a" * 64]), \
            patch("getpass.getpass", side_effect=["PRIVATE_TOKEN", "PRIVATE_PASSWORD", "PRIVATE_PASSWORD"]), \
            patch.dict(os.environ, {"ACXELIN_TLS_ENROLL_TOKEN": ""}), \
            patch("acxelin_core.pki.est.fetch_ca") as fetch, patch("acxelin_core.pki.est.enroll", return_value=cert) as enroll:
        with pytest.raises(SystemExit) as result:
            main(args)
        assert result.value.code == 0
        assert fetch.call_args.args[1] == "a" * 64
        assert enroll.call_args.kwargs["passphrase"] == b"PRIVATE_PASSWORD"
        assert enroll.call_args.args[1] == "PRIVATE_TOKEN"
        assert "PRIVATE_" not in capsys.readouterr().out
    with patch("sys.stdin.isatty", return_value=False), patch("acxelin_core.pki.est.enroll") as enroll:
        with pytest.raises(SystemExit) as result:
            main(args)
        assert result.value.code != 0
        enroll.assert_not_called()




