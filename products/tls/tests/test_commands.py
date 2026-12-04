"""Acxelin QGuard's commands fail with one clear line and exit code 1, never a traceback or a silent success."""
import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from acxelin_core.pki import CA

from acxelin_tls.cli import main
from support_tls import REASON, server_context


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

    @unittest.skipIf(REASON, REASON)
    def test_edge_start_up_errors(self):
        edge = ["edge", "--listen", "127.0.0.1:0", "--target", "127.0.0.1:1"]
        self.assertIn("nope.pem", self.fails(*edge, "--cert", self.d / "nope.pem", "--key", self.srv / "key.pem"))
        self.assertIn("needs the CA", self.fails(*edge, "--cert", self.srv / "chain.pem", "--key", self.srv / "key.pem", "--require-client-cert"))
        weak, _ = self.ca.issue("localhost", "server", ["localhost"], algorithm="ML-DSA-65", out=self.d / "weak")
        self.assertIn("ML-DSA-87", self.fails(*edge, "--cert", weak / "chain.pem", "--key", weak / "key.pem", "--policy", "cnsa2"))
        self.assertTrue((self.d / "pki" / "crl.pem").is_file())
        self.assertIn("ca crl", self.fails(*edge, "--cert", self.srv / "chain.pem", "--key", self.srv / "key.pem", "--require-client-cert",
                                           "--ca", self.d / "pki" / "ca.crt", "--crl", self.d / "nope-crl.pem"))
        self.assertIn("fixed listen port", self.fails(*edge, "--cert", self.srv / "chain.pem", "--key", self.srv / "key.pem", "--workers", "2"))


    @unittest.skipIf(REASON, REASON)
    def test_connect_prints_a_reply_that_arrives_in_pieces(self):
        import time
        from acxelin_core.server import Server

        def reply(conn, addr):
            conn.recv(timeout=5)
            conn.sendall(b"HTTP/1.0 200 OK\r\n\r\n")
            time.sleep(0.3)
            conn.sendall(b'{"allergies": ["penicillin"]}')
        s = Server(("127.0.0.1", 0), lambda: server_context(self.srv / "chain.pem", self.srv / "key.pem"), reply)
        s.start()
        self.addCleanup(s.stop, 1)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as e:
            main(["connect", f"127.0.0.1:{s.port}", "--server-name", "localhost", "--ca", str(self.d / "pki" / "ca.crt"), "--send", "GET /"])
        self.assertEqual(e.exception.code, 0)
        self.assertIn("penicillin", out.getvalue())

    def test_bundles_never_invent_a_certificate_or_leave_half_a_folder(self):
        cert = ("--cert", self.srv / "chain.pem", "--key", self.srv / "key.pem")
        self.assertIn("is not a certificate chain", self.fails("bundle", "nginx", "--host", "localhost", "--cert", self.d / "typo.pem", "--key", self.srv / "key.pem", "--out", self.d / "b1"))
        self.assertFalse((self.d / "b1").exists() or (self.d / "pki").exists() and any((self.d / "pki").glob("b1*")))
        self.assertIn("not a valid host name", self.fails("bundle", "nginx", "--host", "bad host", *cert, "--out", self.d / "b2"))
        self.assertFalse((self.d / "b2").exists())

    @unittest.skipIf(REASON, REASON)
    def test_the_one_minute_tour_shows_post_quantum_in_and_classical_out(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as e:
            main(["try"])
        self.assertEqual(e.exception.code, 0, out.getvalue())
        for seen in ("X25519MLKEM768", "certificate   ML-DSA-87", "knows nothing about post-quantum", "refused, as it should be"):
            self.assertIn(seen, out.getvalue())

    @unittest.skipIf(REASON, REASON)
    def test_network_errors_are_in_words(self):
        import socket
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            closed = s.getsockname()[1]
        ca = ["--ca", self.d / "pki" / "ca.crt"]
        self.assertIn("--server-name nosuch.invalid", self.fails("connect", "nosuch.invalid:443", *ca))
        self.assertIn("connection refused", self.fails("connect", f"127.0.0.1:{closed}", *ca))
        self.assertIn("0 to 65535", self.fails("connect", "127.0.0.1:99999", *ca))



class CommandProblemsTest(CommandTest):
    def test_config_files_name_what_is_missing_or_wrong(self):
        cfg = self.d / "c.toml"
        cfg.write_text('[[edge]]\nname = "a"\nlisten = "127.0.0.1:0"\n')
        self.assertIn("missing mode, target", self.fails("edge", "--config", cfg))
        base = 'mode = "terminate"\nlisten = "127.0.0.1:0"\ntarget = "127.0.0.1:1"\n'
        for extra, words in (('max_connections = "lots"\n', "max_connections must be a whole number"), ("max_connections = true\n", "max_connections must be a whole number"),
                             ("idle_timeout = nan\n", "idle_timeout must be a finite number"), ("idle_timeout = inf\n", "idle_timeout must be a finite number"),
                             ("idle_timeout = -inf\n", "idle_timeout must be a finite number")):
            cfg.write_text("[[edge]]\n" + base + extra)
            self.assertIn(words, self.fails("edge", "--config", cfg))
        text = "[[edge]]\n" + base
        for data in (b"\xef\xbb\xbf" + text.encode(), b"\xff\xfe" + text.encode("utf-16-le")):
            cfg.write_bytes(data)
            self.assertIn("terminate needs cert and key", self.fails("edge", "--config", cfg))
        cfg.write_bytes(b"\x80\x81 not text")
        self.assertIn("is not UTF-8 text", self.fails("edge", "--config", cfg))


    def test_first_steps_are_explained(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as e:
            main([])
        self.assertEqual(e.exception.code, 0)
        self.assertIn("acxelin-qguard try", out.getvalue())
        cfg = self.d / "edge.toml"
        cfg.write_text('[[route]]\nlisten = "0.0.0.0:443"\n')
        self.assertIn("found [[route]]", self.fails("edge", "--config", cfg))




def test_prerequisites_rows_have_the_shape_the_commands_read():
    from acxelin_tls import checks
    rows = checks.prerequisites()
    assert rows and all(set(r) == {"product", "level", "message", "action"} and r["level"] in ("ok", "warn", "fail") for r in rows)


def test_doctor_does_not_contradict_the_openssl_message(capsys):
    from unittest.mock import patch
    too_old = ("this machine's OpenSSL 3.0.13 is too old: post-quantum TLS needs OpenSSL 3.5 or newer. Or start the program with "
               "LD_LIBRARY_PATH set to its lib folder (ACXELIN_OPENSSL cannot help here: this process has already loaded the system OpenSSL).")
    with patch("acxelin_core.openssl.available", return_value=too_old), contextlib.suppress(SystemExit):
        main(["doctor"])
    line = next(x for x in capsys.readouterr().out.splitlines() if x.startswith("FAIL"))
    assert ".." not in line and line.count("ACXELIN_OPENSSL") == 1 and line.endswith("run `acxelin-qguard doctor` again")
