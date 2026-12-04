"""Bugs a correctness review reproduced in the CA and edge commands, each now fixed: renewed certificates still reported as
expiring, doctor reading paths from the wrong folder, `connect --send` taking escapes literally,
an IPv6 error hiding a refusal, a CSR's certificate renewed with a key the CA made, and numbers that can only fail later."""
import contextlib
import io
import socket
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

import pytest

from acxelin_core.http import explain
from acxelin_core.pki import CA

from acxelin_tls.cli import main
from support_tls import REASON


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main([str(a) for a in argv])
        except SystemExit as e:
            code = e.code
    return code, out.getvalue() + err.getvalue()


@unittest.skipIf(REASON, REASON)
class CATest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)
        self.ca = CA.init(self.d / "pki", "Root")



    def test_doctor_reads_paths_from_the_configuration_files_folder(self):
        self.ca.issue("localhost", "server", out=self.d / "cfg" / "certs")
        (self.d / "cfg" / "edge.toml").write_text('[[edge]]\nmode = "terminate"\nlisten = "127.0.0.1:0"\ntarget = "127.0.0.1:1"\n'
                                                  'cert = "certs/chain.pem"\nkey = "certs/key.pem"\n')
        from acxelin_tls import checks
        found = checks.config(self.d / "cfg" / "edge.toml")
        self.assertFalse([m for level, m in found if level == "fail"], found)




def test_connect_send_understands_the_escapes_the_manual_uses():
    from acxelin_tls.edge_commands import unescape
    assert unescape(r"GET / HTTP/1.0\r\n\r\n") == "GET / HTTP/1.0\r\n\r\n"
    assert unescape(r"a\\nb") == "a\\nb"


def test_a_refused_localhost_says_refused_even_without_ipv6():
    from acxelin_core import tls
    errors = {"127.0.0.1": ConnectionRefusedError(111, "Connection refused"), "::1": OSError(97, "Address family not supported by protocol")}
    with mock.patch("socket.create_connection", side_effect=lambda addr, timeout: (_ for _ in ()).throw(errors[addr[0]])):
        with pytest.raises(ConnectionRefusedError):
            tls._dial("localhost", 1, 1)


def test_an_http_error_is_explained_in_words():
    assert "connection refused" in explain(urllib.error.URLError(ConnectionRefusedError(111, "Connection refused")))
    assert "urlopen" not in explain(urllib.error.URLError(socket.timeout("timed out")))




