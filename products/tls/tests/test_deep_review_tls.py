"""Deep review of QGuard: settings of the wrong shape, doctor's verdict, forwarded-header framing, and `upgrade` on localised
Windows, macOS (lsof) and a second --apply."""
import json
import os
import subprocess

import pytest

from acxelin_tls import checks, upgrade
from acxelin_tls.edge import load_config
from acxelin_tls.forwarded import Forwarder, Refused

ROUTE = 'name = "a"\nmode = "terminate"\nlisten = "127.0.0.1:8443"\ntarget = "127.0.0.1:8080"\ncert = "chain.pem"\nkey = "key.pem"\n'


@pytest.mark.parametrize("text", [
    "[edge]\n" + ROUTE,                      # a table where [[edge]] (a list of tables) belongs
    'edge = "127.0.0.1:8443"\n',
    "edge = [1, 2]\n",
    'metrics = "127.0.0.1:9100"\n[[edge]]\n' + ROUTE,  # the address where a [metrics] table belongs
])
def test_settings_of_the_wrong_shape_are_refused_in_words(tmp_path, text):
    f = tmp_path / "edge.toml"
    f.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match=r"\[\[edge\]\]|\[metrics\]"):
        load_config(f)
    rows = checks.config(f)
    assert rows and rows[0][0] == "fail"


def test_doctor_does_not_say_the_configuration_is_fine_when_its_files_are_missing(tmp_path):
    f = tmp_path / "edge.toml"
    f.write_text("[[edge]]\n" + ROUTE, encoding="utf-8")
    rows = checks.config(f)
    assert any(level == "fail" and "does not exist" in m for level, m in rows)
    assert not any(level == "ok" and "configuration loads" in m for level, m in rows)


HEAD = b"POST /upload HTTP/1.1\r\nHost: app\r\nTransfer-Encoding: chunked\r\n\r\n"


@pytest.mark.parametrize("body", [
    b"5;ext\rx\r\nhello\r\n0\r\n\r\n",       # a bare CR inside a chunk size line: some servers end the line there
    b"0\r\nX-Trailer: a\rb\r\n\r\n",         # and inside a trailer
    b"5;ext\0\r\nhello\r\n0\r\n\r\n",
])
def test_a_bare_cr_or_nul_in_chunked_framing_is_refused_like_one_in_the_headers(body):
    with pytest.raises(Refused):
        Forwarder("203.0.113.7").from_client(HEAD + body)


def test_well_formed_chunked_bodies_still_pass_unchanged():
    body = b"5;name=v\r\nhello\r\n0\r\nX-Trailer: ok\r\n\r\n"
    assert Forwarder("203.0.113.7").from_client(HEAD + body).endswith(b"\r\n\r\n" + body)


NETSTAT_DE = """
Aktive Verbindungen

  Proto  Lokale Adresse         Remoteadresse          Status           PID
  TCP    0.0.0.0:135            0.0.0.0:0              ABHÖREN         1028
  TCP    127.0.0.1:5432         0.0.0.0:0              ABHÖREN         4242
  TCP    192.168.1.5:50000      20.1.2.3:443           HERGESTELLT     999
  TCP    [::]:8443              [::]:0                 ABHÖREN         777
"""
TASKLIST = '"svchost.exe","1028","Services","0","9.000 K"\n"postgres.exe","4242","Services","0","20.000 K"\n'


def test_windows_listeners_are_found_whatever_the_language_of_netstat():
    assert sorted(upgrade.parse_netstat(NETSTAT_DE, TASKLIST)) == [("127.0.0.1", 135, "svchost"), ("127.0.0.1", 5432, "postgres"),
                                                                   ("127.0.0.1", 8443, "?")]


@pytest.mark.skipif(os.name != "nt", reason="the console code page exists on Windows only")
def test_windows_listeners_are_read_in_the_console_code_page(monkeypatch):
    oem = {"netstat": NETSTAT_DE.encode("cp850"), "tasklist": '"müller.exe","4242","Console","1","1 K"\n'.encode("cp850")}
    monkeypatch.setattr(upgrade.subprocess, "run", lambda args, **kw: subprocess.CompletedProcess(args, 0, oem[args[0]], b""))
    assert ("127.0.0.1", 5432, "müller") in upgrade.listening(windows=True)


LSOF = "p789\ncpython3\nn[::1]:8767\nn*:8768\np792\ncpython3\nn127.0.0.1:8769\n"  # captured: lsof 4.99.4 -nP -iTCP -sTCP:LISTEN -Fpcn on Linux (WSL); not run on macOS


def test_lsof_listeners_are_parsed_from_its_field_output():
    assert upgrade.parse_lsof(LSOF) == [("::1", 8767, "python3"), ("127.0.0.1", 8768, "python3"), ("127.0.0.1", 8769, "python3")]


def test_without_ss_the_listeners_come_from_lsof(monkeypatch):
    monkeypatch.setattr(upgrade.shutil, "which", lambda name: "/usr/sbin/lsof" if name == "lsof" else None)
    ran = []
    monkeypatch.setattr(upgrade.subprocess, "run", lambda args, **kw: ran.append(args) or subprocess.CompletedProcess(args, 0, LSOF.encode(), b""))
    assert upgrade.listening(windows=False) == upgrade.parse_lsof(LSOF)
    assert ran[0][0] == "lsof"
    monkeypatch.setattr(upgrade.shutil, "which", lambda name: None)
    with pytest.raises(ValueError, match="lsof"):
        upgrade.listening(windows=False)


def test_a_second_apply_keeps_the_backups_of_the_first(tmp_path):
    first, second = tmp_path / "haproxy.cfg", tmp_path / "extra.cfg"
    first.write_text("global\n  ssl-default-bind-curves X25519:P-256\n", encoding="utf-8")
    original = first.read_bytes()
    server = upgrade.Server("haproxy", upgrade.haproxy_edit, None, None, None, ("haproxy",))
    kw = dict(run=lambda args: (0, ""), check=lambda *a: "X25519MLKEM768", backups=tmp_path / "store", sleep=lambda s: None, listeners=[])
    upgrade.fix(server, apply=True, files=[str(first)], **kw)
    second.write_text("frontend web\n  bind :443 ssl crt site.pem curves P-384\n", encoding="utf-8")
    later = second.read_bytes()
    upgrade.fix(server, apply=True, files=[str(first), str(second)], **kw)
    assert json.loads((tmp_path / "store" / "manifest.json").read_text(encoding="utf-8")).keys() == {str(first), str(second)}
    upgrade.fix(server, rollback=True, files=[], **kw)
    assert first.read_bytes() == original and second.read_bytes() == later


@pytest.mark.skipif(__import__("acxelin_core.openssl").openssl.available() is not None, reason="needs OpenSSL 3.5+ (set ACXELIN_OPENSSL)")
def test_a_renewed_certificate_gets_its_own_ocsp_staple_without_a_restart(tmp_path):
    import socket
    from acxelin_core import tls
    from acxelin_core.pki import CA
    from acxelin_core.pki import ocsp as ocsp_
    from cryptography import x509
    from cryptography.x509 import ocsp
    from acxelin_tls import edge, policies

    ca = CA.init(tmp_path / "pki", "Staple Root")
    out, rec = ca.issue("shop.test", "server", ["shop.test"], out=tmp_path / "shop")
    leaf = lambda: x509.load_pem_x509_certificate((out / "cert.pem").read_bytes())
    staple = tmp_path / "staple.der"

    def answer_for_current():
        staple.write_bytes(ocsp_.respond(ca, leaf()))
        os.utime(staple, (staple.stat().st_mtime + 5,) * 2)

    def stapled():
        ctx = tls.client_context(policies.policy("strict"), str(tmp_path / "pki" / "ca.crt"))
        ctx.request_staple = True
        with tls.connect("127.0.0.1", e.port, ctx, "shop.test", 10) as conn:
            return conn.staple

    answer_for_current()
    with socket.socket() as sink:
        sink.bind(("127.0.0.1", 0))
        sink.listen(8)
        e = edge.Edge(edge.Route(name="shop", mode="terminate", listen="127.0.0.1:0", target=f"127.0.0.1:{sink.getsockname()[1]}",
                                 cert=str(out / "chain.pem"), key=str(out / "key.pem"), ocsp_staple=str(staple))).start()
        try:
            assert ocsp_.check(stapled(), leaf(), ca.cert) == ocsp.OCSPCertStatus.GOOD
            ca.renew(rec.serial, out=out)
            assert e.server.reload_if_changed()
            assert stapled() is None  # the answer on file is for the old certificate: never sent with the new one
            answer_for_current()
            assert ocsp_.check(stapled(), leaf(), ca.cert) == ocsp.OCSPCertStatus.GOOD
        finally:
            e.stop(grace=0)
