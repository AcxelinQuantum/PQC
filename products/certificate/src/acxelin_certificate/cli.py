"""The `acxelin-qcertificate` command."""
import argparse
import logging
import os
import sys
from pathlib import Path

from acxelin_core import tls
from acxelin_core.cli import JSONFormatter, explain_options
from acxelin_core.http import explain
from acxelin_core.pki import CAError

from . import NAME, __version__, checks, commands, console

HELP = {
    "key_passphrase_env": "the key's passphrase is in this environment variable",
    "json": "print JSON instead of text",
    "san": "another DNS name or IP address the certificate covers (repeatable)",
    "days": "certificate lifetime in days",
    "algorithm": "the key's algorithm",
    "out": "folder to write to",
    "serial": "from `list`; the first 8 or more hex characters are enough",
    "kind": "server, client or site",
    "common_name": "the name it certifies, e.g. web.corp.example",
    "csr": "the certificate signing request (PEM)",
    "names": "the DNS names the certificate is for",
    "server_name": "the name in the server's certificate, if not its host",
    "ca": "the CA certificate to trust",
    "key": "the private key",
    "verbose": "log debugging detail",
}

START = """Acxelin QCertificate: your own post-quantum certificate authority (ML-DSA-87), for the services, people and devices you run.

Start here:
  acxelin-qcertificate console     create the authority, issue, renew, download and revoke certificates, in your browser
  acxelin-qcertificate doctor      check this machine, and an authority with --dir
  acxelin-qcertificate --help      every command (init, issue, revoke, crl, maintain, serve, acme, enroll ...)"""


def cmd_doctor(a):
    print(f"{NAME} {__version__}, Python {sys.version.split()[0]}")
    broken = False
    for r in checks.prerequisites():
        print(f"{'ok  ' if r['level'] == 'ok' else 'FAIL'}  {r['message'].rstrip('.')}" + (f". {r['action']}" if r['action'] else ""))
        broken = broken or (r["level"] == "fail" and r["product"] == "ca")
    results = [r for d in a.dir for r in checks.ca(d)]
    mark = {"ok": "ok  ", "warn": "WARN", "fail": "FAIL"}
    for level, msg in results:
        print(f"{mark[level]}  {msg}")
    fails, warns = sum(r[0] == "fail" for r in results), sum(r[0] == "warn" for r in results)
    if results:
        print(f"\n{fails} problem(s), {warns} warning(s)")
    return 3 if broken else 2 if fails else 1 if warns and a.strict else 0


def cmd_update(a):
    from acxelin_core import update
    home = Path(os.environ.get("ACXELIN_QCERTIFICATE_HOME") or Path.home() / ".acxelin-qcertificate")
    return update.run("qcertificate", __version__, home, NAME, "certificate", a.check, a.yes)


def parser():
    ap = argparse.ArgumentParser(prog=NAME, description="Acxelin QCertificate: your own post-quantum certificate authority, with EST, ACME, CRL and OCSP.")
    ap.add_argument("--version", action="version", version=f"{NAME} {__version__}")
    ap.add_argument("--log-json", action="store_true", help="structured JSON logs")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--dir", default="pki", help="the CA folder (default: ./pki)")
    commands.add(sub, common)
    console.add(sub)
    p = sub.add_parser("doctor", help="check that this machine can run Acxelin QCertificate, and check a CA folder")
    p.set_defaults(func=cmd_doctor)
    p.add_argument("--dir", action="append", default=[], help="a CA folder to check (repeatable)")
    p.add_argument("--strict", action="store_true", help="exit 1 on warnings too")
    p = sub.add_parser("update", help="install the newest release, after checking Acxelin's signature on it; --check only says whether there is one")
    p.set_defaults(func=cmd_update)
    p.add_argument("--check", action="store_true")
    p.add_argument("--yes", action="store_true", help="do not ask before installing")
    explain_options(ap, HELP)
    return ap


def main(argv=None):
    ap = parser()
    a = ap.parse_args(argv)
    if not a.cmd:
        print(START)
        sys.exit(0)
    h = logging.StreamHandler()
    h.setFormatter(JSONFormatter() if a.log_json else logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO, handlers=[h])
    try:
        sys.exit(a.func(a))
    except BrokenPipeError:  # output piped into head, or a pager closed early
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(1)
    except (CAError, tls.TLSError, ValueError, OSError, ImportError) as e:
        why = explain(e)
        if "is encrypted and no passphrase was given" in why:
            why += "; put the passphrase in an environment variable and name it with --key-passphrase-env"
        print(f"error: {why}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)
