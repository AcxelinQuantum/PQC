"""Joining the OpenVPN gateway from an administrator's invitation: one file instead of four hand-copied values. Shared by
`vpn join` and the `vpn app` window, so both refuse the same things before anything on the machine changes."""
import datetime as dt
import json
import os
import re
from pathlib import Path

from acxelin_core.files import write
from acxelin_core.http import explain, hostport
from . import platforms

FIELDS = ("acxelin_invite", "name", "enroll", "ca_fingerprint", "gateway", "expires", "transport", "gateway_name")
GATEWAY_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$")
OLD = ("this invitation is for a QVPN 1.x WireGuard gateway, which QIPVPN no longer connects to: ask your administrator for a new "
       "invitation from the OpenVPN gateway")
MIN_PASSPHRASE = 8  # a new device key's passphrase; keys enrolled earlier still open with theirs


def new_passphrase(passphrase):
    """Refuse a passphrase too short for a new device key, before the invitation's one-time token is used."""
    if len(passphrase or b"") < MIN_PASSPHRASE:
        raise ValueError(f"choose a passphrase of at least {MIN_PASSPHRASE} characters for this computer's key; nothing was changed")


def token_id(data):
    """The public half of an invitation's token, which the CA's tokens.json and the audit log know it by (never the secret)."""
    return json.loads(data)["token"].partition(".")[0]


def parse(text, where="this file"):
    try:
        inv = json.loads(text)
    except ValueError:
        inv = None
    if not isinstance(inv, dict) or inv.get("acxelin_invite") != 1 or not all(isinstance(inv.get(k), str) for k in ("name", "enroll", "ca_fingerprint", "gateway")) \
            or not inv["enroll"].startswith("https://") or not re.fullmatch(r"[0-9a-f]{96}|[0-9a-f]{64}", inv["ca_fingerprint"]) \
            or inv.get("transport", "wireguard") not in ("openvpn", "wireguard"):
        raise ValueError(f"{where} is not an Acxelin QIPVPN invitation: choose the .acxinvite file your administrator sent, or ask them for a new one")
    if inv.get("transport", "wireguard") == "wireguard":  # 1.x invitations carry no transport
        raise ValueError(f"{where}: {OLD}")
    try:
        aware = dt.datetime.fromisoformat(inv["expires"]).tzinfo is not None
    except (KeyError, TypeError, ValueError):
        aware = False
    if not GATEWAY_NAME.fullmatch(str(inv.get("gateway_name", ""))) or not aware:
        raise ValueError(f"{where} is not an Acxelin QIPVPN invitation: choose the .acxinvite file your administrator sent, or ask them for a new one")
    hostport(inv["gateway"])
    return inv


def read(path):
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as e:
        raise ValueError(f"{path} could not be read ({e.__class__.__name__}); check the file name, or ask your administrator for a new invitation") from None
    return parse(text, str(path))


def administrator():
    if os.name == "nt":
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0


def program(argv0=None):
    """How to type this command as root: sudo's own PATH (secure_path) leaves out a per-user install such as ~/.local/bin, so on
    Linux and macOS it is the absolute path; on Windows an administrator terminal has the same PATH."""
    import shutil
    import sys
    argv0 = argv0 or sys.argv[0]
    name = Path(argv0).name
    if os.name == "nt" or not name.startswith("acxelin-"):
        return "acxelin-qipvpn"
    found = shutil.which(name) or (str(Path(argv0).resolve()) if Path(argv0).is_file() else None)
    return found or "acxelin-qipvpn"


def as_root(args):
    """`args` as an administrator types it: sudo and the absolute path on Linux and macOS."""
    return args.replace("acxelin-qipvpn", program(), 1) if os.name == "nt" else f"sudo {args.replace('acxelin-qipvpn', program(), 1)}"


def preflight(command):
    """What must hold before a tunnel can be configured; `command` is what to run again once it does."""
    if not administrator():
        raise ValueError("connecting changes this machine's network, which needs administrator rights. "
                         + ("Open an administrator terminal (Run as administrator) and run: " if os.name == "nt" else "Run: ")
                         + as_root(command))
    from .openvpn import find_openvpn, install_hint, version
    path = find_openvpn()
    if not path:
        raise ValueError(f"OpenVPN 2.7 or newer is not installed on this computer. {install_hint(platforms.system())}: {command}")
    found = version(path)
    if found and found < (2, 7):
        raise ValueError(f"OpenVPN {found[0]}.{found[1]} at {path} is too old: QIPVPN needs OpenVPN 2.7 or newer for ML-KEM. "
                         f"{install_hint(platforms.system())}: {command}")


def device_for(invitation, device=None):
    return Path(device or Path(invitation).with_suffix(""))


def must_enroll(inv, device):
    """True when the invitation's one-time token should be used: this machine has no certificate yet, or the administrator sent
    a new invitation (after a revocation, or for a certificate that ran out), which replaces the old certificate."""
    has = (Path(device) / "cert.pem").exists()
    if "token" not in inv:
        if has:
            return False
        raise ValueError(f"this invitation was already used and {device} holds no certificate; ask your administrator for a new invitation")
    if dt.datetime.fromisoformat(inv["expires"]) < dt.datetime.now(dt.timezone.utc):
        if has:
            return False
        raise ValueError(f"this invitation expired at {inv['expires']}; ask your administrator for a new one")
    return True


def make(ca, name, enroll, gateway, gateway_name=None, hours=24):
    """An invitation for `name`: where to enroll, the CA fingerprint to pin, the OpenVPN gateway and the name in its certificate
    (by default the gateway's host), and a one-time enrollment token. Returns the file's bytes and when it expires; the token is in
    the bytes only, so treat them as a secret."""
    from cryptography.x509 import load_pem_x509_certificate
    from acxelin_core.pki.est import create_token, fingerprint
    if not isinstance(name, str) or not GATEWAY_NAME.fullmatch(name):  # the gateway admits only such certificate names
        raise ValueError(f"{name!r} is not a certificate name the gateway admits: up to 64 letters, digits, dot, dash, underscore "
                         "and @, starting with a letter or digit, such as alice@acme.example")
    host, _ = hostport(gateway)
    gateway_name = gateway_name or host
    if not GATEWAY_NAME.fullmatch(gateway_name):
        raise ValueError("the gateway's name must be the name in its certificate, such as vpn.acme.example: give --server-name")
    if not isinstance(enroll, str) or not enroll.startswith("https://"):
        raise ValueError("the enrollment service must be the https:// address of `acxelin-qipvpn ca serve`")
    token = create_token(ca, name, "client", hours=hours)
    expires = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=hours)).replace(microsecond=0).isoformat()
    inv = {"acxelin_invite": 1, "name": name, "enroll": enroll, "ca_fingerprint": fingerprint(load_pem_x509_certificate(ca.anchor.read_bytes())),
           "gateway": gateway, "transport": "openvpn", "gateway_name": gateway_name, "expires": expires, "token": token}
    return json.dumps(inv, indent=1).encode(), expires


def enroll(inv, device, invitation, passphrase):
    """Pin the CA by the invitation's fingerprint, enroll with its one-time token, then remove the used token from the file."""
    from acxelin_core.pki import CAError, est
    device = Path(device)
    try:
        est.fetch_ca(inv["enroll"], inv["ca_fingerprint"], device / "ca.crt")
        cert = est.enroll(inv["enroll"], inv["token"], inv["name"], (), device, device / "ca.crt", passphrase=passphrase)
    except OSError as e:
        raise ValueError(f"could not reach the enrollment service at {inv['enroll']} ({explain(e)}); check this computer's network, "
                         "or ask your administrator whether it is running") from None
    except CAError as e:
        if "said 401" in str(e):
            raise ValueError("the enrollment service refused this invitation: it was already used, has expired or was cancelled by your "
                             "administrator; ask them for a new one") from None
        raise
    write(device / "enroll.url", inv["enroll"].encode())  # where the certificate is renewed before it runs out
    write(Path(invitation), json.dumps({k: inv[k] for k in FIELDS if k in inv}, indent=1).encode(), secret=True)
    give_back(invitation, device)
    return cert


def give_back(invitation, device):
    """Run with sudo: leave the person's invitation and device folder theirs, never following a link they planted in it."""
    if os.name == "nt" or os.geteuid() != 0 or not os.environ.get("SUDO_UID"):
        return
    uid = int(os.environ["SUDO_UID"])
    gid = int(os.environ.get("SUDO_GID", uid))
    for p in (Path(invitation), *Path(device).iterdir(), Path(device)):
        if not p.is_symlink():
            os.chown(p, uid, gid, follow_symlinks=False)
