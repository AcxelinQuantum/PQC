"""From nothing to a remote-access gateway in one command: the certificate authority (or the one already there), the
gateway's ML-DSA certificate, a revocation list, and a checked gateway.toml with absolute paths, then the three commands
that start enrollment, start the gateway and invite the first person."""
import ipaddress
import os
import re
import shlex
from pathlib import Path

from acxelin_core.files import write
from acxelin_core.pki import CA
from .join import as_root

NAME = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$")


def gateway(folder, name, address=None, pool="10.99.0.0/24", routes=(), dns=(), full_tunnel=False, passphrase=None, force=False, ca_dir=None,
            state=None):
    """Set up a gateway called `name` in `folder`; returns the configuration file's path. `ca_dir` is an existing certificate
    authority to use instead of `folder`/pki, such as an Acxelin QCertificate folder (the same acxelin-core CA format)."""
    from .openvpn import GatewayConfig, load_gateway
    if not NAME.match(name) or len(name) > 253:
        raise ValueError(f"{name!r} is not a host name: use the name laptops reach the gateway by, such as vpn.acme.example")
    if address:
        ipaddress.ip_address(address)
    try:  # checked before anything is written, so a typo leaves no half-made folder behind
        ipaddress.ip_network(pool)
        routes = [str(ipaddress.ip_network(r, strict=False)) for r in routes]
        [ipaddress.ip_address(d) for d in dns]
    except ValueError as e:
        raise ValueError(f"not a network or address: {e}") from None
    GatewayConfig(name, f"{address or name}:1194", pool, "cert", "key", "ca", routes=routes, dns=list(dns), full_tunnel=full_tunnel).validate()
    folder = Path(folder).resolve()
    conf = folder / "gateway.toml"
    if conf.exists() and not force:
        raise ValueError(f"{conf} already exists; use --force to replace it (the certificate authority is kept either way)")
    pki = Path(ca_dir).resolve() if ca_dir else folder / "pki"
    if ca_dir and not (pki / "ca.crt").exists():
        raise ValueError(f"there is no certificate authority in {pki} (no ca.crt): name the folder `ca init` made, or leave out --ca")
    ca = CA(pki, passphrase) if (pki / "ca.crt").exists() else CA.init(pki, f"{name} VPN Root", passphrase=passphrase)
    ca.issue(name, "server", [name] + ([address] if address else []), out=folder / "gateway", replace=force)
    ca.crl()
    q = lambda p: '"' + str(p).replace("\\", "\\\\") + '"'
    lines = ["# written by `acxelin-qipvpn setup`; every setting is explained in config/gateway.toml", "[openvpn]",
             f"name = {q(name)}", f"endpoint = {q(f'{address or name}:1194')}", f"pool = {q(pool)}",
             f"routes = [{', '.join(q(r) for r in routes)}]", f"dns = [{', '.join(q(d) for d in dns)}]", f"full_tunnel = {'true' if full_tunnel else 'false'}",
             f"cert = {q(folder / 'gateway' / 'chain.pem')}", f"key = {q(folder / 'gateway' / 'key.pem')}", f"ca = {q(pki / 'ca.crt')}",
             f"crl = {q(pki / 'crl.pem')}", f"state = {q(Path(state or folder / 'state' / 'leases.json'))}",
             "cnsa2_only = false  # true admits only ML-KEM-1024 and ML-DSA-87; computers enrolled by 1.x then need new certificates",
             'metrics = "127.0.0.1:9102"']
    Path(state or folder / "state" / "leases.json").parent.mkdir(parents=True, exist_ok=True)
    write(conf, ("\n".join(lines) + "\n").encode())
    load_gateway(conf)  # the file it wrote must load as it stands
    return conf


def _arg(path):
    """A path as it must be typed: quoted when it has spaces or other characters a shell splits on (PowerShell quoting on Windows)."""
    text = str(path)
    if os.name == "nt":
        return f'"{text}"' if any(c in text for c in ' &()[]{}^=;!\'+,`~$') else text
    return shlex.quote(text)


def find_gateway(config=None, cwd=None, system_paths=None):
    """Locate gateway.toml from an explicit path, the current folder (./acxelin-vpn or .), console home, or /etc/acxelin-vpn."""
    if config:
        p = Path(config)
        if not p.is_file():
            raise ValueError(f"{p} does not exist: give the gateway.toml that `acxelin-qipvpn setup` wrote")
        return p.resolve()
    base = Path(cwd or Path.cwd())
    candidates = [base / "acxelin-vpn" / "gateway.toml", base / "gateway.toml"]
    if system_paths is None:
        candidates += [Path.home() / ".acxelin-vpn" / "console" / "gateway.toml", Path("/etc/acxelin-vpn/gateway.toml")]
    else:
        candidates += [Path(p) for p in system_paths]
    for p in candidates:
        try:
            if p.is_file():
                return p.resolve()
        except OSError:
            continue
    raise ValueError("no gateway.toml found here (checked ./acxelin-vpn/gateway.toml, ./gateway.toml and /etc/acxelin-vpn/gateway.toml): "
                     "run `acxelin-qipvpn setup YOUR-GATEWAY-NAME` first, or pass --config / --enroll / --gateway")


def gateway_defaults(config_path):
    """Read CA folder, gateway address, host name, cert and key from gateway.toml."""
    from acxelin_core.config import read_toml
    doc = read_toml(config_path)
    if "wireguard" in doc and "openvpn" not in doc:
        raise ValueError(f"{config_path} is a QVPN 1.x WireGuard gateway, which QIPVPN no longer runs: run `acxelin-qipvpn setup` for an "
                         "OpenVPN gateway and send everyone a new invitation (the CHANGELOG's upgrade steps)")
    o = doc.get("openvpn")
    if not isinstance(o, dict) or not o.get("name"):
        raise ValueError(f"{config_path} has no [openvpn] section with a gateway name")
    name = str(o["name"])
    endpoint = str(o.get("endpoint") or f"{name}:1194")
    if ":" not in endpoint:
        endpoint += ":1194"
    ca_path = Path(o["ca"]) if o.get("ca") else Path(config_path).parent / "pki" / "ca.crt"
    return {"ca_dir": ca_path.parent, "gateway_name": name, "gateway": endpoint, "enroll": f"https://{name}:9443",
            "cert": o.get("cert"), "key": o.get("key")}


def next_steps(conf, name, pki=None, routes=()):
    d = conf.parent
    pki = Path(pki or d / "pki")
    sudo = "" if os.name == "nt" else f"; with sudo, type its full path: {as_root('acxelin-qipvpn').split(' ', 1)[1]}"
    return (f"Gateway {name} is set up in {d}:\n"
            + ("  pki/          the certificate authority; keep pki/ca.key safe\n" if pki == d / "pki" else
               f"  the certificate authority in {pki}, shared: its revocation list and passphrase now serve this VPN too\n") +
            f"  gateway/      the gateway's ML-DSA certificate and key\n"
            f"  gateway.toml  its settings, checked\n\n"
            f"Quick start: run `acxelin-qipvpn serve --config {_arg(conf)}` (starts enrollment and the gateway together),\n"
            f"then `acxelin-qipvpn invite alice` (auto-reads gateway.toml). Or start each piece separately:\n"
            f"  1. Enrollment, where invitations are redeemed (port 9443):\n"
            f"     acxelin-qipvpn ca serve --dir {_arg(pki)} --cert {_arg(d / 'gateway' / 'chain.pem')} --key {_arg(d / 'gateway' / 'key.pem')}\n"
            f"  2. The gateway (as root, with OpenVPN 2.7 and OpenSSL 3.5 installed{sudo}):\n"
            f"     acxelin-qipvpn gateway --config {_arg(conf)}\n"
            f"  3. Invite someone, and send them the file:\n"
            f"     acxelin-qipvpn invite alice --dir {_arg(pki)} --enroll https://{name}:9443 --gateway {name}:1194\n"
            f"Laptops need to reach UDP 1194 and TCP 9443. `acxelin-qipvpn console` shows who is connected once\n"
            f"you add the gateway's status address, http://127.0.0.1:9102."
            + ("" if os.name == "nt" else "\nFor a gateway that keeps running after you log out, as systemd services, run instead on the "
               f"Linux gateway:\n  {as_root(f'acxelin-qipvpn setup {name} --gateway' + ''.join(' --route ' + r for r in routes))}"))


SYSTEM_UNITS = ("acxelin-vpn-enroll.service", "acxelin-vpn-openvpn.service", "acxelin-vpn-ca-maintain.service", "acxelin-vpn-ca-maintain.timer")
SERVICE_USER = "acxelin"


def run(cmd):
    import subprocess
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if r.returncode:
        raise ValueError(f"{' '.join(cmd)} failed: {(r.stderr or r.stdout).strip() or r.returncode}")
    return r.stdout


def _user(name):
    import pwd
    try:
        u = pwd.getpwnam(name)
        return u.pw_uid, u.pw_gid
    except KeyError:
        return None


class System:
    """What `setup --gateway` changes on the machine, so tests can stand in for systemd, useradd and file owners."""
    root = Path("/")
    runner = staticmethod(run)
    user = staticmethod(_user)
    chown = staticmethod(lambda path, uid, gid: os.chown(path, uid, gid, follow_symlinks=False))

    def __init__(self, **kw):
        for k, v in kw.items():
            setattr(self, k, v)


def install_program(opt, prefix, base_prefix, force=False):
    """The command the shipped units start, /opt/acxelin-vpn/bin/acxelin-qipvpn: kept when it is there (the manual's install), else
    a copy of the environment this command runs from, which systemd can reach (ProtectHome hides home folders from services)."""
    import shutil
    import sys
    launcher = opt / "bin" / "acxelin-qipvpn"
    if launcher.exists() and not force:
        return launcher, False
    if Path(prefix) == Path(base_prefix):
        raise ValueError(f"this acxelin-qipvpn is not installed in its own environment, so it cannot be copied to {opt}. Install it there "
                         f"first (sudo python3 -m venv {opt}, then sudo {opt}/bin/pip install --no-index --find-links RELEASE-FOLDER "
                         "\"acxelin-qipvpn[vpn]\"), then run this again")
    if Path(prefix).resolve() != opt.resolve():
        shutil.copytree(prefix, opt, symlinks=True, dirs_exist_ok=True)
    py = f"python{sys.version_info[0]}.{sys.version_info[1]}"
    python = next((f"/opt/acxelin-vpn/bin/{n}" for n in ("python3", py, "python") if (opt / "bin" / n).exists()), "/opt/acxelin-vpn/bin/python3")
    ssl = os.environ.get("ACXELIN_OPENSSL", "")
    lines = ["#!/bin/sh", "# written by `acxelin-qipvpn setup --gateway`: the program the systemd units start"]
    if ssl:
        lines += [f'export ACXELIN_OPENSSL="${{ACXELIN_OPENSSL:-{ssl}}}"', f'export LD_LIBRARY_PATH="{ssl}${{LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}}"']
    lines.append(f'exec {python} -I -m acxelin_vpn "$@"')
    write(launcher, ("\n".join(lines) + "\n").encode())
    os.chmod(launcher, 0o700)  # root's until setup gives the acxelin group read and run (0750), once that user exists
    return launcher, True


def system_gateway(name, address=None, pool="10.99.0.0/24", routes=(), dns=(), full_tunnel=False, force=False, system=None, kind=None,
                   euid=None, prefix=None, base_prefix=None):
    """`setup NAME --gateway`, as root on Linux: the CA in /var/lib/acxelin-vpn/ca (its passphrase in /etc/acxelin-vpn/ca.env,
    root only), the gateway's and the enrollment service's certificates and gateway.toml in /etc/acxelin-vpn, the program in
    /opt/acxelin-vpn, the `acxelin` user, the shipped systemd units, IP forwarding when people reach networks behind it, and
    then enrollment, the gateway and daily CA maintenance started. Returns what to tell the administrator."""
    import platform
    import secrets
    import sys
    from importlib import resources
    s = system or System()
    kind = kind or platform.system()
    if kind != "Linux":
        raise ValueError("setup --gateway installs systemd services, which only a Linux gateway has; on this computer, "
                         f"`acxelin-qipvpn setup {name}` prepares the files in a folder instead")
    if (os.geteuid() if euid is None else euid) != 0:
        raise ValueError(f"setup --gateway installs system services and a service user, which needs root. Run:\n  "
                         f"{as_root(f'acxelin-qipvpn setup {name} --gateway' + ''.join(' --route ' + r for r in routes))}")
    root = Path(s.root)
    etc, lib, opt = root / "etc/acxelin-vpn", root / "var/lib/acxelin-vpn", root / "opt/acxelin-vpn"
    conf, ca_dir, env = etc / "gateway.toml", lib / "ca", etc / "ca.env"
    if conf.exists() and not force:
        raise ValueError(f"{conf} already exists: this machine already has a gateway, and nothing was changed. Use --force to "
                         "replace its configuration and certificates (the certificate authority and its passphrase are kept)")
    if not NAME.match(name) or len(name) > 253:
        raise ValueError(f"{name!r} is not a host name: use the name laptops reach the gateway by, such as vpn.acme.example")
    program, copied = install_program(opt, prefix or sys.prefix, base_prefix or sys.base_prefix, force)
    if s.user(SERVICE_USER) is None:
        s.runner(["useradd", "--system", "--home-dir", "/var/lib/acxelin-vpn", "--no-create-home", "--shell", "/usr/sbin/nologin", SERVICE_USER])
    uid, gid = s.user(SERVICE_USER)
    if copied:  # the enrollment and maintenance services run it as the acxelin user; nobody else needs to read it
        s.chown(program, 0, gid)
        os.chmod(program, 0o750)
    for d in (etc, lib):  # every service passes through; only root lists them
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o711)
    if (ca_dir / "ca.crt").exists():
        given = dict(line.split("=", 1) for line in env.read_text().splitlines() if "=" in line) if env.exists() else {}
        passphrase = given.get("ACXELIN_VPN_CA_PASSPHRASE", "").encode() or None
    else:
        passphrase = secrets.token_urlsafe(32).encode()
        write(env, b"ACXELIN_VPN_CA_PASSPHRASE=" + passphrase + b"\n", secret=True)
        CA.init(ca_dir, f"{name} VPN Root", passphrase=passphrase)
    conf = gateway(etc, name, address, pool, routes, dns, full_tunnel, passphrase, True, ca_dir, state=lib / "openvpn" / "leases.json")
    CA(ca_dir, passphrase).issue(name, "server", [name] + ([address] if address else []), out=etc / "enroll", replace=True)
    for top in (ca_dir, etc / "enroll"):  # the enrollment service and CA maintenance run as the acxelin user
        for p in [top, *top.rglob("*")]:
            if not p.is_symlink():
                s.chown(p, uid, gid)
    os.chmod(ca_dir, 0o700)
    units = root / "etc/systemd/system"
    units.mkdir(parents=True, exist_ok=True)
    for u in SYSTEM_UNITS:
        write(units / u, resources.files(__package__).joinpath("systemd", u).read_bytes())
    if routes or full_tunnel:  # laptops reach the networks behind the gateway only if it forwards their packets
        sysctl = root / "etc/sysctl.d/90-acxelin-vpn.conf"
        write(sysctl, b"# written by acxelin-qipvpn setup --gateway: people's laptops reach the networks behind this gateway\nnet.ipv4.ip_forward = 1\n")
        s.runner(["sysctl", "-p", str(sysctl)])
    s.runner(["systemctl", "daemon-reload"])
    s.runner(["systemctl", "enable", "--now", "acxelin-vpn-enroll.service", "acxelin-vpn-openvpn.service", "acxelin-vpn-ca-maintain.timer"])
    endpoint = f"{address}:1194 --server-name {name}" if address else f"{name}:1194"  # the laptop checks the certificate's name
    return (f"Gateway {name} is running as systemd services:\n"
            f"  acxelin-vpn-openvpn.service   the OpenVPN gateway, UDP 1194 ({conf})\n"
            f"  acxelin-vpn-enroll.service    enrollment for invitations, TCP 9443, as user {SERVICE_USER}\n"
            f"  acxelin-vpn-ca-maintain.timer renews certificates and re-signs the revocation list daily\n"
            f"  the certificate authority in {ca_dir}; its key's passphrase is in {env} (root only)\n"
            + (f"  the program copied to {opt} (run setup --gateway --force after an upgrade to copy the new one)\n" if copied else "")
            + f"\nInvite the first person, and send them the file:\n"
            f"  sudo {program} invite alice --dir {ca_dir} --enroll https://{name}:9443 --gateway {endpoint}\n"
            f"Laptops need to reach UDP 1194 and TCP 9443 here. Networks behind the gateway need a route back to {pool} through it\n"
            f"(or NAT on the gateway). Check it with: sudo {program} doctor --config {conf} --ca {ca_dir}\n"
            f"Logs: journalctl -u acxelin-vpn-openvpn -u acxelin-vpn-enroll")
