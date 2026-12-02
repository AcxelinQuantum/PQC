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

NAME = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$")


def gateway(folder, name, address=None, pool="10.99.0.0/24", routes=(), dns=(), full_tunnel=False, passphrase=None, force=False, ca_dir=None):
    """Set up a gateway called `name` in `folder`; returns the configuration file's path. `ca_dir` is an existing certificate
    authority to use instead of `folder`/pki, such as QGuard's QCertificate folder (the same acxelin-core CA format)."""
    from .openvpn import load_gateway
    if not NAME.match(name) or len(name) > 253:
        raise ValueError(f"{name!r} is not a host name: use the name laptops reach the gateway by, such as vpn.acme.example")
    if address:
        ipaddress.ip_address(address)
    try:  # checked before anything is written, so a typo leaves no half-made folder behind
        ipaddress.ip_network(pool)
        [ipaddress.ip_network(r, strict=False) for r in routes]
        [ipaddress.ip_address(d) for d in dns]
    except ValueError as e:
        raise ValueError(f"not a network or address: {e}") from None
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
    lines = ["# written by `acxelin-qvpn setup`; every setting is explained in config/gateway.toml", "[openvpn]",
             f"name = {q(name)}", f"endpoint = {q(f'{address or name}:1194')}", f"pool = {q(pool)}",
             f"routes = [{', '.join(q(r) for r in routes)}]", f"dns = [{', '.join(q(d) for d in dns)}]", f"full_tunnel = {'true' if full_tunnel else 'false'}",
             f"cert = {q(folder / 'gateway' / 'chain.pem')}", f"key = {q(folder / 'gateway' / 'key.pem')}", f"ca = {q(pki / 'ca.crt')}",
             f"crl = {q(pki / 'crl.pem')}", f"state = {q(folder / 'state' / 'leases.json')}",
             "cnsa2_only = false  # true admits only ML-KEM-1024 and ML-DSA-87; computers enrolled by 1.x then need new certificates",
             'metrics = "127.0.0.1:9102"']
    (folder / "state").mkdir(parents=True, exist_ok=True)
    write(conf, ("\n".join(lines) + "\n").encode())
    load_gateway(conf)  # the file it wrote must load as it stands
    return conf


def _arg(path):
    """A path as it must be typed: quoted when it has spaces or other characters a shell splits on (PowerShell quoting on Windows)."""
    text = str(path)
    if os.name == "nt":
        return f'"{text}"' if any(c in text for c in ' &()[]{}^=;!\'+,`~$') else text
    return shlex.quote(text)


def next_steps(conf, name, pki=None):
    d = conf.parent
    pki = Path(pki or d / "pki")
    return (f"Gateway {name} is set up in {d}:\n"
            + (f"  pki/          the certificate authority; keep pki/ca.key safe\n" if pki == d / "pki" else
               f"  the certificate authority in {pki}, shared: its revocation list and passphrase now serve this VPN too\n") +
            f"  gateway/      the gateway's ML-DSA certificate and key\n"
            f"  gateway.toml  its settings, checked\n\n"
            f"Next, on this machine:\n"
            f"  1. Enrollment, where invitations are redeemed (port 9443):\n"
            f"     acxelin-qvpn ca serve --dir {_arg(pki)} --cert {_arg(d / 'gateway' / 'chain.pem')} --key {_arg(d / 'gateway' / 'key.pem')}\n"
            f"  2. The gateway (as root, with OpenVPN 2.7 and OpenSSL 3.5 installed):\n"
            f"     acxelin-qvpn gateway --config {_arg(conf)}\n"
            f"  3. Invite someone, and send them the file:\n"
            f"     acxelin-qvpn invite alice --dir {_arg(pki)} --enroll https://{name}:9443 --gateway {name}:1194\n"
            f"Laptops need to reach UDP 1194 and TCP 9443. `acxelin-qvpn console --ca {_arg(pki)}` shows who is connected once\n"
            f"you add the gateway's status address, http://127.0.0.1:9102.")
