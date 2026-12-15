"""The `acxelin-qipvpn` command: site-to-site IPsec, the OpenVPN gateway, and people's computers (join, the app, the desktop tray)."""
import argparse
import json
import logging
import os
import platform
import sys
import threading
from pathlib import Path

from acxelin_core import tls
from acxelin_core.cli import JSONFormatter, ask, explain_options, positive, run_until_signal
from acxelin_core.config import env_passphrase
from acxelin_core.http import JSON, METRICS, ConfigWatch, explain, restart, serve_http
from acxelin_core.pki import CA, CAError, encrypted

from . import NAME, __version__, audit, ca_commands, checks, evidence_commands
from .charon import CharonError
from .platforms import ToolError


def cmd_vpn(a):
    from . import load_config
    from .charon import Charon
    if a.cmd in ("gateway", "disconnect", "uninstall"):
        return {"gateway": openvpn_gateway, "disconnect": cmd_disconnect, "uninstall": cmd_uninstall}[a.cmd](a)
    if a.cmd == "up":
        from .controller import Controller
        site = load_config(a.config)
        ctl = Controller(site)
        ctl.start()
        if site.metrics:
            serve_http(site.metrics, {"/metrics": (METRICS, ctl.metrics), "/status": (JSON, lambda: json.dumps(ctl.status(), default=str))})
            exposed(site.metrics)
        again = threading.Event()
        watch = ConfigWatch(a.config, load_config, lambda new: new != site and (again.set(), ctl.shutdown()))
        run_until_signal(ctl.stop.wait, ctl.shutdown, watch.poke)
        if again.is_set():
            restart("acxelin_vpn")
        return 0
    if a.cmd == "status" and not (a.config or a.vici):
        from . import platforms
        path = platforms.folder() / f"{a.interface}.status.json"
        if path.exists():
            return laptop_status(path, a)
        s = running_window(a.interface)
        if s:  # `app --no-apply`, or the tray's service before it has a tunnel: no status file, but a window to ask
            print(json.dumps(s, indent=1) if a.json else describe_vpn(s, a.details))
            return 0 if s["state"] == "protected" else 1
    if a.cmd in ("invite", "join", "app", "desktop", "setup", "serve", "openvpn-profile"):
        return {"invite": cmd_invite, "join": cmd_join, "app": cmd_app, "desktop": cmd_desktop, "setup": cmd_setup,
                "serve": cmd_serve, "openvpn-profile": cmd_openvpn_profile}[a.cmd](a)
    try:
        ch = Charon(load_config(a.config).vici if a.config else a.vici or "unix:///var/run/charon.vici")
    except CharonError:
        if a.cmd != "status" or a.config or a.vici:
            raise
        print("Not connected. No VPN client is running on this machine and no strongSwan site is reachable here.\n"
              "Laptop: acxelin-qipvpn app, or acxelin-qipvpn join YOUR.acxinvite. Gateway: start strongSwan, or give --config or --vici.")
        return 1
    if a.cmd == "check":
        kems = ch.ml_kem()
        print(f"{ch.version()} at {ch.uri}\nML-KEM key exchanges: {', '.join(kems) or 'none (needs strongSwan 6.0.2+ with OpenSSL 3.5+ or the ml plugin)'}")
        return 0 if kems else 1
    tunnels = ch.tunnels()
    if a.json:
        print(json.dumps(tunnels, indent=1))
    elif not tunnels:
        print("no tunnels")
    for t in [] if a.json else tunnels:
        print(f"{t['peer']:16} {t['state']:12} {t['key_exchange']:32} PPK {'yes' if t['ppk'] else 'NO '}  up {t['established_s']}s")
        for c in t["children"]:
            print(f"  {c['name']:14} {c['state']:12} {c['encryption']:14} in {c['bytes_in']} B / out {c['bytes_out']} B")
    return 0


def laptop_status(path, a):
    import time
    try:
        s = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(s, dict) or "state" not in s:
            raise ValueError("missing state")
    except (OSError, ValueError) as e:
        raise ValueError(f"{path} is damaged ({e}); reconnect with `acxelin-qipvpn app` or `acxelin-qipvpn join`, or remove the file") from None
    if s["state"] not in ("disconnected",) and time.time() - s.get("updated", 0) > 30:
        s |= {"state": "stopped", "last_seen": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(s.get("updated", 0)))}
    print(json.dumps(s, indent=1) if a.json else describe_vpn(s, a.details))
    return 0 if s["state"] == "protected" else 1


def running_window(interface, method="GET", path="/api/state"):
    """Ask the VPN window running for this account (`acxelin-qipvpn app`, or the tray's service): its state, or None when none runs."""
    from . import app
    for name in (f"{interface}.app.json", f"{interface}.desktop.json"):
        try:
            session = json.loads((Path.home() / ".acxelin-vpn" / name).read_text(encoding="utf-8"))
            return app.request(int(session["port"]), str(session["token"]), method, path, timeout=3 if method == "GET" else 30)["status"]
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return None


def cmd_setup(a):
    from . import setup
    from .ca_commands import ca_passphrase
    if a.gateway:
        if a.ca or a.no_encrypt or a.dir != "acxelin-vpn":
            raise ValueError("--gateway keeps everything where the systemd units expect it (/etc/acxelin-vpn, /var/lib/acxelin-vpn), "
                             "with its own CA whose passphrase is kept for the services: leave out --dir, --ca and --no-encrypt")
        print(setup.system_gateway(a.name, a.address, a.pool, a.route, a.dns, a.full_tunnel, a.force))
        return 0
    pki = Path(a.ca or Path(a.dir) / "pki")
    if a.ca and not (pki / "ca.crt").exists():
        raise ValueError(f"there is no certificate authority in {pki} (no ca.crt): name the folder `ca init` made, or leave out --ca")
    passphrase = None if a.no_encrypt and not a.ca else ca_passphrase(pki, new=not (pki / "ca.crt").exists())
    conf = setup.gateway(a.dir, a.name, a.address, a.pool, a.route, a.dns, a.full_tunnel, passphrase, a.force, a.ca)
    print(setup.next_steps(conf, a.name, pki.resolve(), a.route))
    return 0


def exposed(address):
    """Status and metrics answer without a login and name every person, address and certificate: say so when they are not local."""
    from acxelin_core.http import hostport
    from acxelin_core.server import is_loopback
    if not is_loopback(hostport(address, "127.0.0.1")[0]):
        logging.getLogger("acxelin_vpn").warning("status and metrics on %s answer without a login and list every person, address and "
                                                 "certificate: let only your monitoring reach that port", address)


def cmd_invite(a):
    import re
    from acxelin_core.files import write
    from . import join, setup
    names = list(a.name)
    if a.out and len(names) > 1:
        raise ValueError("--out works with one name; use --out-dir DIR when inviting several people")
    if a.out and a.out_dir:
        raise ValueError("use either --out FILE or --out-dir DIR, not both")
    valid_name = re.compile(r"[A-Za-z0-9@._-]{1,128}")
    for n in names:
        if not valid_name.fullmatch(n) or n in (".", ".."):
            raise ValueError(f"{n!r} is not a valid person or device name: use letters, digits, @, dots, dashes and underscores")
    if len(set(names)) != len(names):
        raise ValueError("duplicate name in the invitation list")
    if a.enroll and not a.enroll.startswith("https://"):
        raise ValueError("--enroll must be the https:// address of `acxelin-qipvpn ca serve`")
    defaults = {}
    if a.config or not (a.enroll and a.gateway):
        defaults = setup.gateway_defaults(setup.find_gateway(a.config))
    ca_dir = Path(a.dir or defaults.get("ca_dir") or "pki")
    enroll = a.enroll or defaults["enroll"]
    gateway = a.gateway or defaults["gateway"]
    server_name = a.server_name or (defaults.get("gateway_name") if not a.gateway else None)
    if not enroll.startswith("https://"):
        raise ValueError("--enroll must be the https:// address of `acxelin-qipvpn ca serve`")
    out_dir = Path(a.out_dir) if a.out_dir else None
    targets = [Path(a.out)] if a.out else [(out_dir / f"{n}.acxinvite" if out_dir else Path(f"{n}.acxinvite")) for n in names]
    for out in targets:
        if out.exists():
            raise ValueError(f"{out} already exists; choose another --out or --out-dir")
    a.dir = str(ca_dir)
    ca_commands.require_ca(a)
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)
    ca = CA(ca_dir)
    written = []
    for n, out in zip(names, targets):
        data, expires = join.make(ca, n, enroll, gateway, server_name, a.hours)
        write(out, data, secret=True)
        audit.record(ca_dir, "invite", name=n, expires=expires, token=join.token_id(data))
        if os.name != "nt" and os.geteuid() == 0 and os.environ.get("SUDO_UID") and not out.is_symlink():
            os.chown(out, int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", os.environ["SUDO_UID"])), follow_symlinks=False)
        written.append((n, out, expires))
    ca_commands.keep_owner(ca_dir)
    for n, out, expires in written:
        print(f"wrote {out}: lets {n} enroll once before {expires} and connect to {gateway}.")
    print("Send each file through a channel you trust (it holds a one-time token and the CA fingerprint).\n"
          f"Message to send: \"Open {written[0][1].name} in the Acxelin QIPVPN app (or run: acxelin-qipvpn join {written[0][1].name}) to connect.\"")
    return 0


def cmd_serve(a):
    """Start both the EST enrollment service and the OpenVPN gateway from one gateway.toml."""
    from acxelin_core.pki.est import serve as serve_est
    from . import openvpn, setup
    conf = setup.find_gateway(a.config)
    info = setup.gateway_defaults(conf)
    cfg = openvpn.load_gateway(conf)
    ca_dir = info["ca_dir"]
    cert, key = info.get("cert") or cfg.cert, info.get("key") or cfg.key
    passphrase = ca_commands.ca_passphrase(ca_dir)
    est_srv = serve_est(ca_dir, a.enroll_listen, cert, key, passphrase)
    est_thread = threading.Thread(target=est_srv.serve_forever, daemon=True, name="est-enroll")
    est_thread.start()
    try:
        gw = openvpn.Gateway(cfg).start()
    except Exception:
        est_srv.stop()
        raise
    print(f"Enrollment on https://{a.enroll_listen}/.well-known/est and OpenVPN gateway {cfg.name} on {cfg.listen} (UDP). Ctrl+C stops both.")
    if cfg.metrics:
        serve_http(cfg.metrics, {"/metrics": (METRICS, gw.metrics), "/status": (JSON, lambda: json.dumps(gw.status(), default=str))})
        exposed(cfg.metrics)

    def stop_both():
        est_srv.stop()
        gw.shutdown()

    run_until_signal(gw.stop.wait, stop_both)
    return 0


def cmd_join(a):
    """Enroll from an invitation (if this machine has no certificate yet) and connect, asking only for the device key passphrase."""
    from . import join
    inv = join.read(a.invitation)
    device = join.device_for(a.invitation, a.device)
    if not a.no_apply and platform.system() == "Linux":  # elsewhere OpenVPN GUI or Tunnelblick holds the tunnel
        join.preflight(f"acxelin-qipvpn join {a.invitation}")
    enroll = join.must_enroll(inv, device)
    passphrase = env_passphrase(a.key_passphrase_env)
    if enroll:
        if passphrase is None:
            passphrase = ask(f"Choose a passphrase for this device's key (at least {join.MIN_PASSPHRASE} characters): ",
                             "supply --key-passphrase-env with a protected environment variable")
            join.new_passphrase(passphrase)
            if passphrase != ask("Repeat it: ", "supply --key-passphrase-env"):
                raise ValueError("the passphrases did not match; nothing was changed")
        join.new_passphrase(passphrase)
        print(f"Enrolling {inv['name']} with {inv['enroll']} (CA pinned by the invitation's fingerprint) ...", flush=True)
        cert = join.enroll(inv, device, a.invitation, passphrase)
        print(f"Enrolled: certificate valid until {cert.not_valid_after_utc.date()}, key encrypted in {device}. The invitation's one-time token is used up.", flush=True)
    elif passphrase is None and encrypted(device / "key.pem"):
        passphrase = ask("Device key passphrase: ", "supply --key-passphrase-env with a protected environment variable")
    return openvpn_connect(device, inv["gateway_name"], inv["gateway"], passphrase, a.no_apply)


def openvpn_connect(device, gateway_name, endpoint, passphrase, no_apply=False, interface="qvpn", client=None):
    """Linux: hold the tunnel here, as the VPN window does, saying in one line when it is protected and with what (OpenVPN's
    own log with --verbose). Windows and macOS: write the profile for OpenVPN GUI or Tunnelblick, which hold the tunnel there."""
    from acxelin_core.files import write
    from . import openvpn, platforms
    profile = Path(device) / "qvpn.ovpn"
    write(profile, openvpn.client_profile(gateway_name, endpoint, device).encode(), secret=True)
    if no_apply or platform.system() != "Linux":
        print(f"wrote {profile}. Import it into OpenVPN GUI (Windows: OpenVPN 2.7 or newer) or Tunnelblick (macOS), then connect there; "
              "both need OpenSSL 3.5 or newer for ML-KEM and ML-DSA.")
        return 0
    done = threading.Event()

    def said(s):
        print(describe_vpn(s), flush=True)
        if s["state"] == "not_protected" and s.get("error") and c.refused:
            done.set()
    secret = passphrase.encode() if isinstance(passphrase, str) else passphrase
    c = client or openvpn.Client(gateway_name, endpoint, device, key_passphrase=secret, on_status=said,
                                 status_file=platforms.folder() / f"{interface}.status.json")
    c.on_status = said
    print(f"Starting OpenVPN as {Path(device).name}; Ctrl+C disconnects.", flush=True)
    threading.Thread(target=lambda: (c.run(), done.set()), daemon=True, name="openvpn").start()
    run_until_signal(done.wait, lambda: (c.close(), done.set()))
    c.close()
    return 1 if c.refused else 0


def openvpn_gateway(a):
    from acxelin_core.config import read_toml
    from . import openvpn
    doc = read_toml(a.config)
    if "wireguard" in doc and "openvpn" not in doc:
        raise ValueError(f"{a.config} is a QVPN 1.x WireGuard gateway, which QIPVPN no longer runs: run `acxelin-qipvpn setup` for an "
                         "OpenVPN gateway and send everyone a new invitation (the CHANGELOG's upgrade steps)")
    gw = openvpn.Gateway(openvpn.load_gateway(a.config)).start()
    c = gw.cfg
    print(f"OpenVPN gateway {c.name} on {c.listen} (UDP), {'CNSA 2.0 only' if c.cnsa2_only else 'CNSA 2.0 first, 1.x computers admitted'}")
    if c.metrics:
        serve_http(c.metrics, {"/metrics": (METRICS, gw.metrics), "/status": (JSON, lambda: json.dumps(gw.status(), default=str))})
        exposed(c.metrics)
    again = threading.Event()
    watch = ConfigWatch(a.config, openvpn.load_gateway, lambda new: gw.reconfigure(new) or (again.set(), gw.shutdown()))
    run_until_signal(gw.stop.wait, gw.shutdown, watch.poke)
    if again.is_set():
        restart("acxelin_vpn")
    return 0


def cmd_openvpn_profile(a):
    from acxelin_core.files import write
    from . import openvpn
    out = Path(a.out)
    write(out, openvpn.client_profile(a.gateway_name, a.endpoint, a.cert_dir).encode(), secret=True)
    print(f"wrote {out}: an OpenVPN profile with this computer's certificate and key inside; import it into OpenVPN GUI (Windows) "
          "or Tunnelblick (macOS), or run `openvpn --config` with it on Linux. Keep it private.")
    return 0


def cmd_app(a):
    """The VPN window's service: a page on 127.0.0.1 behind a one-time address; this process holds the tunnel until stopped.
    With --session (how `vpn desktop` starts it, with administrator rights) the port and key come from the tray's file,
    output goes to a log next to it, and problems are shown in the window instead of ending the process."""
    from acxelin_core.console import open_in_browser
    from acxelin_core.files import write
    from . import app, join
    window = app.App(a.invitation, a.folder, interface=a.interface, apply=not a.no_apply)
    held, url = claim_window(window.folder, a.interface)
    if not held:
        print(f"The VPN window for {a.interface} is already running: {url}", flush=True)
        if not a.no_browser:
            open_in_browser(url, window.folder)
        return 0
    port, record = 0, window.folder / f"{a.interface}.app.json"
    if a.session:
        session = json.loads(Path(a.session).read_text(encoding="utf-8"))
        window.token, port = session["token"], int(session["port"])
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)  # never follow a link planted in the folder
        log = os.fdopen(os.open(window.folder / f"{a.interface}.service.log", flags, 0o600), "a", encoding="utf-8", buffering=1)
        sys.stdout = sys.stderr = log
        for h in logging.getLogger().handlers:
            h.setStream(log)
    elif not a.no_apply:
        join.preflight("acxelin-qipvpn app" + (f" {a.invitation}" if a.invitation else ""))
    srv = app.serve(window, ("127.0.0.1", port))
    window.on_quit = lambda: threading.Thread(target=srv.shutdown).start()
    port = srv.server_address[1]
    if not a.session:
        write(record, json.dumps({"port": port, "token": window.token}).encode(), secret=True)
    if a.session:
        logging.getLogger("acxelin_vpn").info("VPN service for the desktop app on 127.0.0.1:%s", port)
    else:
        url = f"http://127.0.0.1:{port}/#{window.ticket()}"
        print(f"VPN window: {url}\nKeep this running; closing the window does not disconnect. Ctrl+C disconnects and stops it.", flush=True)
        if not a.no_browser:
            open_in_browser(url, window.folder)
    try:
        run_until_signal(srv.serve_forever, window.on_quit)
    finally:
        window.disconnect()
        srv.server_close()
        if not a.session:
            record.unlink(missing_ok=True)
        held.close()
    return 0


def claim_window(folder, interface, wait=20.0):
    """(the lock to hold, None), or (None, the running window's address). A window still stopping (Ctrl+C a moment ago: it is
    disconnecting OpenVPN) refuses connections while it holds the lock, so wait for it to let go rather than fail."""
    import time
    from . import app
    deadline = time.monotonic() + wait
    while True:
        held, running = app.claim(folder, f"{interface}.app")
        if held:
            return held, None
        if running:
            try:
                return None, f"http://127.0.0.1:{running['port']}/#{app.request(running['port'], running['token'], 'POST', '/api/ticket')['ticket']}"
            except (OSError, ValueError, KeyError, TypeError):
                pass
        if time.monotonic() > deadline:
            raise ValueError(f"another `acxelin-qipvpn app` holds {interface} and does not answer: it may still be stopping. Wait a "
                             "few seconds and run it again, or stop that process, or use --interface")
        time.sleep(0.5)


def cmd_desktop(a):
    from . import desktop
    if a.launcher or a.remove_launcher:
        path = desktop.launcher(remove=a.remove_launcher)
        print(f"removed {path}" if a.remove_launcher else f"added {desktop.TITLE}: {path}")
        return 0
    if a.start_at_login:
        desktop.autostart(a.start_at_login == "on")
        print(f"{desktop.TITLE} {'starts' if a.start_at_login == 'on' else 'no longer starts'} when you log in"
              + (" (the tray icon only; connecting still asks for your passphrase)" if a.start_at_login == "on" else ""))
        return 0
    return desktop.main(a.invitation, a.interface, not a.no_apply, a.background)


def cmd_disconnect(a):
    from . import platforms
    asked = running_window(a.interface, "POST", "/api/disconnect") is not None
    platforms.kill_switch().off()
    print(("The VPN window disconnected this computer; " if asked else "No VPN window was running; ") + "nothing is blocked any more")
    return 0


def cmd_uninstall(a):
    from . import platforms
    print(f"removed {platforms.uninstall()}: the QVPN 1.x client no longer starts with this machine")
    return 0


def describe_vpn(s, details=False):
    """Plain words first (protected or not, and why); the algorithms underneath for anyone who asks."""
    state = s["state"]
    if state == "protected":
        scope = "All traffic (full tunnel, kill switch on)" if s["full_tunnel"] else f"Traffic to {', '.join(s['routes'])} (split tunnel)"
        lines = [f"Protected. {scope} goes through {s['gateway']} as {s['address']}."]
    elif state == "connecting":
        lines = [f"Connecting to {s['gateway']} with OpenVPN."]
    elif state == "disconnected":
        lines = ["Disconnected. The tunnel is down and nothing is blocked."]
    elif state == "stopped":
        lines = [f"Not running. The VPN client last reported at {s['last_seen']}; start it again with `acxelin-qipvpn app` or `acxelin-qipvpn join`."]
    elif s.get("revoked"):
        lines = ["Not protected. This computer's certificate has been revoked, so the gateway refuses it and it stops asking; "
                 "ask your administrator for a new invitation."
                 + (" Internet traffic stays blocked (full tunnel) until you run `acxelin-qipvpn disconnect`." if s.get("full_tunnel") else "")]
    else:
        lines = [f"Not protected. {s.get('error') or 'Not connected yet'}. Retrying automatically"
                 + ("; internet traffic stays blocked meanwhile (full tunnel)." if s.get("full_tunnel") else ".")]
    k = s.get("key_agreement")
    if k and (details or state == "protected"):
        kind = "Post-quantum" if k["post_quantum"] else "Classical (NOT post-quantum)"
        lines.append(f"  {kind} key agreement over OpenVPN: TLS group {k['tls_group']}, gateway certificate {k['gateway_certificate']}"
                     f" ({'CNSA 2.0' if k.get('cnsa2') else 'not CNSA 2.0'})")
    if details and k:
        lines.append(f"  device {s['device']}; routes {', '.join(s['routes']) or 'none'}")
        if s.get("kill_switch_changed"):
            c = s["kill_switch_changed"]
            lines.append(f"  {c['action']} since {c['time']} (this computer's audit log)")
    return "\n".join(lines)


def cmd_kme(a):
    from . import kme
    k = kme.KME(kme.load(a.config)).start()
    c = k.cfg
    print(f"key server {c.name}: ETSI GS QKD 014 for {', '.join(c.saes)} on {c.listen}; key agreement on {c.keyring_listen} with "
          f"{', '.join(p.name for p in c.peers) or 'no other site yet'}")
    run_until_signal(k.stop.wait, k.shutdown)
    return 0


def cmd_access(a):
    from . import access, openvpn
    cfg = openvpn.load_gateway(a.config)
    state = Path(cfg.state)
    leases = json.loads(state.read_text(encoding="utf-8")) if state.exists() else {}
    if a.action == "show":
        if not cfg.access:
            print("nobody is restricted: every user gets all the routes. To limit someone, add them to [openvpn.access] (see the manual)")
            return 0
        for name, nets in sorted(cfg.access.items()):
            print(f"{name}: {', '.join(nets)} (tunnel address {leases.get(name, 'not leased yet')})")
        others = [u for u in cfg.users if u not in cfg.access] if cfg.users else []
        print(f"everyone else{' (' + ', '.join(others) + ')' if others else ''} gets all routes: {', '.join(cfg.routes) or 'none'}")
        return 0
    print(access.ruleset(cfg.interface, {n: (leases[n], nets) for n, nets in cfg.access.items() if n in leases}), end="")
    return 0


def cmd_inventory(a):
    from acxelin_core.files import write
    from . import inventory
    text = inventory.cbom(a.config, a.name)
    write(Path(a.cbom), text.encode())
    print(f"wrote {a.cbom}: a CycloneDX 1.6 CBOM of {len(json.loads(text)['components'])} cryptographic assets "
          f"(algorithms, protocols, certificates, and keys by type and size; never a key's value)")
    return 0


def cmd_doctor(a):
    machine = checks.prerequisites("gateway" if a.config or a.gateway else "admin" if a.ca else None)  # a CA folder: the administrator's machine
    listen = [load_listen(f) for f in a.config]
    if a.gateway or any(listen):
        machine += checks.gateway_ready(next((x for x in listen if x), "0.0.0.0:1194"))
    results = [r for d in a.ca for r in checks.ca(d)] + [r for f in a.config for r in checks.config(f)]
    broken = any(r["level"] == "fail" for r in machine)
    fails, warns = sum(r[0] == "fail" for r in results), sum(r[0] == "warn" for r in results)
    code = 3 if broken else 2 if fails else 1 if warns and a.strict else 0
    rows = machine + [{"product": "deployment", "level": r[0], "message": r[1], "action": r.action} for r in results]
    if a.json:
        print(json.dumps({"version": __version__, "checks": rows}, indent=1))
        return code
    print(f"{NAME} {__version__}, Python {sys.version.split()[0]}")
    mark = {"ok": "ok  ", "warn": "WARN", "fail": "FAIL"}
    for r in rows:
        print(f"{mark[r['level']]}  {r['message'].rstrip('.')}" + (f". {r['action']}" if r["action"] else ""))
    print(f"\n{sum(r['level'] == 'fail' for r in rows)} problem(s), {sum(r['level'] == 'warn' for r in rows)} warning(s)")
    return code


def load_listen(path):
    """The OpenVPN gateway's listen address in `path`, or None for a site configuration or one that does not load."""
    from acxelin_core.config import read_toml
    try:
        d = read_toml(path).get("openvpn")
    except (OSError, ValueError):
        return None
    return d.get("listen", "0.0.0.0:1194") if isinstance(d, dict) else None


HELP = {
    "key_passphrase_env": "the key's passphrase is in this environment variable",
    "json": "print JSON instead of text",
    "san": "another DNS name or IP address the certificate covers (repeatable)",
    "days": "certificate lifetime in days",
    "algorithm": "the key's algorithm",
    "serial": "from `ca list`; the first 8 or more hex characters are enough",
    "common_name": "the name it certifies",
    "vici": "strongSwan's control socket (default: unix:///var/run/charon.vici)",
    "interface": "this computer's VPN session, when it runs more than one (default: qvpn)",
    "server_name": "the name in the gateway's certificate, if not its host",
    "ca": "the CA certificate to trust",
    "key": "the private key",
}

START = """Acxelin QIPVPN: post-quantum site-to-site IPsec, and OpenVPN remote access for people, with a desktop app.

Start here:
  acxelin-qipvpn doctor                       check that this machine can run a gateway or join one
  acxelin-qipvpn setup NAME --gateway --route CIDR
                                            on the Linux gateway, with sudo: CA, enrollment and gateway as services
  acxelin-qipvpn serve                        start enrollment and the gateway together from gateway.toml
  acxelin-qipvpn invite alice [bob ...]       administrator: one file per person (auto-reads gateway.toml)
  acxelin-qipvpn join NAME.acxinvite          on the person's computer: enroll and connect in one step
  acxelin-qipvpn --help                       every command (setup, serve, gateway, app, desktop, status, ca ...)
With sudo, type the command's full path (`command -v acxelin-qipvpn` prints it): sudo does not search ~/.local/bin."""


def parser():
    ap = argparse.ArgumentParser(prog=NAME, description="Acxelin QIPVPN: post-quantum site-to-site IPsec (strongSwan) and OpenVPN remote access, with a desktop app.")
    ap.add_argument("--version", action="version", version=f"{NAME} {__version__}")
    ap.add_argument("--log-json", action="store_true", help="structured JSON logs")
    ap.add_argument("-v", "--verbose", action="store_true", help="log debugging detail")
    v = ap.add_subparsers(dest="cmd")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--dir", default="pki", help="CA folder (default: pki)")
    p = v.add_parser("doctor", help="check that this machine can run Acxelin QIPVPN, and check a CA folder or a configuration")
    p.set_defaults(func=cmd_doctor)
    p.add_argument("--ca", action="append", default=[], metavar="DIR", help="a CA folder to check (repeatable)")
    p.add_argument("--config", action="append", default=[], metavar="FILE", help="a site or gateway configuration to check (repeatable)")
    p.add_argument("--strict", action="store_true", help="exit 1 on warnings")
    p.add_argument("--gateway", action="store_true", help="also check that this Linux machine can be the OpenVPN gateway: OpenVPN 2.7 "
                                                          "with OpenSSL 3.5, the tun device, IP forwarding and its ports (implied by an [openvpn] --config)")
    p.add_argument("--json", action="store_true")
    p = v.add_parser("up", help="run a site: key agreement, rotation, revocation, metrics")
    p.add_argument("--config", required=True, help="site TOML (see config/site-hq.toml)")
    for name, text in (("status", "is this machine protected? (a person's computer) or tunnels, algorithms and traffic (a site)"),
                       ("check", "is strongSwan reachable and does it have ML-KEM?")):
        p = v.add_parser(name, help=text)
        p.add_argument("--config", help="read the VICI address from a site TOML")
        p.add_argument("--vici")
        p.add_argument("--json", action="store_true")
        if name == "status":
            p.add_argument("--interface", default="qvpn")
            p.add_argument("--details", action="store_true", help="also show the algorithms, the device and its routes")
    p = v.add_parser("setup", help="administrator: a remote-access gateway in one step (CA, certificate, checked gateway.toml, next commands)")
    p.add_argument("name", help="the name laptops reach the gateway by, such as vpn.acme.example")
    p.add_argument("--address", help="its public IP address, if laptops should use it rather than the name")
    p.add_argument("--dir", default="acxelin-vpn", help="where to keep everything (default: ./acxelin-vpn)")
    p.add_argument("--pool", default="10.99.0.0/24", help="addresses for laptops (default: 10.99.0.0/24)")
    p.add_argument("--route", action="append", default=[], help="a network behind the gateway that laptops reach (repeatable)")
    p.add_argument("--dns", action="append", default=[], help="a DNS server for laptops (repeatable)")
    p.add_argument("--full-tunnel", action="store_true", help="send all of the laptops' traffic through the gateway, with a kill switch")
    p.add_argument("--ca", metavar="DIR", help="use this existing CA folder instead of making one, such as an Acxelin QCertificate CA")
    p.add_argument("--no-encrypt", action="store_true", help="leave a new CA key unencrypted (by default it is encrypted)")
    p.add_argument("--force", action="store_true", help="replace an existing gateway.toml and gateway certificate (the CA is kept)")
    p.add_argument("--gateway", action="store_true", help="Linux, as root: also install and start the CA's enrollment service, the "
                                                          "gateway and daily CA maintenance as systemd services, then print the first invitation command")
    p = v.add_parser("invite", help="administrator: one file per person to enroll and connect (auto-reads gateway.toml when flags are omitted)")
    p.add_argument("name", nargs="+", help="one or more person or device certificate names")
    p.add_argument("--config", metavar="FILE", help="gateway.toml to read CA, enrollment and gateway settings from (auto-detected if omitted)")
    p.add_argument("--dir", help="CA folder (auto-detected from gateway.toml if omitted)")
    p.add_argument("--enroll", metavar="URL", help="the enrollment service, https://host:9443 (auto-detected from gateway.toml if omitted)")
    p.add_argument("--gateway", metavar="HOST:PORT", help="the OpenVPN gateway's address (auto-detected from gateway.toml if omitted)")
    p.add_argument("--server-name", help="the name in the gateway's certificate, which the computer checks, if it is not HOST")
    p.add_argument("--hours", type=positive(float), default=24, help="how long each invitation can be used (default: 24)")
    p.add_argument("--out", help="the invitation file for a single name (default: NAME.acxinvite)")
    p.add_argument("--out-dir", metavar="DIR", help="folder to write invitation files into")
    p = v.add_parser("serve", help="start both the enrollment service and the OpenVPN gateway from gateway.toml")
    p.add_argument("--config", metavar="FILE", help="gateway.toml (auto-detected from ./acxelin-vpn, . or /etc/acxelin-vpn if omitted)")
    p.add_argument("--enroll-listen", default="0.0.0.0:9443", metavar="HOST:PORT", help="enrollment listen address (default: 0.0.0.0:9443)")
    p = v.add_parser("join", help="enroll this computer from an invitation file and connect it, in one step")
    p.add_argument("invitation", help="the .acxinvite file from your administrator")
    p.add_argument("--device", help="folder for this computer's certificate and key (default: next to the invitation, named after it)")
    p.add_argument("--key-passphrase-env", help="read the device key passphrase from this environment variable instead of asking")
    p.add_argument("--no-apply", action="store_true", help="enroll and write the OpenVPN profile, but do not connect")
    p = v.add_parser("app", help="a window in the browser to join, connect, disconnect and see whether this computer is protected")
    p.add_argument("invitation", nargs="?", help="the .acxinvite file (default: the newest in ~/.acxelin-vpn; the window can also open one)")
    p.add_argument("--interface", default="qvpn")
    p.add_argument("--no-browser", action="store_true", help="print the address instead of opening it")
    p.add_argument("--folder", help="where invitations and this computer's keys are kept (default: ~/.acxelin-vpn)")
    p.add_argument("--session", help=argparse.SUPPRESS)
    p.add_argument("--no-apply", action="store_true", help="run OpenVPN without a tunnel device (a check, not a connection)")
    p = v.add_parser("desktop", help="the desktop app: a tray icon that shows whether this computer is protected, and the VPN window")
    p.add_argument("invitation", nargs="?", help="the .acxinvite file (the window can also open one)")
    p.add_argument("--interface", default="qvpn")
    p.add_argument("--no-apply", action="store_true", help="run OpenVPN without a tunnel device (a check, not a connection)")
    p.add_argument("--launcher", action="store_true", help="add Acxelin QIPVPN to the Start menu, Applications or the application list")
    p.add_argument("--remove-launcher", action="store_true", help="remove what --launcher added")
    p.add_argument("--start-at-login", choices=("on", "off"), help="show the tray icon when you log in (it connects only when you ask)")
    p.add_argument("--background", action="store_true", help="start in the tray without opening the window")
    p = v.add_parser("gateway", help="the remote-access gateway: OpenVPN, CNSA 2.0 first")
    p.add_argument("--config", required=True, help="TOML with an [openvpn] section (see config/gateway.toml)")
    p = v.add_parser("openvpn-profile", help="write an OpenVPN profile for this computer, for OpenVPN GUI, Tunnelblick or openvpn")
    p.add_argument("--cert-dir", required=True, help="folder with cert.pem, chain.pem, key.pem and ca.crt (as enrolment writes them)")
    p.add_argument("--gateway-name", required=True, help="the gateway certificate's name, which OpenVPN checks")
    p.add_argument("--endpoint", required=True, metavar="HOST:PORT", help="the gateway's OpenVPN address, such as vpn.acme.example:1194")
    p.add_argument("--out", default="qvpn.ovpn", help="where to write it (default: qvpn.ovpn); it holds the key, so keep it private")
    p = v.add_parser("disconnect", help="disconnect the VPN window or tray and lift the kill switch")
    p.add_argument("--interface", default="qvpn")
    v.add_parser("uninstall", help="remove the boot service a QVPN 1.x client installed")
    p = v.add_parser("inventory", help="the VPN's cryptography as a CycloneDX 1.6 CBOM, for Acxelin QReadiness or any CBOM tool")
    p.add_argument("--config", action="append", required=True, metavar="FILE", help="a site or gateway configuration (repeatable)")
    p.add_argument("--cbom", default="cbom.json", metavar="FILE", help="where to write it (default: cbom.json)")
    p.add_argument("--name", default="Acxelin QIPVPN", help="what the CBOM is about, e.g. \"Acme VPN\" (default: Acxelin QIPVPN)")
    evidence_commands.add(v)
    p = v.add_parser("access", help="what each person may reach through the gateway: show it, or print the packet-filter rules that enforce it")
    p.add_argument("action", nargs="?", default="show", choices=["show", "rules"],
                   help="show (the default): who is limited to what; rules: the nftables text for the leases the gateway holds now")
    p.add_argument("--config", required=True, help="the gateway configuration (see config/gateway.toml)")
    for name, c in v.choices.items():
        if name not in ("doctor", "inventory", "access"):
            c.set_defaults(func=cmd_vpn)
    v.choices["inventory"].set_defaults(func=cmd_inventory)
    v.choices["access"].set_defaults(func=cmd_access)
    p = v.add_parser("kme", help="key server for gateways that ask for keys over ETSI GS QKD 014 (Juniper, Fortinet, Palo Alto): "
                                 "post-quantum keys agreed with the other sites' key servers")
    p.add_argument("--config", required=True, help="TOML with a [kme] section (see config/kme.toml)")
    p.set_defaults(func=cmd_kme)
    p = v.add_parser("update", help="install the newest release, after checking Acxelin's signature on it; --check only says whether there is one")
    p.set_defaults(func=cmd_update)
    p.add_argument("--check", action="store_true", help="only say whether a newer release exists")
    p.add_argument("--yes", action="store_true", help="do not ask before installing")
    ca_commands.add(v, common)
    from . import console
    console.add(v)
    for sub in (v, next(a for a in v.choices["ca"]._actions if a.dest == "ca_cmd")):
        for a in sub._choices_actions:  # each command's own --help starts with what it does
            sub.choices[a.dest].description = sub.choices[a.dest].description or a.help
    explain_options(ap, HELP)
    return ap


def cmd_update(a):
    from acxelin_core import update
    return update.run("qipvpn", __version__, Path.home() / ".acxelin-vpn", NAME, "vpn", a.check, a.yes)


def main(argv=None):
    old = Path(sys.argv[0]).stem
    if old in ("acxelin-vpn", "acxelin-qvpn") and not getattr(sys, "frozen", False):  # the packaged app keeps its file name
        print(f"{old} is now acxelin-qipvpn; the old name keeps working through 2.x.", file=sys.stderr)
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
    except (CAError, CharonError, ToolError, tls.TLSError, ValueError, OSError, ImportError) as e:
        print(f"error: {explain(e)}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)
