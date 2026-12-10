"""The kill switch for OpenVPN's full tunnel, and the boot service QVPN 1.x installed.

Kill switch, in full-tunnel mode only: nothing leaves the machine except through the tunnel, OpenVPN's own packets to the gateway,
loopback and DHCP. Linux: an iptables chain. macOS: a pf anchor inside Apple's. Windows: Windows Firewall, blocking outbound
traffic by default until the switch is lifted. The rules stay while OpenVPN reconnects.
"""
import html
import os
import platform
import subprocess
import sys
from pathlib import Path

from acxelin_core.files import protected_location, write


class ToolError(Exception):
    pass


def system():
    return platform.system()


def run(cmd):
    """Run a system tool (iptables, pfctl, PowerShell, a service manager); returns its stdout and stderr."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except FileNotFoundError:
        raise ToolError(f"{Path(cmd[0]).name} is not installed on this machine") from None
    except subprocess.TimeoutExpired:
        raise ToolError(f"{Path(cmd[0]).name} {cmd[1] if len(cmd) > 1 else ''} gave no answer within 60 s") from None
    if r.returncode:
        raise ToolError(f"{Path(cmd[0]).name} {cmd[1] if len(cmd) > 1 else ''}: {(r.stderr or r.stdout).strip() or r.returncode}")
    return r.stdout + r.stderr


def ipv6():
    """False on a Linux kernel built or booted without IPv6, where there is nothing to route or to block."""
    return system() != "Linux" or Path("/proc/net/if_inet6").exists()


class KillSwitch:
    """What every kill switch does: `on` blocks everything but the tunnel `device` and the gateway's (addresses, UDP port); `off` lifts it."""

    def __init__(self, folder, runner=run):
        self.folder, self.runner = Path(folder), runner

    def on(self, device, endpoint):
        raise NotImplementedError

    def off(self):
        raise NotImplementedError


class LinuxKillSwitch(KillSwitch):
    CHAIN = "ACXELIN-KILLSWITCH"

    def rules(self, device, endpoint, v6):
        keep = lambda ip: (":" in ip) == v6
        return ([["-o", "lo", "-j", "ACCEPT"], ["-o", device, "-j", "ACCEPT"],
                 ["-p", "udp", "--dport", "546:547" if v6 else "67:68", "-j", "ACCEPT"]]
                + [["-d", ip, "-p", "udp", "--dport", str(endpoint[1]), "-j", "ACCEPT"] for ip in endpoint[0] if keep(ip)]
                + [["-j", "REJECT"]])

    def on(self, device, endpoint):
        """Fail closed at every instant: the new rules go into a second chain that OUTPUT jumps to before the old one is removed."""
        if getattr(self, "applied", None) == (device, endpoint):
            return
        new = self.CHAIN + "-NEW"
        for tool, v6 in (("iptables", False), ("ip6tables", True))[:2 if ipv6() else 1]:
            self.drop(tool, new)
            self.runner([tool, "-N", new])
            for rule in self.rules(device, endpoint, v6):
                self.runner([tool, "-A", new, *rule])
            self.runner([tool, "-I", "OUTPUT", "1", "-j", new])
            self.drop(tool, self.CHAIN)
            self.runner([tool, "-E", new, self.CHAIN])
        self.applied = (device, endpoint)

    def drop(self, tool, chain):
        try:
            while True:
                self.runner([tool, "-D", "OUTPUT", "-j", chain])
        except ToolError:
            pass
        for step in ("-F", "-X"):
            try:
                self.runner([tool, step, chain])
            except ToolError:
                pass

    def off(self):
        for tool in ("iptables", "ip6tables"):
            self.drop(tool, self.CHAIN)
        self.applied = None


def ps(value):
    """A PowerShell single-quoted string: nothing inside it is code."""
    return "'" + str(value).replace("'", "''") + "'"


class WindowsKillSwitch(KillSwitch):
    """Windows Firewall, for OpenVPN's full tunnel: outbound traffic blocked by default on every profile and allowed only on the
    tunnel adapter, to the gateway, to loopback and for DHCP. The profiles' previous defaults are kept in a file, so `off` (or
    `acxelin-qipvpn disconnect` after a crash) restores them; until then the machine stays blocked, failing closed."""
    GROUP = "Acxelin QVPN kill switch"

    @property
    def state(self):
        return self.folder / "killswitch-windows.json"

    def powershell(self, script):
        return self.runner(["powershell", "-NoProfile", "-NonInteractive", "-Command", script])

    def on(self, device, endpoint):
        import ipaddress
        import json
        if getattr(self, "applied", None) == (device, endpoint):
            return
        for ip in endpoint[0]:
            ipaddress.ip_address(ip)  # refuses anything but an address, which then goes into the script as text
        port = int(endpoint[1])
        if not self.state.exists():
            profiles = json.loads(self.powershell("Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultOutboundAction | ConvertTo-Json") or "[]")
            profiles = [profiles] if isinstance(profiles, dict) else profiles
            if not profiles or not all(p.get("Enabled") in (True, 1) for p in profiles):
                raise ToolError("Windows Firewall is off for at least one network profile, so the kill switch cannot block traffic: turn it on")
            write(self.state, json.dumps(profiles).encode(), secret=True)
        rule = f"New-NetFirewallRule -Group {ps(self.GROUP)} -Direction Outbound -Action Allow"
        lines = [f"Remove-NetFirewallRule -Group {ps(self.GROUP)} -ErrorAction SilentlyContinue",
                 f"{rule} -DisplayName 'QVPN tunnel' -InterfaceAlias {ps(device)} | Out-Null",
                 f"{rule} -DisplayName 'QVPN loopback' -RemoteAddress '127.0.0.0/8','::1' | Out-Null",
                 f"{rule} -DisplayName 'QVPN DHCP' -Protocol UDP -RemotePort 67 | Out-Null"]
        lines += [f"{rule} -DisplayName 'QVPN gateway' -RemoteAddress {ps(a)} -Protocol UDP -RemotePort {port} | Out-Null"
                  for a in dict.fromkeys(endpoint[0])]
        lines.append("Set-NetFirewallProfile -All -DefaultOutboundAction Block")
        self.powershell("\n".join(lines))
        self.applied = (device, endpoint)

    def off(self):
        import json
        if not self.state.exists() and not getattr(self, "applied", None):
            return  # never turned on: nothing to restore, and removing no rules makes PowerShell report a failure
        names = {0: "NotConfigured", 2: "Allow", 4: "Block", "NotConfigured": "NotConfigured", "Allow": "Allow", "Block": "Block"}  # ConvertTo-Json's numbers
        lines = []
        if self.state.exists():
            for p in json.loads(self.state.read_text(encoding="utf-8")):
                lines.append(f"Set-NetFirewallProfile -Name {ps(p['Name'])} -DefaultOutboundAction {names.get(p['DefaultOutboundAction'], 'NotConfigured')}")
        lines.append(f"Remove-NetFirewallRule -Group {ps(self.GROUP)} -ErrorAction SilentlyContinue")
        lines.append("exit 0")  # the defaults above are what matter; a rule already gone is not a failure
        self.powershell("\n".join(lines))
        self.state.unlink(missing_ok=True)
        self.applied = None


class MacKillSwitch(KillSwitch):
    """A pf anchor under Apple's own `com.apple/*`, which the stock /etc/pf.conf already evaluates."""
    ANCHOR = "com.apple/acxelin-vpn"

    @property
    def token(self):
        return self.folder / "killswitch.token"

    def release(self, anchor, token):
        """Flush an anchor and drop the pf reference its token holds; pf stays enabled while another token holds it."""
        try:
            self.runner(["pfctl", "-a", anchor, "-F", "all"])
        except ToolError:
            pass
        if token.exists():
            value = token.read_text().strip()
            try:
                if value:
                    self.runner(["pfctl", "-X", value])
            except ToolError:
                pass
            token.unlink()

    def rules(self, device, endpoint):
        return "\n".join(["pass out quick on lo0 all", f"pass out quick on {device} all",
                          "pass out quick proto udp from any port 68 to any port 67",
                          *(f"pass out quick proto udp to {ip} port {endpoint[1]}" for ip in endpoint[0]),
                          "block drop out quick all"]) + "\n"

    def on(self, device, endpoint):
        rules = self.folder / "killswitch.pf"
        write(rules, self.rules(device, endpoint).encode(), secret=True)
        self.runner(["pfctl", "-a", self.ANCHOR, "-f", str(rules)])
        if not self.token.exists():
            out = self.runner(["pfctl", "-E"])
            token = next((line.split(":", 1)[1].strip() for line in out.splitlines() if line.startswith("Token")), "")
            write(self.token, token.encode(), secret=True)

    def off(self):
        self.release(self.ANCHOR, self.token)


def folder():
    """Where this machine keeps tunnel configurations: root-only, and not in the user's home."""
    if system() == "Windows":
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Acxelin" / "vpn"
    return Path("/var/run/acxelin-vpn" if system() == "Darwin" else "/run/acxelin-vpn")


def kill_switch(where=None, runner=run):
    """This operating system's kill switch, keeping its state in `where`."""
    where = Path(where or folder())
    return {"Windows": WindowsKillSwitch, "Darwin": MacKillSwitch}.get(system(), LinuxKillSwitch)(where, runner)


SERVICE = "acxelin-vpn"


def service(argv, kind=None, name=SERVICE):
    """(path, contents, commands to start it, commands to remove it) of the service that kept `argv` running from boot. QVPN 1.x
    installed one for its client; 2.0 only removes it (`acxelin-qipvpn uninstall`)."""
    kind = kind or system()
    if kind == "Windows":
        base = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Acxelin" / "vpn"  # administrators only; ProgramData lets users make folders
        script = base / "connect.cmd"
        line = subprocess.list2cmdline(argv)
        return (script, f"@echo off\r\n:again\r\n{line}\r\ntimeout /t 10 /nobreak >nul\r\ngoto again\r\n",
                [["schtasks", "/create", "/tn", name, "/tr", f'"{script}"', "/sc", "onstart", "/ru", "SYSTEM", "/rl", "HIGHEST", "/f"],
                 ["schtasks", "/run", "/tn", name]],
                [["schtasks", "/end", "/tn", name], ["schtasks", "/delete", "/tn", name, "/f"]])
    if kind == "Darwin":
        label = "com.acxelin.vpn"
        path = Path(f"/Library/LaunchDaemons/{label}.plist")
        args = "".join(f"<string>{html.escape(a)}</string>" for a in argv)
        plist = (f'<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
                 f'"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict>\n<key>Label</key><string>{label}</string>\n'
                 f"<key>ProgramArguments</key><array>{args}</array>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><true/>\n"
                 f"<key>EnvironmentVariables</key><dict><key>PATH</key><string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string></dict>\n"
                 f"<key>StandardErrorPath</key><string>/var/log/{name}.log</string>\n</dict></plist>\n")
        return path, plist, [["launchctl", "bootstrap", "system", str(path)]], [["launchctl", "bootout", f"system/{label}"]]
    path = Path(f"/etc/systemd/system/{name}.service")
    unit = (f"[Unit]\nDescription=Acxelin QIPVPN client\nAfter=network-online.target\n"
            f"Wants=network-online.target\n\n[Service]\nExecStart={subprocess.list2cmdline(argv)}\nRestart=always\nRestartSec=5\n\n"
            f"[Install]\nWantedBy=multi-user.target\n")
    return (path, unit, [["systemctl", "daemon-reload"], ["systemctl", "enable", "--now", name]],
            [["systemctl", "disable", "--now", name]])


def isolated(command):
    """The interpreter started with -I: it ignores PYTHONPATH and every other PYTHON* variable, the person's user-site folder and the
    current folder. A packaged app is a single program and is left as it is."""
    return command if getattr(sys, "frozen", False) else [command[0], "-I", *command[1:]]


def elevation_problem(interpreter=None):
    """None, or why code started with administrator rights here could be changed by an ordinary user: the interpreter, every folder
    it imports from (checked as directories and their parents, not file by file) and the folder OpenSSL is loaded from must be where
    only administrators can write. A packaged app is one program, so only it and its OpenSSL folder are checked. On Windows OpenSSL
    must come from the folder ACXELIN_OPENSSL names, because the alternative is PATH."""
    exe = interpreter or sys.executable
    openssl = os.environ.get("ACXELIN_OPENSSL")
    if os.name == "nt" and not openssl:
        return "OpenSSL would be searched for on PATH, which any user can change; set ACXELIN_OPENSSL to a folder only administrators can write"
    code = [exe] if getattr(sys, "frozen", False) else [exe, *(p for p in sys.path if p and os.path.isdir(p))]
    return protected_location([*code, *([openssl] if openssl else [])])


def require_protected_code(what, interpreter=None):
    why = elevation_problem(interpreter)
    if why:
        raise ValueError(f"{what} would run code with administrator rights that an ordinary user can change ({why}). Anyone who can run "
                         "programs as this user could use that to become the administrator. Use a copy of Acxelin QIPVPN installed where only "
                         "administrators can write: the Windows Setup or the Linux package from the release page, or a copy an administrator "
                         "installed under /opt (the manual shows how), and run this again from there."
                         + (" On a Mac, Applications can be changed by any administrator account, so the tray cannot start the service "
                            "from there: run sudo acxelin-qipvpn app in Terminal instead." if sys.platform == "darwin" else ""))


def uninstall(runner=run):
    return remove(SERVICE, runner)


def remove(name, runner=run):
    path, _, _, stop = service([sys.executable], name=name)
    for cmd in stop:
        try:
            runner(cmd)
        except ToolError:
            pass
    if path.exists():
        path.unlink()
    return path
