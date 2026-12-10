"""Make the TLS servers a company already runs negotiate post-quantum key exchange, instead of putting QGuard in front of them.

Built with OpenSSL 3.5 or newer, nginx, Apache, HAProxy, MariaDB and Redis already offer the hybrid X25519MLKEM768 first;
PostgreSQL 18 does not, because its own `ssl_groups` default is classical. What blocks the rest is a pinned classical
key-exchange list or TLS 1.3 switched off. Only those lines change: ML-KEM groups go to the front and the company's own groups
stay after them, so clients without ML-KEM still connect. Every change is backed up in QGuard's own folder, tested with the
server's own check, reloaded and checked live on the ports the server listens on, and rolled back if any step fails.
Certificates are untouched: browsers cannot verify ML-DSA yet, and the key exchange is what stops recorded traffic being read later.

Two steps: `acxelin-qguard upgrade` finds every listening service on this machine and says, for each, whether it is post-quantum,
fixable here, or needs QGuard in front; `acxelin-qguard upgrade --apply` fixes the ones it can."""
import glob
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import time
from pathlib import Path

PQ_GROUPS = "X25519MLKEM768:SecP384r1MLKEM1024:MLKEM1024"
NGINX = re.compile(r"^(?P<lead>[ \t]*)(?P<name>ssl_ecdh_curve|ssl_protocols)(?P<gap>[ \t]+)(?P<value>[^;#\r\n]+?)(?P<end>[ \t]*;)", re.M)
FIXERS = {"nginx": "nginx", "apache2": "apache", "httpd": "apache", "haproxy": "haproxy", "postgres": "postgresql"}
STARTTLS = {"postgres": "postgres", "mysqld": "mysql", "mariadbd": "mysql"}


class Change:
    def __init__(self, path, directive, before, after):
        self.path, self.directive, self.before, self.after = path, directive, before, after

    def __str__(self):
        return f"{self.path}: {self.directive} {self.before}  ->  {self.after}"


def pq_first(value):
    return value if "mlkem" in value.lower() else f"{PQ_GROUPS}:{value}"


def nginx_edit(text, path=""):
    """The text with ML-KEM groups first in a pinned `ssl_ecdh_curve` and TLS 1.3 added to `ssl_protocols`, and what changed."""
    changes = []

    def fix(m):
        name, value = m["name"], m["value"].strip()
        if name == "ssl_ecdh_curve":
            if value.lower() == "auto" or "mlkem" in value.lower():
                return m[0]
            new = pq_first(value)
        else:
            if "TLSv1.3" in value.split():
                return m[0]
            new = f"{value} TLSv1.3"
        changes.append(Change(path, name, value, new))
        return f"{m['lead']}{name}{m['gap']}{new}{m['end']}"

    return NGINX.sub(fix, text), changes


def apache_edit(text, path=""):
    changes = []

    def groups(m):
        if "mlkem" in m[4].lower():
            return m[0]
        changes.append(Change(path, f"SSLOpenSSLConfCmd {m[2]}", m[4], pq_first(m[4])))
        return f"{m[1]}{m[2]}{m[3]}{pq_first(m[4])}"

    def protocols(m):
        tokens = m[2].split()
        if any(t.lstrip("+") in ("all", "TLSv1.3") for t in tokens) and "-TLSv1.3" not in tokens:
            return m[0]
        new = f"{m[2]} {'+' if any(t[0] in '+-' for t in tokens) else ''}TLSv1.3"
        changes.append(Change(path, "SSLProtocol", m[2], new))
        return f"{m[1]}{new}{m[3]}"

    text = re.sub(r"^([ \t]*SSLOpenSSLConfCmd[ \t]+)(Curves|Groups)([ \t]+)(\S+)", groups, text, flags=re.M | re.I)
    return re.sub(r"^([ \t]*SSLProtocol[ \t]+)([^#\r\n]*?)([ \t]*)$", protocols, text, flags=re.M | re.I), changes


def haproxy_edit(text, path=""):
    changes = []

    def default(m):
        if "mlkem" in m[3].lower():
            return m[0]
        changes.append(Change(path, "ssl-default-bind-curves", m[3], pq_first(m[3])))
        return f"{m[1]}{m[2]}{pq_first(m[3])}"

    def bind(line):
        def curves(m):
            if "mlkem" in m[2].lower():
                return m[0]
            changes.append(Change(path, "bind ... curves", m[2], pq_first(m[2])))
            return f"{m[1]}{pq_first(m[2])}"
        return re.sub(r"(\bcurves[ \t]+)(\S+)", curves, line[0])

    text = re.sub(r"^([ \t]*ssl-default-bind-curves)([ \t]+)(\S+)", default, text, flags=re.M)
    return re.sub(r"^[ \t]*bind[ \t][^\r\n]*", bind, text, flags=re.M), changes


def postgresql_edit(text, path=""):
    """PostgreSQL 18's own `ssl_groups` default is classical, so a server with `ssl = on` gets the line even when it has none.
    PostgreSQL 17 and older have no `ssl_groups` (Debian keeps the version in the path), so their files are left alone."""
    version = re.search(r"[/\\]postgresql[/\\](\d+)[/\\]", path)
    if version and int(version[1]) < 18:
        return text, []
    if not re.search(r"^[ \t]*ssl[ \t]*=[ \t]*'?(on|true|yes|1)'?", text, re.M | re.I):
        return text, []
    m = re.search(r"^([ \t]*ssl_groups[ \t]*=[ \t]*')([^']*)(')", text, re.M)
    if m:
        if "mlkem" in m[2].lower():
            return text, []
        return text[:m.start(2)] + pq_first(m[2]) + text[m.end(2):], [Change(path, "ssl_groups", m[2], pq_first(m[2]))]
    new = f"{PQ_GROUPS}:X25519:prime256v1"
    end = "" if text.endswith("\n") or not text else "\n"
    return f"{text}{end}ssl_groups = '{new}'\t# added by acxelin-qguard upgrade\n", [Change(path, "ssl_groups", "(PostgreSQL's classical default)", new)]


def postgresql_too_old(paths):
    old = sorted({int(m[1]) for p in paths if (m := re.search(r"[/\\]postgresql[/\\](\d+)[/\\]", p)) and int(m[1]) < 18})
    if old and len(old) == len(paths):
        raise ValueError(f"PostgreSQL {', '.join(map(str, old))} cannot choose its key exchange: ssl_groups arrived in PostgreSQL 18. "
                         "Upgrade to PostgreSQL 18, or put QGuard in front of it")


def nginx_files(dump):
    """{path: text} from `nginx -T`, which prints every file it loaded, includes too, after a `# configuration file PATH:` line."""
    files, path = {}, None
    for line in dump.splitlines(keepends=True):
        m = re.match(r"# configuration file (.+):\s*$", line)
        if m:
            path = m[1]
            files[path] = ""
        elif path:
            files[path] += line
    return {p: t.rstrip("\n") + "\n" for p, t in files.items()}


def nginx_listeners(files):
    """(host, port, server name) for every TLS `listen`, as checked from this machine: a wildcard address is loopback here."""
    out = []
    for text in files.values():
        for block in re.findall(r"server\s*\{(.*?)\n\}", text, re.S):
            name = next((n for n in re.findall(r"^\s*server_name\s+([^;\s]+)", block, re.M) if n != "_"), "localhost")
            for addr in re.findall(r"^\s*listen\s+([^;\s]+)[^;]*\bssl\b[^;]*;", block, re.M):
                host, _, port = addr.rpartition(":")
                if port.isdigit():
                    out.append((local(host.strip("[]")), int(port), name))
    return out


def local(host):
    return "127.0.0.1" if host in ("", "*", "0.0.0.0", "::") else host


# ---- every listening service on this machine

def parse_ss(out):
    """(host, port, process) from `ss -ltnpH` (Linux)."""
    found = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        host, _, port = parts[3].rpartition(":")
        proc = re.search(r'users:\(\("([^"]+)"', line)
        if port.isdigit():
            found.setdefault(int(port), (local(host.strip("[]").split("%")[0]), int(port), proc[1] if proc else "?"))
    return list(found.values())


def parse_netstat(net, tasks):
    """(host, port, process) from `netstat -ano -p tcp` and `tasklist /fo csv /nh` (Windows). The state is in the system's language
    (ABHÖREN in German), so a listener is told by its remote port 0."""
    names = {row[1]: Path(row[0]).stem for row in (re.findall(r'"([^"]*)"', line) for line in tasks.splitlines()) if len(row) > 1}
    found = {}
    for line in net.splitlines():
        parts = line.split()
        if len(parts) == 5 and parts[0] == "TCP" and parts[2].endswith(":0"):
            host, _, port = parts[1].rpartition(":")
            if port.isdigit():
                found.setdefault(int(port), (local(host.strip("[]")), int(port), names.get(parts[4], "?")))
    return list(found.values())


def parse_lsof(out):
    """(host, port, process) from `lsof -nP -iTCP -sTCP:LISTEN -Fpcn` (macOS, or Linux without ss): a p line starts each process,
    its c line names it, and each n line is one listening address."""
    found, proc = {}, "?"
    for line in out.splitlines():
        if line[:1] == "c":
            proc = line[1:]
        elif line[:1] == "p":
            proc = "?"
        elif line[:1] == "n":
            host, _, port = line[1:].rpartition(":")
            if port.isdigit():
                found.setdefault(int(port), (local(host.strip("[]")), int(port), proc))
    return list(found.values())


def listening(windows=os.name == "nt"):
    def out(args):  # Windows tools answer in the console's code page
        return subprocess.run(args, capture_output=True, timeout=30).stdout.decode("oem" if windows else "utf-8", "replace")
    if windows:
        return parse_netstat(out(["netstat", "-ano", "-p", "tcp"]), out(["tasklist", "/fo", "csv", "/nh"]))
    if shutil.which("ss"):
        return parse_ss(out(["ss", "-ltnpH"]))
    if shutil.which("lsof"):  # macOS; without root it sees only this user's processes
        return parse_lsof(out(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fpcn"]))
    raise ValueError("cannot list listening services here: neither `ss` (Linux) nor `lsof` (macOS) is installed; name the server "
                     "instead, e.g. `upgrade nginx`")


def _open(host, port, starttls):
    """A connected socket, past a database's own request for TLS (PostgreSQL, MySQL and MariaDB ask inside their protocol)."""
    sock = socket.create_connection((host, port), timeout=3)
    try:
        if starttls == "postgres":  # SSLRequest; the server answers S before the handshake
            sock.sendall(struct.pack("!ii", 8, 80877103))
            if sock.recv(1) != b"S":
                raise ValueError("no TLS")
        elif starttls == "mysql":  # read the greeting, answer with an SSL request packet, then the handshake
            head = sock.recv(4)
            body = sock.recv(struct.unpack("<I", head[:3] + b"\0")[0])
            caps = struct.unpack("<H", body[body.index(b"\0", 1) + 13:][:2])[0]
            if not caps & 0x0800:
                raise ValueError("no TLS")
            sock.sendall(struct.pack("<I", 32)[:3] + b"\x01" + struct.pack("<IIB", 0x0800 | 0x0200 | 0x8000, 1 << 24, 33) + b"\0" * 23)
        return sock
    except BaseException:
        sock.close()
        raise


def live_group(host, port, name, starttls=None):
    """The key exchange a client offering ML-KEM gets, or None when no TLS handshake completes. Trust is not the question here.
    A server that refuses TLS 1.3 but completes TLS 1.2 is reported as "TLS 1.2 (classical)": TLS 1.2 has no ML-KEM, and a
    third of a 208-site public sweep spoke only TLS 1.2, which a TLS 1.3 check alone called "no TLS". The fallback uses
    Python's ssl, as QReadiness does for the same reason; core's binding is TLS 1.3 only by design."""
    import ssl

    from acxelin_core import tls

    from .policies import CIPHERSUITES
    ctx = tls.client_context(tls.Policy("pq-check", PQ_GROUPS + ":X25519:secp256r1:secp384r1", None, CIPHERSUITES), verify=False)
    sock = None
    try:
        sock = _open(host, port, starttls)
        with ctx.wrap(sock, name, 5.0) as conn:
            sock = None
            # a TLS 1.2 handshake can complete with no group OpenSSL names: say what was negotiated, never "no TLS"
            return conn.group or f"{conn.version} ({conn.cipher}, classical)"
    except (tls.TLSError, OSError, ValueError, struct.error):
        pass
    finally:
        if sock:
            sock.close()
        ctx.close()
    old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    old.check_hostname, old.verify_mode = False, ssl.CERT_NONE
    old.minimum_version = old.maximum_version = ssl.TLSVersion.TLSv1_2  # older versions are reported as no TLS
    try:
        with old.wrap_socket(_open(host, port, starttls), server_hostname=name) as s:
            return f"TLS 1.2 ({s.cipher()[0]}, classical)"
    except (ssl.SSLError, OSError, ValueError, struct.error):
        return None


def verdict(process, group, tls=True):
    if not tls:
        return "no-tls"
    if group and "MLKEM" in group.upper():
        return "post-quantum"
    return "fixable" if process in FIXERS else "needs-help"


# ---- the servers QGuard can fix in place

def runner(binary=None):
    def run(args):
        r = subprocess.run([binary or args[0], *args[1:]], capture_output=True, text=True, timeout=120)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    return run


class Server:
    def __init__(self, name, edit, files, test, reload, processes, starttls=None):
        self.name, self.edit, self.files, self.test, self.reload = name, edit, files, test, reload
        self.processes, self.starttls = processes, starttls


def _apache_ctl():
    return "apache2ctl" if shutil.which("apache2ctl") else "apachectl"


def _apache_files(run):
    code, out = run([_apache_ctl(), "-t", "-D", "DUMP_INCLUDES"])
    return re.findall(r"^\s*\(\*?\d+\)\s+(\S+)", out, re.M)


def _haproxy_files(run):
    return [p for p in (os.environ.get("HAPROXY_CFG"), "/etc/haproxy/haproxy.cfg") if p and Path(p).is_file()][:1]


def _postgresql_files(run):
    return sorted(set(glob.glob("/etc/postgresql/*/*/postgresql.conf") + glob.glob("/var/lib/pgsql/*data/postgresql.conf")
                      + glob.glob("/var/lib/postgresql/*/data/postgresql.conf")))


def _systemctl(unit):
    return ["systemctl", "reload", unit]


SERVERS = {
    "nginx": Server("nginx", nginx_edit, lambda run: list(nginx_files(run(["nginx", "-T"])[1])), ["nginx", "-t"], ["nginx", "-s", "reload"],
                    ("nginx",)),
    "apache": Server("apache", apache_edit, _apache_files, None, None, ("apache2", "httpd")),
    "haproxy": Server("haproxy", haproxy_edit, _haproxy_files, None, _systemctl("haproxy"), ("haproxy",)),
    "postgresql": Server("postgresql", postgresql_edit, _postgresql_files, None, _systemctl("postgresql"), ("postgres",), "postgres"),
}


def _commands(server, path):
    if server.name == "apache":
        return [_apache_ctl(), "-t"], [_apache_ctl(), "graceful"]
    if server.name == "haproxy":
        return ["haproxy", "-c", "-q", "-f", path], server.reload
    return server.test, server.reload


def settled(check, host, port, name, sleep, starttls=None, tries=10):
    """The group once it shows ML-KEM, or the last answer after `tries`: a graceful reload leaves old workers answering a moment."""
    group = None
    for i in range(tries):
        group = check(host, port, name) if starttls is None else check(host, port, name, starttls)
        if group and "MLKEM" in group.upper():
            return group
        if i < tries - 1:
            sleep(0.5)
    return group


def fix(server, apply=False, rollback=False, run=None, check=live_group, backups=None, sleep=time.sleep, listeners=None,
        files=None, label=""):
    """Report, apply or roll back one server's change. Raises ValueError, with every file restored, when a step fails."""
    run = run or runner()
    store = Path(backups) if backups else Path.home() / ".acxelin-tls" / "upgrade-backups" / server.name
    manifest = store / "manifest.json"
    paths = files if files is not None else server.files(run)
    if server.name == "postgresql" and not rollback:
        postgresql_too_old(paths)
    test, reload = _commands(server, paths[0] if paths else "")

    def test_and_reload(originals):
        if test:
            code, out = run(test)
            if code:
                for p, data in originals.items():
                    Path(p).write_bytes(data)
                raise ValueError(f"{' '.join(test)} refused the change: {out.strip()[-300:]}; every file was restored")
        if reload:
            code, out = run(reload)
            if code:
                for p, data in originals.items():
                    Path(p).write_bytes(data)
                if originals:
                    run(reload)
                raise ValueError(f"{server.name} did not reload: {out.strip()[-300:]}; every file was restored")

    if rollback:
        saved = json.loads(manifest.read_text(encoding="utf-8")) if manifest.is_file() else {}
        for path, name in saved.items():
            Path(path).write_bytes((store / name).read_bytes())
        test_and_reload({})
        for name in saved.values():
            (store / name).unlink(missing_ok=True)
        manifest.unlink(missing_ok=True)
        sleep(1)  # a graceful reload: let the old workers finish before anyone checks
        return f"{server.name}: restored " + (", ".join(saved) or "nothing: no backups found")
    # each file is read and edited as it is on disk, byte for byte
    texts = {p: Path(p).read_bytes().decode("utf-8") for p in paths if Path(p).is_file()}
    edits = {p: server.edit(t, p) for p, t in texts.items()}
    changes = [c for _, cs in edits.values() for c in cs]
    lines = [f"{server.name}{label}:"]
    lines += [f"  change  {c}" for c in changes] or ["  nothing blocks post-quantum key exchange in its settings."]
    if listeners is None:
        listeners = [(h, p, "localhost") for h, p, proc in listening() if proc in server.processes]
    if not apply:
        if changes:
            lines.append("  Run again with --apply to make these changes (a backup of each file is kept; --rollback restores it).")
        else:
            lines += [f"  {h}:{p} negotiates {settled(check, h, p, n, sleep, server.starttls, 1) or 'nothing (no TLS handshake)'}"
                      for h, p, n in listeners]
        return "\n".join(lines)
    if not changes:
        return "\n".join(lines)
    originals = {p: Path(p).read_bytes() for p, (new, cs) in edits.items() if cs}
    store.mkdir(parents=True, exist_ok=True)
    saved = json.loads(manifest.read_text(encoding="utf-8")) if manifest.is_file() else {}  # an earlier --apply's backups are kept
    for p, data in originals.items():
        if p not in saved:  # a file changed before keeps its backup from before the first change
            saved[p] = f"{len(saved) + 1}{Path(p).suffix or '.conf'}"
            (store / saved[p]).write_bytes(data)
    manifest.write_text(json.dumps(saved, indent=1), encoding="utf-8")
    for p, (new, cs) in edits.items():
        if cs:
            Path(p).write_bytes(new.encode("utf-8"))
    test_and_reload(originals)
    results = [(h, p, n, settled(check, h, p, n, sleep, server.starttls)) for h, p, n in listeners]
    if results and not any(g and "MLKEM" in g.upper() for *_, g in results):
        for p, data in originals.items():
            Path(p).write_bytes(data)
        test_and_reload({})
        raise ValueError(f"no {server.name} port negotiated ML-KEM after the change, so the old configuration was rolled back and "
                         "reloaded: " + "; ".join(f"{h}:{p} -> {g or 'no TLS handshake'}" for h, p, n, g in results))
    lines += [f"  {h}:{p}: {g or 'no TLS handshake'}{' (post-quantum)' if g and 'MLKEM' in g.upper() else ''}" for h, p, n, g in results]
    lines.append(f"  Clients without ML-KEM still connect classically. Undo with: acxelin-qguard upgrade {server.name} --rollback")
    return "\n".join(lines)


def _openssl(version_text):
    m = re.search(r"(?:built|running) with OpenSSL (\d+)\.(\d+)\.(\d+)", version_text)
    return (tuple(map(int, m.groups())), "OpenSSL " + m[0].split("OpenSSL ")[1]) if m else (None, "an unknown OpenSSL")


def nginx(apply=False, rollback=False, binary="nginx", run=None, check=live_group, backups=None, sleep=time.sleep):
    """nginx: its configuration files come from `nginx -T`, and its TLS listeners from them, so this works on Windows too."""
    run = run or runner(binary)
    code, dump = run([binary, "-T"])
    if code:
        raise ValueError(f"nginx -T failed (run this with the rights nginx needs, e.g. sudo): {dump.strip()[-300:]}")
    server = Server("nginx", nginx_edit, None, [binary, "-t"], [binary, "-s", "reload"], ("nginx",))
    store = backups or Path.home() / ".acxelin-tls" / "upgrade-backups" / "nginx"
    if rollback:
        return fix(server, rollback=True, run=run, backups=store, sleep=sleep, files=[])
    version, label = _openssl(run([binary, "-V"])[1])
    if not version or version < (3, 5, 0):
        raise ValueError(f"this nginx is built with {label}; post-quantum key exchange needs OpenSSL 3.5 or newer. Install an nginx "
                         "built with OpenSSL 3.5 (Debian 13, Ubuntu 25.04 and newer ship one), or put QGuard in front of it")
    paths = [p for p in nginx_files(dump) if Path(p).is_file()]
    listeners = nginx_listeners({p: Path(p).read_bytes().decode("utf-8") for p in paths})
    report = fix(server, apply, run=run, check=check, backups=store, sleep=sleep, listeners=listeners, files=paths, label=f" with {label}")
    return report.replace("nothing blocks post-quantum key exchange in its settings.",
                          "nothing blocks it: no pinned classical key-exchange list, TLS 1.3 on.")


# ---- step 1 and step 2 for the whole machine

def scan(check=None, found=None):
    """Every listening service on this machine as {host, port, process, group, verdict, server, protect}: `server` is the fixer
    that can upgrade it in place, `protect` the QGuard settings that would put it behind QGuard instead."""
    check = check or live_group  # looked up now, so a caller (or a test) can swap the module's live_group
    rows = []
    for host, port, proc in (listening() if found is None else found):
        group = check(host, port, "localhost")
        if group is None and proc in STARTTLS:
            group = check(host, port, "localhost", STARTTLS[proc])
        v = verdict(proc, group, tls=group is not None)
        rows.append({"host": host, "port": port, "process": proc, "group": group, "verdict": v,
                     "server": FIXERS.get(proc) if v == "fixable" else None,
                     "protect": {"target": f"{host}:{port}"} if v in ("needs-help", "no-tls") else None})
    return rows


def is_admin():
    if os.name == "nt":
        import ctypes
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    return os.geteuid() == 0


def undoable():
    store = Path.home() / ".acxelin-tls" / "upgrade-backups"
    return sorted(n for n in SERVERS if (store / n / "manifest.json").is_file())


def admin_command(name):
    prog = "acxelin-qguard" if os.name == "nt" else 'sudo "$(command -v acxelin-qguard)"'
    return f"{prog} upgrade {name} --apply"


def apply_server(name):
    return nginx(apply=True) if name == "nginx" else fix(SERVERS[name], apply=True)


def rollback_server(name):
    return nginx(rollback=True) if name == "nginx" else fix(SERVERS[name], rollback=True)


def check_address(host, port, kind="tls", check=None):
    """Any address's key exchange, a database's included: kind is tls, postgres or mysql (MySQL and MariaDB)."""
    check = check or live_group
    group = check(host, port, host, None if kind == "tls" else kind)
    v = "post-quantum" if group and "MLKEM" in group.upper() else "classical" if group else "no-tls"
    return {"address": f"{host}:{port}", "kind": kind, "group": group, "verdict": v}


def machine(apply=False, check=live_group, found=None, sleep=time.sleep):
    """Every listening service on this machine, its key exchange, and what to do; with apply, fix the fixable ones in place."""
    rows = [(r["host"], r["port"], r["process"], r["group"], r["verdict"]) for r in scan(check, found)]
    words = {"post-quantum": "post-quantum already", "fixable": "classical: fixable here with --apply",
             "needs-help": "classical: update this program's OpenSSL to 3.5+, or put QGuard in front (acxelin-qguard console)",
             "no-tls": "no TLS on this port (QGuard in front adds post-quantum TLS)"}
    lines = ["Listening services on this machine:"]
    lines += [f"  {h}:{p:<6} {proc:<16} {g or '-':<16} {words[v]}" for h, p, proc, g, v in rows]
    todo = sorted({FIXERS[proc] for _, _, proc, _, v in rows if v == "fixable"})
    if not apply:
        lines.append(f"Next: acxelin-qguard upgrade --apply  (fixes {', '.join(todo)})" if todo else "Nothing to fix in place here.")
        return "\n".join(lines)
    for name in todo:
        try:
            out = nginx(apply=True, check=check, sleep=sleep) if name == "nginx" else fix(SERVERS[name], apply=True, check=check, sleep=sleep)
        except ValueError as e:
            out = f"{name}: not changed: {e}"
        lines.append(out)
    return "\n".join(lines)


def add(sub):
    p = sub.add_parser("upgrade", help="make the TLS servers you already run (nginx, Apache, HAProxy, PostgreSQL) negotiate post-quantum "
                                        "key exchange; with no server named, check every service on this machine")
    p.add_argument("server", nargs="?", choices=sorted(SERVERS))
    p.add_argument("--apply", action="store_true", help="make the changes (default: only report them)")
    p.add_argument("--rollback", action="store_true", help="restore the files as they were before --apply")
    p.add_argument("--nginx", default="nginx", metavar="PATH", help="the nginx program (default: nginx on PATH)")

    def go(a):
        if a.server is None:
            if a.rollback:
                raise ValueError("name the server to roll back, e.g. acxelin-qguard upgrade nginx --rollback")
            print(machine(a.apply))
        elif a.server == "nginx":
            print(nginx(a.apply, a.rollback, a.nginx))
        else:
            print(fix(SERVERS[a.server], a.apply, a.rollback))
        return 0
    p.set_defaults(func=go)

