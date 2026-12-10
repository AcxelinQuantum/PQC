"""The mechanism behind every product console: a loopback page plus JSON API, with its page script pinned by hash."""
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path

from .http import HTTP_IDLE, content_length

log = logging.getLogger(__name__)


def with_tour(html):
    """Put the shared guided tour (acxelin_core/tour.js) at the start of the page's one inline script, so its hash covers both."""
    return html.replace(b"<script>", b"<script>\n" + resources.files(__package__).joinpath("tour.js").read_bytes(), 1)


def policy(html):
    """The page's one inline script is allowed by its hash, so no other script can run even if markup were ever injected. The
    hash is of the script as a browser sees it, newlines normalised, so a CRLF checkout (Git on Windows) is not blocked."""
    script = html.split(b"<script>", 1)[1].split(b"</script>", 1)[0].replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    digest = base64.b64encode(hashlib.sha384(script).digest()).decode()
    return f"default-src 'self'; img-src 'self' data:; font-src data:; style-src 'self' 'unsafe-inline'; script-src 'sha384-{digest}'; frame-ancestors 'none'"


class Backoff:
    """After 10 wrong tokens from one address within a minute, that address is refused until the minute is over."""

    def __init__(self, limit=10, window=60.0):
        self.limit, self.window, self.lock, self.failures = limit, window, threading.Lock(), {}

    def blocked(self, addr):
        with self.lock:
            recent = [t for t in self.failures.pop(addr, []) if time.monotonic() - t < self.window]
            if recent:
                self.failures[addr] = recent
            return len(recent) >= self.limit

    def failed(self, addr):
        with self.lock:
            self.failures.setdefault(addr, []).append(time.monotonic())


class Handler(BaseHTTPRequestHandler):
    """A loopback JSON API behind one HTML page: every answer uncached, unsniffable and under the page's CSP."""
    csp = ""

    def reply(self, status, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body, default=str).encode()
        self.send_response(status)
        for k, v in (("Content-Type", ctype), ("Content-Length", str(len(data))), ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                     ("Referrer-Policy", "no-referrer"), ("Content-Security-Policy", self.csp)):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def authorised(self, token):
        return hmac.compare_digest(self.headers.get("Authorization", "").removeprefix("Bearer ").encode(), token.encode())

    def json_body(self, limit):
        """The request's JSON object, or the (status, error) to answer instead."""
        n = content_length(self.headers)
        if n is None:
            return 400, {"error": "bad Content-Length"}
        if n > limit:
            return 413, {"error": "request too large"}
        try:
            body = json.loads(self.rfile.read(n)) if n else {}
        except (ValueError, RecursionError):
            return 400, {"error": "invalid JSON"}
        return body if isinstance(body, dict) else (400, {"error": "the body must be a JSON object"})

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def log_message(self, fmt, *args):
        log.debug(fmt, *args)



# The console access contract shared by every product console: a single-use launch ticket in the URL fragment (never sent
# to the server), redeemed once for a session token the page keeps in sessionStorage and sends as a Bearer header. No
# cookies, so a cross-site page has no credential to ride on.

LOOPBACK = {"127.0.0.1", "localhost", "::1"}
CLIENT_JS = b"""const acx = (() => {
  let token = null, noticed = false;
  try { token = sessionStorage.getItem("acx-token"); } catch (e) {}
  const ticket = location.hash.slice(1);
  async function start() {
    if (ticket) {
      history.replaceState(null, "", location.pathname);
      const r = await fetch("/api/session", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({ticket})}).catch(() => null);
      if (r && r.ok) { token = (await r.json()).token; try { sessionStorage.setItem("acx-token", token); } catch (e) {} }
    }
    if (token) { setTimeout(notice, 1500); setTimeout(notice, 20000); }  // the first look at GitHub may still be on its way
    return Boolean(token);
  }
  async function notice() {
    const u = noticed ? {} : await api("update").catch(() => ({}));
    if (!u.latest || noticed) return;
    noticed = true;
    const bar = document.createElement("div"), text = document.createElement("span"), code = document.createElement("code");
    bar.id = "acx-update"; bar.setAttribute("role", "status");
    bar.style.cssText = "position:fixed;right:16px;bottom:16px;z-index:60;max-width:min(420px,calc(100vw - 32px));padding:10px 14px;display:flex;gap:10px;align-items:center;flex-wrap:wrap;background:var(--pane,#fff);color:var(--ink,#111c26);border:1px solid var(--rule-strong,#9eabb6);font-size:14px";
    text.textContent = "Update available: " + u.latest + ".";
    code.textContent = u.command;
    bar.append(text);
    if (u.button) {
      const go = document.createElement("button"); go.type = "button"; go.textContent = "Update";
      go.onclick = async () => {
        if (!confirm("Update to " + u.latest + "? The download is checked against Acxelin's signature first; this console closes while the installer runs.")) return;
        go.disabled = true;
        text.textContent = await api("update", {}).then((r) => r.message, (e) => e.message);
      };
      bar.append(go);
    } else bar.append(code);
    const close = document.createElement("button"); close.type = "button"; close.textContent = "\\u00d7"; close.setAttribute("aria-label", "Dismiss");
    close.onclick = () => bar.remove();
    bar.append(close);
    document.body.append(bar);
  }
  async function api(path, body) {
    const r = await fetch("/api/" + path, {method: body === undefined ? "GET" : "POST", headers: {"Authorization": "Bearer " + token, "Content-Type": "application/json"},
                                           body: body === undefined ? undefined : JSON.stringify(body)});
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw Object.assign(new Error(data.error || r.statusText), {status: r.status});
    return data;
  }
  async function download(path, body) {
    const r = await fetch("/api/" + path, {method: "POST", headers: {"Authorization": "Bearer " + token, "Content-Type": "application/json"}, body: JSON.stringify(body)});
    if (!r.ok) { const data = await r.json().catch(() => ({})); throw Object.assign(new Error(data.error || r.statusText), {status: r.status}); }
    const name = ((r.headers.get("Content-Disposition") || "").match(/filename="([^"]+)"/) || [])[1] || "download";
    const url = URL.createObjectURL(await r.blob());
    const a = document.createElement("a"); a.href = url; a.download = name; document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    return name;
  }
  return {start, api, download};
})();
"""


def with_client(html):
    """Put the shared session code at the start of the page's one inline script, so the page's CSP hash covers it."""
    return html.replace(b"<script>", b"<script>\n" + CLIENT_JS, 1)


class Sessions:
    """Launch tickets (single use, short lived) and the session tokens they are redeemed for."""

    def __init__(self, ticket_ttl=300.0, automation_token=None):
        self.ticket_ttl, self.lock, self.tickets, self.tokens = ticket_ttl, threading.Lock(), {}, set()
        if automation_token:
            self.tokens.add(automation_token)

    def ticket(self):
        code, now = secrets.token_urlsafe(32), time.monotonic()
        with self.lock:
            self.tickets = {k: t for k, t in self.tickets.items() if t > now} | {code: now + self.ticket_ttl}
        return code

    def redeem(self, code):
        with self.lock:
            if not isinstance(code, str) or self.tickets.pop(code, 0) <= time.monotonic():
                return None
            token = secrets.token_urlsafe(32)
            self.tokens.add(token)
        return token

    def authorised(self, header):
        given = (header or "").removeprefix("Bearer ").encode()
        with self.lock:
            tokens = list(self.tokens)
        return bool(given) and any(hmac.compare_digest(given, t.encode()) for t in tokens)


def refusal(headers, method=None, path=None):
    """The status that refuses this request before authentication, or None: loopback Host only (any port, so SSH forwards
    work, while DNS-rebinding names are refused), a same-origin Origin when present, and no fetch from another site or another
    local port (same-site). The one exception is opening the page itself in a tab (GET /, a top-level navigation): the
    owner-only launch page is a file:// page, so the browser calls that navigation cross-site. The page holds no secret and
    every API call still has to be same-origin and carry a session token."""
    host = headers.get("Host") or ""
    name = host[1:].split("]")[0] if host.startswith("[") else host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    if name not in LOOPBACK:
        return 421
    opening = (method == "GET" and path == "/" and headers.get("Sec-Fetch-Mode") == "navigate"
               and headers.get("Sec-Fetch-Dest") == "document")
    sites = ("same-origin", "none", "cross-site", "same-site") if opening else ("same-origin", "none")
    if headers.get("Origin") not in (None, f"http://{host}") or headers.get("Sec-Fetch-Site") not in (None, *sites):
        return 403
    return None


class Download:
    """A route's answer that the browser saves as a file instead of reading as JSON."""

    def __init__(self, name, data, content_type="application/octet-stream"):
        self.name = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in name) or "download"
        self.data, self.content_type = data, content_type


class App:
    """One product console: its page, its routes {(method, path): handler(body) -> (status, json)} and its sessions."""

    def __init__(self, html, routes, sessions=None, body_limit=1 << 17, limits=None):
        self.html, self.body_limit, self.limits = with_client(html), body_limit, limits or {}
        self.routes = {("GET", "/api/update"): lambda _: (200, {}), **routes}  # no update known until a product offers its Notice
        self.sessions = sessions or Sessions()
        self.automation = None  # the token in console.token, once start() has it: /api/hello proves this console holds it

    def offer(self, notice):
        """Show an update.Notice in the page's corner, with its Update button."""
        self.routes = {**self.routes, ("GET", "/api/update"): notice.status, ("POST", "/api/update"): notice.start}
        return self


class LoopbackServer(ThreadingHTTPServer):
    """No SO_REUSEADDR on Windows, where it lets another program bind a port in use and take its connections; there the
    port is held with SO_EXCLUSIVEADDRUSE instead. None on macOS either, where it lets a 0.0.0.0 console start beside a
    127.0.0.1 listener on the same port and never see a loopback connection."""
    allow_reuse_address = os.name != "nt" and sys.platform != "darwin"

    def server_bind(self):
        if os.name == "nt":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def serve(app, listen=("127.0.0.1", 0)):
    backoff = Backoff()

    class Console(Handler):
        csp, timeout = policy(app.html), HTTP_IDLE

        def send_file(self, status, d):
            self.send_response(status)
            for k, v in (("Content-Type", d.content_type), ("Content-Length", str(len(d.data))), ("Cache-Control", "no-store"),
                         ("Content-Disposition", f'attachment; filename="{d.name}"'), ("X-Content-Type-Options", "nosniff")):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(d.data)

        def log_request(self, code="-", size="-"):
            path = self.path.split("?")[0].split("#")[0].replace("\r", "").replace("\n", "")
            log.info("%s %s %s", self.command, path, code)

        def log_message(self, fmt, *args):
            pass  # the default line holds the full request target; log_request above records it without query or fragment

        def route(self, method):
            path = self.path.split("?")[0]
            status = refusal(self.headers, method, path)
            if status:
                return self.reply(status, {"error": "wrong host" if status == 421 else "requests from other sites are refused"})
            if method == "GET" and path == "/":
                return self.reply(200, app.html, "text/html; charset=utf-8")
            if not path.startswith("/api/"):
                return self.reply(404, {"error": "not found"})
            # Only a presented credential that is wrong counts towards the lockout, and a valid session is never locked out,
            # so requests another page can make without a credential cannot shut the real user out.
            if method == "POST" and path == "/api/hello":
                body = self.json_body(256)
                nonce = body.get("nonce") if isinstance(body, dict) else None
                if not (app.automation and isinstance(nonce, str) and 16 <= len(nonce) <= 128):
                    return self.reply(400, {"error": "no such console"})
                return self.reply(200, {"proof": proof(app.automation, nonce, self.server.server_address[1])})
            addr = self.client_address[0]
            locked = {"error": "too many wrong attempts; wait a minute"}
            if method == "POST" and path == "/api/session":
                body = self.json_body(app.body_limit)
                if not isinstance(body, dict):
                    return self.reply(*body)
                ticket = body.get("ticket")
                if not isinstance(ticket, str) or not ticket:
                    return self.reply(401, {"error": "this link was already used or has expired; open the console again"})
                if backoff.blocked(addr):
                    return self.reply(429, locked)
                token = app.sessions.redeem(ticket)
                if not token:
                    backoff.failed(addr)
                    return self.reply(401, {"error": "this link was already used or has expired; open the console again"})
                return self.reply(200, {"token": token})
            credential = self.headers.get("Authorization")
            if not app.sessions.authorised(credential):
                if credential and backoff.blocked(addr):
                    return self.reply(429, locked)
                if credential:
                    backoff.failed(addr)
                self.close_connection = True  # its body is never read
                return self.reply(401, {"error": "sign in again: open the console from its command"})
            body = self.json_body(app.limits.get((method, path), app.body_limit))  # only a signed-in caller's body is read
            if not isinstance(body, dict):
                return self.reply(*body)
            if method == "POST" and path == "/api/ticket":
                return self.reply(200, {"ticket": app.sessions.ticket()})
            handler = app.routes.get((method, path))
            if not handler:
                return self.reply(404, {"error": "not found"})
            try:
                status, answer = handler(body)
                if isinstance(answer, Download):
                    return self.send_file(status, answer)
                return self.reply(status, answer)
            except ValueError as e:
                return self.reply(400, {"error": str(e)})
            except ConnectionError:  # the browser moved on (another tab, a reload) before the answer: nothing went wrong
                log.debug("%s: the browser closed the connection before the answer", getattr(handler, "__name__", "route"))
            except Exception as e:  # noqa: BLE001 - the message may hold paths or data: log the route's own name and the type only
                log.error("%s failed: %s", getattr(handler, "__name__", "route"), type(e).__name__)
                return self.reply(500, {"error": "the console hit an unexpected error; try again, and check its terminal if it repeats"})

    server = LoopbackServer(listen, Console)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def launch_page(url, folder):
    """The file:// address of an owner-only page in `folder` that forwards to `url`: a URL handed to a browser is on its
    command line, which every user of this machine can read, so the launch ticket travels in a file only this user can open."""
    import html
    from pathlib import Path
    from .files import write
    page = Path(folder).resolve() / "console-launch.html"
    write(page, f'<!doctype html><meta http-equiv="refresh" content="0;url={html.escape(url)}"><title>Opening the console</title>'.encode(), secret=True)
    return page.as_uri()


def open_in_browser(url, folder):
    import webbrowser
    return webbrowser.open(launch_page(url, folder))


def link(sessions, port, tty=None):
    """Print a launch address for this console, but only to an interactive terminal (never into a log)."""
    if not (sys.stdout.isatty() if tty is None else tty):
        return None
    url = f"http://127.0.0.1:{port}/#{sessions.ticket()}"
    print(url)
    return url


def new_automation_token(path):
    """A long-lived token for scripts, written owner-only."""
    from .files import write
    token = secrets.token_urlsafe(32)
    write(path, (token + "\n").encode(), secret=True)
    return token


class AlreadyRunning(Exception):
    """This home's console is already serving on `port`: open that one instead of starting a second."""

    def __init__(self, port):
        super().__init__(f"the console is already running on port {port}")
        self.port = port


def proof(token, nonce, port):
    """What only the console holding `token` and listening on `port` can answer to `nonce`: bound to the port, so another program
    on another port cannot pass on the real console's answer."""
    return hmac.new(token.encode(), f"{nonce}:{port}".encode(), hashlib.sha384).hexdigest()


def _ticket(port, token):
    """A launch ticket from the console on `port`, once it has proved it holds `token`: any program can listen on a loopback port,
    and the token goes only to this home's console."""
    import urllib.request
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # the token never goes through a proxy
    nonce = secrets.token_urlsafe(32)
    hello = urllib.request.Request(f"http://127.0.0.1:{port}/api/hello", json.dumps({"nonce": nonce}).encode(), {"Content-Type": "application/json"})
    answer = json.loads(direct.open(hello, timeout=5).read())
    if not (isinstance(answer, dict) and hmac.compare_digest(str(answer.get("proof")), proof(token, nonce, port))):
        raise OSError(f"port {port} is held by another program, not this console")
    req = urllib.request.Request(f"http://127.0.0.1:{port}/api/ticket", b"{}", {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    return json.loads(direct.open(req, timeout=5).read())["ticket"]


def _recorded(home):
    try:
        return int((Path(home) / "console.port").read_text().strip())
    except (OSError, ValueError):
        return None


def start(app, home, port=8900, host="127.0.0.1"):
    """Serve `app` on loopback. The automation token lives in `home`/console.token (made once, owner-only), so
    `acxelin-<product> console link` from another process can ask this one for a launch ticket.
    A customer never chooses a port: if this home's console already runs, AlreadyRunning names its port; if another program
    holds the port, the console takes the next free one (then any) and records where it is in console.port.
    In a container (`host` 0.0.0.0, so a port published to the host's loopback reaches it) the port stays fixed, because the
    published port points at it; the Host check still refuses every request that does not name a loopback host."""
    from .files import write
    token_file = Path(home) / "console.token"
    Path(home).mkdir(parents=True, exist_ok=True)
    token = token_file.read_text().strip() if token_file.exists() else new_automation_token(token_file)
    app.sessions.tokens.add(token)
    app.automation = token
    try:
        server = serve(app, (host, port))
    except OSError:
        if host != "127.0.0.1":
            raise
        for running in dict.fromkeys(p for p in (_recorded(home), port) if p):
            try:
                _ticket(running, token)
            except (OSError, ValueError, KeyError):
                continue
            raise AlreadyRunning(running) from None
        server = None
        for candidate in [*range(port + 1, port + 20), 0] if port else [0]:
            try:
                server = serve(app, (host, candidate))
                break
            except OSError:
                continue
        if server is None:
            raise
    write(Path(home) / "console.port", f"{server.server_address[1]}\n".encode(), secret=True)
    return server


def reopen(port, home, open_browser=True):
    """Sign this browser in to the console already running on `port`, or print where it is."""
    token = (Path(home) / "console.token").read_text().strip()
    url = f"http://127.0.0.1:{port}/#{_ticket(port, token)}"
    if open_browser and open_in_browser(url, home):
        print(f"The console was already running; it is open in your browser (http://127.0.0.1:{port}).")
    elif sys.stdout.isatty():
        print(url)
    else:
        print(f"The console is already running on http://127.0.0.1:{port}.")
    return 0


def link_running(port, home, tty=None):
    """Ask the console running on `port`, or where it moved to (console.port), for a launch ticket and print its address
    (interactive terminals only)."""
    if not (sys.stdout.isatty() if tty is None else tty):
        return None
    token = (Path(home) / "console.token").read_text().strip()
    error = None
    for candidate in dict.fromkeys(p for p in (port, _recorded(home)) if p):
        try:
            url = f"http://127.0.0.1:{candidate}/#{_ticket(candidate, token)}"
        except (OSError, ValueError, KeyError) as e:
            error = e
            continue
        print(url)
        return url
    raise error or OSError("no console is running")
