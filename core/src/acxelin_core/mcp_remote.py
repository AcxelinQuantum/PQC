"""Customer-hosted MCP over HTTPS with an external OAuth resource authority."""

import asyncio
import base64
import hashlib
import json
import os
import re
import threading
import time
import tomllib
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote_plus, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .mcp_support import stdio_server, verdict

SCOPE = "mcp:read"
INTROSPECTIONS, ATTEMPTS, CALLS, SKEW = 16, 30, 8, 60
DEADLINE = 8  # seconds for a whole introspection exchange, however slowly the reply arrives
peer = ContextVar("peer", default="")


@dataclass(frozen=True)
class Settings:
    resource: str
    issuer: str
    introspection: str
    client_id: str
    secret: str = field(repr=False)
    workspaces: dict
    port: int
    certificate: Path | None = None
    key: Path | None = None


def https_url(value):
    parsed = urlsplit(value) if isinstance(value, str) and len(value) <= 2048 else None
    if not parsed or parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Configure exact HTTPS URLs for the resource and authorization server.")
    return parsed


def owner_only(status):
    if os.name != "nt" and status.st_mode & 0o077:
        raise ValueError("The introspection secret and TLS key must be readable by their owner only.")


def load(path):
    path = Path(path).resolve()
    with path.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("Remote configuration exceeds its size limit.")
    settings = tomllib.loads(raw.decode("utf-8"))
    if set(settings) != {"resource", "issuer", "introspection", "client_id", "secret_file",
                        "workspaces", "port", "certificate", "key"}:
        raise ValueError("Missing or unknown remote configuration field.")
    resource = https_url(settings["resource"])
    issuer = https_url(settings["issuer"])
    introspection = https_url(settings["introspection"])
    if issuer.netloc.lower() != introspection.netloc.lower():
        raise ValueError("Introspection must use the configured issuer's HTTPS authority.")
    if resource.path != "/mcp" or type(settings["port"]) is not int or not 1 <= settings["port"] <= 65535:
        raise ValueError("Configure the /mcp resource and a valid local HTTPS port.")
    identity = settings["client_id"]
    if not isinstance(identity, str) or not 1 <= len(identity) <= 256:
        raise ValueError("Configure the OAuth introspection client ID.")
    workspace_root = path.parent / "workspaces"
    accounts = settings["workspaces"]
    if not isinstance(accounts, dict) or not 1 <= len(accounts) <= 100:
        raise ValueError("Configure the subject to workspace mapping.")
    workspaces = {}
    for subject, alias in accounts.items():
        if not 1 <= len(subject) <= 256 or not isinstance(alias, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", alias):
            raise ValueError("Invalid subject or workspace alias.")
        location = workspace_root / alias
        if location.resolve() != location or not location.is_dir() or location.resolve() in workspaces.values():
            raise ValueError("Each OAuth subject needs its own existing local workspace.")
        workspaces[subject] = location

    def local_file(name):
        value = settings[name]
        if not isinstance(value, str) or not value:
            raise ValueError("Configure the local certificate, key and secret files.")
        return (path.parent / value).resolve()

    owner_only(os.stat(local_file("key")))
    with local_file("secret_file").open("r", encoding="utf-8") as stream:
        owner_only(os.fstat(stream.fileno()))
        secret = stream.read(4097).strip()
    if not secret or len(secret) > 4096:
        raise ValueError("Invalid introspection client secret file.")
    canonical = resource._replace(netloc=authority(resource.netloc)).geturl()  # tokens and clients name it without :443
    return Settings(canonical, settings["issuer"], settings["introspection"], identity, secret, workspaces,
                    settings["port"], local_file("certificate"), local_file("key"))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def introspect(settings, token):
    credentials = base64.b64encode(f"{quote_plus(settings.client_id)}:{quote_plus(settings.secret)}".encode()).decode("ascii")
    body = urlencode({"token": token, "token_type_hint": "access_token"}).encode("ascii")
    request = Request(settings.introspection, body, {"Authorization": "Basic " + credentials, "Accept": "application/json",
                                                    "Content-Type": "application/x-www-form-urlencoded"})
    deadline = time.monotonic() + DEADLINE
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=4) as response:
            data = b""
            while len(data) <= 32768:
                if time.monotonic() > deadline:
                    return None
                chunk = response.read1(4096)
                if not chunk:
                    break
                data += chunk
        return json.loads(data) if len(data) <= 32768 else None
    except Exception:  # any malformed, slow or failed exchange is simply no valid token: never a 500
        return None


def token_claims(settings, data, token):
    from mcp.server.auth.provider import AccessToken

    if not isinstance(data, dict) or data.get("active") is not True or data.get("iss") != settings.issuer:
        return None
    aud = data.get("aud")
    audiences = aud if isinstance(aud, list) else [aud]
    now = int(time.time())
    if settings.resource not in audiences or type(data.get("exp")) is not int or data["exp"] <= now:
        return None
    if any(key in data and (type(data[key]) is not int or data[key] > now + SKEW) for key in ("nbf", "iat")):
        return None
    subject, client = data.get("sub"), data.get("client_id")
    if not isinstance(subject, str) or subject not in settings.workspaces or not isinstance(client, str) or not 1 <= len(client) <= 256:
        return None
    scopes = data.get("scope", "")
    if not isinstance(scopes, str):
        return None
    return AccessToken(token=token, client_id=client, scopes=scopes.split(), expires_at=data["exp"],
                       resource=settings.resource, subject=subject, claims={"iss": settings.issuer})


def authority(value):
    """A host[:port] as clients send it: lower case, without HTTPS's default port."""
    value = value.lower()
    return value[:-4] if value.endswith(":443") else value


class Boundary:
    def __init__(self, app, resource):
        self.app = app
        parsed = https_url(resource)
        self.host = authority(parsed.netloc)
        self.origin = "https://" + self.host

    async def __call__(self, scope, receive, send):
        from starlette.datastructures import Headers
        from starlette.responses import JSONResponse

        if scope["type"] == "http":
            peer.set((scope.get("client") or ("",))[0])
            headers = Headers(scope=scope)
            hosts, origins = headers.getlist("host"), headers.getlist("origin")
            origins = ["https://" + authority(o[8:]) if o.lower().startswith("https://") else o for o in origins]
            status = (421 if len(hosts) != 1 or authority(hosts[0]) != self.host else
                      403 if origins and origins != [self.origin] else
                      400 if scope["scheme"] != "https" else None)
            if status is not None:
                await JSONResponse({"error": "Invalid MCP transport, host or origin."}, status_code=status)(scope, receive, send)
                return
        await self.app(scope, receive, send)


def build(settings, name, specs, product, lookup=None, **server_info):
    from mcp.server.auth.middleware.auth_context import AuthContextMiddleware, get_access_token
    from mcp.server.auth.middleware.bearer_auth import BearerAuthBackend, RequireAuthMiddleware
    from mcp.server.auth.routes import build_resource_metadata_url, create_protected_resource_routes
    from mcp.server.auth.settings import AuthSettings
    from mcp.server.streamable_http_manager import StreamableHTTPASGIApp, StreamableHTTPSessionManager
    from starlette.applications import Starlette
    from starlette.middleware import Middleware
    from starlette.middleware.authentication import AuthenticationMiddleware
    from starlette.routing import Route

    capacity, calls = asyncio.Semaphore(INTROSPECTIONS), threading.BoundedSemaphore(CALLS)
    valid, known, refused, attempts = {}, {}, {}, {}

    def remember(table, key, value, until):
        if key not in table and len(table) >= 1024:
            for old in [old for old, entry in table.items() if entry[1] <= time.time()] or [next(iter(table))]:
                del table[old]
        table[key] = (value, until)

    def recall(table, key):
        entry = table.get(key)
        return entry[0] if entry and entry[1] > time.time() else None

    def admitted(address):
        count, until = attempts.get(address, (0, 0))
        if until <= time.time():
            count, until = 0, time.time() + 60
        remember(attempts, address, count + 1, until)
        return count < ATTEMPTS

    class Verifier:
        async def verify_token(self, token):
            if not 1 <= len(token) <= 8192 or any(ord(c) < 33 or ord(c) > 126 for c in token):
                return None
            key = hashlib.sha384(token.encode("ascii")).digest()
            if recall(refused, key):
                return None
            if capacity.locked() or not admitted(peer.get()):
                cached = recall(valid, key)
                if cached:
                    return token_claims(settings, cached, token)
                if not recall(known, key):  # an unknown token waits for the budget; a known one is rechecked regardless
                    return None
            try:
                async with capacity:
                    data = await asyncio.wait_for(asyncio.to_thread(lookup or (lambda value: introspect(settings, value)), token),
                                                  DEADLINE + 2)
            except asyncio.TimeoutError:
                return None
            claims = token_claims(settings, data, token)
            valid.pop(key, None)
            if claims:
                remember(valid, key, data, min(claims.expires_at, time.time() + 60))
                remember(known, key, True, claims.expires_at)
            else:
                known.pop(key, None)
                if isinstance(data, dict):
                    remember(refused, key, True, time.time() + 30)
            return claims

    def invoke(name, args):
        token = get_access_token()
        home = settings.workspaces.get(token.subject) if token else None
        if name not in specs or home is None or home.resolve() != home:
            return verdict("DENIED", "The tool or workspace is outside access scope.")
        if not calls.acquire(blocking=False):
            return verdict("RATE_LIMITED", "Too many tool calls are running.")
        try:
            return product(home, name, args)
        finally:
            calls.release()

    oauth = {"securitySchemes": [{"type": "oauth2", "scopes": [SCOPE]}]}
    server = stdio_server(name, {tool: spec | {"meta": oauth} for tool, spec in specs.items()}, invoke, **server_info)
    manager = StreamableHTTPSessionManager(app=server, json_response=True, stateless=True)
    auth = AuthSettings(resource_server_url=settings.resource, issuer_url=settings.issuer, validate_token_resource=True)
    resource, issuer = auth.resource_server_url, auth.issuer_url
    transport = RequireAuthMiddleware(StreamableHTTPASGIApp(manager), [SCOPE], build_resource_metadata_url(resource))

    @asynccontextmanager
    async def lifespan(app):
        async with manager.run():
            yield

    # Tokens are checked on /mcp only: the public metadata never spends an introspection.
    authenticated = AuthenticationMiddleware(AuthContextMiddleware(transport), backend=BearerAuthBackend(Verifier(), resource_server_url=resource))
    routes = [Route("/mcp", authenticated)]
    routes += create_protected_resource_routes(resource, [issuer], [SCOPE])
    return Starlette(routes=routes, lifespan=lifespan, middleware=[Middleware(Boundary, resource=settings.resource)])


def serve(settings, name, specs, product, **server_info):
    from uvicorn import run

    app = build(settings, name, specs, product, **server_info)
    run(app, host="127.0.0.1", port=settings.port, ssl_certfile=str(settings.certificate),
        ssl_keyfile=str(settings.key), access_log=False, proxy_headers=False)
