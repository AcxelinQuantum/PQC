"""Shared controls for local MCP servers."""

import hashlib
import hmac
import json
import logging
import secrets
import time
import unicodedata
from pathlib import Path

from .files import append, locked, write

MAX_PAGE = 100


def untrusted(value, source):
    raw = str(value)
    cleaned = "".join(c if not unicodedata.category(c).startswith("C") else " " for c in raw[:256])
    return {"text": cleaned, "untrusted": True, "source": source, "truncated": len(raw) > len(cleaned)}


def verdict(code, message, **data):
    return {"verdict": code, "summary": f"{code}: {message}", **data}


class Pager:
    """Signed page cursors. With key_file the key lives in an owner-only file, so a cursor survives a server restart."""

    def __init__(self, key_file=None):
        self.key = None
        if key_file is not None:
            key_file = Path(key_file)
            try:
                raw = key_file.read_bytes() if key_file.is_file() and not key_file.is_symlink() else b""
            except OSError:
                raw = b""
            self.key = raw if len(raw) == 48 else None
            if self.key is None:
                self.key = secrets.token_bytes(48)
                write(key_file, self.key, secret=True)
        self.key = self.key or secrets.token_bytes(48)

    def _signature(self, query, offset):
        return hmac.new(self.key, f"{offset}:{query}".encode(), hashlib.sha384).hexdigest()

    def page(self, items, query, cursor=None, size=25):
        if type(size) is not int or not 1 <= size <= MAX_PAGE:
            raise ValueError("Invalid page size")
        offset = 0
        if cursor is not None:
            if not isinstance(cursor, str) or len(cursor) > 120:
                raise Refused("stale_cursor")
            token, _, signature = cursor.partition(".")
            if not token.isascii() or not token.isdecimal() or not signature.isascii():
                raise Refused("stale_cursor")
            offset = int(token)
            if offset >= len(items) or not hmac.compare_digest(signature, self._signature(query, offset)):
                raise Refused("stale_cursor")
        end = min(len(items), offset + size)
        return {"items": items[offset:end], "total": len(items),
                "next_cursor": f"{end}.{self._signature(query, end)}" if end < len(items) else None}


REFUSALS = {
    "unknown_id": "That ID is not configured here; list the configured IDs first.",
    "out_of_scope": "That target is outside the operator's configured scope.",
    "malformed": "The arguments do not match the tool's declared fields.",
    "needs_approval": ("A person must approve this first: on the operator's machine they run "
                       "`acxelin-qverify challenge-approve TARGET_ID`, then ask again. Approvals expire and count runs."),
    "stale_cursor": "That page cursor has expired or belongs to another query; call again without a cursor.",
    "cooldown": "That target is in its one-minute cooldown after the last test; wait a minute, then ask again.",
    "scope_invalid": "The operator's Challenge scope file has an error; the operator must fix it, then ask again.",
    "busy": "Another scan or check is still running here; wait for it to finish, then ask again.",
}


class Refused(ValueError):
    """A refusal an assistant can act on: one of REFUSALS, in fixed words, never echoing what it sent."""

    def __init__(self, reason, expected=(), detail=None):
        if reason not in REFUSALS:
            raise ValueError(f"unknown refusal reason {reason!r}")
        super().__init__(REFUSALS[reason])
        self.reason, self.expected = reason, list(expected)  # the tool's own declared fields, never what was sent
        self.detail = detail  # for the operator's command line only; an MCP client gets the fixed words


class Gate:
    def __init__(self, audit, limit=30, window=60, budget=None):
        """`budget` names a separate count in the same audit log, so cheap reads need not share a budget with costly calls."""
        self.audit = audit
        self.limit = limit
        self.window = window
        self.state = audit.with_suffix(f".{budget}.rate" if budget else ".rate")

    def _audit(self, call_id, name, action):
        self.audit.parent.mkdir(parents=True, exist_ok=True)
        if self.audit.is_symlink() or (self.audit.exists() and not self.audit.is_file()):
            raise OSError("Audit log must be a regular file")
        append(self.audit, json.dumps({"id": call_id, "tool": name, "action": action, "time": time.time()}))

    def _admit(self, call_id, name):
        self.audit.parent.mkdir(parents=True, exist_ok=True)
        with locked(self.audit.parent, ".mcp-audit.lock"):
            if self.state.is_symlink():
                raise OSError("Rate state must be a regular file")
            now = time.time()
            try:
                raw = self.state.read_text(encoding="utf-8")
                recent = [stamp for stamp in json.loads(raw) if stamp >= now - self.window]
            except FileNotFoundError:
                recent = []
            except (ValueError, TypeError) as error:
                raise OSError("Rate state could not be read") from error
            if len(recent) >= self.limit:
                self._audit(call_id, name, "RATE_LIMITED")
                return max(1, int(sorted(recent)[-self.limit] + self.window - now) + 1)  # seconds until a slot frees
            write(self.state, json.dumps(recent + [now]).encode(), secret=True)
            self._audit(call_id, name, "STARTED")
            return 0

    def call(self, name, operation):
        call_id = secrets.token_hex(8)
        try:
            wait = self._admit(call_id, name)
            if wait:
                return verdict("RATE_LIMITED", f"Tool call budget exhausted; try again in {wait} s.", audit_id=call_id, retry_after=wait)
            try:
                result = operation()
            except Refused as e:
                result = verdict("DENIED", REFUSALS[e.reason], reason=e.reason, **({"expected_fields": e.expected} if e.expected else {}))
            except ValueError:
                result = verdict("DENIED", "Invalid, stale or unauthorized tool input.", reason="invalid")
            except Exception:
                result = verdict("ERROR", "The operation could not be completed.")
            with locked(self.audit.parent, ".mcp-audit.lock"):
                self._audit(call_id, name, result["verdict"])
            return result | {"audit_id": call_id}
        except OSError:
            return verdict("ERROR", "The audit log is unavailable.")


def stdio_server(name, tool_specs, invoke, instructions=None, version="", title=None, website_url=None):
    from mcp.server import Server
    from mcp.types import CallToolResult, TextContent, Tool

    tools = [Tool(name=tool, **spec) for tool, spec in tool_specs.items()]

    async def list_tools(ctx, params):
        from mcp.types import ListToolsResult
        return ListToolsResult(tools=tools)

    async def call_tool(ctx, params):
        import asyncio
        payload = await asyncio.to_thread(invoke, params.name, params.arguments or {})
        return CallToolResult(
            content=[TextContent(type="text", text=payload["summary"]),
                     TextContent(type="text", text=json.dumps(payload, ensure_ascii=True))],
            structured_content=payload,
            is_error=payload["verdict"] in {"DENIED", "RATE_LIMITED", "ERROR"},
        )

    logging.getLogger("mcp").setLevel(logging.CRITICAL)
    return Server(name, version=version, title=title, instructions=instructions, website_url=website_url,
                  on_list_tools=list_tools, on_call_tool=call_tool)


def run_stdio(server):
    import asyncio

    from mcp.server.stdio import stdio_server as transport

    async def run():
        async with transport() as (reader, writer):
            await server.run(reader, writer, server.create_initialization_options())

    asyncio.run(run())
