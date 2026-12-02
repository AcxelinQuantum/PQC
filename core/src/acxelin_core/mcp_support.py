"""Shared controls for local MCP servers."""

import hashlib
import hmac
import json
import logging
import secrets
import time
import unicodedata
from dataclasses import dataclass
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


@dataclass(frozen=True)
class Annotations:
    """A tool's hints for clients and connector directories, without importing the MCP SDK."""
    title: str
    read_only_hint: bool
    destructive_hint: bool
    idempotent_hint: bool
    open_world_hint: bool

    def wire(self):
        return {"title": self.title, "readOnlyHint": self.read_only_hint, "destructiveHint": self.destructive_hint,
                "idempotentHint": self.idempotent_hint, "openWorldHint": self.open_world_hint}


HANDSHAKE_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")


def _result(payload):
    text = json.dumps(payload, ensure_ascii=True, default=str)
    return {"content": [{"type": "text", "text": payload["summary"]}, {"type": "text", "text": text}],
            "structuredContent": json.loads(text), "isError": payload["verdict"] in {"DENIED", "RATE_LIMITED", "ERROR"}}


class StdioServer:
    """A local MCP server over stdio in the standard library only: the initialize handshake, tools/list and tools/call. The
    SDK took 600 modules to import, which on Windows, with Defender scanning each file, took longer than clients wait."""

    def __init__(self, name, tool_specs, invoke, instructions=None, version="", title=None, website_url=None):
        self.name, self.invoke, self.instructions, self.version, self.title, self.website_url = name, invoke, instructions, version, title, website_url
        self.tools = []
        for tool, spec in tool_specs.items():
            entry = {"name": tool, "description": spec.get("description", ""), "inputSchema": spec.get("input_schema", {"type": "object"})}
            if spec.get("title"):
                entry["title"] = spec["title"]
            if spec.get("annotations"):
                entry["annotations"] = spec["annotations"].wire()
            self.tools.append(entry)

    def initialize(self, params):
        asked = params.get("protocolVersion") if isinstance(params, dict) else None
        info = {"name": self.name, "version": self.version} | ({"title": self.title} if self.title else {}) | (
            {"websiteUrl": self.website_url} if self.website_url else {})
        return {"protocolVersion": asked if asked in HANDSHAKE_VERSIONS else HANDSHAKE_VERSIONS[-1],
                "capabilities": {"tools": {"listChanged": False}}, "serverInfo": info} | (
            {"instructions": self.instructions} if self.instructions else {})

    def call(self, params):
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            raise ValueError("tools/call needs a tool name")
        arguments = params.get("arguments")
        return _result(self.invoke(params["name"], arguments if isinstance(arguments, dict) else {}))

    def answer(self, message):
        """The reply to one parsed message, or None for a notification."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
            return {"jsonrpc": "2.0", "id": message.get("id") if isinstance(message, dict) else None,
                    "error": {"code": -32600, "message": "Invalid request"}}
        if "id" not in message:
            return None
        method, ident = message["method"], message["id"]
        handlers = {"initialize": self.initialize, "ping": lambda _: {}, "tools/list": lambda _: {"tools": self.tools},
                    "tools/call": self.call}
        if method not in handlers:
            return {"jsonrpc": "2.0", "id": ident, "error": {"code": -32601, "message": f"Method not found: {method}"}}
        try:
            return {"jsonrpc": "2.0", "id": ident, "result": handlers[method](message.get("params"))}
        except ValueError as e:
            return {"jsonrpc": "2.0", "id": ident, "error": {"code": -32602, "message": str(e)}}
        except Exception:  # noqa: BLE001 - a tool's own failure is already a verdict; this one is the server's
            return {"jsonrpc": "2.0", "id": ident, "error": {"code": -32603, "message": "Internal error"}}


def stdio_server(name, tool_specs, invoke, instructions=None, version="", title=None, website_url=None):
    return StdioServer(name, tool_specs, invoke, instructions, version, title, website_url)


def sdk_server(name, tool_specs, invoke, instructions=None, version="", title=None, website_url=None):
    """The same tools as an MCP SDK server, for the remote (HTTPS) transport."""
    from mcp.server import Server
    from mcp.types import CallToolResult, TextContent, Tool, ToolAnnotations

    def spec_for(spec):
        notes = spec.get("annotations")
        return spec | ({"annotations": ToolAnnotations(**vars(notes))} if isinstance(notes, Annotations) else {})

    tools = [Tool(name=tool, **spec_for(spec)) for tool, spec in tool_specs.items()]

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


def run_stdio(server, stdin=None, stdout=None):
    """Serve newline-delimited JSON-RPC on stdin and stdout. Tool calls run on threads, so a long scan does not hold up a
    ping or a listing; each reply is written whole on one line. Ends when stdin closes and the calls in flight are done."""
    import sys
    import threading
    from concurrent.futures import ThreadPoolExecutor

    reader, writer, lock = stdin or sys.stdin.buffer, stdout or sys.stdout.buffer, threading.Lock()

    def send(reply):
        if reply is not None:
            data = json.dumps(reply, ensure_ascii=True).encode() + b"\n"
            with lock:
                writer.write(data)
                writer.flush()

    with ThreadPoolExecutor(max_workers=8) as pool:
        for line in reader:
            if not line.strip():
                continue
            try:
                message = json.loads(line)
            except (ValueError, RecursionError):
                send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                continue
            if isinstance(message, dict) and message.get("method") == "tools/call" and "id" in message:
                pool.submit(lambda m=message: send(server.answer(m)))
            else:
                send(server.answer(message))
