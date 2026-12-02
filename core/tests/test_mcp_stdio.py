"""The local stdio MCP server is standard-library only: importing the MCP SDK cost 600 modules, 23 to 41 seconds on a
Windows PC with Defender, longer than Codex waits. The SDK's own client still drives it, so the protocol is checked."""
import asyncio
import json
import subprocess
import sys
import textwrap

import pytest

SERVER = textwrap.dedent("""
    import sys
    from acxelin_core.mcp_support import Annotations, run_stdio, stdio_server, verdict
    schema = {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"], "additionalProperties": False}
    specs = {"echo": {"title": "Echo", "description": "Echo the text back.", "input_schema": schema,
                      "annotations": Annotations(title="Echo", read_only_hint=True, destructive_hint=False, idempotent_hint=True,
                                                 open_world_hint=False)}}
    def invoke(tool, args):
        if sys.argv[1:] == ["count"]:
            print(sorted(m for m in sys.modules if m == "mcp" or m.startswith("mcp.")), file=sys.stderr)
        return verdict("OK", "echoed", text=args.get("text")) if tool == "echo" else verdict("DENIED", "unknown tool")
    run_stdio(stdio_server("Example", specs, invoke, instructions="Use for example checks.", version="1.2.3",
                           title="Acxelin Example", website_url="https://acxelinquantum.github.io/PQC/"))
""")


@pytest.fixture
def script(tmp_path):
    path = tmp_path / "server.py"
    path.write_text(SERVER, encoding="utf-8")
    return path


def test_the_sdk_client_lists_and_calls_tools(script):
    pytest.importorskip("mcp")
    from mcp import Client
    from mcp.client.stdio import StdioServerParameters

    async def exercise():
        async with Client(StdioServerParameters(command=sys.executable, args=[str(script)]), read_timeout_seconds=20) as client:
            info = client.session.initialize_result
            assert info.server_info.name == "Example" and info.server_info.version == "1.2.3" and info.instructions == "Use for example checks."
            tools = (await client.list_tools()).tools
            assert [t.name for t in tools] == ["echo"] and tools[0].annotations.read_only_hint is True and tools[0].title == "Echo"
            ok = await client.call_tool("echo", {"text": "hello"})
            assert ok.structured_content == {"verdict": "OK", "summary": "OK: echoed", "text": "hello"} and not ok.is_error
            assert ok.content[0].text == "OK: echoed"
            denied = await client.call_tool("nope", {})
            assert denied.is_error and denied.structured_content["verdict"] == "DENIED"

    asyncio.run(exercise())


def exchange(script, *lines, args=()):
    p = subprocess.run([sys.executable, str(script), *args], input="".join(line + "\n" for line in lines), capture_output=True,
                       text=True, encoding="utf-8", timeout=60)
    return [json.loads(line) for line in p.stdout.splitlines()], p.stderr


INIT = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                   "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}})


def test_broken_and_unknown_requests_get_json_rpc_errors_not_a_crash(script):
    replies, _ = exchange(script, "{not json", json.dumps({"jsonrpc": "2.0", "id": 2, "method": "server/discover"}),
                          json.dumps([1, 2]), INIT, json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                          json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping"}))
    assert replies[0]["error"]["code"] == -32700 and replies[0]["id"] is None
    assert replies[1] == {"jsonrpc": "2.0", "id": 2, "error": {"code": -32601, "message": "Method not found: server/discover"}}
    assert replies[2]["error"]["code"] == -32600
    assert replies[3]["result"]["protocolVersion"] == "2025-06-18"
    assert replies[4] == {"jsonrpc": "2.0", "id": 3, "result": {}}
    assert len(replies) == 5, "a notification gets no answer"


def test_an_unknown_client_version_gets_the_newest_this_server_speaks(script):
    replies, _ = exchange(script, INIT.replace("2025-06-18", "2099-01-01"))
    assert replies[0]["result"]["protocolVersion"] == "2025-11-25"


def test_serving_and_calling_a_tool_never_loads_the_sdk(script):
    call = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "x"}}})
    replies, err = exchange(script, INIT, call, args=("count",))
    assert replies[1]["result"]["structuredContent"]["text"] == "x"
    assert err.strip() == "[]", err
