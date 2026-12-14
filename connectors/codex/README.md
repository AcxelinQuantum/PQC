# Acxelin Quantum for Codex

Codex runs QReadiness and QVerify as local MCP servers. Install both from your Acxelin release folder first, so
`acxelin-qreadiness` and `acxelin-qverify` are on your `PATH`.

```
codex mcp add qreadiness -- acxelin-qreadiness mcp
codex mcp add qverify -- acxelin-qverify mcp
```

Or add [config.toml](config.toml) to `~/.codex/config.toml` (or a project's `.codex/config.toml`); with `codex mcp add`,
set the two timeouts it lists there as well. A full scan can take minutes, so the tool timeout is raised from Codex's 60 s
default. The first start on Windows can take 30 to 40 seconds while Microsoft Defender scans the product's files, longer
than Codex waits by default, so the start timeout is 120 s.

Tested with the Codex CLI on GPT-6.2-Sol: Codex launched both servers from its own configuration and answered the 15
prompts in `review/mcp-findings/Connector battery.md` through them. The tools, refusals and privacy notes are the same as for
Claude: see [the Claude plugin's README](../claude/README.md).

Listing in OpenAI's plugin directory needs a public HTTPS server with OAuth; see [listing.md](../listing.md).

© 2026 Acxelin Quantum, all rights reserved.
