# Listing the connectors

Where QReadiness and QVerify can be listed, what is ready, and what only Acxelin Quantum can do. Checked against the
official requirements on 2026-12-01 (sources at the end).

## Which listing fits

QReadiness and QVerify run on the customer's computer, against the customer's code and endpoints. That fits:

| Directory | Fits? | How |
|---|---|---|
| Claude, plugins (local servers) | **Yes** | This repository is the plugin marketplace (`.claude-plugin/marketplace.json` → `connectors/claude`). Submit it from GitHub in the developer portal as a "Plugin bundle". |
| Claude, Connectors Directory (remote) | Only with a hosted service | Needs a public `https://` server run by Acxelin, with OAuth. Customer-hosted `mcp-https` works today as a *custom* connector each customer adds by URL; it is not a directory listing. |
| Claude Desktop extensions (.mcpb) | No | Anthropic no longer accepts MCPB listings. |
| OpenAI plugins (ChatGPT and Codex) | Only with a hosted service | Needs a public HTTPS Streamable HTTP server, OAuth or no-auth, and domain verification. OpenAI mentions a separate path for local servers but does not document it. |
| Codex, local | **Yes** | `codex mcp add`, or `connectors/codex/config.toml`. No listing needed. |

## Claude plugin: status

| Requirement | Status |
|---|---|
| `claude plugin validate` passes for the plugin and the marketplace | Done |
| Every tool has a `title`, and explicit read-only, destructive, open-world and idempotent flags | Done, tested (`test_every_tool_is_ready_for_a_connector_directory`) |
| Tool names are 64 characters or fewer; reads and writes are separate tools; no catch-all tool | Done |
| Descriptions are narrow and contain no instructions aimed at the assistant | Done |
| Errors are actionable | Done: a fixed `reason`, the declared fields for `malformed`, the approval command for `needs_approval` |
| Responses are frugal | Compact `findings` by default (Codex, 54% smaller); see the battery results for what is still large |
| Privacy policy in the README | **Draft**: needs Acxelin Quantum's review |
| Author "Acxelin Quantum", support contact, homepage | Done (`info@acxelinquantum.com`) |
| Icon: a square PNG, 512 to 2048 px, at `connectors/claude/.claude-plugin/icon.png` | **Waiting for the logo file.** The directory keeps the first icon it sees, so add it before the first save |
| At least three example prompts | Done (README) |
| Products installable by the customer | The plugin expects `acxelin-qreadiness` and `acxelin-qverify` on `PATH` from a release folder (PyPI uploads are blocked on purpose) |

## Only Acxelin Quantum can do

1. Approve the privacy policy text, or publish it at an HTTPS URL.
2. Add the icon.
3. Submit at https://claude.ai/directory/manage ("Submit new" → "Plugin bundle", this GitHub repository), from an account
   on a paid Claude plan, and answer the reviewers.
4. For a remote listing (Claude or OpenAI): decide whether to run a hosted service. It would need OAuth with PKCE and
   client registration (DCR or CIMD), a public HTTPS `/mcp` endpoint, a demo account with sample data, domain
   verification for OpenAI, terms of service, a demo video, and 5 positive and 3 negative test cases. The prompt battery
   in `review/mcp-findings/Connector battery.md` can supply the test cases.

## Sources

- Claude submission: https://claude.com/docs/connectors/building/submission
- Claude review criteria: https://claude.com/docs/connectors/building/review-criteria
- Claude authentication: https://claude.com/docs/connectors/building/authentication
- Claude directory policy: https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy
- MCPB deprecation and plugins: https://claude.com/docs/connectors/building/mcpb, https://claude.com/docs/plugins/submit
- OpenAI submission: https://developers.openai.com/plugins/deploy/submission.md
- OpenAI auth: https://developers.openai.com/plugins/build/auth
- OpenAI guidelines: https://developers.openai.com/apps-sdk/app-submission-guidelines
- Codex MCP: https://learn.chatgpt.com/docs/extend/mcp?surface=cli

© 2026 Acxelin Quantum, all rights reserved.
