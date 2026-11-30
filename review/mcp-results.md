# Stage 1 QReadiness MCP results

## Scope

Stage 1 adds the optional MCP Python SDK 2.3.0, local stdio, the eight QReadiness tools, and an audit log and rate budget shared by MCP processes using the same workspace. The server reads registered local projects and accepts TLS grades only for operator configured endpoint IDs. The console and MCP use the same assessment store and headline logic.

## SDK stdio demonstration

Run on Ubuntu WSL with Python 3.14.4 and OpenSSL 3.5.5. The operator registered `products/readiness/examples/payments-api` in an isolated console workspace and configured `public=example.com:443` at server launch. The official MCP SDK client started the actual command in a subprocess and made these calls.

| Call | Observation |
| --- | --- |
| `tools/list` | Eight tools appeared: `projects`, `scan`, `grade`, `findings`, `finding`, `compliance`, `changes`, `cbom`. |
| `projects {}` | Returned one registered project, `payments-api`. Its label was marked as untrusted data. |
| `grade {endpoint_id: "public", host: "127.0.0.1"}` | Returned `DENIED` for the extra argument. The automated test checks that an unauthorized call never invokes the scanner. |
| `scan {project_id: …}` | Returned 17 findings, of which 6 were marked to fix now. Counts were 3 critical, 3 high, 3 medium, 3 low, 5 ok, and 0 test-only. |
| `grade {endpoint_id: "public"}` | Returned B and observed X25519MLKEM768. This is the observed result for this run. |
| Fresh console instance | Loaded the same 17 findings, the same severity counts, and grade B from the shared workspace. |

## AI client conversations

### Codex CLI 0.171.0-alpha.13.2

Registered `qreadiness-stage1` with `codex mcp add` in the Codex configuration. The completed run used the
native Windows virtual environment and a Windows console workspace with the same sample and endpoint IDs.

> User prompt: Use only the qreadiness-stage1 MCP tools. Call projects, scan the registered payments-api project by ID, then grade endpoint_id public. Return the actual counts and grade or exact tool errors.

The tool transcript recorded successful `projects`, `scan`, and `grade` calls. The scan returned 17 findings,
including 6 to fix now, with 3 critical, 3 high, 3 medium, 3 low, 5 ok, and 0 test-only. The grade was
B with X25519MLKEM768 negotiated. Codex reported that all three calls succeeded.
Opening the same Windows workspace through the console service returned identical counts and grade B.

### Claude Code 2.1.312

Registered the WSL stdio executable with `claude mcp add --scope local`. The owner refreshed the expired login.
`claude mcp list` then reported `qreadiness-stage1` connected. The same prompt reached Claude Code, which
reported its weekly model limit and did not call any tools. The conversation remains open with the owner's
approval to proceed to Stage 2.

Claude Desktop and remote connectors were outside the executed Stage 1 client demonstrations.

## Baseline follow-up

The four QReadiness cases that failed in the Stage 0 Windows sandbox passed in Ubuntu WSL. Three had failed at Windows symlink creation. The fourth was the Git Bash regression test. The Windows upgrade test now captures the archived CLI's output using UTF-8 on both sides of the test pipe. The original failing test passed with the corrected harness and without a shell-wide encoding override. No product behavior or test assertions changed for that fix.

The Stage 0 QVPN failures involve the actual Windows tray and the current user's startup registration. The Linux startup test passed after adding the desktop test dependencies in WSL. The two Windows desktop behaviors remain unverified outside the original sandbox run.

## Ruff

Passed on Windows and Ubuntu WSL with Ruff 0.14.0.

## Test suites

Ubuntu WSL suites ran in separate pytest processes.

| Suite | Passed | Failed | Skipped | Notes |
| --- | ---: | ---: | ---: | --- |
| Core | 215 | 2 | 10 | Two OpenSSL lifecycle subprocesses timed out. Both passed in the focused retry. Skips covered Windows ACLs, missing SoftHSM or boto3, and unconfigured live KMS and HSM. |
| QGuard | 309 | 0 | 7 | Skips covered absent Playwright, unconfigured SoftHSM, installer and interoperability opt-ins, and root for the PostgreSQL scenario. |
| QReadiness | 772 | 0 | 3 | Skips covered absent Playwright, installer opt-in, and an unavailable TLS 1.2 fixture cipher. |
| QVPN | 272 | 0 | 28 | Skips covered absent Playwright and desktop extras, root and networking prerequisites, and installer or live WireGuard opt-ins. |
| Tools | 57 | 0 | 10 | Installer opt-in was off and PowerShell was unavailable in Ubuntu. |
| Website | 0 | 0 | 1 | Playwright was unavailable in Ubuntu. The Stage 0 Windows run separately passed two nonbrowser checks. |

The final focused WSL run passed 31 tests across the OpenSSL lifecycle, core MCP controls, and QReadiness MCP integration, including the real stdio subprocess. It covered unauthorized tool arguments, external data labelling, paging, rate limits, refusal on missing audit storage, and console count parity.

The focused Windows run passed all 8 MCP tests with the pinned SDK installed.

A concurrent supplemental QReadiness run from an Ubuntu filesystem copy had 771 passes, three skips and one failure. Its unterminated string performance case took 3.015 seconds against a three second test limit. The full run from the original checkout passed that case. All four performance cases passed when retried by themselves in the copy.
