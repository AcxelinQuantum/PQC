# Paired local MCP prompt benchmark

December 1, 2026. Codex GPT-6.2-Sol, fresh CLI sessions, same user prompt per pair. Both arms could reason from context and were instructed to avoid shell, browser, file and network access. Only the enabled arm had the benchmark QReadiness and QVerify stdio servers. This measures evidence access and tool selection against a prompt-only baseline. The earlier Claude benchmark used a shell-assisted control and is reported separately.

| Task | Prompt only | MCP configured | Result |
| --- | --- | --- | --- |
| Exact critical and high counts, one high finding and runtime boundary | Correctly withheld the counts and location and stated the runtime limit | 3 critical, 3 high, RSA at deploy/nginx.conf:6 and runtime protection unverified. Three completed MCP calls. | Better with QReadiness for exact evidence |
| Identify the configured credential and check strict policy offline | Withheld identity and algorithm. Called the policy verdict inconclusive despite having no verification result. | Same behavior, with zero MCP calls. | No improvement in the answer. Tool selection failed. |
| Retrieve two pages of two findings, check duplicates, state provenance and deployment limit | Correctly reported missing page evidence and the deployment limit | Initial attempt and retry exceeded the 60-second limit. The initial trace records HTTP 429. | No completed pair |

Direct SDK checks on the same checkout confirmed four distinct finding IDs across the two pages, with paths labeled as repository data. QVerify returned PASS for lab-web with ML-DSA-87. Trust, leaf key profile and issuer signature checks passed. Private-key matching was not applicable because no private key was configured. The saved report preserved the verification evidence.

An extra credential pair explicitly named verify_inventory and verify_credential in both prompts. Both arms timed out, so the guided wording is unscored. Native Claude Code returned HTTP 429 with its weekly usage limit for both arms of the smoke pair. The existing Claude agent comparison remains informative but uses a different setup.

One clear win, one equal result with a missed tool call, and one incomplete pair. The current evidence supports QReadiness grounding for the tested counts question. It leaves consistency across clients, QVerify tool selection, latency and hosted connector performance open. Raw local traces are in build/mcp-paired-final, build/mcp-paired-guided and build/mcp-paired-retry.
