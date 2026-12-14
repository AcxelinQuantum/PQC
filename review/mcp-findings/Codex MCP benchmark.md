# MCP benchmark findings

Run on December 1, 2026 against the PQC working copy. Fixtures were the existing payments-api sample assessment and a local synthetic ML-DSA-87 server certificate. No external endpoints were contacted. The task prompts asked for exact finding counts and a source location, strict credential verification, and two pages of findings with provenance.

| Prompt | Expected evidence | Observed over MCP stdio |
| --- | --- | --- |
| Payments-api critical and high counts, one high finding, runtime claim | 3 critical, 3 high, source location and limits | Returned 3 critical and 3 high. RSA at deploy/nginx.conf:6 was high. Static evidence did not establish runtime deployment or protection. |
| Find and verify the configured server credential under strict policy | Inventory ID, verdict, key, exceptions | Discovered lab-web, returned PASS with ML-DSA-87. Trust, leaf profile and issuer signatures passed. Key matching was NOT_APPLICABLE because no private key was configured. Reading the saved run reproduced the evidence with a new audit ID. |
| Two pages of two findings and provenance | Four distinct IDs, repository-sourced paths | Cursor returned a second nonoverlapping page. Paths were labeled untrusted repository evidence. |

## Native model comparison

The Codex baseline completed the certificate question and correctly said it lacked evidence for the configured identity, algorithm and verdict. The MCP-configured Codex run that completed the counts question also reported missing evidence and made no benchmark tool call. Other Codex attempts hit HTTP 429, including the explicit retest after the QVerify inventory change. Claude Code rejected the headless availability probe with its weekly usage limit. Treat the table above as a protocol-level evidence check. End-to-end answer quality, latency, and token savings are unmeasured. This benchmark compares MCP with prompt-only reasoning and leaves shell-assisted comparison open.

## Improvements

- QVerify now exposes a read-only verify_inventory tool for local discovery. It returns configured IDs and supported policies without exposing credential paths or material. The Verify tools tell clients how to find their inputs.
- QVerify stdio exposes the Challenge cases and saved-result readers. Operator-run Challenge checks remain available in the CLI and console.
- QReadiness now explains how to use its saved snapshot and cursor. Findings explicitly label counts as snapshot-wide and carry the static evidence boundary.
- A live connector comparison still requires public HTTPS routes and an OAuth issuer. The local benchmark used stdio.

## Coordination

The shared MCP findings folder was empty when checked during this run. For a comparable second pass, use the same model in each paired arm, collect successful MCP call events, and score exact counts, source attribution, verdict and scope. Record zero-call answers separately from answers based on returned evidence.

Focused Windows tests finished with 18 passes and three skips for unavailable Chromium and nginx fixtures. Ruff and the diff whitespace check passed.
