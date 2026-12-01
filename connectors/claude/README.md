# Acxelin Quantum for Claude

QReadiness and QVerify as tools in Claude. Ask in plain words; Claude calls the tools on your machine.

- **QReadiness** finds quantum-vulnerable cryptography in the projects you registered, says what to fix first and how
  (CNSA 2.0 first: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512), checks compliance deadlines, compares scans and exports a
  CBOM.
- **QVerify** checks the TLS endpoints and certificates your operator configured against `transition`, `strict` or
  `cnsa2`. Its negative tests (Challenge) run only after a person approves them.

## Install

1. Install QReadiness and QVerify from your Acxelin release folder (`acxelin-qreadiness` and `acxelin-qverify` must be on
   your `PATH`). Register projects in the QReadiness console and list endpoints in QVerify's `verify.toml`.
2. In Claude Code: `/plugin install acxelin-quantum --marketplace AcxelinQuantum/PQC`.

## Try

- "Is payments-api ready for post-quantum cryptography? What should I fix first?"
- "How many MD5 usages does paramiko have, and are any in production code?"
- "Does our public site meet CNSA 2.0? Explain why or why not."
- "Which verification policy should a bank website that still serves old browsers use?"
- "What changed since the previous scan?"

## Tools

| Server | Tool | Reads or changes |
|---|---|---|
| qreadiness | `projects`, `findings`, `finding`, `compliance`, `changes`, `cbom` | read-only |
| qreadiness | `scan`, `grade` | saves a new result in your workspace; `grade` connects to a configured endpoint |
| qverify | `verify_inventory`, `verify_result`, `challenge_cases`, `challenge_result` | read-only |
| qverify | `verify_endpoint`, `verify_credential` | saves a report; `verify_endpoint` connects to a configured endpoint |
| qverify | `challenge_run` | **destructive**: sends negative TLS tests to an operator-owned target, only with a person's approval |

The tools take only configured IDs: no paths, hosts or URLs. Anything else is refused with a fixed `reason`
(`unknown_id`, `out_of_scope`, `malformed`, `needs_approval`, `stale_cursor`) that never repeats the request.

## Privacy policy

> Draft for Acxelin Quantum to review before listing.

- **Where it runs.** Both servers run on your computer, under your account, over stdio. Acxelin Quantum operates no server
  for this plugin and receives nothing from it: no telemetry, usage data or crash reports.
- **What it reads.** Only the projects you registered and the endpoints, certificates and Challenge targets your
  operator configured. Results are saved in your local QReadiness and QVerify workspaces; an audit log records tool names
  and outcomes, never arguments or results.
- **What leaves your computer.** Tool results go to Claude, so Anthropic processes them under your Claude agreement;
  register only projects you may share with it. Text from scanned code is labelled `untrusted` so the assistant treats it
  as data; a scan reports where code addresses AI assistants without repeating that text. Network connections go only to the endpoints and Challenge targets configured, to the revocation
  (CRL/OCSP) addresses their certificates name, and, for projects registered from GitHub, to GitHub.
- **Retention.** Workspaces stay on your computer until you delete them.
- **Contact.** info@acxelinquantum.com

## Support

info@acxelinquantum.com · https://acxelinquantum.github.io/PQC/

© 2026 Acxelin Quantum, all rights reserved.
