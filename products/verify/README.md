<p align="center">
  <img src="docs/brand/banner.svg" alt="Acxelin QVerify: proof that your TLS refuses what your post-quantum policy forbids" width="880">
</p>

<p align="center">
  <img src="docs/brand/facts.svg" alt="Verify: safe on production · Challenge: your hosts only · A person approves AI-started runs · Every test audited · Runs on your machines · Local and customer-hosted MCP" width="760">
</p>

You have moved a service to post-quantum TLS. QVerify shows whether it really behaves that way. It connects the way an
ordinary client would and records what the service negotiated, which certificates it presented and whether they
validate. Then it tries what the service should refuse: a classical-only client, a forbidden group or signature, no
client certificate, or an expired, revoked or untrusted one. Each test gets a verdict with the evidence behind it.

QVerify is for security and infrastructure teams who need evidence, not assumptions, that a migration holds. It runs on
your machines, holds no keys of yours, and never contacts Acxelin Quantum.

## Two modes

**Verify** is safe to run against production. It makes up to three ordinary TLS 1.3 handshakes to one address and checks:

- the trust chain, host name and validity time, against your trust anchors or the platform's;
- the negotiated key exchange group against the policy (hybrid ML-KEM, or ML-KEM-1024 for CNSA 2.0);
- **downgrade exposure**: whether a classical-only client still gets in;
- the handshake signature, the leaf key and the issuer signatures (ML-DSA, or ML-DSA-87 for CNSA 2.0);
- an OCSP staple when you require one, and local credentials: chain, purpose, identity and key match.

**Challenge** sends negative tests to hosts you own and have listed in a scope file:

| Case | What QVerify sends | A correct server |
|---|---|---|
| `classical_only` | only classical key exchange groups | refuses |
| `forbidden_group` | only post-quantum groups the policy does not allow | refuses |
| `forbidden_signature` | accepts only classical handshake signatures | refuses |
| `missing_client_certificate` | no client certificate | refuses |
| `untrusted_client_certificate` | your client's name, from an issuer the server never trusted | refuses |
| `expired_client_certificate` | your expired certificate | refuses |
| `revoked_client_certificate` | your revoked certificate | refuses |
| `wrong_client_identity` | your certificate for an identity the server should not admit | refuses |

Every run starts with a positive control, a connection that should work. A refusal counts only if that control
succeeded and the server named its refusal: a TLS alert, or, with `probe = "http"`, a refusing HTTP status for servers
such as nginx that check client certificates after the handshake. Silence, resets and timeouts stay **inconclusive**.
So does a certificate the server never received, because its key type was outside the server's or the case's signature list.

## Safe by design

- **Scope belongs to you.** Challenge reaches only the exact addresses in your scope file. No tool can edit that file,
  and changing it voids any approval. On Linux and macOS QVerify refuses a scope that others can write to.
- **A person approves what an AI starts.** Over MCP, `challenge_run` is marked destructive and does nothing without an
  approval from `acxelin-qverify challenge-approve`. The approval names the target, runs out after the minutes you set,
  covers a set number of runs, and is tied to the scope as it was when you approved it.
- **Every test is logged before it is sent.** If the log cannot be written, the run stops before any connection.
- **Bounded.** Each target has a 60 second cooldown, and each workspace allows 12 tool calls a minute.
- **Untrusted text stays data.** Certificate names and other text from a target come back labelled as untrusted and
  capped in length. Every result carries its own one-line verdict, written by QVerify.

## Use it from an AI assistant

`acxelin-qverify mcp` is a local MCP server (stdio) for Claude Code, Claude Desktop and Codex:

| Tool | Does | Annotation |
|---|---|---|
| `verify_endpoint`, `verify_credential` | run Verify on a configured item | not read-only, open world |
| `verify_result`, `challenge_result` | read a saved report | read-only |
| `challenge_cases` | list the scoped tests for a target | read-only |
| `challenge_run` | send the scoped tests to one target | **destructive**, needs a person's approval |

`acxelin-qverify mcp-https` serves saved reports, read-only, over HTTPS with your own OAuth server, for teams that run
it inside their network (`docs/customer-hosted-mcp.md`).

## Install and run

You need Python 3.11 to 3.14 and OpenSSL 3.5 or newer (on Windows the release folder brings it). Run `sh install.sh` on Linux or
macOS; on Windows, double-click `install.cmd`. The installers work offline from a release folder, put `acxelin-qverify` on your
PATH, and are run again to repair or upgrade; `install.cmd -Uninstall` (or `sh install.sh --uninstall`) removes it.
`acxelin-qverify update` installs the newest release after checking Acxelin's signature on it, and refuses anything it cannot
verify (`--check` only says whether there is one). Then:

```
acxelin-qverify doctor
acxelin-qverify console
acxelin-qverify endpoint payments --policy strict
acxelin-qverify challenge-run payments
acxelin-qverify mcp
```

The local browser console guides you through adding a site, checking it with the Transition policy by default, and opening
the saved verdict. Settings reopens the guide. The console also shows saved Verify and Challenge runs and recent audit
entries. Challenge reads the operator's scope file and asks you to confirm the named target and cases for each run.
Run `acxelin-qverify console link` from an interactive terminal to print a fresh sign-in link for a running console.

The [manual](docs/manual.md) covers the console, inventory, scope file, policies, verdicts and exit codes.

## Proven against

| Server | Verify | Challenge |
|---|---|---|
| Acxelin QGuard, strict mTLS with a CRL | `strict` PASS | 6 of 7 refused with a named alert; `revoked` inconclusive, because QGuard closes revoked clients without an alert |
| nginx 1.28 with hybrid groups, `ssl_verify_client on`, a CRL | `strict` PASS | 7 of 7 refused (`probe = "http"`) |
| nginx with classical fallbacks and `optional_no_ca` | `strict` FAIL | 6 of 7 accepted; nginx still refused the expired certificate |
| www.google.com, www.cloudflare.com | `transition` PASS for both (X25519MLKEM768); Cloudflare `strict` FAIL (classical clients accepted, ECDSA certificates) | not run: Challenge is only for your own hosts |

The lab runs used OpenSSL 3.5.5 on Ubuntu 26.04 and the public sites were checked from Windows, through the command line and the MCP stdio server.

## Limits

- QVerify shows whether a system refuses what it should. It does not test the strength of ML-KEM or ML-DSA, and it
  cannot prove the absence of downgrade paths it did not try.
- TLS 1.3 only. TLS 1.2 and older are outside what it measures.
- Forged signatures, tampered certificate messages and malformed key shares need a TLS client that misbehaves on
  purpose. That is a later step.
- A run samples one address at one time. It is not a statement about a whole fleet.

<p align="center">Proprietary: © 2026 Acxelin Quantum, all rights reserved. See <code>LICENSE</code>.</p>
