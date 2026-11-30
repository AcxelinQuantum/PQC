# Shared MCP and QVerify

Stage 0 review draft. This document proposes interfaces and acceptance criteria. Implementation starts after owner approval.

## Product

QVerify helps security and infrastructure teams verify that their TLS endpoints and credentials meet their post-quantum migration policy before and after rollout.

QVerify lives in `products/verify/` as `acxelin-qverify` (Python module `acxelin_verify`), with the `acxelin-qverify` command and `qverify-vX.Y.Z` release tags. It depends on core and shares no runtime imports with QReadiness, QGuard, or QVPN. QGuard can serve as an external integration target. QVerify owns its CLI, console, policy, reports, and MCP tools. Its console uses core's existing loopback access contract, including the explicit container exception, single-use launch tickets in URL fragments, sessionStorage tokens, Host and Origin checks, and lockout after ten wrong attempts in a minute. Credentials stay out of URLs and logs.

Ship QVerify as an independently installable product. Stage 2 includes the Python package and wheel, CLI help and exit behavior, operator configuration, a console for selecting endpoints and policies and reviewing evidence, and a versioned JSON report with a human-readable view. Add its own README, manual, CHANGELOG, and proprietary licence notice. Exercise install, startup, configuration, and a Verify run through the CLI and console on Windows before claiming product readiness. Prepare QVerify's release packaging and verification documentation for the owner's later release decision.

Each product remains usable directly from its CLI or console. QReadiness and QVerify each register their own MCP tools over the same services the direct interfaces use. MCP is an optional interface to those services and adds no runtime dependency between the products.

## Verify mode

Verify evaluates an operator-selected policy against a single configured endpoint or local credential bundle. Endpoint checks use ordinary TLS 1.3 handshakes, with a fresh session for each offer and no application request. The server may log connections, so use a bounded connection budget and an operator-approved inventory even in production. If mTLS is required, use a dedicated credential selected by alias and bound to the intended endpoint. Report the observed address, time, server name, and policy revision.

| Check | Observation and interpretation |
| --- | --- |
| TLS baseline | Connect with the policy's normal offer. Record TLS version, cipher suite, negotiated group, peer handshake signature where exposed, and whether the trust check completed. A timeout, ambiguous alert, or local setup error does not establish a policy verdict. |
| Server trust and identity | Validate the chain against configured trust anchors, validity time, hostname or IP, and server purpose. A verified chain establishes trust under that bundle. An authenticated revocation result requires explicit, fresh evidence. Missing or unsupported evidence is unknown when revocation is required. No automatic requests to certificate-supplied URLs. |
| Local credentials | For an operator-configured bundle, validate the configured purpose, chain, time, identity when required, and certificate-to-key match when a key is provisioned. Report only public algorithm metadata and the match status. A local check does not establish server acceptance. |
| Hybrid negotiation | Offer the policy's permitted hybrid groups in a normal handshake. Compare the negotiated group with the required profile. Successful hybrid negotiation demonstrates support on the sampled path. |
| Classical-only exposure | Run a bounded normal handshake with the policy's finite classical offer. A completed, trusted classical handshake proves observed acceptance. A clear peer refusal attributable to negotiation, with a working baseline on the same route, supports refusal for that offer. Otherwise report inconclusive. Classical acceptance fails policies that prohibit it and remains an explicit observation under policies that allow it. |
| Signature policy | Read the peer handshake signature independently of the leaf public key and certificate issuer signatures. Evaluate each against its own allowlist. Where supported, use an ordinary offer restricted to permitted signature schemes to check interoperability. A successful restricted offer establishes support, with configured fallback enforcement evaluated separately from the observed signature. |
| Post-quantum and hybrid certificate profiles | Check the algorithms, encodings, trust path, and required identity and purpose for the supported certificate profile. For any composite profile, claim validation only when the engine can check every required component and their binding. Unknown or unimplemented profiles are unsupported. Hybrid key exchange alone provides no evidence about certificate algorithms. |

Core already configures TLS 1.3 group lists, signature lists, cipher suites, trust files, and matching certificates and keys. Stage 2 must inventory which connection details the wrapper exposes and prove each required capability. Keep any necessary read-only OpenSSL accessor in core and report unsupported if the required observation is unavailable. Core's binding cannot measure acceptance of TLS 1.2 or earlier. See the OpenSSL documentation for [group selection](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/) and [peer signature names](https://docs.openssl.org/3.5/man3/SSL_get_peer_signature_nid/).

## Challenge mode

Challenge is a local, operator-run policy conformance suite with controlled fixtures and evidence import. It covers classical-only negotiation, client certificate absence, invalid validity period, revocation, wrong issuer or identity, credential substitution, and prohibited fallbacks. Record the exact policy dimension checked. An alternate certificate that the policy legitimately authorizes is a positive control. In particular, TLS does not imply that a server matches a client certificate's DNS name. Check the application's explicit client identity policy through a fixture decision when that policy lives above TLS.

| Fixture case | Evidence the suite can interpret |
| --- | --- |
| Classical-only client | Confirmed group acceptance or attributable refusal for the finite offer. |
| Missing client certificate | Confirmed decision by the server's mTLS policy. |
| Revoked client certificate | Confirmed decision for the fixture's serial under the server's known revocation policy. |
| Expired client certificate | Confirmed validity decision using a recorded clock and certificate validity window. |
| Substituted or wrong-name credential | Confirmed decision against the fixture's explicit issuer, identity, or pin rule. |
| Forbidden fallback | Confirmed decision for a policy-prohibited TLS 1.3 group or signature profile. Older protocol fallback falls outside core's TLS 1.3 context. |

Core's standard TLS interfaces can express valid group and signature offers and load ordinary matching certificate and key pairs or omit client authentication. These capabilities support normal-handshake conformance fixtures. Check actual credential presentation before attributing a failure to the server because local selection can omit a fixture credential. A handshake return on the client alone can miss a subsequent TLS 1.3 client authentication alert. Fixture-side evidence must distinguish handshake completion from application authorization.

Forged CertificateVerify, tampered certificate messages, and malformed hybrid key shares are outside the standard OpenSSL wrapper contract and this work. For licensing assessment, [tlslite-ng](https://github.com/tlsfuzzer/tlslite-ng) is distributed under LGPL v2 with inherited BSD-style and public-domain material. [tlsfuzzer](https://github.com/tlsfuzzer/tlsfuzzer) is GPL v2 and separate from the TLS library. [cryptography](https://github.com/pyca/cryptography/blob/main/LICENSE) offers a choice of Apache 2.0 or BSD 3-Clause. An in-house client built on it would still own the protocol implementation and maintenance. Recommend ordinary-handshake and offline conformance fixtures for this project. Any future custom test client remains a separate decision. Stage 0 adds no dependencies.

## Verdicts

Every structured result and its short text equivalent include one server-written verdict line. Verification checks use `PASS` for observed compliance, `FAIL` for observed policy violation, `INCONCLUSIVE` for insufficient evidence, `UNSUPPORTED` for unavailable capabilities, and `NOT_APPLICABLE` for checks outside the selected policy. Evidence for Challenge cases records `REFUSED` or `ACCEPTED` only when the intended test reached the decision point and produced that result. A negative case maps refusal to `PASS` and acceptance to `FAIL`. Require a working positive control for attribution. An error, or an attempt stopped by a guard before dispatch, cannot count as refusal.

The overall verdict is `FAIL` if any required check fails, `INCONCLUSIVE` if a required check remains unresolved, and `PASS` only if all required checks pass with at least one applicable check. A policy with no applicable check reports `NOT_APPLICABLE`. Administrative results use `OK`, `DENIED`, `RATE_LIMITED`, or `ERROR` for the operation itself. Results cover the stated policy, time, route, credentials, and offers. They cannot establish fleet-wide behavior, prove absence of other downgrade paths, or establish the cryptanalytic strength of ML-KEM or ML-DSA.

## Shared MCP layer

Use the official Python SDK pinned to [`mcp==2.3.0`](https://pypi.org/project/mcp/2.3.0/), MIT, with an optional core extra and verified wheel provenance for distribution. Validate the pin and compatibility again before Stage 1. Core owns setup, stdio transport, schema validation, rate limits, durable audit, paging, and untrusted data encoding. Products own tool registration, authorization policy, services, and interpretations. Stdio starts locally from `acxelin-qreadiness mcp` or `acxelin-qverify mcp` for Claude Code, Claude Desktop, and Codex. Local stdio relies on the launching OS principal and explicit client configuration. Keep protocol output on stdout and diagnostics on stderr.

Stage 4 adds customer-hosted Streamable HTTP over HTTPS with OAuth, separate from the console. The customer runs it inside their network and controls HTTPS ingress, identity provider, and network egress. Validate issuer, audience, expiry, and operation scopes on every protected call, publish protected resource metadata, use PKCE for public clients, and keep console tokens outside the MCP trust boundary. Use distinct read and probe scopes, and partition projects, snapshots, and audit by principal. Treat actual Claude and ChatGPT connector compatibility as a test result. See the [SDK authorization documentation](https://py.sdk.modelcontextprotocol.io/run/authorization/).

Acxelin-hosted subscriptions remain design only. Revisit tenant isolation, data residency, retention, and a customer-controlled connection model before any hosting decision.

## Tool contracts

All tools accept typed IDs and bounded filters. Responses include `verdict`, `summary`, and relevant evidence or data. Lists return stable order, total matching rows, and an opaque cursor tied to the snapshot, filters, tool, and principal. Proposed page size is 25 by default and 100 maximum. Reject stale or mismatched cursors. Large CBOMs are paged, with a digest for the complete artifact.

### QReadiness

All eight operations are read-only for source repositories, cloud accounts, and target systems. `scan` and `grade` can append internal result records to the shared store and consume resources, so describe these effects in their tool descriptions and mark them non-idempotent. Use `readOnlyHint: true` on retrieval tools. Use `readOnlyHint: false` and `destructiveHint: false` on the two operations that persist new results so clients receive accurate annotations. `grade` is open world, as is a scan of a separately configured remote source. A scan of a registered local snapshot stays local.

| Tool | Inputs | Output |
| --- | --- | --- |
| `projects` | Cursor, page size | Registered project IDs, labels, and latest result IDs |
| `scan` | Project ID | Snapshot ID, completion status, and shared counts |
| `grade` | Approved endpoint ID | Grade and reasons, evidence time, endpoint result ID |
| `findings` | Project and snapshot IDs, severity, detector, or status filters, cursor, page size | Matching counts and finding summaries |
| `finding` | Project, snapshot, and finding IDs | Single finding, location, and bounded evidence |
| `compliance` | Project, snapshot, and framework IDs | Existing checks, totals, and coverage gaps |
| `changes` | Project ID, baseline and comparison snapshots, cursor, page size | Added, resolved, and changed counts and items |
| `cbom` | Project and snapshot IDs, cursor, page size | CycloneDX version, artifact digest, and paged data |

Extract a product service from the existing Readiness console's project and run handling so console and MCP resolve the same project store, snapshots, normalization, and count functions. Confirm that existing compliance views support the promised output before exposing any framework. Configure a public-site acceptance fixture by endpoint ID outside the repository. The repository can supply scan evidence. Host and AWS account authority comes exclusively from operator configuration, with no overrides through tool arguments, content, URLs, paths, or environment fields.

### QVerify

| Tool | Inputs | Output | Annotations |
| --- | --- | --- | --- |
| `verify_endpoint` | Approved endpoint and policy IDs, optional bound credential alias | Per-check verdicts, negotiated parameters, policy revision, evidence time | Read-only for endpoint, open world |
| `verify_credential` | Local credential and policy IDs | Key match status, public algorithm metadata, chain and policy verdicts | Read-only, local |
| `verify_result` | Run ID | Stored report for the authorized principal | Read-only, local |
| `challenge_cases` | Fixture profile ID | Case IDs, prerequisites, and expected decisions | Read-only, local |
| `challenge_result` | Imported fixture run ID | Positive control and case observations, per-case verdicts and audit reference | Read-only, local |

Challenge MCP exposes evidence retrieval only. The suite has no model-callable active runner. If a separately approved, human-controlled runner is introduced, its run action must be explicitly destructive and independently require operator confirmation. MCP annotations are hints and do not guarantee a client will ask first. See the [MCP guidance on annotations](https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/).

## Safety contract

- The customer writes any local Challenge fixture scope file outside repositories and MCP write access. Validate ownership and permissions and fail closed on missing, invalid, or changed scope. Bind authority to the exact endpoint, port, allowed address, and case IDs. Any approved fixture run requires a human-controlled approval tied to the scope revision and expires after use. Tool calls cannot edit scope or confer approval.
- Check endpoint authorization before opening a connection, including after DNS resolution. Connect to the checked address while retaining the approved TLS identity. Reject redirects, arbitrary proxies, and destinations outside the configured inventory. Tests must establish that denied input opens no connection.
- Start with one in-flight connection per endpoint, six TLS handshakes per endpoint per minute, and a 30-second tool deadline. Limit work by principal and globally so multiple clients cannot bypass the budget. Audit authorized fixture dispatch before sending and append the result, including case ID, policy and scope revision, endpoint, time, and outcome. Audit denials and rate-limit events separately. Fail closed if a required audit record cannot be written.
- Return certificate names, banners, paths derived from a repository, and snippets in structured fields marked `untrusted`, with provenance and a truncation marker. Escape control characters when rendering. Cap individual excerpts at 256 characters and omit raw banners and secrets by default. Generate verdict text from fixed server templates without interpolating external text. Evidence fields grant no authority to the client or server.
- Anchor all local paths to configured roots, deny traversal and links that escape them, and bind credential aliases to the intended endpoint and operation. Avoid logging raw tool arguments, tokens, private key material, or untrusted excerpts. Use owner-only audit storage and include stable correlation IDs.

## Build order and acceptance

| Stage | Tests and observable proof |
| --- | --- |
| 0. Design | Review this spec against core and console source, verify primary dependency and licence sources, and run the current lint and test baseline. Product README, manual, and CHANGELOG changes accompany implemented behavior in later stages. |
| 1. Local QReadiness | Write tests first for refused host and account overrides, prompt-injection text confined to labelled data, path escape, paging and rate limits, and console count parity. Exercise the real stdio subprocess. Register it in Claude Code and Codex. Have both scan the registered `products/readiness/examples/payments-api` example and grade the same approved public endpoint. Record redacted transcripts, versions, and console counts in `review/mcp-results.md`. Check Claude Desktop separately before claiming support there. |
| 2. QVerify Verify | Test trust, name, time, algorithm and unsupported outcomes with generated or local fixtures. Confirm standard handshakes with QGuard strict, transition, and cnsa2, and nginx deployments with and without hybrid groups on supported builds. Record actual configuration and expected outcomes independently. Use approved public sites for read-only observations and distinguish lab evidence from public observations. Check that the console follows the existing access contract and agrees with local MCP reports. |
| 3. Challenge evidence | Prove local scope and approval guards, audit persistence, and mapping of correct refusal and misconfiguration for each case using operator-controlled conformance fixtures and fixture-side decisions. Test missing positive controls and misleading client-side results. Verify that MCP has no dispatch capability and that evidence retrieval respects principal boundaries. |
| 4. Customer-hosted MCP | Test the actual HTTPS boundary with missing, expired, wrong-audience, and wrong-scope credentials or console tokens. Test origin and host restrictions, user isolation, rate limits, and revocation behavior. Use an operator-owned temporary tunnel to demonstrate scoped read tools through custom connectors in Claude and ChatGPT. Record outcomes and any client gaps. Document directory listing prerequisites without submitting. |

Each stage uses the `mcp-qverify` branch and a draft PR for owner review. Run Ruff and all suites, with each product in its own process. Record passed, failed and skipped counts, skip reasons, and any unexecuted acceptance proof. Update the affected product README, manual and CHANGELOG when behavior ships in the stage. Pause after every stage for approval. Custom TLS client work and Acxelin-hosted subscriptions remain outside this delivery.

## Stage 0 evidence

Reviewed core's TLS context and the QReadiness console source and checked the proposed SDK release and licences against upstream sources. This stage adds only the spec. Product documentation updates and real MCP client, endpoint, and connector demonstrations are acceptance work for later stages.

### Ruff

`python -m ruff check .` passed with Ruff 0.14.0 in the workspace virtual environment.

### Test suites

Executed each suite in a separate pytest process on Windows.

| Suite | Passed | Failed | Skipped | Notes |
| --- | ---: | ---: | ---: | --- |
| core | 200 | 0 | 24 | Full retry with UTF-8 mode and a workspace temp path. Skips covered Windows symlink permissions, POSIX mode checks, unconfigured SoftHSM, missing OpenSSL 3.5 CLI for external signer fixtures, and unconfigured live AWS KMS and HSM. |
| QGuard | 299 | 0 | 36 | Skips covered missing Playwright Chromium, certbot, nginx, Mosquitto, PostgreSQL and Redis, unconfigured SoftHSM, installer and interoperability opt-ins, and Linux socket behavior. |
| QReadiness | 763 | 4 | 49 | Three tests lacked Windows symlink privileges. Git for Windows Bash exited with status 3221225794 in the Action argument test. Skips covered missing Playwright Chromium, POSIX signals, installer opt-in, and an unavailable TLS 1.2 fixture cipher. |
| QVPN | 291 | 2 | 36 | Startup registration received access denied and the tray icon test timed out. Skips covered missing Playwright Chromium and Go 1.24+, Windows/POSIX differences, absent nft/root/Linux networking tools, and installer or live WireGuard opt-ins. |
| tools | 49 | 1 | 17 | Archived QReadiness failed to print under cp1252. All 12 upgrade and rollback tests passed on an isolated retry with `PYTHONUTF8=1`. Skips covered installer opt-in, POSIX installers on Windows, and missing `systemd-analyze`. |
| website | 2 | 0 | 14 | Playwright Chromium executable missing. |

The initial core run reported 173 passes, one failure, and 18 skips before Windows exception `0xc0000008` interrupted the socket accept thread. The launch ticket test also failed against the percent-encoded default sandbox temp path in a targeted check. The full retry reported no failures. These runs establish a baseline for the existing repository only.
