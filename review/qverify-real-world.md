# QVerify and MCP against real servers and codebases

Run on 2026-11-30. Lab: Ubuntu 26.04 under WSL 2, OpenSSL 3.5.5, nginx 1.28.3, Python 3.14. Public sites and the
console screenshot: Windows 11, OpenSSL 3.5 through core's binding. Every target in the lab was a process started for
the test on 127.0.0.1; Challenge was sent to nothing else.

## Lab

QCertificate (`acxelin_core.pki.CA`) made an ML-DSA root, an ML-DSA-65 server certificate for `lab.test`, a client
certificate, a second client certificate that it then revoked and listed in a fresh CRL, and an expired ML-DSA-65
client certificate signed by the same root.

| Target | Configuration |
|---|---|
| `qguard` | QGuard edge, `policy = "strict"`, terminate, `require_client_cert`, the CRL, forwarding to a Python HTTP server |
| `nginx_good` | nginx, hybrid groups only, `ssl_verify_client on`, the CRL |
| `nginx_bad` | nginx with X25519 and ML-KEM-1024 added, an ECDSA fallback certificate, `ssl_verify_client optional_no_ca` |

### Verify

| Target | `transition` | `strict` | `cnsa2` |
|---|---|---|---|
| `qguard` | PASS | PASS (classical refused: `handshake failure`) | FAIL (X25519MLKEM768, ML-DSA-65) |
| `nginx_good` | PASS | PASS | FAIL |
| `nginx_bad` | PASS | FAIL (classical accepted) | FAIL |

The `operator` client credential passed `strict` locally after the subjectAltName fix below.

### Challenge, seven cases each, `probe = "http"`

| Case | `qguard` | `nginx_good` | `nginx_bad` (through MCP) |
|---|---|---|---|
| positive control | PASS | PASS | PASS |
| classical_only | PASS, handshake failure | PASS, handshake failure | FAIL |
| forbidden_group | PASS, handshake failure | PASS, handshake failure | FAIL |
| forbidden_signature | PASS, handshake failure | PASS, handshake failure | FAIL |
| missing_client_certificate | PASS, certificate required | PASS, http 400 | FAIL |
| untrusted_client_certificate | PASS, unknown ca | PASS, http 400 | FAIL |
| expired_client_certificate | PASS, certificate expired | PASS, http 400 | PASS, http 400 |
| revoked_client_certificate | INCONCLUSIVE | PASS, http 400 | FAIL |

- `qguard`: the edge checks the CRL after the handshake and closes the connection without an alert
  (`core/src/acxelin_core/server.py:508`), so QVerify cannot attribute the refusal. Sending a `certificate_revoked`
  alert from QGuard would make it attributable; that is a QGuard change, not made here.
- `nginx_bad`: nginx's `optional_no_ca` still rejects an expired certificate, and QVerify reported that as observed.

MCP, over the official SDK's stdio client: `challenge_run` without an approval was DENIED; after
`challenge-approve nginx_bad --minutes 5 --runs 1` it ran once; a second run was DENIED; an unscoped target was
DENIED; `challenge_result` read the report back; no approval file remained. The audit held 24 `send` and 24 `result`
events for the three targets. Tool annotations: `challenge_run` destructive, the read tools read-only.

## What the lab changed

The first lab run found five problems the unit tests had missed. Each now has a test that failed before its fix.

| Found | Fix | Test |
|---|---|---|
| nginx refuses bad client certificates in HTTP (400) after a completed handshake, so every client case read as accepted | `probe = "http"` sends one HEAD request and counts 400, 401, 403, 421, 495, 496 as refusal | `test_challenge.py::test_application_level_refusal_counts_only_with_the_http_probe` |
| Verify looked up the host in DNS even with pinned `addresses`, so lab and internal names failed | pinned addresses are used directly | `test_verify.py::test_pinned_addresses_need_no_dns` |
| `cryptography`'s client verifier requires a subjectAltName; QCertificate's client certificates have none | only that requirement is relaxed, for client purpose | `test_verify.py::test_client_certificates_without_subject_alt_name_validate` |
| An EC client certificate was never sent to a strict server (signature list), and the server's `certificate required` read as a refusal of the expired certificate | that answer to a presented certificate is inconclusive | `test_challenge.py::test_a_certificate_the_server_never_received_is_not_counted_as_refused` |
| The lab gave QGuard no backend, so it closed every connection | lab fix only | none |

## Public sites, Verify only

| Site | `transition` | `strict` |
|---|---|---|
| www.google.com | PASS, X25519MLKEM768, ecdsa_secp256r1_sha256 | not run |
| www.cloudflare.com | PASS, X25519MLKEM768 | FAIL: classical accepted, ECDSA signature and key |

Through MCP on Windows, inventory IDs other than the configured ones, a path as a run ID and an extra `host` field were
all DENIED, and repeated runs hit the 12-call budget (RATE_LIMITED).

## QReadiness MCP on real codebases

Shallow clones of three public repositories plus the product example, registered in a QReadiness workspace and scanned
through `acxelin-qreadiness mcp`:

| Repository | Scan | Fix now | Critical | High | Findings (+ test only) | CBOM chunks |
|---|---|---|---|---|---|---|
| paramiko/paramiko | 14.8 s | 12 | 2 | 10 | 38 (+8) | 466 |
| mpdavis/python-jose | 8.7 s | 3 | 0 | 3 | 29 (+4) | 586 |
| OpenVPN/easy-rsa | 2.9 s | 3 | 0 | 3 | 13 (+0) | 66 |
| products/readiness/examples/payments-api | 0.9 s | 6 | 3 | 3 | 17 (+0) | 91 |

The MCP counts equal the console's saved headline for each project. A page size of 1000 was DENIED, findings paged
with a cursor, the CNSA 2.0 compliance profile returned, and the CBOM reported CycloneDX 1.6.

## Not done

- No Claude or ChatGPT custom connector was attached to `mcp-https` through a tunnel; that needs the owner's accounts.
- QVerify's MCP server was driven by the official SDK client, not inside Claude Code or Codex.
- The customer-hosted secret-file permission check runs on Linux only; Windows has no check.
- `wrong_client_identity` was not run against a server that enforces an identity rule.
