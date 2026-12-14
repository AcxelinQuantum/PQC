# Requirements

## What every product must keep doing

These are the repository rules (`CLAUDE.md`); tests enforce most of them.

- Each product stands alone: its own package, command, console, installer, tests and release. No product imports another;
  core works with nothing else installed.
- Python only. Runtime cryptography is the `cryptography` library and OpenSSL 3.5 through core's binding, never the `openssl`
  command.
- Works on Windows, macOS and Linux (pathlib, UTF-8; POSIX-only code only in the VPN and signal handling).
- CNSA 2.0 by default from the 2.0 lines: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512. Formats change only in a major
  release, and that release still accepts the previous line, reported as not CNSA 2.0, refused only with `cnsa2_only`.
- Every security behaviour has a test that shows the attack refused. Tests are never weakened or deleted to pass.
- Consoles: loopback only (`--container` in Docker), single-use launch tickets in the URL fragment, session tokens in
  sessionStorage, no cookies, Host and Origin checks, lockout after 10 wrong attempts a minute, no secrets in URLs or logs.
- QReadiness's labelled corpus is a CI gate: precision and recall must not drop; `truth.json` changes only in owner-approved
  `truth:` commits.
- Releases are per product by tag, core first; nothing goes to PyPI.

## Per product

| Product | Must do | Main users |
|---|---|---|
| QReadiness | Find cryptography in code, configuration, keys, binaries, dependencies and live TLS/SSH endpoints; write a CycloneDX 1.6 CBOM, SARIF and an HTML report; rank migration by tier and Mosca's inequality; run in CI (`--fail-on`, baseline) and as an MCP server | Security and platform teams planning migration |
| QGuard | Make nginx, Apache, HAProxy and PostgreSQL post-quantum in place with rollback (`upgrade`), or run a TLS 1.3 / mTLS edge in front of any TCP service with policies (`strict`, `transition`, `cnsa2`) and shadow mode | Operators of existing services |
| QCertificate | An ML-DSA certificate authority: issue, renew, revoke, CRL, OCSP, EST, ACME, OIDC enrolment; KMS and PKCS#11 signers; console on port 8903 | PKI owners |
| QIPVPN | Site-to-site IPsec with hybrid ML-KEM and a post-quantum PPK (strongSwan); OpenVPN remote access with ML-KEM-1024 and ML-DSA-87 certificates; desktop app for Windows, macOS, Ubuntu/Debian | Network teams and remote staff |
| QVerify | Check TLS endpoints and credentials against post-quantum and CNSA 2.0 policies; Challenge (approved negative tests against scoped hosts); CLI and MCP (local and customer-hosted); no console | Auditors, AI-assistant users |

## Platforms

| | Supported |
|---|---|
| Windows 10/11 x64 | All products; OpenSSL 3.5 ships in the release folder |
| macOS (Apple silicon) | All products; `brew install openssl@3`. Intel Macs use the Docker images |
| Linux x86-64 and ARM | All products; needs OpenSSL 3.5 (Debian 13, Ubuntu 25.04 or `ACXELIN_OPENSSL`) |
| QIPVPN gateway | Linux only (strongSwan, OpenVPN); gateway image in `products/vpn/deploy` |

## Known limits

No FIPS 140-3 or NIAP validation. Browsers cannot verify ML-DSA certificates, so ML-DSA chains suit machine-to-machine and mTLS
traffic, not public websites. IKE authentication is not ML-DSA (strongSwan 6.1 cannot load
it). HSMs tested only on SoftHSM2. All customer testing so far was expert walkthroughs, not external customers.
