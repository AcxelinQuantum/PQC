# HANDOFF: Acxelin Quantum post-quantum products

Read this first after `git clone https://github.com/AcxelinQuantum/PQC && git checkout main`. It is the context a new
developer (or an AI coding agent) needs to continue without the original developer. Keep it current: when you add a
feature, a rule or a skill, update the matching section and add a line to the log at the end.

**Paste-ready context for an AI coding agent:** "You are continuing Acxelin Quantum's post-quantum products in this
repository. Read `HANDOFF.md`, `CLAUDE.md` (the rules; `AGENTS.md` is the same for Codex) and `docs/open-issues.md`
before changing anything. Work on a branch from `main`, write the test first, run the product's tests and `ruff check .`,
and report failures with their causes. Never weaken a test, never put a secret in the repository, and leave releases to
the owner."

## 1. What exists

Five standalone products and one shared library, all Python, in one repository:

| Product | What it does | Folder / command | Version |
|---|---|---|---|
| **QReadiness + CBOM** | Finds cryptography in code, config, keys, binaries, dependencies and live TLS/SSH endpoints; writes a CycloneDX 1.6 CBOM, SARIF and an HTML report; ranks migration by tier and Mosca's inequality; CI gate; MCP server | `products/readiness`, `acxelin-qreadiness`, console 8900 | 2.2.0 |
| **QGuard** | Makes nginx, Apache, HAProxy, PostgreSQL post-quantum in place with rollback, or runs a TLS 1.3/mTLS edge in front of any TCP service; policies, shadow mode, OCSP stapling | `products/tls`, `acxelin-qguard`, console 8902 | 3.0.0 |
| **QCertificate** | ML-DSA certificate authority: issue, renew, revoke, CRL, OCSP, EST, ACME, OIDC; KMS, PKCS#11 and signing-command signers | `products/certificate`, `acxelin-qcertificate`, console 8903 | 1.0.0 |
| **QIPVPN** (was QVPN) | Site-to-site IPsec with hybrid ML-KEM and a PQ PPK (strongSwan); OpenVPN remote access with ML-KEM-1024/ML-DSA-87; desktop app for Windows, macOS, Ubuntu/Debian; ETSI QKD 014 key server | `products/vpn`, `acxelin-qipvpn`, console 8901 | 2.2.0 |
| **QVerify** | Checks TLS endpoints and credentials against PQ and CNSA 2.0 policies; Challenge (approved negative tests on scoped hosts); CLI and MCP (local, or customer-hosted HTTPS with OAuth) | `products/verify`, `acxelin-qverify` | 0.4.0 |
| **acxelin-core** | Mechanisms only: OpenSSL 3.5 binding, TLS, CA/CRL/OCSP/EST/OIDC, signers, console contract and shell, safe files, signed updates, MCP gate, evidence bundles | `core` | 2.1.2 |

Also: `website/` (showcase on GitHub Pages), `video/` (product films), `connectors/` (Claude plugin and Codex setup for the
MCP servers), `review/` (audits and evidence), `documents/` (release-verification and knowledge-transfer guides).

**QDoor:** no such code exists here. QGuard is `products/tls`. Whether QDoor is a second name for QGuard is an open question
for the owner.

Everything on `main` was released on 10 December 2026. Release history is in each product's `CHANGELOG.md`.

## 2. Where to go next

| Need | Read |
|---|---|
| Set up and run | `README.md` (First run), `docs/setup.md` |
| Inventory: repos, branches, tags, dependencies, licences | `docs/inventory.md` |
| How it fits together | `docs/architecture.md`, `documents/knowledge-transfer.md` |
| Tests and CI | `docs/testing.md` |
| Release, deploy, roll back | `docs/deployment.md` |
| Run it | `docs/operations.md`, each product's `docs/manual.md` |
| Accounts and services | `docs/third-party.md` |
| Copies for non-developers (product pages, standards, films) | SharePoint, https://acxelinquantum.sharepoint.com/sites/AcxelinQuantum/Shared%20Documents/QuantumComputing/Solution%20Accelerator |
| What is unfinished | `docs/open-issues.md` |
| Why things are the way they are | `docs/sessions/` (redacted histories of the AI-assisted sessions), CHANGELOGs, `review/` |
| Security model | each product's `docs/threat-model.md`, `SECURITY.md` |

## 3. Rules (from CLAUDE.md, enforced by tests where possible)

1. No product imports another; core works with nothing else installed.
2. Python only. Runtime cryptography: `cryptography` + OpenSSL 3.5 through core's binding; never the `openssl` command.
3. Works on Windows: pathlib, UTF-8, no POSIX-only code outside the VPN and signal handling.
4. Tests for intended behaviour first; every security behaviour has a test that shows the attack refused. Never weaken or delete a test to pass.
5. CNSA 2.0 first (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512). Formats change only in a major release, which keeps the previous line working (accepted, reported as not CNSA 2.0, refused only with `cnsa2_only`). Retired protocols (WireGuard) are refused in one sentence saying how to move. Every change goes in the product's CHANGELOG with upgrade steps.
6. QReadiness's labelled corpus is a CI quality gate; `truth.json` changes only in owner-approved `truth:` commits.
7. Consoles: loopback only, single-use launch tickets in the URL fragment, session tokens in sessionStorage, no cookies, Host and Origin checks, lockout after 10 wrong attempts a minute, no secrets in URLs or logs.
8. Customer-facing pages use Acxelin's style (`DESIGN.md`); licence line "© 2026 Acxelin Quantum, all rights reserved".
9. Releases per product by tag, core first; the owner decides when; no PyPI.
10. The mentor's AcxelinPQC repository is a feature reference only; never copy its code.
11. A stage is done only on executed evidence; report failures and skips with their causes.

Working habits the owner expects: minimal code with few comments; limits stated honestly, no overclaiming; plain words in
customer-facing text; anything not checked is written as "Not verified".

## 4. Key decisions so far

| Decision | Why |
|---|---|
| One repository, standalone products over a shared core | Customers install only what they need; one CI and release process |
| Python + OpenSSL 3.5, no liboqs or C | Nothing to compile, Windows first-class, NIST algorithms from a maintained library |
| Standard protocols only (TLS 1.3, IKEv2 RFC 9370/8784, OpenVPN) | The mentor's custom VPN handshake lacked authentication and review; standards interoperate |
| WireGuard replaced by OpenVPN in QVPN 2.0 | OpenVPN 2.7 carries ML-KEM and ML-DSA; WireGuard has no PQ authentication |
| CNSA 2.0 defaults in the 2.0 lines, 1.x still accepted | Customers on older peers keep working; strict mode is opt-in |
| QCertificate split out of QGuard (QGuard 3.0) | A CA is a separate job with its own owner and console |
| Signed updates (ML-DSA-87) and per-release SBOM, checksums, provenance | Customers can verify what they install; `update` refuses anything unsigned |
| Consoles local-only | No network attack surface; remote use through SSH tunnels |
| History rewritten on 30 Nov 2026 at the owner's request | Commits re-authored; hashes from before then no longer resolve |

## 5. Skills a developer needs

| Skill | Used for |
|---|---|
| Python 3.11+ packaging, pytest, ruff | Everything |
| TLS 1.3, X.509, PKI (CRL, OCSP, EST, ACME) | QGuard, QCertificate, core |
| Post-quantum cryptography (ML-KEM, ML-DSA, hybrid groups, CNSA 2.0, NIST IR 8547) | All products |
| OpenSSL 3.5 internals via ctypes | `core/src/acxelin_core/openssl.py` |
| IPsec/IKEv2 with strongSwan (VICI), OpenVPN 2.7, Linux networking | QIPVPN gateway |
| Windows (ACLs, installers, firewall) and macOS packaging | Installers, desktop app, kill switch |
| Static analysis and parsing across languages; CycloneDX, SARIF | QReadiness |
| Model Context Protocol, OAuth | QReadiness and QVerify MCP servers |
| Playwright and axe-core | Console UI automation |
| GitHub Actions, Docker, systemd | CI, releases, images, services |
| Plain HTML/CSS/JS without frameworks | Consoles and website |

AI agent skills used during development: Claude Code and Codex, with `CLAUDE.md` and `AGENTS.md` as their rules. Neither
is required to work on the code.

## 6. Current state and next steps

- `main` at handoff: the handoff commit on top of `16d5213`. CI fix included for the QReadiness browser check (see `docs/open-issues.md`).
- Top open items: repository visibility decision; QDoor question; release-signing key custody; uncommitted QIPVPN "easier
  setup" work on the developer's machine; 10 open CodeQL alerts to triage; installer code signing; the unfinished
  production-readiness check.
- Roadmap from the developer's end-semester review: hardening releases, macOS and code-signed installers, QGuard
  performance, an AI-assistant pilot.

## 7. Log of changes to this file

| Date | Change |
|---|---|
| 2026-12-14 | First version, written at handoff |
| 2026-12-14 | SharePoint locations recorded; merged branches deleted |
