# Acxelin Quantum products

Post-quantum security products, CNSA 2.0 first in 2.0, each standalone: its own package, command, console, documentation, installer, tests and
release. A customer installs only the product that fits their problem.

| Product | Folder | Command | Status |
|---|---|---|---|
| **Acxelin QReadiness + CBOM**: find the cryptography in code, configuration, keys and endpoints, write a CycloneDX 1.6 CBOM, and rank what to migrate | [`products/readiness`](products/readiness/README.md) | `acxelin-qreadiness` | 2.2.0 |
| **Acxelin QGuard**: the servers you run made post-quantum in place (nginx, Apache, HAProxy, PostgreSQL), or post-quantum TLS 1.3 and mutual TLS in front of any TCP service | [`products/tls`](products/tls/README.md) | `acxelin-qguard` | 3.0.0 |
| **Acxelin QCertificate**: your own ML-DSA certificate authority: issue, renew, revoke, CRL, OCSP, EST and ACME enrolment | [`products/certificate`](products/certificate/README.md) | `acxelin-qcertificate` | 1.0.0 |
| **Acxelin QIPVPN** (formerly QVPN): site-to-site IPsec with hybrid ML-KEM, OpenVPN remote access and the desktop app | [`products/vpn`](products/vpn/README.md) | `acxelin-qipvpn` | 2.2.0 |
| **Acxelin QVerify**: checks TLS endpoints and certificates against post-quantum and CNSA 2.0 policies, and runs approved negative tests, from an AI assistant (MCP) or the command line | [`products/verify`](products/verify/README.md) | `acxelin-qverify` | 0.4.0 |

Start with a product's own README: install (double-click `install.cmd` on Windows, or `sh install.sh`; `acxelin-<product> update` later), first
steps, the console and the manual. The website is https://acxelinquantum.github.io/PQC/ (GitHub Pages from this repository; products at `/PQC/qreadiness/`,
`/PQC/qguard/` and `/PQC/qvpn/`). The products were Acxelin Readiness, TLS and VPN: the folders and Python modules keep
those names, and the old commands (`acxelin-readiness`, `acxelin-tls`, `acxelin-vpn`) work through 1.x.

## First run (developers)

You need Python 3.11+, OpenSSL 3.5+ (Windows: point `ACXELIN_OPENSSL` at its `bin` folder) and Git. From the repository root:

```
python -m venv .venv
.venv\Scripts\activate                     # macOS/Linux: source .venv/bin/activate
pip install -e ./core -e "./products/readiness[crawler,test]" -e "./products/tls[test]" -e "./products/verify[mcp,test]" -e "./products/vpn[vpn,desktop,test]" -e "./products/certificate[test]" ruff==0.14.0 playwright==1.56.0
python -m playwright install chromium
npm ci --prefix tools/browser
acxelin-qreadiness doctor                 # each product has doctor; all should say ok
acxelin-qreadiness console                # opens the console, signed in
```

Then run the tests ([docs/testing.md](docs/testing.md)). Taking the project over: read [HANDOFF.md](HANDOFF.md) and
[docs/](docs/README.md) (inventory, architecture, setup, deployment and rollback, operations, third-party services, open issues).

## In Claude and Codex

QReadiness and QVerify run as local MCP servers. In Claude Code:

```
/plugin install acxelin-quantum --marketplace AcxelinQuantum/PQC
```

For Codex, see [`connectors/codex`](connectors/codex/README.md). What each tool does, and the privacy policy, are in
[`connectors/claude`](connectors/claude/README.md).

## Repository layout

```
core/                 acxelin-core: shared mechanisms only (config, safe files, OpenSSL 3.5 binding, TLS contexts, CA, CRLs,
                      signers, EST, the console shell); no product names or policies
products/readiness/   Acxelin QReadiness + CBOM: src, tests, docs, examples, deploy (Docker), action.yml, installers
products/tls/         Acxelin QGuard: src, tests, docs, config, deploy (Docker, systemd), installers
products/certificate/ Acxelin QCertificate, the certificate authority: src, tests, docs, deploy (Docker, systemd), installers
products/vpn/         Acxelin QIPVPN: src, tests, docs, config, deploy (gateway image, systemd), packaging (desktop installers), installers
connectors/           the Claude plugin and Codex setup for the QReadiness and QVerify MCP servers, and the listing checklist
documents/            the release-verification guide, the knowledge-transfer guide and its PDF, the product film script
docs/                 the handoff documentation: inventory, architecture, setup, deployment, operations, open issues
website/              the shared home page and one section per product, built by tools/build_site.py
review/               audits, evidence, interop, performance and MCP findings (review/mcp-findings)
tools/                repository tooling: the site build, release gate, wheelhouse, browser test kit
```

No product imports another, and core works with nothing else installed; tests enforce both.

## Working on this repository

[CONTRIBUTING.md](CONTRIBUTING.md): the test commands per product, how releases work (one tag per product, core first),
and the rules every change follows. Security reports: [SECURITY.md](SECURITY.md).

© 2026 Acxelin Quantum, all rights reserved. See [LICENSE](LICENSE).
