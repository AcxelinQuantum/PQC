# Architecture and data flows

## Components

```
                 +--------------------------- acxelin-core ----------------------------+
                 | openssl.py (OpenSSL 3.5 binding)  tls.py/server.py (policies, TLS)  |
                 | pki/ (CA, CRL, OCSP, EST, OIDC, signers: file, AWS KMS, PKCS#11,     |
                 |       signing command)   console.py/shell.py (console contract)     |
                 | files.py (atomic, owner-only writes)  update.py (signed updates)    |
                 | mcp_support.py/mcp_remote.py (MCP gate, OAuth HTTPS)  evidence.py   |
                 +-----^-----------^-------------^-------------^-------------^---------+
                       |           |             |             |             |
                 QReadiness     QGuard      QCertificate     QIPVPN       QVerify
              products/readiness products/tls products/certificate products/vpn products/verify
```

Every product depends on core and on nothing else; core names no product. Each product has a CLI (`cli.py`), and all but
QVerify a local console served by core's loopback HTTP server with the shared shell (`core/src/acxelin_core/assets`).

## Data flows

**QReadiness.** Inputs: a folder, archive, container image, packet capture, or live `host:port`. Detectors over-report;
the verifier keeps findings at confidence 0.6 or above; the ranker assigns tiers using Mosca's inequality and exposure.
Outputs in the chosen folder: `cbom.json` (CycloneDX 1.6), `readiness.sarif`, `findings.json`, `report.html`,
`migration.csv`. Live probes are paced (2 new connections a second per endpoint). Nothing leaves the machine except the
probes themselves and the once-a-day update check. As an MCP server it answers read-only tools to the AI client on stdio.

**QGuard.** `upgrade` reads the existing server's configuration (nginx, Apache, HAProxy, PostgreSQL), writes the
post-quantum groups, tests, applies and keeps a backup for rollback. The edge mode terminates TLS 1.3/mTLS from clients
with ML-KEM (hybrid or pure ML-KEM-1024 under `cnsa2`) and forwards plaintext to the local service, checking CRLs and
stapling OCSP. Certificates come from QCertificate or any ML-DSA CA.

**QCertificate.** The CA key is a file (owner-only), an AWS KMS key, a PKCS#11 token, or an external signing command.
Clients enrol over EST, ACME or OIDC, or the operator issues by CLI/console. It publishes CRLs and answers OCSP.

**QIPVPN.** Site to site: strongSwan IKEv2 with hybrid ML-KEM (RFC 9370) plus a post-quantum PPK (RFC 8784) exported from
QIPVPN's key agreement; driven through VICI. Remote access: an OpenVPN gateway with ML-DSA-87 certificates issued by the
VPN's CA; people are invited, enrol over EST, and the desktop app connects. The console shows sites, people and health,
and exports a CBOM.

**QVerify.** Connects to a TLS endpoint, records the negotiated group, certificate chain and signatures, and judges them
against a policy (NIST IR 8547, CNSA 2.0). Unreachable checks are reported as inconclusive, never as a pass. Challenge
runs negative tests only against hosts in an approved scope file, with server-side approval. MCP over stdio, or
customer-hosted HTTPS with OAuth.

**Releases and updates.** A tag starts `release-products.yml`: checks, tests, wheelhouse, SBOM, `SHA256SUMS`, build
provenance, an ML-DSA-87 signature (key from the `RELEASE_SIGNING_KEY` secret), the GitHub release and the images. Installed
products run `update`, which fetches the newest release from GitHub, verifies the signature and checksums, then runs its
installer.

## Where to read more

Each product's `docs/manual.md` and `docs/threat-model.md`; `documents/knowledge-transfer.md` Parts 3 to 7; `DESIGN.md`
(website and console visual system); `review/` (audits, interop, performance, standards).
