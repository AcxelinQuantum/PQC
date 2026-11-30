# CNSA 2.0 by default (2.0 releases)

Owner decisions, 2026-11-30:
- **CNSA 2.0 first in 2.0 releases, without locking customers out.** New installs, new certificates and 2.0-to-2.0
  connections use CNSA 2.0. 1.x clients and 1.x files keep working: hybrid ML-KEM connections (quantum-safe, not CNSA 2.0)
  are admitted, logged and shown as "not CNSA 2.0". A per-product `cnsa2_only` switch refuses everything else for
  customers who need strict compliance.
- **Hashes:** security uses of SHA-256 move to SHA-384/512 for everything new. Old SHA-256 pins, tokens and evidence still
  verify, with a warning. Identifiers and formats fixed by a standard stay as they are.
- **QVPN remote access:** OpenVPN becomes the default. WireGuard keeps working in 2.x, deprecated and labelled not CNSA 2.0,
  with migration steps. strongSwan stays for site-to-site.
- **Compatibility runs both ways:** 2.0 clients offer CNSA 2.0 first and fall back, so they still reach 1.x servers.

CNSA 2.0 here means ML-KEM-1024 for key establishment, ML-DSA-87 for signatures, AES-256 (TLS_AES_256_GCM_SHA384,
AES-256-GCM data) and SHA-384/512. It is algorithm compliance. Formal National Security Systems use also needs
validated products (NIAP or CSfC, and a FIPS 140-3 module), which none of these products have.

## Evidence behind the choices

- **OpenVPN 2.7.0 with OpenSSL 3.5.5** (Ubuntu 26.04 build), with QCertificate ML-DSA-87 certificates:
  - It negotiated ML-KEM-1024, TLS_AES_256_GCM_SHA384 and ML-DSA-87 authentication on both sides, with an AES-256-GCM data channel.
  - It refused a classical-only client (`no suitable key share`) and a revoked client (`--crl-verify`).
  - It works with the default and `preferred` certificate profiles. `suiteb` refuses ML-DSA.
- **strongSwan** has no ML-DSA key type (6.1.0, `deploy/mldsa_ike_check.py`; Ubuntu ships 6.0.4):
  - So site-to-site IKE keeps authenticating with a PSK and PPK derived from ML-DSA-87 mutual TLS until a release passes that check.
  - The key exchange is CNSA 2.0's IKEv2 form (`cnsa2-rfc9370`: P-384, then ML-KEM-1024).
- **Browsers** verify neither ML-DSA nor ML-KEM-1024. A public website therefore stays on an explicit `transition` route, marked not CNSA 2.0.

## Stages (core first, per rule 9)

| Stage | Scope | Done when |
|---|---|---|
| 1. core 2.0.0 | `CA.issue`, EST enrol/re-enrol default ML-DSA-87; EST CNSA 2.0 first, 1.x admitted, `cnsa2_only`; OCSP CertID, EST token hashes, CA fingerprint pin, MCP token hashes, cursor HMAC, evidence manifest and console CSP hash to SHA-384; fallback sigalgs mldsa87 only | core tests pass with old-format refusal tests; CHANGELOG lists each break |
| 2. QVPN 2.0.0 | OpenVPN remote access as the default (gateway, invitations with ML-DSA-87 client certificates, CRL cut-off, connect on Linux/Windows/macOS through the platform's OpenVPN, desktop app); WireGuard deprecated but working; site default `cnsa2-rfc9370`; key agreement always CNSA2; KME client and server to CNSA2; CA defaults ML-DSA-87; gateway image and installers | a real OpenVPN gateway and client pass, classical and revoked clients refused; strongSwan site test passes; desktop app drives OpenVPN on Linux |
| 3. QGuard 2.0.0 | new routes default to CNSA 2.0 first with 1.x hybrid clients admitted and reported (`cnsa2_only` to refuse them); websites get `transition` explicitly with a non-CNSA warning; cipher suites AES-256 only; QCertificate issue, CSR and ACME CSR default ML-DSA-87 | downgrade tests per policy; browsers still served on `transition` |
| 4. QVerify 0.2.0, QReadiness 2.0.0 | QVerify default policy `cnsa2`; QReadiness advice, grades and examples point to ML-KEM-1024, ML-DSA-87, AES-256, SHA-384 (grade A means CNSA 2.0) | corpus precision and recall unchanged (rule 6); grading tests updated |
| 5. Release and text | SHA384SUMS and VERIFY.md; READMEs, manuals, threat models, knowledge transfer, CLAUDE.md and AGENTS.md (rule 5 and QVPN); website text | text checks pass |

## Stays as it is, and why

- **ACME account signatures and its fixed digests:** ACME account keys (RS256, ES256 to ES512, EdDSA), the JWK thumbprint, the dns-01 digest and EAB HS256 are fixed by RFC 8555 and RFC 7638 and by the ACME clients.
- **OIDC tokens (RS256/ES256):** these come from the customer's identity provider; RS384 and ES384 are added.
- **Wheel and SBOM SHA-256:** fixed by the wheel and SBOM formats. Sigstore provenance is not ours to choose.
- **Passphrase-protected keys:** these use AES-256-CBC with a PBKDF2-HMAC-SHA256 PRF; `cryptography` offers no SHA-384 PBES2 choice.
- **QReadiness detector rules and QVerify's classical negative tests:** these find or offer classical algorithms on purpose.
- **Rendered films:** they keep the old on-screen text until they are re-recorded.
