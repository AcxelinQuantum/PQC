# CLAUDE.md

Acxelin Quantum's post-quantum products, each standalone: QReadiness, QGuard, QCertificate (the CA), QIPVPN and QVerify. Folders
and Python modules keep their first names (`products/tls`, `acxelin_tls`); the old commands work through 1.x. The owner
develops on Windows with PowerShell, prefers minimal code with few comments, wants limits stated honestly and pushes back on
overclaiming.

## Layout

- `core/` (acxelin-core): mechanisms only: config, safe file writes (owner-only secrets, Windows ACLs), loopback HTTP, the
  console access contract and shell, the OpenSSL 3.5 binding, TLS contexts, CA, CRLs, signers (KMS, signing command), EST.
  No product names, policies or commands.
- `products/readiness/` (acxelin-qreadiness): QReadiness + CBOM: scan, grade, report, merge, doctor, console.
- `products/tls/` (acxelin-qguard): QGuard, the TLS/mTLS edge and upgrading servers in place (`upgrade`); console, Docker, systemd.
  No certificate authority since 3.0: certificates come from QCertificate or any ML-DSA CA; `ca ...` prints the new command.
- `products/certificate/` (acxelin-qcertificate): QCertificate, the post-quantum CA: issue, renew, revoke, CRL, OCSP, EST,
  ACME, OIDC enrolment, its own console (port 8903), Docker, systemd. Uses an authority QGuard 2.x made, unchanged.
- `website/`: a short showcase, served from GitHub Pages at `/PQC/` (`tools/build_site.py`): a home page, and one page per
  product (`qreadiness/`, `qguard/`, `qipvpn/`) with its film (720p, `video/web.py`); every route ends at the contact form.
  No install or manual content; that ships in each release folder. Screenshots are real product output
  (`tools/capture_screens.py`), checked against the source.
- `products/vpn/` (acxelin-qipvpn): QIPVPN: site-to-site IPsec (strongSwan), OpenVPN remote access only, the desktop app and its
  installers, the VPN's CA subset, console and CBOM export, the gateway image and systemd units.
- `products/verify/` (acxelin-qverify): QVerify: TLS endpoint and credential checks against post-quantum policies,
  Challenge (approved negative tests against scoped hosts), the CLI, local and customer-hosted MCP; no console.
- `connectors/`: the Claude plugin (`.claude-plugin/marketplace.json` at the root points to it) and Codex setup for the
  QReadiness and QVerify MCP servers, author Acxelin Quantum, and the directory listing checklist (`listing.md`).
- `documents/`: the customer guide to verifying a release (shipped as VERIFY.md), the product film script and its voice-over lines,
  and the knowledge-transfer guide to all three products (`knowledge-transfer.md`).
- `video/`: the three product films, one command each (`python video/build.py <film>`): real console recordings, the stage
  compositor, ElevenLabs narration and score (`video/eleven.py`, key in the ignored `.env`), review checks. Renders stay out of git.
- `tools/`: the site build, release gate, wheelhouse, browser test kit, and the repository checks in `tools/tests`.

## Rules

1. No product imports another; core works with nothing else installed. Tests enforce both.
2. Python only. Runtime cryptography is `cryptography` plus OpenSSL 3.5 through core's binding; never the `openssl` command.
3. Must work on Windows: pathlib, UTF-8, no POSIX-only code outside the VPN and signal handling.
4. Tests for intended behaviour first; every security behaviour has a test that shows the attack refused. Never weaken or
   delete a test to pass.
5. CNSA 2.0 first: ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384/512 by default (2.0 lines). Wire and cryptographic formats
   change only in a major release, and that release keeps the previous line working: older peers, files, pins and tokens
   are still accepted, reported as not CNSA 2.0, and refused only with `cnsa2_only`; a protocol retired in a major release
   (WireGuard, in QVPN 2.0, now QIPVPN) is refused in one sentence that says how to move. Each change goes in the product's
   CHANGELOG with upgrade steps. Readiness reads Wolf Pack's old names (`wolfpack:ignore`, `.wolfpack.toml`, `wolfpack:*`
   CBOM properties) with a warning; new names win. Wolf Pack is otherwise gone: no product, page, command or path uses its name.
6. Readiness's labelled corpus is a CI quality gate: precision and recall must not drop; `truth.json` changes only in
   commits titled `truth:` that the owner approves.
7. Consoles: loopback only (`--container` in Docker), single-use launch tickets in the URL fragment, session tokens in
   sessionStorage, no cookies, Host and Origin checks, lockout after 10 wrong attempts a minute, no secrets in URLs or logs.
8. Customer-facing pages use Acxelin's style. Proprietary licence: "© 2026 Acxelin Quantum, all rights reserved".
9. Releases are per product by tag, core first (`core-vX.Y.Z`, then `qguard-vX.Y.Z`, `qcertificate-vX.Y.Z`, `qipvpn-vX.Y.Z`, `qreadiness-vX.Y.Z`, `qverify-vX.Y.Z`; QVPN 2.1 and earlier were `qvpn-`, and
   a QIPVPN release is also published as `qvpn-v` so 2.1 can update;
   1.2/1.3 and earlier were `tls-`, `vpn-`, `readiness-`); the owner decides
   when. PyPI uploads are blocked on purpose.
10. The mentor's AcxelinPQC repository is a feature reference only; never copy its code.
11. A stage is done only on executed evidence; report failures and skips with their causes.

## Commands

```
pip install -e ./core -e "./products/readiness[crawler,test]" -e "./products/tls[test]" -e "./products/verify[mcp,test]" -e "./products/vpn[vpn,desktop,test]" -e "./products/certificate[test]" ruff==0.14.0 playwright==1.56.0
npm ci --prefix tools/browser
ruff check .
python -m pytest -q core/tests products/tls/tests tools/tests
python -m pytest -q products/certificate/tests
python -m pytest -q products/readiness/tests website/tests
python -m pytest -q products/vpn/tests          # run each product's tests separately (same-named test files clash)
python -m pytest -q products/verify/tests
```

On Linux set `ACXELIN_OPENSSL` and `LD_LIBRARY_PATH` to an OpenSSL 3.5+ lib folder.
