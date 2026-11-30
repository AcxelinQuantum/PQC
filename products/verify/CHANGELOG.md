# Changelog

## 0.1.0

- Added Verify mode with standalone CLI, loopback console, versioned reports, and optional local MCP.
- Added trusted TLS 1.3, post-quantum negotiation and certificate checks, and offline credential validation.
- Added Challenge mode: negative TLS 1.3 tests (classical-only, forbidden group and signature, missing, untrusted,
  expired, revoked and wrong-identity client certificates) against hosts in an operator scope file, with a positive
  control, an optional HTTP probe, a per-target cooldown and an audit record written before every test.
- Added `challenge_run` over MCP, marked destructive and requiring a time-limited approval from `challenge-approve`.
- `strict` and `cnsa2` pass when the server refuses the classical-only offer with a TLS alert.
- Renamed the `hybrid` policy to `transition`, matching QGuard.
- Pinned `addresses` are used without a DNS lookup; client certificates without a subjectAltName validate.
- Added customer-hosted HTTPS MCP access to saved reports with OAuth and per-subject workspaces.
- Added `--version`.
