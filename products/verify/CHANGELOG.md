# Changelog

## 0.4.0

- `doctor` gives the QVerify version and, for a missing `verify.toml` or `challenge-scope.toml`, which `config/*.example.toml` from the release folder to copy there. No upgrade action required.
- Installers: reinstalling on Windows with `ACXELIN_OPENSSL` set removes any stale `.exe` launcher that would shadow the `.cmd` wrapper; falling back from optional extras prints a notice instead of dropping them silently; `install.sh --uninstall` stops running consoles/apps before removing the install folder. No upgrade action required.
- Docs: add an offline release-folder install guide and rename `## Configure` to `## Inventory` in `docs/manual.md` (matching CLI error messages); document `acxelin-qverify inventory`, the 12/120 MCP rate budgets, `cooldown`/`scope_invalid` refusal reasons, and example config setup in `README.md` and `docs/manual.md`. No upgrade action required.
- Usability and setup: add `acxelin-qverify inventory [--json]` and subcommand/option `--help` descriptions; show observed group, signature, cipher and certificate key details in CLI text output (and record `cipher`/`required` on the `cipher` check); name offending entries and options in `verify.toml` and `challenge-scope.toml` errors and unknown CLI IDs; ship `config/verify.example.toml` and `config/challenge-scope.example.toml`. No upgrade action required.
- Reliability: damaged saved reports give a plain error instead of a traceback; `mcp-https` catches missing `starlette`/`uvicorn` dependencies cleanly; `endpoint` falls back to the next eligible DNS or pinned address when the first is unreachable before TLS completes (for example IPv6-first dual-stack hosts on an IPv4-only network). No upgrade action required.
- Challenge: check OpenSSL 3.5+ and platform trust roots before consuming an MCP approval, starting the cooldown or writing a send audit record; missing OpenSSL 3.5+ reports `UNSUPPORTED` instead of silent `INCONCLUSIVE` or a credential error. No upgrade action required.
- Linux/macOS installer: use an older supported Python when the newest one cannot create a virtual environment. No upgrade action required.
- Fixed: a Challenge scope whose `ca` file cannot be loaded is refused as `scope_invalid` before any test is sent or logged as sent, the cooldown starts or an approval is spent; the run had failed after all three, and `challenge-run` printed a traceback. No upgrade action required.
- Fixed: an endpoint whose configured `ca` or client certificate and key cannot be loaded reports that (`trust` INCONCLUSIVE) without contacting it, instead of a handshake that did not complete at every address. No upgrade action required.
- Fixed: `challenge-approve` given while an MCP run is spending an approval for the same target is no longer overwritten by the older approval's remaining runs, or deleted. No upgrade action required.

## 0.3.0

- Errors name the file and how to create it: a missing inventory says where `verify.toml` belongs and points to the
  manual's Inventory section, a missing Challenge scope to its Challenge section (they said "QVerify could not read its
  files or open the requested interface." and "The Challenge scope must be a regular file."). The CLI creates its data
  folder, and `doctor` says whether the inventory and the scope exist, and where.
- MCP: the local server is a standard-library stdio server and answers in about 5 seconds instead of 23 to 41 on a
  Windows PC; the tools and their answers are unchanged. On Windows the installer also puts `acxelin-qverify.exe` in the
  bin folder, so MCP clients that start it without a shell find it, and says that installing takes one to three minutes.
- QVerify stays MCP and command line only: no console.
- Requires acxelin-core 2.1 or newer within 2.x. Upgrade: run the 0.3.0 release folder's installer; inventory, scope,
  approvals and reports are kept.

## 0.2.0

- `acxelin-qverify` with no command shows where to start, as the other products do; the installers print it.
- Fixed: a host that is not a DNS name or IP address, in the inventory or the Challenge scope, is a configuration error, not a crash that hid the whole inventory.
- Fixed: a Challenge scope naming a certificate or key that is missing or cannot be loaded is refused before any test is sent, logged as sent, or its approval spent (it was refused only mid-run).
- Fixed: checking an endpoint's groups no longer blames the group when the cipher or signature was the cause; the IPv6 Host header is bracketed; NAT64 and IPv4-compatible DNS answers are judged by their real address; a name lookup is limited to 4 seconds.
- MCP: the tools that send traffic (`verify_endpoint`, `challenge_run`) keep 12 calls a minute; reading the inventory and saved results has its own budget of 120. A run inside a target's cooldown is refused as `cooldown`, a broken scope as `scope_invalid`, and an argument of the wrong type as `malformed`. Listing recent runs is about 8 times faster with many saved reports.
- `install.sh` (Linux, macOS) closes the product's console still running from the old install before replacing it, as
  `install.ps1` does on Windows. Nothing to do when upgrading.
- Removed: the browser console; QVerify is used through MCP and the CLI. `acxelin-qverify console` is gone; run
  `challenge-run` from the CLI, or approve MCP runs with `challenge-approve`.
- `acxelin-qverify update` installs the newest release: it downloads the release's wheelhouse from GitHub, checks Acxelin's ML-DSA-87 signature (`.sig`) and every file against `SHA256SUMS`, and runs its installer; a release without a valid signature is refused. `--check` only reports. 
  Upgrade: the first update to this version is made from its release folder as before; later ones can use `update`.
- The installer works like the other products' (PATH, OpenSSL, quiet pip with a fallback, clean reinstall, a clear message for an unsupported Python) and is started on Windows by double-clicking `install.cmd`.
- Windows: the release folder brings OpenSSL 3.5, and the installer puts it next to the product; nothing to set.

- MCP: `challenge_run` is offered over stdio again (destructive, approval required); `verify_inventory` describes each
  policy and lists Challenge targets; a failed `group` check names the required and negotiated groups; refusals carry a
  fixed `reason`.
- MCP: tools have titles; an unconfigured host or unknown run ID is refused as `unknown_id`, not `malformed`;
  `verify_inventory` lists `recent_runs` and the Challenge scope's state; the `needs_approval` refusal gives the command;
  `transition` says it admits classical-only clients; reports name certificate keys and issuer signatures next to their OIDs.
- Requires acxelin-core 2.0 or newer within 2.x.
- MCP: tool descriptions distinguish live TLS checks, offline credential verification and saved reports.
  Use the new `verify_inventory.credential_details` to find the expected identity, purpose and accepted policy IDs
  for each credential. Existing `credentials` and `policies` ID lists remain available.
- Approvals and reports bind the scope and inventory by their SHA-384 digest (was SHA-256); approve again after upgrading.
- Challenge: any case that presents a client certificate and is answered `certificate required` is now INCONCLUSIVE,
  not PASS; `forbidden_signature` with an ML-DSA client credential was counted as a refusal it never tested.
- Challenge waits 3 seconds, up from 1.5, for a post-handshake refusal.
- `challenge-cases` exits 0 on success; `challenge-approve --json` prints the approval record.
- Scope and inventory files with a UTF-8 byte order mark are accepted.
- `result` and `mcp` work without `verify.toml`; an invalid inventory is still refused.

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
