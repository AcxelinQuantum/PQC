# Changelog

## 0.3.0

- Restored the local browser console with a resumable guide for adding a site, running Verify and reading the verdict.
- The console can edit inventory sites and display saved results, recent audit entries and file paths. Challenge shows
  the operator's read-only scope and requires a fresh confirmation of the target and cases for each run.
- The installer adds QVerify Console to the Start menu (the application list on Linux), as the other products do. On
  Windows it also puts `acxelin-qverify.exe` in the bin folder, so MCP clients that start it without a shell find it.
- MCP: the local server is a standard-library stdio server and answers in about 5 seconds instead of 23 to 41 on Windows.
- The CLI creates the data folder. `doctor` shows whether the inventory and scope files exist and where to find them.
- Upgrade using the 0.3.0 release installer or `acxelin-qverify update` once the signed release is available. Keep your
  existing inventory, scope and reports. Run `acxelin-qverify console` to open the guide, or `console link` from an
  interactive terminal if the console is already running.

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
