# Customer journey audit (Stage 1)

Goal: a customer goes from the release page to real work in every product on their own, without the manual. This is
what happened when we tried, at commit 6978e08 (QGuard, QReadiness and QVPN 2.0.0; QVerify 0.2.0), with release folders built
by `tools/wheelhouse.py` exactly as CI builds them. No code was changed for this stage.

## Where it ran, and what was not covered

| Machine | How | Covered |
|---|---|---|
| Windows 11 (the owner's PC) | Acxelin fully uninstalled first (consoles, QVPN 1.3.0, data backed up); dev tools kept out of the walk's environment | QReadiness, QGuard, QVerify installs and main jobs; connectors |
| Ubuntu 26.04 (WSL), fresh users | `acme-linux`, `acme-admin`, `acme-alice`, created for the walk | All four products; QVPN gateway and Linux client |

Not covered, and why:
- **macOS:** no Mac available. Tunnelblick's ML-KEM-1024/ML-DSA-87 support is untested.
- **A clean Windows VM or Sandbox:** not used. The owner's account stood in for it, so a first-run Defender or SmartScreen prompt may not show here.
- **QVPN Windows app, from invitation to "Protected":** the QVPN 2.0 Windows Setup is only built by CI, so there was nothing to install locally. OpenVPN 2.7.9 is still installed from before; its uninstall was outside what was approved.
- **QReadiness and QVerify connectors in Claude Code:** the CLI's sign-in has expired on this PC. Only the spawn behaviour was tested (below).

## Timings (machine time per step; reading time not counted)

| Product | Step | Windows | Linux |
|---|---|---|---|
| All | Install from release folder | QVerify 150 s, silent throughout | QReadiness 121 s, QGuard 63 s, QVerify 67 s |
| QReadiness | First scan of a small repository | ~15 s (console; path typed by hand) | 2.3 s (CLI) |
| QGuard | Create CA → protect service → start → check | 4 console actions, no terminal; check 3.1 s | `try` tour: a few seconds, clear |
| QVerify | Check one endpoint | 3.5–6.1 s, after writing `verify.toml` by hand | same |
| QVerify | CLI `--help` | 10.3 s | ~2 s |
| QReadiness / QVerify MCP | Answer `initialize` | 23–41 s | — |
| QVPN | Gateway plus one person | — | ~15 admin commands and 2 long-running root terminals; ~8 commands for the person |
| QVPN | Tunnel up | — | 1.3 s with the app; 2.0 s with `join` |

## OpenVPN clients and CNSA 2.0 (verb 4 logs, both gateway builds, `cnsa2_only = true`)

| Client | Result |
|---|---|
| Ubuntu `openvpn` 2.7.0-1ubuntu1.4, OpenSSL 3.5.5 | **Confirmed:** ML-KEM-1024 key agreement, ML-DSA-87 peer certificate both ways |
| OpenVPN 2.7.9 built as in `deploy/Dockerfile`, OpenSSL 3.5.5 | **Confirmed** |
| Windows OpenVPN 2.7.9 (OpenSSL 3.6.5, DCO 2.8.15) | Version only; no tunnel test, because the QVPN 2.0 Setup is not built locally |
| macOS Tunnelblick | Untested (no Mac) |
| OpenVPN Connect | Not used by QVPN; untested |

## Problems, worst first

1. **The AI connectors do not start out of the box on Windows.**
   - **Codex:** finds both servers, then gives up: "MCP startup failed: timed out handshaking with MCP server after 30s". The shipped `connectors/codex/config.toml` sets `startup_timeout_sec = 30`, but QReadiness answered `initialize` after 41 s and QVerify after 34 s on a cold start (23 s warm).
   - **Cause:** about 150 module files are opened at startup, and Windows Defender scans each one (29 ms per open, 4.5 s in total; `nt.stat` takes another 2 s). The same cost makes `acxelin-qverify --help` take 10 s.
   - **With 120 s, Codex works.** It lists both servers' tools (QReadiness 8, QVerify 7), and scan and findings return in about 2 s each. `verify_endpoint` and `challenge_run` stop at Codex's own approval prompt, which non-interactive `codex exec` can't answer. So QVerify's own refusal of an unapproved Challenge was not reached through Codex; the MCP test suite covers it.
   - **Claude Code:** the plugin starts the bare name `acxelin-qreadiness`, but on PATH that is a `.cmd` shim. A client that spawns it without a shell gets ENOENT (tested with Node's `spawn`). Whether Claude Code itself resolves `.cmd` is not verified (its sign-in has expired here).
2. **Default QGuard services refuse CNSA 2.0 clients.**
   - New services get policy `strict` (X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768) and don't accept pure ML-KEM-1024. `acxelin-qverify endpoint api --policy cnsa2` fails on "group" against a QGuard service set up by the console's guided run.
   - The first run offers no CNSA 2.0 choice. The console's check reports "X25519MLKEM768 … quantum-safe" without saying it isn't CNSA 2.0.
   - This goes against CLAUDE.md rule 5 (CNSA 2.0 first by default on the 2.0 line).
3. **The QVPN gateway labels CNSA 2.0 connections "not CNSA 2.0".** It says "an unreported certificate and an unreported key exchange" and sets metrics `cnsa2: false`, even with `cnsa2_only = true`.
   - It happened on the second connection in 3 of 3 runs, and on 30 of 42 reconnects.
   - The cause is a race between the management interface and the log reader.
   - This breaks the manual's advice: "when everyone shows CNSA 2.0, set cnsa2_only".
4. **A Linux person never sees "Protected" on the documented path.**
   - `join` prints the raw OpenVPN log.
   - `acxelin-qvpn status` says "Not connected. No VPN client is running on this machine" while the tunnel is up, and says it to the user even when the app holds the tunnel as root.
5. **QVPN has no path from `setup` to a lasting gateway.**
   - `setup` writes `~/acxelin-vpn` and puts the CLI in `~/.acxelin`, but the systemd units expect `/opt/acxelin-vpn`, `/etc/acxelin-vpn` and the `acxelin` user.
   - Enrollment (`ca serve`) and the gateway each need their own terminal.
   - `sudo acxelin-qvpn gateway` and `sudo acxelin-qvpn join` give "command not found", because sudo's `secure_path` doesn't include the user's own bin folder.
   - The PQCvpn benchmark (pqcrypto.ai) asks the customer for one install and one sign-in, because they host the gateway. We can't host for customers, but the one-command target still holds.
6. **QVerify has no console, and its first-run errors don't say what to do.**
   - The inventory (`verify.toml`) and the Challenge scope are written by hand from the manual. Lab names need `addresses`, and the CA path has to be found in QGuard's folder.
   - `~/.acxelin-qverify` isn't created at install.
   - With no inventory, the error is "QVerify could not read its files or open the requested interface." With no scope, it is "The Challenge scope must be a regular file."; neither says which file or how to create it.
   - `doctor` prints only the version and OpenSSL.
7. **A fresh Windows PC has no Python.** The installer stops and points to winget, so the customer leaves the product to install a runtime first.
8. **Installs are silent for 1–2.5 minutes.** They show no progress or time estimate, which looks like a hang.
9. **QReadiness console:** the folder to scan has to be typed or pasted as a path; there is no folder picker.
10. **QVPN rough edges:**
    - Two devices with the same certificate name keep knocking each other off ("replaced_devices": 41), with no explanation.
    - An old certificate stays valid after a new invitation.
    - Restarting the app right after Ctrl+C: "the connection was reset by the other side".
    - Generated configs log "DEPRECATED OPTION: --persist-key", and `join` warns about cached passwords.
11. **The docs disagree.**
    - The QVPN installer's "Start here" says `ca init` first; the README says `setup`.
    - The manual sends Linux users to a `.deb` that isn't in the release folder.
    - QVPN `doctor` has no gateway check.
12. **Small things:**
    - The QVPN uninstall leaves `qvpn.ico` behind, and its message wording is odd.
    - QGuard's "Start QGuard on this computer" gives no feedback for about a second.
    - The Linux installers print "Add ~/.local/bin to your PATH" even when Ubuntu's profile already adds it at the next login.

What worked well: QGuard's guided first run (CA, service, start, check) takes four actions with no terminal, and its wording is plain. The QGuard `try` tour is clear. QReadiness scan output ranks what to fix, in plain terms. QVerify verdicts are clear once the inventory exists. The QVPN app gets to "Protected" in 1.3 s with ML-KEM-1024 and ML-DSA-87.

## Plan (Stage 2, tests first, after approval)

1. **Core: a guided first-run mechanism.**
   - Numbered steps that each do real work, with progress saved per product so a run resumes where it stopped, and reopenable from Settings.
   - QGuard's existing first run moves onto it unchanged. QReadiness gets: choose a folder (picker, not a typed path) → scan → open the report. QVPN's console gets: set up gateway → invite first person.
2. **QVerify console** (rule 7, like the others).
   - Verify: add an endpoint from a form that writes `verify.toml`, then check it.
   - Challenge: the scope file shown read-only, and each run confirmed by the person.
   - Results and the audit log.
   - First-run steps: add endpoint → check → read the verdict.
   - Clear errors that name the missing file and the command or button that creates it.
3. **CNSA 2.0 in QGuard.**
   - New services accept pure ML-KEM-1024 alongside the hybrids, with `cnsa2` as a first-run choice.
   - Checks say "CNSA 2.0" or "not CNSA 2.0" outright.
   - Existing services, files and policies keep working (rule 5). The exact default change is for the owner to decide.
4. **QVPN.**
   - One command (`acxelin-qvpn setup --gateway`) sets up the CA, enrollment and gateway as system services in the layout the units expect, and prints the invitation.
   - `join` and the app import the profile into the OpenVPN client and connect, ending in "Protected". If the client is missing, they say which one to install and where to get it.
   - `status` reports the running tunnel whoever runs it.
   - The CNSA 2.0 label race gets a test that shows it fixed.
   - Same-name devices get an explained refusal.
5. **Same installer everywhere.**
   - Progress lines while installing.
   - Data folders created.
   - The same "Start here" pointing at the console's first run.
   - Command shims that also work when run with `sudo` or without a shell (an `.exe` launcher on Windows, the absolute path in connector configs).
6. **Connectors.**
   - A 120 s startup timeout in the Codex config.
   - Startup trimmed by importing heavy modules only when a tool needs them, aiming at under 10 s cold on Windows.
   - Both measured again under Codex and, once signed in, Claude Code.
7. **Docs.** READMEs, manuals, CHANGELOGs (with upgrade steps), screenshots and `documents/knowledge-transfer.md` updated together. The disagreements listed in problem 11 fixed.

Not planned: bundling Python on Windows. It would remove problem 7, but it is a packaging decision for the owner (size, updates, signing).

Stage 3 repeats these walks, with before and after timings in `review/customer-journey-results.md`.
