# Customer journey results (Stage 3)

The Stage 1 walks ([customer-journey-audit.md](customer-journey-audit.md)) repeated on the Stage 2 code: release folders built
with `tools/wheelhouse.py` exactly as CI builds them, installed from those folders, run as a customer would. The machines
are the same as Stage 1: the owner's Windows 11 PC, with Acxelin uninstalled before the walk and the Stage 1 walk data moved
aside, and Ubuntu 26.04 in WSL with fresh users (`acme-linux3`, `acme-admin2`, `acme-alice2`).

## Before and after

Machine time per step. Reading time isn't counted.

| Product | Step | Stage 1 | Stage 3 |
|---|---|---|---|
| QGuard, Windows | First run in the console | 4 actions; the check doesn't say whether it is CNSA 2.0; nothing says the first run is finished | 4 actions: create the CA 0.6 s, protect the service 2.6 s, start 5.0 s, check 3.6 s. The check says "CNSA 2.0: No" and why, then "Getting started is done" |
| QGuard + QVerify, Windows | `cnsa2` check of a service set up in the console | **FAIL** on the key exchange: default services refused pure ML-KEM-1024 | `group` PASS while watching. After **Turn on enforcement**, `strict` and `cnsa2` both PASS |
| QReadiness, Windows | Choose a folder, scan, read the report | Path typed by hand; scan about 15 s | Two clicks in the folder browser (0.1 s each), scan 1.1 s, **Open the report**; the first run closes itself |
| QVerify, Windows and Linux | First command with no inventory | "QVerify could not read its files or open the requested interface." | "Missing Verify inventory at …\verify.toml. Create it as the manual's Inventory section shows." |
| QVerify, Windows and Linux | First Challenge command with no scope | "The Challenge scope must be a regular file." | "There is no Challenge scope file at …\challenge-scope.toml. Create it as the manual's Challenge section shows." |
| QVerify | `doctor`, also printed by the installer | Version and OpenSSL only | Also names the inventory and the scope, each Found or Missing |
| QVerify, Windows | `acxelin-qverify --help` | 10.3 s | 1.4–1.6 s |
| QReadiness / QVerify MCP, Windows | `initialize` answered | 41 s / 34 s cold, 23 s warm | 1.8 s / 1.2 s |
| MCP, Windows | A client that starts the command without a shell (Node `spawn`) | ENOENT: only a `.cmd` on PATH | Answers in 1.4 s through the new `.exe` launcher |
| Codex | Both connectors at Codex's default 30 s start timeout | "timed out handshaking with MCP server after 30s" for both | Both start. QReadiness `projects`, `scan` and `findings` run in 0.3–1.8 s each |
| QVPN, Linux | Administrator: from install to a gateway that lasts | About 15 commands and two root terminals left running; `sudo acxelin-qvpn …` was "command not found" | 4 commands: install, `doctor --gateway`, `sudo "$(command -v acxelin-qvpn)" setup vpn.acme.test --gateway --route …` (2.9 s), the printed `invite` (0.9 s). The gateway, enrollment and daily CA maintenance run as systemd services; nothing is left open |
| QVPN, Linux | The person, from invitation to tunnel | `join` printed the raw OpenVPN log and never said "Protected"; `status` said "Not connected" while the tunnel was up | `join` enrolls and says "Protected" with "ML-KEM-1024, gateway certificate ML-DSA-87 (CNSA 2.0)" 3.1 s after it starts. `status` says the same from Alice's own account, and a ping to the office network answers |
| QVPN, Linux | The gateway's label for a CNSA 2.0 connection | "not CNSA 2.0" on the second connection in 3 of 3 runs | "CNSA 2.0 (ML-DSA-87, ML-KEM-1024)" on both connections |
| Every installer | The silent pip step | 1 to 2.5 minutes with no word | Says "this takes one to three minutes" before it starts |

Install times varied with the machine's load, not with the products. Windows took 159 to 264 s per product while the test
suites and a release build ran alongside. In WSL the Stage 3 installs took 12 to 33 s, against 63 to 121 s in Stage 1.
The only installer change is the progress line, so neither difference should be read as a speed-up.

## The audit's problems, one by one

| # | Problem (Stage 1) | Now |
|---|---|---|
| 1 | The connectors didn't start in Codex on Windows, and a shell-less start found no command | **Fixed.** The local MCP servers are a standard-library stdio server in core, which answers in 1 to 2 s; the SDK still serves HTTPS and drives the tests. The installers put a real `.exe` on PATH. The Codex config allows 120 s anyway. Shown in Codex |
| 2 | Default QGuard services refused CNSA 2.0 clients | **Fixed.** `strict` admits pure ML-KEM-1024, listed after the hybrids. The console offers "CNSA 2.0 only" and labels each check. Shown with QVerify |
| 3 | The QVPN gateway labelled CNSA 2.0 connections "not CNSA 2.0" | **Fixed.** A connection stays unlabelled until its handshake line is read. Shown on a real gateway, reconnect included |
| 4 | A Linux person never saw "Protected" | **Fixed.** Shown with `join` and `status` |
| 5 | No path from `setup` to a lasting gateway, and `sudo` didn't find the command | **Fixed.** `setup NAME --gateway`, and every command that needs root is printed with its full path. The walk found one more bug here (below), now fixed |
| 6 | QVerify: TOML written by hand, and unclear errors | **Errors fixed.** By the owner's decision QVerify stays MCP and command line only, so the inventory is still written from the manual. Its console was built in Stage 2 and removed again |
| 7 | A fresh Windows PC has no Python | **Unchanged.** The installer still stops and gives the one `winget` command. Bundling Python is a packaging decision for the owner |
| 8 | Installs were silent for minutes | **Fixed.** The progress line |
| 9 | QReadiness needed a typed path | **Fixed.** The folder browser |
| 10 | QVPN rough edges | **Fixed or explained:**<ul><li>a device replaced by another with the same name is explained, and the old certificate is refused once a newer one exists;</li><li>restarting the app waits for the old window;</li><li>no `persist-key`, and `auth-nocache` is set.</li></ul>Revoking at redemption would need core's EST code, so it wasn't done |
| 11 | The docs disagreed | **Fixed.** The QVPN "Start here" leads with `doctor` and `setup --gateway`; the manual no longer points at a `.deb` the folder lacks; `doctor --gateway` checks the gateway |
| 12 | Small things | **Partly fixed:**<ul><li>QGuard's check and first run say what happened;</li><li>the QVPN uninstall's leftover icon and its wording are not changed.</li></ul> |

Every console except QVerify's opens on a guided first run built on core's `firstrun`. The steps are numbered and each does real
work. A step is done when its result exists, so the page can't tick it off. A restart resumes the run, and Settings shows it again:
- **QGuard:** create the CA, protect a service, start QGuard and check it.
- **QReadiness:** choose a folder, scan it, read the report.
- **QVPN:** set up the gateway, invite the first person, see them connect.

## Found by the Stage 3 walks, and fixed

- **The QVPN gateway service could not start under systemd.** The CA folder belongs to the `acxelin` user (0700, written with
  `UMask=0077`). The gateway runs as root, but with only network capabilities, so it could not read `crl.pem` and stopped after
  five restarts. It now keeps `CAP_DAC_READ_SEARCH`, which reads files it does not own and never writes them. The unit still
  scores 4.0 on `systemd-analyze security`, within the 4.0 limit. A test covers it.
- **The QReadiness folder browser crashed on Linux.** CI found it: the junction check used a constant that only Windows'
  `stat` module has. Fixed, with a test that runs on every system.
- **CI expectations:** the QGuard interop matrix still predicted that a client offering only ML-KEM-1024 is refused under
  `strict` and `transition`, so it was updated to the 2.1 behaviour. The Windows install check in CI now matches an install
  made with `ACXELIN_OPENSSL` set, where the installer keeps only the `.cmd` wrapper.
- **Local build only:** a scripted edit on Windows had left `products/verify/install.sh` with CRLF line endings in the
  working tree. Git stored it with LF, so CI and real releases were not affected. The release folder built from this working
  tree failed with `set: Illegal option -`. The working copy was restored, and the walk was repeated.

## Tests and CI

| Suite (Windows, each product separately) | Result |
|---|---|
| `ruff check .` | clean |
| core, QGuard, tools | 691 passed, 54 skipped, 1 failed: `test_scenarios.py::RevocationFollowTest`, a timing test. It failed during a run that took 6 h 55 min on a machine running other suites and a release build alongside, and passes alone (26 of 26 with the first-run tests) |
| QReadiness, website | 917 passed, 3 skipped |
| QVPN | 373 passed, 22 skipped (Linux, root, network-namespace and real-tunnel tests can't run on Windows) |
| QVerify | 69 passed, 3 skipped (POSIX file modes; nginx not installed) |

CI on the Stage 2 pull request is green for core, QReadiness, QVerify, QVPN, the website, CodeQL and the repository checks.
QGuard is running again after the interop fix; the final state is in the pull request.

## Not covered, and why

- **macOS** (no Mac), so Tunnelblick is also untested.
- **A clean Windows VM:** the owner's account stood in for it.
- **The QVPN Windows Setup and app** from an invitation to "Protected": the Setup is built only in CI.
- **The connectors in Claude Code:** the CLI's sign-in has expired on this PC. The shell-less start it depends on is shown
  above, with Node.
- **QVerify's `verify_endpoint` and `challenge_run` through Codex:** non-interactive `codex exec` stops them with its own
  approval prompt ("approval policy is never") before QVerify answers. QVerify's own refusal of an unapproved Challenge is
  covered by its tests.
- **The QVPN join in the walk used `--key-passphrase-env`,** because the script has no terminal to type the device passphrase
  in; a person at a terminal types it.

## Left for the owner to decide

- Bundling Python with the Windows installers (problem 7).
- Whether QVPN's "See them connect" step should also accept the person's own "I'm Protected" when the console can't read the
  gateway's status. Today the step finishes only when a gateway the console reads reports someone connected.
- A wording point Codex raised: QReadiness describes AES-ECB as "a quantum computer weakens it" while marking it
  `broken_today`. AES-ECB is already broken without a quantum computer.
- When to release: core first (`core-v2.1.0`), then QGuard, QReadiness and QVPN 2.1.0, and QVerify 0.3.0. Nothing is tagged.
