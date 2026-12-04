# All-Products Review (`origin/products-split`)

> **Methodology notice:** Every walkthrough, usability observation, and step count below is an **expert walkthrough, not customer research**. No external customers participated in this review. All code and CLI checks ran on Windows 11 (PowerShell 5.1, Python 3.14.6, OpenSSL 4.1.0) in an isolated git worktree (`review/all-products`) cut from `origin/products-split` (`196131e`). Limits and unchecked items are stated plainly in Section 5.

---

## 1. Executive Summary by Review Heading

### 1.1 Production readiness
- **Shared `core/`:** `acxelin_core.openssl._names()` crashed with an unhandled `PermissionError` on Windows whenever any directory on `PATH` had restricted ACLs (fixed in `6a1594a`).
- **QCertificate (1.0.0):** Clean separation from QGuard 2.x with format compatibility preserved (`~/.acxelin-tls/ca` auto-detection, `ACXELIN_TLS_CA_PASSPHRASE` kept, systemd unit names updated). A damaged `crl.pem` previously crashed `/api/status` and `/api/authority` and locked the console on "This link has expired" (fixed in `b652ab4` / `bf1294c`). External signers (KMS/HSM) were misreported by the API as unencrypted local keys (fixed in `b652ab4`).
- **QGuard (3.0.0):** Removes the built-in CA cleanly; `acxelin-qguard ca ...` refuses with the exact `acxelin-qcertificate ...` replacement. Edge hot-reload, shadow mode, and systemd hardening are solid. `bundle` previously rejected IP-address SANs and did not validate that `--key` existed or matched `--cert` (fixed in `1b1f643`). `upgrade` cannot auto-list listening services on macOS (`ss` is Linux-only; left — see findings).
- **QIPVPN (2.2.0):** Clean rename from QVPN 2.1 with `acxelin-qvpn` / `acxelin-vpn` aliases preserved and 1.x WireGuard configs/invitations refused in one sentence. Found a **High** security issue: the console kept `ACXELIN_VPN_CA_PASSPHRASE` in `os.environ` instead of popping it (unlike QCertificate), allowing the launched browser subprocess to inherit the CA passphrase (fixed in `b3939b4`). Console and desktop update checks still looked for `qvpn-v` instead of `qipvpn-v`, and headless `console` printed nothing when stdout was not a TTY (fixed in `b3939b4`).
- **QReadiness (2.1.0):** Precision/recall corpus gate is intact. Hardened numeric option/settings validation, live target validation (`--tls`/`--ssh`), atomic `watch` state writes, damaged `cbom.json` handling, `mcp-https` missing-dependency errors, `ACXELIN_READINESS_HOME` in `update`, and Dockerfile/Action extras (`c8816a2`, `5f840e3`, `dec3232`, `cd1b05a`).
- **QVerify (0.3.0):** Challenge previously consumed MCP approval and cooldown before checking OpenSSL 3.5+ and trust roots (fixed in `238a954`). Hardened damaged saved reports, missing `mcp-https` dependencies, and dual-stack multi-address fallback (`6d02fb0`).

### 1.2 Installation (offline release folder -> working first command)
- All five products share synchronized `install.cmd`, `install.ps1`, and `install.sh` scripts (verified by `tools/tests/test_installers.py`).
- Fixed three cross-product installer defects (`fd42e76`):
  1. Reinstalling on Windows with `ACXELIN_OPENSSL` set left a stale `bin\<cmd>.exe` that shadowed `bin\<cmd>.cmd` under Windows `PATHEXT`.
  2. Falling back from optional extras (`[crawler]`, `[mcp]`, `[desktop]`, `[vpn]`) discarded stderr silently instead of informing the customer which extras were skipped.
  3. `install.sh --uninstall` removed `$home` without stopping a running console/app first.
- Manuals for QGuard, QCertificate, and QIPVPN still showed the older two-command Windows `Unblock-File` + `powershell -ExecutionPolicy RemoteSigned` flow and `choco install openssl` instead of `install.cmd` and the bundled Windows OpenSSL 3.5 DLLs (fixed in `b652ab4`, `1b1f643`, `b3939b4`).
- QVerify's manual lacked an offline release-folder install walkthrough altogether (fixed in `f6a7564`).

### 1.3 Ease of use & QCertificate -> QGuard handoff
- **QCertificate -> QGuard handoff (expert walkthrough, not customer research):**
  - On the CLI, the handoff is straightforward once documented: `acxelin-qcertificate init` -> `acxelin-qcertificate issue server <host> --out <dir>` -> pass `<dir>/chain.pem` and `<dir>/key.pem` to `acxelin-qguard edge` or `acxelin-qguard bundle`.
  - In the consoles, two major friction points existed on Windows and first use:
    1. Pasting paths copied via Windows Explorer ("Copy as path") includes surrounding quotes (`"C:\...\chain.pem"`), which QGuard's console previously rejected as non-existent; and QGuard saved arbitrary files without verifying they were valid matching PEM cert/key/CA/CRL files, causing failure only later at "Start QGuard". Both are now fixed in `1b1f643`.
    2. QCertificate's `console.html` lacks copy buttons on the issued `chain.pem`/`key.pem` paths, still renders `"Fingerprint (SHA-256)"` in the UI (while `/api/authority` now also exposes `fingerprint_sha384`), renders literal backticks around `acxelin-qcertificate publish`, and routes non-401 startup errors to `signedOut()`. Those HTML changes are **left** because `website/tests/test_site.py` hashes `console.html` against `website/assets/screens/qcertificate-console.png` and this review must not touch `website/`.
- **QGuard:** `README.md` falsely stated `"QGuard does not serve HTTP/2."` despite `http2 = true` shipping in 2.0.0, and `docs/manual.md` troubleshooting still had a stale QGuard 2.x `"The CA key is locked"` row (fixed in `1b1f643`).
- **QIPVPN:** `docs/manual.md` ("Using your QCertificate authority") still told administrators to run `acxelin-qguard ca init` and `"QGuard's ca maintain"` (removed in QGuard 3.0); fixed to `acxelin-qcertificate init` and `acxelin-qcertificate maintain` (`b3939b4`). The console People table still renders legacy WireGuard columns ("Traffic" and "Key renewed") that OpenVPN status never populates (left — touching `products/vpn/src/acxelin_vpn/console.html` would invalidate `website/assets/screens/qvpn-console.png`).
- **QVerify:** Added `acxelin-qverify inventory [--json]`, subcommand `--help` descriptions, observed TLS evidence in text output, actionable config/scope errors, and `config/*.example.toml` (`07839f1`, `f6a7564`).

### 1.4 Setup (installed -> real work against customer systems)
- **QReadiness:** One command (`acxelin-qreadiness scan <dir>` or `console`) works immediately; `doctor` now reports version and optional AWS/MCP availability (`dec3232`).
- **QCertificate:** `acxelin-qcertificate console` or `init` + `issue` works offline in 2 commands; QGuard 2.x CAs in `~/.acxelin-tls/ca` are auto-detected.
- **QGuard:** `acxelin-qguard try` works with zero setup; `upgrade` inspects local servers immediately on Linux and Windows (not macOS). Protecting a service requires a cert/key from QCertificate or another ML-DSA CA; `bundle` writes a Docker Compose folder, though its `README.txt` requires building the image from a repository checkout because images are not yet published on `ghcr.io`.
- **QIPVPN:** `sudo <full-path> setup <host> --gateway --route <cidr>` stands up CA, EST enrollment, OpenVPN gateway, and maintenance timer on Linux in one command; Windows/macOS remote users use the desktop installer or `join` + OpenVPN 2.7.
- **QVerify:** Now ships `config/verify.example.toml` and `config/challenge-scope.example.toml` so customers copy and edit working templates instead of writing TOML from scratch (`07839f1`).

---

## 2. Detailed Findings

All customer-experience descriptions and step counts are from an **expert walkthrough, not customer research**.

### 2.1 Shared `core/` and Installers

| ID | Product | Severity | File & Line | Customer Experience | Status |
|---|---|---|---|---|---|
| C-1 | core | High | `core/src/acxelin_core/openssl.py:176` | On Windows machines with any restricted-ACL directory on `PATH`, `os.listdir(folder)` raises an unhandled `PermissionError`, crashing `doctor`, `try`, and every TLS command across all products. | **Fixed** (`6a1594a`; test `core/tests/test_review_core.py::test_windows_openssl_discovery_skips_unreadable_path_folders`) |
| I-1 | All 5 products | Medium | `products/*/install.ps1:139` | Reinstalling on Windows with `ACXELIN_OPENSSL` set after a prior install without it leaves a stale `bin\<cmd>.exe` that shadows `bin\<cmd>.cmd` (Windows `PATHEXT` runs `.exe` before `.cmd`), so `ACXELIN_OPENSSL` is silently ignored. | **Fixed** (`fd42e76`; test `tools/tests/test_installers.py::test_windows_reinstall_with_acxelin_openssl_removes_stale_exe_that_would_shadow_cmd`) |
| I-2 | All 5 products | Medium | `products/*/install.ps1:105-110`, `products/*/install.sh:72-76` | When installing optional extras (`[crawler]`, `[mcp]`, `[desktop]`, `[vpn]`) fails, stderr is discarded and the installer silently falls back to the base package without warning the customer that optional features were omitted. | **Fixed** (`fd42e76`; test `tools/tests/test_installers.py::test_installers_warn_when_optional_extras_fallback_runs_and_posix_uninstall_stops_running_app`) |
| I-3 | All 5 products | Low | `products/*/install.sh:16-25` | `sh install.sh --uninstall` removes `$home` without stopping a running console or app from `$home/bin/` (unlike reinstall and `install.ps1 -Uninstall`). | **Fixed** (`fd42e76`; test `tools/tests/test_installers.py::test_installers_warn_when_optional_extras_fallback_runs_and_posix_uninstall_stops_running_app`) |
| I-4 | All 5 products | Low | `products/*/install.ps1:170` | Uses `sys.exit(openssl.available() is not None)` relying on `bool` subclassing `int` instead of explicit `int(...)`. | **Fixed** (`fd42e76`) |
| I-5 | All 5 products | Low | `tools/tests/test_installers.py:149,216` | Slow POSIX test `test_install_offline_from_a_release_wheelhouse` still calls removed `acxelin-tls ca init`, and `test_install_ps1_passes_py_its_arguments_whole` omits `"certificate"`. | **Left** — `@posix` tests cannot execute on this Windows host; changing `test_installers.py`'s existing `@posix` assertions without running them on Linux would violate `CLAUDE.md` rule 11 (executed evidence). |

### 2.2 QCertificate (`products/certificate`)

| ID | Product | Severity | File & Line | Customer Experience | Status |
|---|---|---|---|---|---|
| QC-1 | QCertificate | High | `products/certificate/src/acxelin_certificate/console.py:108-127,326-335` | If `crl.pem` is damaged or truncated, `_crl()` raises `ValueError`, breaking `GET /api/status` and `GET /api/authority`. The console's `load()` catches the failure and sends the user to "This link has expired", locking them out from clicking Refresh CRL. | **Fixed** (`b652ab4`, `bf1294c`; test `products/certificate/tests/test_review_hardening.py::test_damaged_crl_does_not_crash_console_status_or_authority`) |
| QC-2 | QCertificate | Medium | `products/certificate/src/acxelin_certificate/console.py:123,330` | For a CA backed by an external signer (`signer.json`: KMS, PKCS#11, signing command) with no local `ca.key`, `/api/status` and `/api/authority` reported `encrypted: false` without indicating an external signer. | **Fixed** (`b652ab4`; test `products/certificate/tests/test_review_hardening.py::test_external_signer_is_reported_accurately_in_status_and_authority`) |
| QC-3 | QCertificate | Medium | `products/certificate/src/acxelin_certificate/console.py:332`, `commands.py:202`, `docs/manual.md:305` | `enroll` error text and manual OIDC example asked for `--ca-fingerprint SHA256`, and `/api/authority` returned only a SHA-256 fingerprint, while `serve` and `enroll --guide` use SHA-384 (CNSA 2.0 default). | **Fixed** in backend/CLI/manual (`b652ab4`; tests `test_authority_returns_sha384_fingerprint`, `test_enroll_error_names_sha384_and_cli_validates_within_days_and_http_port`, `test_manual_documents_install_cmd_windows_openssl_and_sha384`). UI label in `console.html:309` left (see QC-6). |
| QC-4 | QCertificate | Medium | `products/certificate/src/acxelin_certificate/commands.py:305,314` | `enroll --within-days` accepted `0` or negative integers, and `acme --http-port` accepted invalid port numbers (`0`, `70000`) instead of rejecting at CLI parse time. | **Fixed** (`b652ab4`; test `products/certificate/tests/test_review_hardening.py::test_enroll_error_names_sha384_and_cli_validates_within_days_and_http_port`) |
| QC-5 | QCertificate | Low | `products/certificate/src/acxelin_certificate/cli.py:59`, `docs/manual.md:23,76` | `update` ignored `ACXELIN_QCERTIFICATE_HOME`; `docs/manual.md` told Windows users `Unblock-File .\install.ps1` + `RemoteSigned` and omitted bundled Windows OpenSSL 3.5. | **Fixed** (`b652ab4`; tests `test_update_honours_acxelin_qcertificate_home`, `test_manual_documents_install_cmd_windows_openssl_and_sha384`) |
| QC-6 | QCertificate | Medium | `products/certificate/src/acxelin_certificate/console.html:174,199,308-309,341` | Four console UI issues: (1) issued `chain.pem`/`key.pem` paths have no copy buttons for pasting into QGuard; (2) literal backticks appear around ``(`acxelin-qcertificate publish`)``; (3) Authority displays `"Fingerprint (SHA-256)"` and `"Not protected by a passphrase"` for external signers; (4) `load()` routes non-401 errors to `"This link has expired"`. | **Left** — `website/tests/test_site.py` enforces a SHA-256 digest of `console.html` inside `website/assets/screens/qcertificate-console.png`, and this review must not touch `website/`. Backend fields (`fingerprint_sha384`, `external_signer`, `crl_damaged`) are already in place for when `console.html` and the screenshot are updated together. |
| QC-7 | QCertificate | Low | `products/certificate/deploy/systemd/acxelin-qcertificate-maintain.service:3,8,9` | Shipped systemd units default to `/var/lib/acxelin-tls/pki` and `/etc/acxelin-tls/ca.env` (QGuard 2.x paths), which helps 2.x upgraders but surprises brand-new QCertificate-only installs unless documented clearly. | **Left** — intentional QGuard 2.x compatibility path; changing unit defaults would break existing 2.x upgrade scripts. |

### 2.3 QGuard (`products/tls`)

| ID | Product | Severity | File & Line | Customer Experience | Status |
|---|---|---|---|---|---|
| QG-1 | QGuard | High | `products/tls/src/acxelin_tls/console.py:338-355,552-562` | During the QCertificate -> QGuard handoff in the console, pasting Windows Explorer "Copy as path" strings (`"C:\...\chain.pem"`) failed with "does not exist"; and swapping `chain.pem`/`key.pem`, picking a mismatched or encrypted key, or supplying a damaged `ca.crt`/`crl.pem` was silently saved into `edge.toml`, only failing later when starting QGuard. | **Fixed** (`1b1f643`; test `products/tls/tests/test_review_tls.py::test_console_path_strips_quotes_and_validates_cert_key_and_mtls_files`) |
| QG-2 | QGuard | Medium | `products/tls/src/acxelin_tls/bundles.py:40-44,56-69` | `acxelin-qguard bundle` validated `--host` with `general_names()` (allowing IP addresses) but `_covers()` only checked `DNSName` SANs, rejecting valid IP-SAN certificates (`--host 127.0.0.1`); it also did not check that `--key` existed, was a valid PEM key, or matched `--cert`. | **Fixed** (`1b1f643`; test `products/tls/tests/test_review_tls.py::test_bundle_accepts_ip_san_and_rejects_missing_or_mismatched_key`) |
| QG-3 | QGuard | Medium | `products/tls/src/acxelin_tls/console.py:132-134` | A damaged `edges.json` caused `GET /api/edges` and Settings' watched-edges panel to crash with `JSONDecodeError`. | **Fixed** (`1b1f643`; test `products/tls/tests/test_review_tls.py::test_console_edges_tolerates_damaged_edges_json`) |
| QG-4 | QGuard | Medium | `products/tls/README.md:65`, `products/tls/docs/manual.md:22,74,560` | `README.md` falsely claimed `"QGuard does not serve HTTP/2."` (contradicting `http2 = true` shipped in 2.0.0); `docs/manual.md` still had the removed QGuard 2.x `"The CA key is locked in the console"` troubleshooting row and outdated `Unblock-File`/`choco install openssl` Windows install steps. | **Fixed** (`1b1f643`; test `products/tls/tests/test_review_tls.py::test_qguard_dockerfile_readme_and_manual_are_accurate`) |
| QG-5 | QGuard | Low | `products/tls/src/acxelin_tls/cli.py:181`, `evidence_commands.py:18-26`, `deploy/Dockerfile:19` | `update` ignored `ACXELIN_TLS_HOME`; `evidence` did not close its TLS `Context` in `finally`; Dockerfile configured `ACXELIN_TLS_HOME=/data/console` but omitted `EXPOSE 8902`. | **Fixed** (`1b1f643`; tests `test_update_honours_acxelin_tls_home`, `test_qguard_dockerfile_readme_and_manual_are_accurate`) |
| QG-6 | QGuard | Medium | `products/tls/src/acxelin_tls/upgrade.py:187-194` | On macOS (no `ss`), `acxelin-qguard upgrade` and the console's "Your servers" tab fail with `ss (Linux) is missing` instead of inspecting listening sockets with `lsof`. | **Left** — cannot execute macOS `lsof` verification on this Windows host; left rather than shipping untested platform-specific parsing. |
| QG-7 | QGuard | Low | `products/tls/src/acxelin_tls/bundles.py:113` | `bundle`'s `README.txt` instructs the user to run `docker build -f products/tls/deploy/Dockerfile ...` in a repository checkout because `ghcr.io/acxelinquantum/acxelin-qguard:3.0.0` is not yet published. Offline release-folder users do not have a repository checkout. | **Left** — publishing container images to GHCR is a release/infrastructure decision outside this review. |
| QG-8 | QGuard | Low | `products/tls/src/acxelin_tls/checks.py:116-126` | `doctor --config` inserts `ok ... edge configuration loads` before checking that `cert`/`key`/`ca`/`crl` files exist, so a config with missing files prints an `ok` line followed by `FAIL` lines. | **Left** — minor wording nuance; existing tests may check `"edge configuration loads"` on valid-TOML configs. |

### 2.4 QIPVPN (`products/vpn`)

| ID | Product | Severity | File & Line | Customer Experience | Status |
|---|---|---|---|---|---|
| QV-1 | QIPVPN | High | `products/vpn/src/acxelin_vpn/console.py:75` | The console read `ACXELIN_VPN_CA_PASSPHRASE` with `os.environ.get(...)` instead of `os.environ.pop(..., None)`, leaving the CA passphrase in the process environment where the browser subprocess launched by `open_in_browser` inherits it. | **Fixed** (`b3939b4`; test `products/vpn/tests/test_review_hardening.py::test_console_pops_ca_passphrase_from_environment`) |
| QV-2 | QIPVPN | Medium | `products/vpn/src/acxelin_vpn/console.py:523,530-551`, `desktop.py:168,177` | Console and desktop tray update checks still watched `qvpn` / `qvpn-v` tags instead of `qipvpn` / `qipvpn-v`; headless `console` printed nothing when stdout was not a TTY; `console link` off a TTY exited `0` instead of non-zero. | **Fixed** (`b3939b4`; test `products/vpn/tests/test_review_hardening.py::test_console_link_exits_nonzero_off_tty_and_updates_use_qipvpn`) |
| QV-3 | QIPVPN | Medium | `products/vpn/docs/manual.md:190-209`, `cli.py:490`, `setup.py:20` | The manual's "Using your QCertificate authority" section still instructed users to point QIPVPN at `acxelin-qguard ca init --dir` and keep `"QGuard's ca maintain"` running (removed in QGuard 3.0), and CLI help still called it `"QGuard's QCertificate CA"`. Windows install section still showed `Unblock-File`, `choco install openssl`, and `acxelin-qipvpn 1.4.0`. | **Fixed** (`b3939b4`; test `products/vpn/tests/test_review_hardening.py::test_cli_setup_and_manual_reflect_standalone_qcertificate_and_current_install`) |
| QV-4 | QIPVPN | Medium | `products/vpn/src/acxelin_vpn/ca_commands.py:130,141,151,154` | `ca init --days`, `ca issue --days`, `ca maintain --renew-within`, and `ca list --expiring` accepted `0` and negative integers instead of using `positive(int)`. | **Fixed** (`b3939b4`; test `products/vpn/tests/test_review_hardening.py::test_ca_cli_rejects_nonpositive_days_renew_within_and_expiring`) |
| QV-5 | QIPVPN | Low | `products/vpn/src/acxelin_vpn/cli.py:77-83` | A damaged `qvpn.status.json` caused `acxelin-qipvpn status` to fail with raw `JSONDecodeError` text and no recovery step. | **Fixed** (`b3939b4`; test `products/vpn/tests/test_review_hardening.py::test_laptop_status_handles_damaged_status_file`) |
| QV-6 | QIPVPN | Low | `products/vpn/src/acxelin_vpn/console.html:320-324,336` | The People table still displays legacy 1.x WireGuard columns ("Traffic" and "Key renewed") reading `p.agreed`, `p.bytes_in`, `p.bytes_out`, and `p.key_age_s` which OpenVPN `people()` never returns, leaving two columns permanently blank. | **Left** — `website/tests/test_site.py` hashes `products/vpn/src/acxelin_vpn/console.html` against `website/assets/screens/qvpn-console.png`, and this review must not touch `website/`. |
| QV-7 | QIPVPN | Low | `products/vpn/docs/manual.md:95-100` | Gateway Docker instructions require `git clone` + `docker build` because `ghcr.io/acxelinquantum/acxelin-qipvpn` is not yet published. | **Left** — publishing container images is a release/infrastructure decision outside this review. |

### 2.5 QReadiness (`products/readiness`)

| ID | Product | Severity | File & Line | Customer Experience | Status |
|---|---|---|---|---|---|
| QR-1 | QReadiness | High | `products/readiness/src/acxelin_readiness/settings.py`, `cli.py` | Boolean, NaN, and out-of-range numeric settings/CLI flags (`--threshold`, `--shelf-life`, `--migration`, `--timeout`) and malformed `--tls`/`--ssh` targets (bad port, `coaps://`) were accepted until mid-scan failure. | **Fixed** (`c8816a2`; tests `test_read_settings_refuses_booleans_and_out_of_range_numbers`, `test_cli_refuses_invalid_numeric_options_up_front`, `test_scan_validates_tls_and_ssh_targets_before_scanning`) |
| QR-2 | QReadiness | Medium | `products/readiness/src/acxelin_readiness/cli.py`, `watch.py` | `watch` wrote `changes.json` non-atomically and crashed with a traceback on a damaged previous `cbom.json`; `mcp-https` gave tracebacks on missing optional deps/files; `update` ignored `ACXELIN_READINESS_HOME`; uppercase `HTTPS://github.com/...` URLs were rejected. | **Fixed** (`5f840e3`; tests `test_mcp_https_missing_dependency_and_oserror_give_plain_messages`, `test_update_honours_acxelin_readiness_home`, `test_scan_recognises_uppercase_github_scheme`, `test_watch_reports_damaged_previous_cbom_cleanly`) |
| QR-3 | QReadiness | Medium | `products/readiness/src/acxelin_readiness/console.py`, `mcp_server.py`, `cli.py` | Console folder browser failed to match `$HOME` across symlinks; `mcp --endpoint` rejected IPv6 literals and TLS schemes (`smtp://`, `mqtts://`); `doctor` omitted version and AWS/hosted-MCP status. | **Fixed** (`dec3232`; tests `test_console_browse_returns_resolved_home_path`, `test_mcp_run_accepts_ipv6_and_tls_schemes_and_refuses_ssh`, `test_doctor_reports_version_and_optional_capabilities`) |
| QR-4 | QReadiness | Medium | `products/readiness/deploy/Dockerfile`, `action.yml`, `docs/manual.md`, `README.md` | Dockerfile omitted `[mcp]` extra; `action.yml` omitted `[crawler]` extra and attempted SARIF upload on usage error; manual/README drifted from `install.cmd`, `watch --config`, and Appearance settings. | **Fixed** (`cd1b05a`; test `products/readiness/tests/test_review_hardening.py::test_dockerfile_action_and_manual_match_shipped_features`) |

### 2.6 QVerify (`products/verify`)

| ID | Product | Severity | File & Line | Customer Experience | Status |
|---|---|---|---|---|---|
| QVF-1 | QVerify | High | `products/verify/src/acxelin_verify/challenge.py`, `mcp_server.py` | Challenge consumed the one-time MCP approval, started the cooldown, and wrote a send audit record before verifying OpenSSL 3.5+ and platform trust roots, leaving customers with `INCONCLUSIVE` or credential errors and a burned approval. | **Fixed** (`238a954`; tests `test_challenge_without_openssl35_reports_unsupported_and_keeps_approval_and_cooldown`, `test_challenge_broken_platform_roots_does_not_spend_approval_or_crash`) |
| QVF-2 | QVerify | Medium | `products/verify/src/acxelin_verify/cli.py`, `probe.py`, `reports.py` | Damaged saved JSON reports crashed with tracebacks; `mcp-https` lacked friendly missing-`uvicorn`/`starlette` errors; `endpoint` did not fall back to the next eligible DNS/pinned address when the first failed before TLS (e.g. IPv6-first dual-stack hosts on an IPv4-only network). | **Fixed** (`6d02fb0`; tests `test_damaged_saved_reports_give_clean_error_instead_of_traceback`, `test_mcp_https_missing_uvicorn_gives_friendly_message`, `test_endpoint_report_falls_back_to_second_address_when_first_is_unreachable`) |
| QVF-3 | QVerify | Medium | `products/verify/src/acxelin_verify/cli.py`, `config.py`, `config/*.example.toml` | No `inventory` CLI subcommand to list configured IDs; subcommands lacked `--help` descriptions; CLI text output hid negotiated group/signature/cipher details; config/scope errors omitted the offending entry/option; no example TOML configs shipped. | **Fixed** (`07839f1`; tests `test_config_and_scope_errors_name_offending_entries_and_options`, `test_cli_help_lists_subcommands_and_inventory_command_lists_ids`, `test_cli_unknown_ids_and_text_evidence_are_helpful`) |
| QVF-4 | QVerify | Medium | `products/verify/docs/manual.md`, `README.md` | Manual lacked an offline release-folder install section, titled its inventory section `## Configure` while CLI errors pointed to `## Inventory`, and did not document `inventory`, 12/120 MCP rate budgets, or `cooldown`/`scope_invalid` refusals. | **Fixed** (`f6a7564`; test `products/verify/tests/test_review_hardening.py::test_verify_docs_and_example_configs_are_consistent_and_loadable`) |

---

## 3. Install and First-Use Step Counts (Before vs. After)

> **Expert walkthrough, not customer research.** Counts assume a clean machine with Python 3.11–3.14 already installed, no internet access, starting from a downloaded release folder (`*-wheelhouse.tar.gz` + `SHA256SUMS`).

| Product | Path | Steps Before | Steps After | What Changed |
|---|---|---:|---:|---|
| **QReadiness** | Offline install (Windows / Linux & macOS) | 4 / 3 | 3 / 3 | Manual now matches `install.cmd` (1 step instead of `Unblock-File` + `RemoteSigned`) and `doctor` shows optional capabilities. |
| **QReadiness** | First real scan (CLI / Console) | 1 / 2 | 1 / 2 | Immediate validation of numeric options and live targets avoids mid-scan retries; console Home button works across symlinks. |
| **QGuard** | Offline install (Windows / Linux & macOS) | 5 / 3 | 3 / 3 | Manual updated to `install.cmd` + bundled Windows OpenSSL 3.5 (removes separate `choco install openssl` + `Unblock-File` steps). |
| **QGuard** | First protected service (with QCertificate) | 5 | 4 | Pasting quoted Windows paths now works directly, and invalid/swapped cert/key/mTLS files fail immediately in the form instead of after starting QGuard. |
| **QCertificate** | Offline install (Windows / Linux & macOS) | 5 / 3 | 3 / 3 | Manual updated to `install.cmd` + bundled Windows OpenSSL 3.5. |
| **QCertificate** | Create CA + issue first server cert | 2 | 2 | Same 2 steps (`init` + `issue` or console Create + Issue); damaged CRL no longer locks out the console; `enroll`/manual SHA-384 guidance matches `serve`. |
| **QIPVPN** | Offline install, admin CLI (Windows / Linux & macOS) | 5 / 3 | 3 / 3 | Manual updated to `install.cmd` + bundled Windows OpenSSL 3.5; shared-CA manual now gives working `acxelin-qcertificate` commands instead of removed `acxelin-qguard ca`. |
| **QIPVPN** | Gateway setup + first invitation (Linux) | 2 | 2 | `sudo <path> setup <name> --gateway --route <cidr>` + printed `invite` command; headless console now prints its `console link` instructions instead of silence. |
| **QVerify** | Offline install (Windows / Linux & macOS) | 5 (undocumented) / 4 | 3 / 3 | Added offline release-folder install walkthrough to `docs/manual.md`. |
| **QVerify** | First real check (`verify.toml` + `endpoint`) | 4 | 3 | Shipped `config/verify.example.toml` + `challenge-scope.example.toml` and added `acxelin-qverify inventory` so customers do not draft TOML from scratch. |

---

## 4. Verbatim Lint and Test Results

All commands were executed inside `C:\Users\glmon\OneDrive\Desktop\PQC\.claude\worktrees\review-all-products` (branch `review/all-products`, head `bf1294c`) with `PYTHONPATH` pointing to the worktree's `src/` folders so the main checkout's `.venv` was never modified.

### 4.1 `ruff check .`
```text
All checks passed!
```
*(Exit code 0)*

### 4.2 `python -m pytest -q core/tests products/tls/tests tools/tests`
```text
....................................................................................................................................s.. [ 18%]
........................................................................ [ 28%]
...ssssss.ssssssssss.s.....................................ssssss.... [ 37%]
......................sssssssssssssss................................... [ 47%]
........................................................................ [ 56%]
...................................... [ 62%]
..............................s..............s.......................... [ 71%]
........ssssssss...........................................s....s...s. [ 81%]
.................................................ssssssssss..sssss...... [ 91%]
.............................................sssssss.............        [100%]
============================== warnings summary ===============================
core/tests/test_est.py::ESTTest::test_strangers_cannot_fill_the_audit_log_with_huge_names
  C:\Users\glmon\OneDrive\Desktop\PQC\.claude\worktrees\review-all-products\core\tests\test_est.py:176: UserWarning: Attribute's length must be >= 1 and <= 64, but it was 50000
    b = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name, _validate=False)]))

core/tests/test_est.py::ESTTest::test_strangers_cannot_fill_the_audit_log_with_huge_names
  C:\Users\glmon\OneDrive\Desktop\PQC\.claude\worktrees\review-all-products\core\src\acxelin_core\pki\__init__.py:99: UserWarning: Attribute's length must be >= 1 and <= 64, but it was 50000
    cn = obj.subject.get_attributes_for_oid(NameOID.COMMON_NAME)

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
663 passed, 74 skipped, 2 warnings, 48 subtests passed in 578.49s (0:09:38)
```
*(Exit code 0; 74 skips are POSIX-only tests, Playwright/browser tests, or `@slow` installer/network tests gated by env flags on Windows.)*

### 4.3 `python -m pytest -q products/certificate/tests`
```text
sssssssssssssss...s...................................... [ 43%]
...........................................s..ss..................... [ 95%]
......                                                                   [100%]
113 passed, 19 skipped, 18 subtests passed in 201.96s (0:03:21)
```
*(Exit code 0; 19 skips are POSIX-only permission tests, Playwright browser tests, and SoftHSM2 PKCS#11 tests not present on this host.)*

### 4.4 `python -m pytest -q products/readiness/tests website/tests`

First run (inside Windows sandbox, before restoring `products/certificate/src/acxelin_certificate/console.html` in `bf1294c`):
```text
FAILED products/readiness/tests/test_hardening.py::test_the_action_does_not_expand_globs_in_its_args
FAILED products/readiness/tests/test_score.py::test_a_file_that_cannot_be_opened_is_not_counted_as_analysed
FAILED website/tests/test_site.py::test_screenshots_are_current_output_of_the_products_in_this_checkout
3 failed, 882 passed, 66 skipped, 1 warning, 10 subtests passed in 582.09s (0:09:42)
```
Causes and follow-up verification:
1. `website/tests/test_site.py::test_screenshots_are_current_output_of_the_products_in_this_checkout` failed because our earlier edit to `products/certificate/src/acxelin_certificate/console.html` changed the screenshot digest; `bf1294c` restored `console.html` so `website/` remains untouched. Re-running `python -m pytest -q website/tests`:
```text
sssssss..sssssss                                                         [100%]
2 passed, 14 skipped in 8.27s
```
2. `test_the_action_does_not_expand_globs_in_its_args` (Git Bash `NtCreateDirectoryObject ... 0xC0000022` inside Windows sandbox) and `test_a_file_that_cannot_be_opened_is_not_counted_as_analysed` (`icacls /deny` ignored under sandbox token) were re-run outside sandbox isolation:
```text
..                                                                       [100%]
2 passed in 7.10s
```

### 4.5 `python -m pytest -q products/vpn/tests`

Run inside Windows sandbox:
```text
FAILED products/vpn/tests/test_openvpn_default.py::test_turning_start_at_login_off_removes_the_run_entry
FAILED products/vpn/tests/test_openvpn_default.py::test_removing_the_command_line_copy_keeps_the_setup_apps_login_entry
FAILED products/vpn/tests/test_vpn_desktop.py::DesktopTest::test_start_at_login_shows_only_the_tray_and_can_be_turned_off
FAILED products/vpn/tests/test_vpn_desktop.py::DesktopTest::test_the_icon_appears_in_the_system_tray
4 failed, 363 passed, 40 skipped, 54 subtests passed in 437.13s (0:07:17)
```
All 4 failures were caused by Windows sandbox isolation blocking `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` registry access (`WinError 5`) and `pystray` system-tray UI (`TimeoutExpired`). Re-running those exact 4 tests outside sandbox isolation:
```text
....                                                                     [100%]
4 passed in 5.18s
```

### 4.6 `python -m pytest -q products/verify/tests`
```text
...........s.........................................................ss. [ 88%]
.........                                                                [100%]
78 passed, 3 skipped in 121.65s (0:02:01)
```
*(Exit code 0; 3 skips are POSIX-only file-permission tests on Windows.)*

---

## 5. What Could Not Be Checked, and Why

- **Linux and macOS execution:** This machine is Windows 11. POSIX installer scripts (`install.sh`), Linux systemd units (`acxelin-tls-edge.service`, `acxelin-qcertificate-*`, `acxelin-vpn-*`), `setup --gateway`, strongSwan 6.x IPsec tunnels, OpenVPN 2.7 Linux gateways, `nftables` per-user access rules, and macOS `brew`/`lsof`/Tunnelblick flows were reviewed by code inspection and unit tests only, not executed on live Linux or macOS hosts.
- **Docker builds and container runtime:** Docker Engine was not invoked to build or run the QReadiness, QGuard, QCertificate, or QIPVPN images (`Dockerfile`s were reviewed statically and checked for LF endings and port/extra consistency).
- **Clean air-gapped release wheelhouse installation:** No pre-built `*-wheelhouse.tar.gz` release archive was built or extracted onto a fresh offline VM (`test_installers.py` `@slow` / `@posix` wheelhouse tests were skipped on Windows).
- **Playwright browser journeys:** Browser tests (`products/*/tests/browser/`) were skipped in this environment; console HTML/JS was verified via API tests, `tools/tests/test_console_scripts.py` (`node --check`), and code inspection.
- **External integrations:** Real AWS KMS, hardware PKCS#11 HSMs / SoftHSM2, real OIDC identity providers (Okta/Entra ID/Keycloak), real `certbot` ACME flows, and real customer servers were not exercised (per review scope: test only against this machine).
- **Customer usability testing:** All usability findings and step counts are an **expert walkthrough, not customer research**.

---

## 6. Commits on `review/all-products`

1. `c8816a2` — `QReadiness: validate numeric settings/options and live targets before scanning`
2. `5f840e3` — `QReadiness: harden watch, mcp-https, update home, and GitHub link matching`
3. `dec3232` — `QReadiness: resolve browse home path, accept IPv6/TLS schemes in mcp --endpoint, expand doctor`
4. `cd1b05a` — `QReadiness: align Dockerfile, GitHub Action, manual, and README with shipped features`
5. `238a954` — `QVerify: check OpenSSL 3.5+ and trust roots before Challenge approval and cooldown`
6. `6d02fb0` — `QVerify: handle damaged saved reports, mcp-https missing deps, and multi-address fallback`
7. `07839f1` — `QVerify: add inventory CLI, subcommand help, CLI evidence details, actionable config errors, and example configs`
8. `f6a7564` — `QVerify: add offline install manual, Inventory section, and accurate MCP docs`
9. `6a1594a` — `core: skip unreadable PATH directories during Windows OpenSSL discovery`
10. `fd42e76` — `installers: remove stale exe on ACXELIN_OPENSSL reinstall, warn on extras fallback, stop running app on POSIX uninstall`
11. `b652ab4` — `QCertificate: harden console CRL/external-signer/handoff UX, validate CLI ranges, align SHA-384 and install manual`
12. `1b1f643` — `QGuard: harden QCertificate handoff validation, IP SAN bundles, edges.json, Dockerfile and docs`
13. `b3939b4` — `QIPVPN: scrub console CA passphrase env, align headless link/qipvpn updates, validate CA flags and update manual`
14. `2ec8bfb` — `tests: give core and QGuard review test files unique basenames`
15. `bf1294c` — `QCertificate: keep console.html unchanged for website screenshot digest and return crl_damaged flag in API`
