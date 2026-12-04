# QGuard and QCertificate hardening

Windows 11 on an Intel Core i5-1135G7 with 8 logical CPUs, Python 3.14.6 and OpenSSL 3.5.7. All application endpoints were local. The work used the `hardening` worktree and its own virtual environment.

## Scenario matrix

| Scenario | Result | Executed evidence |
|---|---|---|
| HTTP through QGuard, conventional and pure post-quantum clients | PASS | The benchmark verified each response body and negotiated X25519 with ECDSA and ML-KEM-1024 with ML-DSA-87 respectively. The CLI confirmed AES-256-GCM for the pure PQ connection. |
| Watch, enforce and roll back | PASS | The same app served verified conventional, hybrid and pure PQ clients in watch mode. An enforced strict route refused the conventional client. Explicit CNSA 2.0 accepted the pure client. The conventional client worked again after selecting Watch only and restoring its existing certificate paths. |
| QCertificate issuance and mTLS | PASS | Issued a server and device certificate using the CLI. The issued device got HTTP 200. A client without a certificate was refused before any request reached the app. |
| Revocation and rotation | PASS | Renewed into the configured directory. New requests verified the new certificate, and an existing WebSocket remained open. Revoking the device stopped its traffic while the ordinary TLS route still served. |
| Upstream unavailable, interrupted settings write, and restart | PASS | The healthy route answered when another upstream was absent. A deliberately incomplete TOML write left the healthy route serving both new requests and an existing WebSocket. Stopping the process interrupted service as expected. A fresh process restored traffic, the rotated certificate and revocation. |
| Concurrent console saves and stale forms | PASS | Deterministically interleaved writes through two console instances. Both routes survived. Two separately signed-in Chromium sessions also showed that a stale form could not undo a newer mTLS selection. |
| Console auth, Host and Origin, lockout, malformed input, ACLs and secret redaction | PASS | Live loopback HTTP returned 401 unauthenticated, 421 for wrong Host, 403 for cross-origin POST, 401 for a reused ticket, 400 for malformed input, 429 at the wrong-credential threshold and 200 for the existing valid session. `icacls` confirmed explicit owner permissions on the token and CA key. The stored CA key was encrypted and status omitted the passphrase. |
| HTTP forwarding and WebSocket | PASS | Product tests exercised forwarded-header replacement, framing validation and rejection of excess early upgrade data. A live WebSocket exchanged frames across 11.2 s spanning an incomplete config write and renewal. |
| WSL third-party apps and clients | PASS | Eight scenarios exercised nginx via curl and OpenSSL 3.5.5, 300 requests with 32 workers, Redis, MQTT, PostgreSQL and CRL termination of an open mTLS session. The CRL test's echo thread logged a connection reset warning when the expected session ended. |
| ACME with Certbot | PASS | WSL Certbot completed a loopback HTTP-01 challenge and QCertificate issued a certificate for the ML-DSA CSR. The ACME dependency emitted a DSA deprecation warning. |
| Linux socket handling and multi-worker service | PASS | WSL passed the open-file limit, TLS close-notify under socket pressure and shared-port worker metrics tests. |
| CLI automation and help | PASS | `--version`, `edge --help`, and successful/failed `connect --json` ran. Success produced a negotiated group and cipher with exit 0. Missing client credentials produced a JSON error with exit 1. PowerShell's `ConvertFrom-Json` parsed the CLI output and `$LASTEXITCODE` captured the exit status. |
| Browser setup, keyboard, zoom and small window | PASS | Playwright Chromium passed 22 journeys, including two console sessions and axe-core 4.11.0 at 390 and 1280 CSS pixels. A separate keyboard test passed at 200% CSS zoom in a 640×600 viewport. This is Chromium layout evidence. |
| Windows comparative performance | PASS | 26,640 verified requests per measurement run and zero errors in each. Throughput missed the provisional budget below. |
| Provisional throughput budget | FAIL | The eight-worker reuse and upload tests fell below 75% of direct throughput. Fresh-connection latency was too variable to grade against the proposed p95 budget. |
| Systemd unit and packaged installers | NOT RUN | The Windows lifecycle used the product CLI as a child process. Installer validation belongs to the installer worker. The transferred `install.sh` and its tests were left as received. |
| Dedicated full client matrix | NOT RUN | The Windows CI-only matrix requires `ACXELIN_INTEROP=1` and a full separate client toolchain. The WSL and Playwright cases above used their named clients. |
| Windows PKCS #11 test cases | BLOCKED | `ACXELIN_SOFTHSM_MODULE` was unset and no Windows SoftHSM module was supplied. |
| Physical hardware signers and production clients outside this machine | NOT RUN | The exercise used a local software CA and local clients. |

## Defects by customer impact

| Rank | Observed before change | Fix and verification |
|---|---|---|
| 1 | A stale service form could turn watch mode back on and clear a newer mTLS choice. Two parallel saves could leave only one route. A concurrent stop could clear the process handle while start was still polling it. | Serialized settings and process controls using the core file lock. Browser edits and policy actions send a route revision, and stale revisions are refused. Red-to-green route tests and a real two-session browser check. |
| 2 | Editing the port rewrote a hand-configured `127.0.0.1` bind as `0.0.0.0`. | Keep the existing bind address. Red-to-green test verified the new port on loopback. |
| 3 | Check a connection reported CNSA 2.0 for a pure ML-KEM-1024/AES-256 connection whose ML-DSA-87 leaf was signed by a legacy ML-DSA-65 CA. | Check the verified server chain using the same signature rule as enforcement. The live local regression retained compatibility while clearing the CNSA 2.0 label. |
| 4 | A target-only edit dropped both configured fallback certificate paths. The transferred changes also addressed implicit partner mTLS, policy relaxation via service type and misleading watch/transition copy. | Preserve the fallback on a partial edit and preserve the CA/CRL settings on routes already using mTLS. Console onboarding makes mTLS optional. Live policy checks cover rollback and the startup log states that watch mode still checks mutually authenticated clients. |
| 5 | The forwarding parser accumulated data received before the app confirmed a WebSocket upgrade. | Cap that pending buffer at 64 KiB and close the connection on refusal. Red-to-green parser checks covered combined and segmented input. The legitimate WebSocket still exchanged frames. |
| 6 | `connect --json` returned exit 1 and empty stdout when the server required a client certificate. Malformed service kind arrays reached an internal type error. | Emit a JSON error on connection failure while preserving stderr and exit status. Return an input error for malformed service kinds. Real CLI and HTTP checks passed. |
| 7 | Forwarding copied data already wholly contained in a framed request body. | Pass the existing bytes through and keep parsing at the next framing boundary. The test failed on both the original allocation path and the later focused suite verified the new path with the next request still rewritten. The network benchmark did not isolate a throughput gain from this change. |
| 8 | The shared key-share diagnostic said `strict` needed a hybrid, even though pure ML-KEM-1024 already worked. | Corrected the diagnostic in `core/src/acxelin_core/server.py`, its owning source. The live strict-mode refusal test preserves the TLS boundary and checks the updated log. |

The three transferred console regressions also failed against a scratch copy of the branch's base console before passing on the working tree. The transferred installer fallback remains with the installer worker. Its changelog line is under `2.1.1` with the QGuard entries.

## Verification runs

- The full Windows QGuard rerun passed 373 tests and 54 subtests, with 15 skips and one DSA deprecation warning from the ACME dependency. The first run had three failures because the axe-core JavaScript was absent. Installing the version declared by the repo in the worktree scratch directory resolved all three on rerun. Later focused checks covered the process-control race and TLS log changes after the full rerun had collected its tests. The QGuard focused runs passed 83 and 22 tests, and the two core selections passed 53 and 11. Repository-wide `ruff check .` and the scoped `git diff --check` passed. [Full Windows rerun](evidence/hq-tls-final.log) · [Focused QGuard rerun](evidence/hq-green-final.log) · [Last TLS and console checks](evidence/hq-last-focused.log)
- The Windows skips covered Certbot, the isolated wheel install, the opt-in client matrix, two SoftHSM tests, seven third-party application tests and three Linux-only socket or worker tests. WSL covered Certbot, the third-party applications and the three socket or worker tests. The installer and matrix remained disabled, and SoftHSM lacked a Windows module. [WSL scenarios](evidence/hq-wsl.log) · [Certbot](evidence/hq-wsl-certbot.log) · [Linux-only TLS checks](evidence/hq-wsl-tls.log)
- The Windows live traffic, browser policy selections and loopback HTTP checks used disposable identities. [CLI lifecycle and WebSocket](evidence/hq-live.log) · [Watch, enforcement and rollback](evidence/hq-policy.log) · [Console HTTP boundary](evidence/hq-console-http.log)

## Performance

Direct TLS and QGuard used the same OpenSSL implementation, certificate pair, TLS policy, app response logic and load generator. QGuard added a plain loopback hop and HTTP/1.x forwarded-header processing. Clients performed verified TLS on both paths. Each arm ran twice in direct/QGuard/QGuard/direct order. Fresh connections had one handshake per request. Reused connections used one connection per worker. Uploads verified 1 MiB request bodies and streaming verified 1 MiB responses sent in 16 paced chunks. The per-source rate limit was set to zero for both arms so this exercise could measure the datapath. The working set and CPU cover the server process, which included the upstream app in the QGuard arm. CPU percentages are relative to one logical CPU. The working set was sampled after each scenario. Other Windows tasks ran during the measurement.

The initial run below shows the median of two run-level results. Latencies are milliseconds at p50/p95/p99. Upload and stream rates are also MiB/s because each transfer was 1 MiB. A dash means the workload reused its TLS connection and the handshake was outside the fresh-connection summary.

| Client | Load / workers | Request latency direct / QGuard | Handshake direct / QGuard | Requests/s direct / QGuard | CPU % direct / QGuard | Working set MiB direct / QGuard |
|---|---|---|---|---|---|---|
| Conventional | Fresh / 1 | 6.25/23.46/47.66 · 12.39/27.66/39.29 | 5.21/19.86/43.34 · 6.09/15.37/22.18 | 104.9 / 64.8 | 42 / 60 | 44.9 / 45.8 |
| Conventional | Fresh / 8 | 27.51/72.80/288.83 · 43.93/98.33/139.13 | 25.82/70.70/287.32 · 27.68/67.94/90.48 | 215.3 / 164.4 | 83.5 / 142.5 | 45.4 / 46.4 |
| Conventional | Reuse / 1 | 0.35/0.52/0.75 · 0.80/0.99/1.18 | — | 2525 / 1181 | 63 / 88.5 | 45.4 / 46.4 |
| Conventional | Reuse / 8 | 2.06/3.18/4.56 · 4.66/7.18/8.78 | — | 3008 / 1576 | 97.5 / 147.5 | 45.9 / 46.5 |
| Conventional | Upload / 2 | 47.16/79.86/92.66 · 78.74/106.93/116.00 | — | 37.7 / 23.5 | 92 / 124.5 | 45.6 / 46.3 |
| Conventional | Stream / 2 | 78.94/85.11/121.50 · 74.73/86.29/108.76 | — | 23.6 / 24.9 | 24.5 / 39.5 | 45.6 / 46.4 |
| Pure PQ | Fresh / 1 | 15.45/36.73/52.81 · 18.00/34.71/44.61 | 14.54/35.80/51.91 · 13.02/27.59/36.06 | 53.8 / 48.8 | 54.5 / 74.5 | 45.8 / 46.6 |
| Pure PQ | Fresh / 8 | 54.59/96.71/175.68 · 62.16/100.88/134.34 | 53.56/95.31/174.79 · 37.68/62.01/90.96 | 130.3 / 125.5 | 132.5 / 170.5 | 46.0 / 46.7 |
| Pure PQ | Reuse / 1 | 0.36/0.56/0.74 · 0.82/1.01/1.23 | — | 2272 / 1131 | 71 / 78 | 46.1 / 47.0 |
| Pure PQ | Reuse / 8 | 2.25/3.88/5.76 · 4.73/7.44/9.20 | — | 2784 / 1506 | 92.5 / 144 | 46.3 / 47.2 |
| Pure PQ | Upload / 2 | 42.78/64.80/72.06 · 80.38/96.87/108.21 | — | 41.3 / 23.9 | 90.5 / 120.5 | 46.0 / 46.8 |
| Pure PQ | Stream / 2 | 80.36/92.47/102.07 · 74.50/77.78/104.08 | — | 24.1 / 25.6 | 30 / 40 | 46.1 / 47.0 |

Post-change, eight-worker reuse measured 1,268 versus 2,430 requests/s for conventional TLS and 1,097 versus 2,440 for pure PQ. The second measurement ran under heavier contention, with fresh TLS p95 over 100 ms in several arms. Initial observed process peaks were at most 54.5 MiB direct and 54.4 MiB through QGuard. CPU during eight-worker reuse increased by roughly half of one core in the initial run. Raw measurements and the harness are in the worktree's ignored venv. [Initial measurements](evidence/hq-bench-results.jsonl) · [Post-change measurements](evidence/hq-bench-after.jsonl) · [Harness](evidence/hq-benchmark.py)

**Proposed acceptance budget.** On an otherwise idle reference host, at matched offered load, target zero errors across at least 10,000 successful requests per profile, p95 overhead at most 2 ms on reused connections and 10 ms for a fresh TLS connection, at least 75% of direct throughput for reuse and uploads, at least 90% for the paced stream, and at most 25 MiB additional steady working set. Measure at least three alternating pairs and use p99 for release triage. This particular run fell short on reused-connection and upload throughput. Fresh-connection variation was too high for a stable pass/fail at the proposed p95 budget.

## Expert walkthrough, not customer research

- Watching preserves transport compatibility when clients already trust one of the served identities. Older clients that cannot verify ML-DSA need their existing trusted certificate configured. Explicitly enabled mTLS still checks client credentials in watch mode.
- The service form explains enforcement and rollback. **Watch only** reallows conventional key exchange, then administrators can restore the earlier conventional certificate paths. Existing routes retain the mTLS setting. A partner API without mTLS has the same stored route shape as an internal API, so its card uses the internal API label when reopened.
- Giving `ca renew` no output directory creates a new certificate folder. The in-place example now names `--out` explicitly. The PowerShell example preserves the CLI exit code before using `ConvertFrom-Json`.
- Rule 5 and compatibility meet in two places. QCertificate defaults to ML-DSA-87 and QGuard prefers AES-256-GCM/SHA-384. Compatibility offers pure ML-KEM-1024 alongside the supported hybrids and keeps hybrids first in the established 2.1.0 group order. Public-onboarding transition and watch mode also allow conventional TLS, labelled as such. **CNSA 2.0 only** selects the pure group, ML-DSA-87 chain and AES-256 with refusal. The default compatibility route makes no full CNSA 2.0 claim. A literal pure-first default would require changing the 2.1.0 ordering contract, which its regression test asserts. No wire or cryptographic format changed.

## Remaining risks

- A restart of a single edge process has an interruption. Full host or process failover, WAN latency, high fan-out and multi-hour soak remain unmeasured. A changed route can briefly rebind its socket during reload. The walkthrough exercised existing connections under certificate rotation and malformed settings.
- The benchmark used a local app, loopback, a software CA and pinned trust. It does not establish general client compatibility, public CA support, fleet-wide capacity or formal validation.
- The console's stale-edit protection covers console requests carrying the revision. External editors and earlier clients that omit it can still write after a newer change.
- The WSL scratch directories were removed. The tool policy blocked recursive cleanup of the optional Windows fixture directories, which remain in the worktree's ignored venv with disposable test identities.
