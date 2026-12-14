# 2026-12-02: fix the CI failures the OpenSSL setup fix unmasked

- **Session:** `53bcb2db`
- **Date:** 2026-12-02, 14:07 to 18:37 UTC (paused about 2.5 hours on a usage limit)
- **Working copy:** a separate git worktree on branch `claude/wonderful-northcutt-fdaa3e`, started from session `b86d7094`. The main checkout was left alone because customer-journey work was in progress there.

## Goal (paraphrased)

`6978e08` fixed a workflow bug that had made every core, QGuard, QVerify and QVPN test job fail at its OpenSSL setup step. With tests running again, four hidden failures showed up. Fix each one at its cause, with a test where the bug is in product code. Push to `main` and report the CI result. The owner wanted every failure explained, never hidden.

## Decisions and why

1. **core, macOS busy port (product bug).** On macOS, `SO_REUSEADDR` let a `--container` console bound to `0.0.0.0` start on a port another program already held on `127.0.0.1`. The console started but never received a connection. Consoles no longer set it on macOS. The existing `test_a_busy_port_never_stops_a_console` was the failing test. There was no Mac locally, so CI is the only evidence.
2. **QVPN on Ubuntu (missing skip marker).** Three tests start the enrollment service, which needs OpenSSL 3.5, while the Ubuntu job deliberately uses the runner's OpenSSL 3.0. They now skip there, using the repository's existing convention. They still run where CI requires 3.5: macOS, Windows and the `openvpn-linux` container.
3. **QGuard docker job (stale workflow).** `c60b05b` had moved QGuard's console default port from 8900 to 8902, but the job still probed 8900. It now uses 8902. The job had been red since 1 December.
4. **QVPN Windows 3.14 browser timeout: cause not found.** It passed in this CI run, in 6 of 6 isolated local runs and in the full local suite, so nothing was changed. If it comes back, the next step is a Playwright trace in that job.
- **Evidence hygiene.** The first local runs picked up the main checkout's editable install, so they were discarded as evidence and re-run in a separate venv built from the worktree.

## Files and areas changed

- `core/src/acxelin_core/` console start-up (socket options on macOS) and `core/CHANGELOG.md`
- `products/vpn/tests/test_openvpn.py`, `products/vpn/tests/test_shared_ca.py` (OpenSSL 3.5 skip marker)
- QGuard's CI workflow (docker job port)

## Tests and checks actually run

- Local, Windows, Python 3.14, separate venv: ruff passed; core 248 passed; QVPN 342 passed, including the browser journeys.
- QGuard+tools: 406 passed, 33 skipped, 3 failed in the full run (two browser journeys and `test_console_services`). All three passed when re-run alone. The session attributed them to load from another session on the same machine, but did not prove it.
- CI on `6eddfdc`: green for every job in acxelin-core, acxelin-qvpn and acxelin-qguard, including both macOS jobs and both docker jobs. Earlier "cancelled" macOS jobs had never been given a runner, which is not a code failure.

## Releases and tags

None.

## Matching commit (verified)

- `6eddfdc` ci: fix the failures the OpenSSL setup fix exposed (pushed directly to `main`, which this task allowed)

## Unresolved

- The cause of the intermittent QVPN Windows 3.14 browser timeout is unknown.
- The macOS socket fix was verified only in CI, not on a local Mac.
