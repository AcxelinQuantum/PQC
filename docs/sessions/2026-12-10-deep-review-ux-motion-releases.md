# 2026-12-10: deep review, console motion and interaction rules, and the releases

- **Session:** `3e973d80`
- **Date:** 2026-12-10, 10:40 to 16:59 UTC (paused about 4 hours on a usage limit)
- **Working copy:** a separate git worktree (`claude/hopeful-dubinsky-381441`) with its own venv, started from session `b86d7094`. Someone else's uncommitted QIPVPN work in the main checkout was left untouched.

## Goals (paraphrased)

- Review every product very deeply as a first-time customer and find where people could stall, misread or have to guess.
- Improve the console UI using the owner's reference rules:
  - a pulse to confirm success;
  - expanding the element that was clicked;
  - a blurred crossfade when state changes;
  - a rubber band at scroll ends;
  - mask reveals;
  - staged focus;
  - Fitts's and Hick's laws.
- Do a deep bug analysis, fix everything, push to `main`, release everything, and finish with a production-readiness check.

## Decisions and why

- **Motion lives in the shared shell** (`core/src/acxelin_core/assets/shell.css`, `shell.js`), so every console gets it. Reduced motion turns all of it off, and light and dark themes keep working. Rarely used options sit behind `details.more`. Destructive buttons are smaller and set apart from primary ones (44 px).
- **Five parallel review agents**, one each for core+QGuard, QCertificate, QIPVPN, QReadiness and QVerify. Every fix had to have a failing test first. The session itself handled the consoles and the CLI walkthrough.
- **A harness alert about a removed security test was checked.** The QIPVPN agent's only test change corrected the name of a real QVPN 1.3.0 release asset. No test was weakened.
- **Console-link token.** The core review found that `console link` could send the automation token to any program holding the console's port. The fix adds an HMAC-SHA384 proof over a client nonce and the console's bound port. Upgrade step: restart consoles started by an older release.
- **Two core CA bugs found by the QCertificate review were confirmed and fixed.** After a name's newest certificate was revoked, `maintain` could reissue a key and certificate for that name. Records expiring in the same second kept the older one; `>=` now lets the later record win.
- **Core version.** Releasing core as 2.2.0 was considered. The commit and tag shipped as core 2.1.2, and the suites were re-run with that numbering.
- **Screenshots are captured with reduced motion,** so they are deterministic.
- **Release workflow had been invalid since 4 December.** A `printf` newline broke YAML parsing of `release-products.yml`, so tag pushes started no releases. It was fixed in `16d5213` with a test that keeps every workflow's run blocks whole. `core-v2.1.2` was then moved to the fixed commit, which was safe because the tag had produced no release.
- **Product tags were re-pushed one at a time,** because GitHub creates no events when more than three tags are pushed at once.

## Files and areas changed

- core: shell motion layer, `test_motion.py`, console-link proof, `evidence verify` reports damaged bundles, CA `maintain` and expiry ordering.
- QCertificate: copy buttons, SHA-384 fingerprint, commands shown as code, a server error at start shown as such, Renew under the CA lock, malformed ACME fields.
- QGuard: CNSA 2.0 only under More options, Remove/Stop set apart, wrongly shaped settings refused in words, chunked framing refuses bare CR and NUL, `upgrade` on non-English Windows and macOS (`lsof`), backups kept across applies, OCSP staple follows a renewal.
- QIPVPN: console gives CA files back to the service user, branch sites restricted behind their tunnel, invitations only for names the gateway admits, setup validates before writing, instant disconnect, People table shows key exchange (the always-blank Traffic and Key renewed columns removed), desktop shield crossfade.
- QReadiness: no junctions or pipes in scans, linear-time owner patterns, damaged archives and CBOMs without tracebacks, one service per endpoint in the CBOM, destructive buttons set apart.
- QVerify: an unloadable scope CA is refused before an approval is spent, approvals are not overwritten by a run, and `doctor` says which example config to copy.
- `.github/workflows/release-products.yml`, `tools/tests`, website screenshots, CHANGELOGs folded from "Unreleased" into release sections.

## Tests and checks actually run (as reported)

- Shell motion tests: 4 failed on the old shell and 6 passed on the new one (with the theme tests).
- QCertificate browser journeys: 19 passed; 4 new journeys failed on the old page. No axe violations in light or dark.
- QGuard journeys: 16 passed.
- QIPVPN browser journeys: one run had 15 failures, caused by a stray newline from the session's own edit helper. It was fixed, and the re-run passed 20 of 21; the remaining test passes alone.
- QReadiness journeys: 48 of 49, plus 2 of 2 on re-run in light and dark. The failure was load while five suites ran at once.
- Agents: QVerify 82 passed; QCertificate 143 passed; QIPVPN 411 passed (3 errors from a damaged test cache, re-run 3 passed after rebuilding it); core+QGuard 9 fixes, ruff clean (6 `test_release_check` failures expected until the core tag existed); QReadiness 951 passed with the corpus gate and `truth.json` untouched.
- Core after the CA fixes: 305 passed, 21 skipped.
- Full run: QCertificate 143 passed, 4 skipped; a combined group 711 passed, 56 skipped; version-sensitive tools re-run 75 passed, 23 skipped; readiness+website after the bump 970 passed, 3 skipped; ruff clean.
- Workflow test after the `printf` fix: 10 passed.
- Release runs: core 2.1.2 succeeded (wheelhouse, SHA256SUMS, CycloneDX; core has no `.sig` by design). All five product releases succeeded with wheelhouse, `.sig`, SHA256SUMS, CycloneDX and container image; image pushes were confirmed from run logs. The `qvpn-v2.2.0` bridge release exists.
- CI on `16d5213`: `repository` and `codeql` passed. The other jobs were queued when the transcript ends, and their result is not verified here.

## Releases and tags produced (verified with `gh release list`)

| Tag | Date |
|---|---|
| `core-v2.1.2` | 2026-12-10 |
| `qcertificate-v1.0.0` | 2026-12-10 (first release) |
| `qguard-v3.0.0` | 2026-12-10 |
| `qipvpn-v2.2.0` | 2026-12-10 (first QIPVPN release) |
| `qvpn-v2.2.0` | 2026-12-10 (bridge so QVPN 2.1 `update` finds QIPVPN) |
| `qreadiness-v2.2.0` | 2026-12-10 |
| `qverify-v0.4.0` | 2026-12-10 |

## Matching commits (verified)

`72e00cf` (core 2.1.2), `6271628` (QCertificate 1.0.0), `b5f5557` (QGuard 3.0.0), `9739ed9` (QIPVPN 2.2.0), `04e2e9b` (QReadiness 2.2.0), `9c7a8f4` (QVerify 0.4.0), `dd83dfb` (site screenshots), `16d5213` (release workflow fix). All were pushed to `main` as a fast-forward from `5452635`.

## Unresolved at the end of the transcript

- **The production-readiness check was started but not finished.** The transcript ends as it begins, and `review/production-readiness.md` does not exist in the repository.
- The full CI result on `16d5213` is not verified.
- The session left the installed-product check (scratch prefix install, then `-Uninstall`) planned but not run in this transcript.
