# 2026-11-27 to 2026-12-10: product rework, films, customer journey and the 2.1 releases

- **Session:** `b86d7094`
- **Dates:** 2026-11-27 to 2026-12-05 (active); last owner turn 2026-12-10, which started session `3e973d80`
- **Working copy:** the owner's Desktop clone of AcxelinQuantum/PQC on Windows, with WSL Ubuntu for Linux checks
- **Shape:** the longest session. It ran in several stages, delegated parts to subagents, Codex and side sessions, and was summarised (context compaction) several times.

Times below are UTC as recorded in the transcript; commit dates in `git log` are in the committer's local time (UTC+5:30).

## Goals (paraphrased)

1. Set up the repository on this PC and prove it with the test suites, without changing code.
2. Answer the mentor's recurring question: is QGuard a product, a service or a package, and how is it used on a real website?
3. Rework QReadiness, QGuard (then with QCertificate inside it) and QVPN so a customer can use them without help. The work had three stages: an audit on the real products, fixes, then the audit scenarios again.
4. Merge the rework, clean the repository and make one film per product. The owner asked for a "modern, fun, not overwhelming" script, 4 minutes each, later cut to 3 minutes without re-rendering.
5. Rebuild the website as a short product showcase in acxelinquantum.com's style. Customers should learn little and contact the company to try a product.
6. Fix cut-off console tables, and version the next releases.
7. (12-02) A production-grade code review focused on the MCP layer and QVerify, with at most two subagents.
8. (12-02) Customer journey in three stages: walk each product from release page to real work on clean machines, add guided first runs, then walk again with before/after timings.
9. (12-03) Merge the three customer-journey PRs and release 2.1. Then a sceptical-customer hardening pass that the owner had first given to Codex.
10. (12-03) Make console setup shorter. Rework QGuard so it can upgrade a company's existing servers in place, because the mentor found the proxy model too complex. Test it on many real servers and public endpoints, and keep it as efficient as before.
11. (12-04) Rename QVPN to QIPVPN, make QCertificate and QGuard separate products with their own consoles, and add the products to the company website's product pages.
12. (12-04) Review and merge an external review (run by the owner in Google Antigravity) and the re-recorded films, then release.

## Decisions and why

- **QGuard is a product, delivered as a package, not a service.** Customers install and run it on their own machines; Acxelin runs nothing and holds no keys. This answer went into the audit, the docs and the films.
- **Stage 1 audit before code (PR #7, draft).** The owner approved the plan and the nine decisions in it. Examples: add forwarded headers so web apps such as WordPress work behind QGuard; build the console around protected services; cut the website to a showcase.
- **PFX export dropped.** The audit proposed it, but `cryptography` refuses ML-DSA keys in PFX. Downloads became a single PEM with the full chain and key, and the docs state the limit.
- **Films are real product footage.** Any shot that could not be filmed truthfully would carry a visible "RE-SHOOT" note. QVPN was filmed over real IPsec and WireGuard in WSL namespaces, with nothing installed on Windows.
- **Narration:** a Windows voice was used as a timing track first. The owner then chose ElevenLabs, and its key lives in the git-ignored `.env`. One QGuard line was changed from "who would be refused" to "how many would be refused", because the console shows a count, not identities.
- **3:00 cut from the existing 4:00 renders.** Only quiet holds, breathers and part of the closing hold were removed; every spoken line and section stayed.
- **Stylesheet URL carries a content hash** (`site.css?v=…`), because GitHub Pages let returning visitors keep the old stylesheet for up to 10 minutes.
- **tree-sitter range `>=0.25,!=0.26.0,<0.27`.** 0.26.0 had crashed on real Go/JS projects; 0.26.1 passed the real-world CI scan.
- **Code review (12-02):** the remote MCP server now re-checks tokens it already knows before spending the introspection budget, so a flood of junk tokens cannot lock out signed-in users. QReadiness MCP refuses a second concurrent scan as `busy`. In QVerify, reads got their own rate budget, refusals got explicit reasons (`cooldown`, `malformed`), and a missing key or certificate in a Challenge scope is refused before anything is sent or an approval is spent.
- **PQCvpn benchmark not run.** Its installer was self-signed and asked for administrator rights. The session would not execute an unverifiable installer, and offered the owner the choice to run it.
- **No new Windows account for the clean-machine walk.** Creating one needed a UAC approval and an OS sign-in. Instead the session fully uninstalled Acxelin from the owner's account (data moved to a backup first) and used a new WSL user for Linux.
- **QVerify stays MCP and CLI only.** The Stage 2 brief asked for a QVerify console, which contradicted the earlier decision and CLAUDE.md. The session built it, then raised the conflict; the owner chose MCP only, so the console was removed and the clearer errors were kept.
- **CodeQL alerts on gateway folder modes (`0711`) and the `/opt` launcher (`0750`) were left open.** The session judged them intentional, but dismissing a security finding was the owner's call; the owner chose to merge with them open.
- **QGuard `upgrade` (in-place).** For nginx, Apache, HAProxy and PostgreSQL 18+, the server's own config is edited to offer hybrid ML-KEM, with a backup, a config test, a live check, automatic rollback and `--rollback`. Stated limits: certificates stay classical (browsers cannot check ML-DSA), and pure CNSA 2.0 and partner mTLS still need the proxy mode.
- **Products split (12-04).** QIPVPN keeps the old commands working and publishes a `qvpn-v` bridge release so QVPN 2.1 can update. QCertificate is its own product (console on port 8903) and uses an authority made by QGuard 2.x unchanged. QGuard 3.0 has no CA, and its `ca` commands print the matching QCertificate command.
- **Antigravity review base:** the session advised waiting until `products-split` was pushed rather than reviewing a moving target.
- **12-05 release step blocked.** A combined "commit release notes, push to main, tag core-v2.1.2" step went beyond what the owner had approved (three product tags only), and the permission check stopped it. Nothing was committed, pushed or tagged; the session asked for approval. The releases were done later in session `3e973d80`.

## Files and areas changed

- `review/`: product-rework audit, Stage 2 spec and Stage 3 results; customer-journey audit and results; hardening evidence; the all-products review (merged from Antigravity, with citations fixed and local paths scrubbed).
- QGuard (`products/tls`): forwarded headers, a new console (Overview, Services, QCertificate, Check a connection, Settings), clearer errors, `connect` against public sites, docs and systemd units; strict admits pure ML-KEM-1024 and gains a CNSA 2.0 choice and label (2.1); `upgrade` and "Your servers" (2.1.1); 3.0 with no CA.
- QCertificate (`products/certificate`): new product, with installers, container image, systemd units, manual, CI, and the CA tests and browser journeys moved from QGuard.
- QVPN/QIPVPN (`products/vpn`): pending invitations, the correct gateway port, a revoke for sites, advice fitted to the machine, the app's own windows; one-command gateway and `join` ending in "Protected" (2.1); CNSA 2.0 label race fixed; systemd capability fix; rename to QIPVPN (2.2).
- QReadiness (`products/readiness`): "couldn't verify" told apart from interception, things to fix now, a first run with a folder browser, Linux junction check.
- QVerify (`products/verify`): scope, probe and MCP-budget hardening.
- core: guided first-run steps, a standard-library stdio MCP server (Windows start-up went from 23–41 s to 1–2 s), the light/dark setting, owner-only secrets in non-ASCII folders.
- Installers, `.gitattributes` (LF for shell scripts and Dockerfiles), CI workflows (the Windows OpenSSL `fi` fix), `tools/capture_screens.py`, `tools/build_site.py`.
- `video/` (film pipeline, ElevenLabs code), `documents/video-script.md`, `documents/voice-over-script.md`, `website/`.
- The company website repository (a separate repo, branch `master`): product pages for QGuard, QCertificate, QIPVPN and QReadiness. Not verified from this repository.

## Tests and checks actually run (as reported in the session)

- **Initial setup (11-27):** ruff clean. core+tls+tools 504 passed, 4 failed, 53 skipped. readiness+website 756 passed, 21 failed. vpn 281 passed, 6 failed. Causes: Node missing (27 browser tests), Windows Developer Mode off (3 symlink tests), and one evidence test asserting an "OpenSSL 3." version while OpenSSL 4.1.0 was loaded. After Node was installed, all 75 browser tests passed.
- **Rework Stage 2/3:** core+QGuard+tools 567 passed, 53 skipped, 4 failed. Two failures were citation-check slips (fixed), one was the OpenSSL 4.x evidence test, and one was a load-sensitive `test_http_guard`. In WSL: core+QGuard+tools 608 passed, 0 failed. PR #7 CI: 50/50 after two Windows-only fixes, each with a test (refused connection reported as "aborted"; certificate clock read once).
- **After cleanup:** ruff clean; core/QGuard/tools 572 passed; readiness+website passed except the 3 symlink tests; one QVPN test failed only because `ACXELIN_OPENSSL` was unset (fixed in `1ce4b8e`).
- **Films:** the automatic film review passed for QReadiness and QVPN. QGuard had one finding (a marker 1 px past the safe margin for one frame), left as invisible. Every cut was checked frame by frame.
- **Website:** website+tools 66 passed, 17 skipped, including accessibility checks in light, dark and phone widths.
- **11-28 version bump:** readiness+website 825 passed (4 failures: 3 symlink, 1 stale screenshot, then fixed); QVPN 307 passed; tools 65 passed, 1 failed (release-check expectation, updated). CI then failed one QReadiness tree-sitter pin test, which was fixed by `eff607b`.
- **Code review (12-02):** ruff clean; core+QGuard+tools 669 passed (1 failure from an installer edit, fixed); readiness+website 891; QVPN 342; QVerify 67 passed, 3 skipped (POSIX modes, nginx). Both MCP servers were exercised end to end through a real MCP client, including hostile inputs.
- **CI on main after the review:** every core/QGuard/QVerify/QVPN job had been failing at the OpenSSL setup step because a comment swallowed `fi`. Fixed in `6978e08`. That exposed four hidden failures, handed to session `53bcb2db`.
- **Customer journey:** core+QGuard+tools 691 passed, 54 skipped, 1 failed (a revocation timing test that passes alone; the run took about 7 hours under load). PR #18 CI found a Linux crash in the QReadiness folder browser and a stale interop prediction, both fixed. The QVPN systemd walk passed: "Protected" 3.1 s after `join`, both connections labelled CNSA 2.0.
- **Release dry runs (12-03):** all five passed before tagging.
- **Hardening (Codex part):** 373 Windows tests passed, 15 skipped. 53,280 measured requests with no errors. Stated limit: with connection reuse, QGuard proxy throughput was about half of direct.
- **QGuard upgrade:** on 10 real services in WSL, nginx/Apache/HAProxy/PostgreSQL 18 became X25519MLKEM768 and rollback restored files byte for byte. nginx went from 3,639 to 3,889 requests/s; handshake +0.3 ms. A sweep of 208 public sites found 134 post-quantum, 67 classical and 7 with no handshake (each explained); 40 rechecks agreed 40/40. Six bugs found by real runs were fixed, each with a regression test.
- **PR #20 CI:** two Ubuntu tests needed OpenSSL 3.5 (now skip there like the others). CodeQL found a real bug: the TLS 1.2 check had no minimum version, fixed in `c0c4059`.
- **products-split (12-04):** ruff clean; QCertificate 128 passed, 4 skipped; readiness+website 950 passed, 3 skipped; QIPVPN 385 passed, 22 skipped; QVerify 78 passed, 3 skipped; clean installs of QCertificate and QGuard passed. core+QGuard+tools had 3 report-citation failures (fixed; tools re-run 71 passed, 23 skipped). One readiness re-run had a regex timing test over its 3 s limit under load; the file passes alone.
- **Skipped or not covered (with causes):** macOS (no Mac); a clean Windows VM (Windows Home, no Sandbox or Hyper-V); the QVPN Windows Setup walk (CI builds it); Claude Code connector checks (its CLI sign-in had expired).

## Releases and tags produced

| Tag | Date | Notes |
|---|---|---|
| `core-v2.1.0`, `qguard-v2.1.0`, `qreadiness-v2.1.0`, `qvpn-v2.1.0`, `qverify-v0.3.0` | 2026-12-03 | after PRs #17, #18 and #19 merged; signed wheelhouses, CycloneDX, SHA256SUMS; QVPN desktop installers |
| `core-v2.1.1`, `qguard-v2.1.1` | 2026-12-04 | after PR #20 merged |

Versions bumped on 11-28 (core 1.4.0, QGuard 1.4.0, QVPN 1.4.0, QReadiness 1.5.0) were never tagged; the next releases were 2.0.0 (session `78405665`).

## Matching commits (verified in the repository)

The history was rewritten on 2026-11-30 by session `78405665`, so hashes quoted in this transcript for 11-27/28 (`50a5ce9`, `0e50369`, `9082452`) now exist only as unreachable objects. Their current equivalents are listed here.

- Rework audit and fixes: `3eb2e57`, `7820774`, `65f7548`, `e422494`, `eef241a`, `a5b16a7`, `df4edaa`, `8b69560`, `e4e13cc`, `2985167`, `30f222c`, `61c5905`. Merge of PR #7: `1f3927b`.
- Cleanup and film/site: `eba70f2` (Clean the repository), `1ce4b8e`, `fa4613d` (films pipeline), `6edbb6e` (website), `7b4de2e`, `020a3f2`, `1236a7a`, `f8790b9`, `95a063e`, `eff607b`.
- Code review and CI: `a69a0c6`, `33c2589`, `d43fd8d`, `6978e08`.
- Customer journey: `467ced7`, `3b93ba8`, `03dc13a`, `fe6ecac`, `65df2b0`, `0994169`, `bb6d25b`, `48f8502`, `9596334`, `5cda917`, `83522d9`, `846d306`, `0c79834`, `6b0e8a6`, `911ce6a`, `f7061f0`. Merges of PRs #17/#18/#19: `b6c20ec`, `4bc9514`, `b478219`.
- Hardening, QGuard upgrade, light/dark: `daba6d3`, `5edf76b`, `c850bc1`, `511e4a5`, `9ddf9f7`, `1a84ee9`, `4ed3c55`, `197321b`, `d40b919`, `c1eff06`, `c0c4059`. Merge of PR #20: `37d9552`. A stash entry `02ec52d` recorded the paused hardening workers' changes on 12-03.
- Products split and review merge: `a01784f`, `a369d9c`, `5047ddd`, `a7e1265`, `196131e`, `883ccc7`, `cd1bfff` (Antigravity review merge), `d8e6de1`, `de69530`, `8e3fd63`, `3a02319`, `aa7ced2`, `5452635`.
- Not by this session but in the same window: `3e40c9f`, `839f162`, `af37f05` (knowledge-transfer guide, from a separate cloud session), and the Antigravity commits `f6bdda6` … `851bbb6`, which this session merged.

## Unresolved at the end of the session

- The core 2.1.2 release-notes commit and the `qcertificate-v1.0.0`, `qguard-v3.0.0` and `qipvpn-v2.2.0` tags were awaiting the owner's approval. They were completed in session `3e973d80` (2026-12-10).
- Two CodeQL alerts on QVPN gateway file modes were left open by the owner's choice.
- A local backup of the owner's Acxelin data (with key copies whose permissions had loosened) was left in the owner's home folder for the owner to delete.
- Decisions handed to the owner: bundling Python with the Windows installers; code-signing the desktop installers.
- The hardening follow-up items still to do when paused on 12-03: the rest of the QVerify checks and the QVPN revocation/reconnect/leak walk. Whether they were finished later is not verified.
- Whether the old 1.x consoles and apps were uninstalled and the new ones installed on the owner's desktop for the progress-meeting demo is not verified.

## Omitted

- Progress-meeting and practice-school presentation decks (12-03) and the owner's internship material: unrelated academic writing, omitted.
- Raw tool output, subagent transcripts, film scene details, and the owner's local paths.
