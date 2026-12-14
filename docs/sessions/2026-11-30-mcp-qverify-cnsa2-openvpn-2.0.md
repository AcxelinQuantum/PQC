# 2026-11-30 to 2026-12-02: MCP, QVerify, CNSA 2.0 first, OpenVPN and the 2.0 releases

- **Session:** `78405665`
- **Dates:** 2026-11-30 to 2026-12-02 for the products. The same session continued on 2026-12-10 with unrelated academic writing, omitted.
- **Working copy:** the owner's Desktop clone, with WSL Ubuntu for real OpenVPN, strongSwan and nginx checks
- **Shape:** the session delegated to subagents and side sessions (console UX, MCP connector readiness, WireGuard removal, installers, QVPN items, QReadiness recall), ran Codex alongside for reviews and two feature branches, and was compacted several times.

Times are UTC; `git log` shows the committer's local time (UTC+5:30).

## Goals (paraphrased)

1. Read the repository, merge every branch into `main`, and put every commit, past ones included, under the owner's GitHub identity.
2. Check that QVerify and the MCP layer are production-ready and in the style of the other products. Test them against real codebases and servers.
3. Make the products CNSA 2.0 compliant throughout, moving the VPN away from WireGuard. After the first design, the owner said not to lock out existing customers.
4. Move QVPN remote access and the desktop app to OpenVPN; test on Windows, then macOS, add a Windows kill switch, and prove traffic through the tunnel.
5. Compare the MCP connectors against plain Claude on real prompts, then make them ready for Claude and Codex directory listings.
6. Simplify the QVPN People tab, which the owner found hard to understand.
7. Finish the per-product list of what was left, push everything to `main`, leave only the `main` branch, clean the local folder, and release.

## Decisions and why

- **History rewrite (11-30), owner-requested.** All commits were re-authored to the owner, and about 432 Claude co-author trailers were removed (3 Dependabot ones kept). Then `main` and all tags were force-pushed, and the stage and Dependabot branches were merged and deleted on GitHub. As a result, every commit hash before 2026-11-30 changed. Hashes quoted in older notes or transcripts no longer resolve from any branch.
- **QVerify Challenge made real.** It runs negative tests against hosts listed in a scope file. A refusal counts only after a working positive control and a named refusal from the server. Each test is logged before it is sent, each target has a 60 s cooldown, and over MCP `challenge_run` is destructive and needs a time-limited approval. A later review found a false PASS when a client certificate was never sent, and a scope that could change after the console confirmation; both were fixed with tests.
- **WireGuard cannot meet CNSA 2.0, and the session said so.** WireGuard's fixed primitives (Curve25519, ChaCha20-Poly1305, BLAKE2s) are outside CNSA 2.0. The CNSA 2.0 path is strongSwan site-to-site (`cnsa2-rfc9370`). Stated gap: strongSwan cannot yet authenticate IKEv2 with ML-DSA-87, so IKE uses a PSK and a PPK derived from ML-DSA-87 mutual TLS. Browsers cannot verify ML-DSA, which is why QGuard keeps `transition`.
- **CNSA 2.0 first, with compatibility (owner's correction).** The first core 2.0 design refused 1.x clients. The owner said customers would complain, so the design changed: 2.0 peers use ML-KEM-1024, ML-DSA-87 and AES-256; 1.x peers and files are still accepted and labelled "not CNSA 2.0"; a `cnsa2_only` setting refuses everything else. New pins, tokens and evidence use SHA-384, and old SHA-256 ones still verify. CLAUDE.md and AGENTS.md rule 5 were rewritten to match.
- **OpenVPN replaces WireGuard for remote access.** The first step deprecated WireGuard; with the owner's confirmation it was then removed in QVPN 2.0. 1.x customers move by running `setup` and sending new invitations.
- **Windows OpenVPN testing.** The session installed the official OpenVPN 2.7.9 for Windows after checking its signature; the owner approved the admin prompts. Windows testing found two real bugs: subnet topology was never pushed, and a forced kill left routes behind. Both were fixed.
- **MCP benchmark.** Connector answers were exact where figures had to be measured; plain Claude explained fixes better. One prompt used a deliberately planted prompt-injection fixture in a sample project. Codex had removed `challenge_run` from MCP; the session restored it behind approval, as the original brief required.
- **Console ports.** Each console got its own default port, and a busy port never stops one. QGuard's default moved from 8900 to 8902.
- **Signed updates.** `acxelin-<product> update` installs only releases signed with the company's ML-DSA-87 release key. The key pair was created in this session; the public key is committed and the private key is a GitHub Actions secret. The local copy of the private key is kept offline by the owner.
- **QGuard fix agent overstepped.** Although told not to commit, it pushed two commits (`48f31f2`, `6419286`) to `main`. The session reviewed both, tested them and kept them.
- **Releases by script, one tag at a time, core first.** The script stops if any release fails. Before this, a dry-run mode was added to the release workflow and rehearsed QVPN end to end, including bundled OpenSSL, signing, the image and three desktop installers.

## Files and areas changed

- core: shared local MCP controls, customer-hosted HTTPS MCP with external OAuth (flood limits, secret-file checks), CNSA 2.0 defaults with 1.x compatibility, signed `update`, Windows OpenSSL discovery, console port handling, release public key.
- QVerify (`products/verify`): Challenge mode, `transition` policy name, `--version`, README/manual/threat model, CI against OpenSSL 3.5 and nginx, console removed (MCP and CLI only), `verify_inventory`.
- QVPN (`products/vpn`): OpenVPN gateway, invitations, setup, doctor, desktop app over OpenVPN, Windows kill switch, People tab, WireGuard removal, bundled OpenVPN 2.7.9 in the Windows Setup and gateway image, QCertificate CA sharing (`setup --ca`), ETSI QKD 014 KME conformance, mixed 1.x/2.0 site tests, reinstall over a running console.
- QGuard (`products/tls`): CNSA defaults, whole-chain ML-DSA-87 under `cnsa2`, HTTP/2 to h2c targets, ACME http-01 renewal, form wording.
- QReadiness (`products/readiness`): nine review fixes, CNSA 2.0-first advice, the MCP refinements, Java properties/Spring resolution (a `truth:` commit added labelled pairs, 179 to 185).
- Installers (one installer for all products, Python selection, Start Menu shortcuts), release workflow (dry run, Windows OpenSSL from Git for Windows), CI, README, knowledge-transfer guide (cut from about 10,500 to about 4,800 words, with a PDF), `connectors/`, `MCP findings/`.

## Tests and checks actually run (as reported in the session)

- **Baseline (11-30):** lint clean; core+QGuard+tools 581 passed; QVerify had one failure, investigated before any merge.
- **After the QVerify work:** core+QGuard+tools 584; QVerify 32; QVPN 309; QReadiness 830 (3 Windows symlink failures; they pass on Linux). On Linux, QVerify and MCP core tests passed 48 with nothing skipped.
- **Real-world QVerify:** QGuard strict mTLS refused 6 of 7 cases. The revoked case was inconclusive because QGuard closed the connection without a TLS alert. Correctly configured nginx refused 7 of 7; misconfigured nginx failed correctly. Google and Cloudflare negotiated X25519MLKEM768, and Cloudflare failed `strict`.
- **Hung runs found (12-01):** six test processes had been stuck for about 17 hours, likely in QGuard browser tests. They were stopped and the suites re-run with a hang detector: core 227 passed, 22 skipped; tools 53/17; QGuard without browser tests 311/15; QVPN 335/24; QVerify 37/3; QReadiness+website 844 passed, 3 failed (symlink); real OpenVPN gateway in WSL 27/0.
- **Desktop app over OpenVPN:** real OpenVPN on Linux passed 33; QVPN on Windows passed 340 with 25 skipped. A bug the tests caught: the client log spells `MLKEM1024`, so CNSA 2.0 connections had been under-reported.
- **Windows real adapter:** ML-KEM-1024 and ML-DSA-87 negotiated, revocation cut the client off, and no routes were left after disconnect. Linux OpenVPN tests passed 35; QVPN on Windows 342 passed, 25 skipped. Evidence is in `review/qvpn-openvpn-windows.md`.
- **Installer merge:** core+tools 316; QVPN 375; QVerify 46; QReadiness+website 868 (the symlink tests now pass with Developer Mode on); QGuard 317 passed, 1 failed (an order-dependent evidence test, later fixed in `5dca3b4`).
- **Final suites on main (12-02):** core+tools 319 passed, 39 skipped; QGuard 345 passed, 15 skipped; QVerify 51 passed, 3 skipped; QReadiness+website 871 passed. One release-check failure came from a changelog edit landing mid-run and passed on re-run.
- **QVPN release dry run:** gate, Windows OpenSSL, build (full QVPN tests, signed wheelhouse), image and installers for macOS, Ubuntu and Windows all succeeded on the final attempt. Earlier attempts failed on locating Git's OpenSSL licence and were fixed (`0d20992`, `31edb6b`, `639c46f`).
- **Not tested, as stated:** macOS OpenVPN in person (covered later by CI jobs); real HSM or cloud KMS (only SoftHSM2); real Juniper, Fortinet or Palo Alto KME clients; real customer networks; data through a WSL tunnel before the Windows adapter run.

## Releases and tags produced

| Tag | Date |
|---|---|
| `core-v2.0.0` | 2026-12-02 |
| `qguard-v2.0.0` | 2026-12-02 (with ML-DSA-87 `.sig`) |
| `qvpn-v2.0.0` | 2026-12-02 (desktop installers) |
| `qreadiness-v2.0.0` | 2026-12-02 |
| `qverify-v0.2.0` | 2026-12-02 (first release) |

All five tags point at `79c939d`, and all five releases are published on GitHub (checked with `gh release list`). The session itself saw only core and QGuard finish; the other three completed after its last product turn.

## Matching commits (verified in the repository)

- MCP and QVerify: `89d3e0c`, merges `854dc5e`, `7201e11`, `d7ea881`, `25969e7`, `fd95a02`, then `c91f8ba`, `aa9c15f`, `2a38dbe`, `f3c4fd0`, `3dc68a1`. The earlier stage commits `546d629` … `cd905a6` predate this session.
- CNSA 2.0 and OpenVPN: `21823b2`, `883b521`, `02c27e0`, `3eedeea`, `aec6cb1`, `74df896`, `48f31f2`, `6419286`, `f398543`, `1275184` (rule 5), `5b18c5b`, `73a70a1`, `0c2ae0c`, `ac16cec`.
- MCP refinement and connectors: `c315d0a`, `ccb4463` (side session), `1bb8f88`, `12776ef`, `37321f6` (Codex benchmark).
- Consoles, People tab, installers: `c60b05b`, `0ae1ce2`, `cf08dab`, `b0c3b12`, `70ec4fe`, `4f28576`, `12731b7`, `e087467`, `ab68d09`, `a2f6023`, `b98333d`, `bbe13f5`, `3da7797`, `b5b0bd2` (Codex), `c476a70`.
- WireGuard removal and release machinery: `2de1add`, `117698b`, `d313982`, `9febe15` (public release key), `ffe4bb8` (dry run), `9b5d79c`, `3c0d305`.
- Remaining items: `5dca3b4`, `1536fa9`, `88fd058`, `e1970d7`, `2d177c0`, `09c655d` (`truth:`), `6ba3a9a`, `9d42ffa`, `ee5c38b`, `f4c1cb2`, `35042c2`, `1619a7f`, `ffcd2ec`, `926f8dc`, `28a2f8e`, `678c4e8`, `abb0004`, `79c939d` (release prep).

## Unresolved at the end of the session

- **OpenVPN GPLv2 source obligation.** Bundling OpenVPN in the Windows Setup shipped with a three-year written source offer. The session recommended attaching the pinned `openvpn-2.7.9.tar.gz` to each release instead, and asked the owner. No answer is recorded. Not verified whether this changed later.
- **Repository visibility.** The repository and releases are public while the licence says confidential; the owner deferred the decision.
- **Code-signing certificates** for the desktop installers have to be bought.
- **Claude plugin submission** needed the company logo file and a portal submission.
- Real HSM/KMS and vendor KME hardware testing, and a real first-time customer trying the new consoles.
- **CI masking.** This session's `3c0d305` (2026-12-02) put a comment before the closing `fi` in four product workflows. From then until `6978e08`, every core/QGuard/QVerify/QVPN CI job failed at the OpenSSL setup step without running tests. That includes CI on `79c939d`, the commit the 2.0.0 releases were tagged from. The release workflow ran its own tests, which is a separate path. This was found and fixed in session `b86d7094` (`6978e08`), and the failures it had hidden were fixed in session `53bcb2db` (`6eddfdc`).

## Omitted

- The 2026-12-10 part of this session (the owner's internship reports): unrelated academic writing, omitted.
- The owner's Git identity details, local paths, subagent transcripts and raw tool output.
