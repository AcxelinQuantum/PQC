# Session histories

These are reviewed, redacted histories of the Claude Code sessions that built Acxelin Quantum's post-quantum products between 2026-11-27 and 2026-12-10. There is one file per session, in order of start date.

| Dates | Session | Topic | Main commits and tags |
|---|---|---|---|
| 2026-11-27 to 12-05 (last turn 12-10) | `b86d7094` | [Product rework, films, website, customer journey, hardening, QGuard upgrade, products split](2026-11-27-product-rework-films-customer-journey-2.1.md) | `1f3927b` (PR #7), `eba70f2`, `fa4613d`, `6edbb6e`, `6978e08`, `b478219` (PRs #17–19), `37d9552` (PR #20), `3a02319`, `5452635`; tags `core-v2.1.0`, `qguard/qreadiness/qvpn-v2.1.0`, `qverify-v0.3.0`, `core-v2.1.1`, `qguard-v2.1.1` |
| 2026-11-30 to 12-02 | `78405665` | [MCP, QVerify, CNSA 2.0 first, OpenVPN, history rewrite, 2.0 releases](2026-11-30-mcp-qverify-cnsa2-openvpn-2.0.md) | `89d3e0c`, `aa9c15f`, `21823b2`, `883b521`, `74df896`, `f398543`, `1275184`, `e087467`, `d313982`, `abb0004`, `79c939d`; tags `core/qguard/qvpn/qreadiness-v2.0.0`, `qverify-v0.2.0` |
| 2026-12-02 | `53bcb2db` | [Fix the CI failures the OpenSSL setup fix unmasked](2026-12-02-fix-ci-failures-unmasked.md) | `6eddfdc` |
| 2026-12-10 | `3e973d80` | [Deep review, console motion rules, release of everything](2026-12-10-deep-review-ux-motion-releases.md) | `72e00cf`, `6271628`, `b5f5557`, `9739ed9`, `04e2e9b`, `9c7a8f4`, `dd83dfb`, `16d5213`; tags `core-v2.1.2`, `qcertificate-v1.0.0`, `qguard-v3.0.0`, `qipvpn-v2.2.0`, `qvpn-v2.2.0`, `qreadiness-v2.2.0`, `qverify-v0.4.0` |
| 2026-12-14 | `2837df80` | [Company handoff: docs, clean-up, CI fix](2026-12-14-handoff.md) | the handoff commit |
| 2026-12-10 | `98e840ae` | [Unrelated academic writing, omitted](2026-12-10-unrelated-academic-writing.md) | none |


## Things a new maintainer should know first

- **History was rewritten on 2026-11-30** (session `78405665`, at the owner's request). All commits were re-authored to the owner, Claude co-author trailers were removed, and `main` and all tags were force-pushed. Every commit hash from before that date changed. Older hashes quoted in transcripts or notes no longer resolve from any branch.
- **CI was masked from 2026-12-02** (`3c0d305`) until `6978e08`. A comment swallowed `fi` in the OpenSSL setup step of four product workflows. The failures it hid were fixed in `6eddfdc`.
- **The release workflow was invalid from 4 December until `16d5213`** (2026-12-10), because of a `printf` newline in `release-products.yml`. Tag pushes in that period started no releases. `core-v2.1.2` was moved to the fixed commit before its release ran.
- **Open owner decisions recorded in these sessions:**
  - the OpenVPN GPLv2 source obligation for the bundled Windows Setup;
  - repository visibility;
  - code-signing certificates for the desktop installers;
  - two CodeQL alerts on QIPVPN gateway file modes, left open;
  - the unfinished production-readiness check.

## How these were produced

1. **Sources.** The five JSONL transcripts in the owner's local Claude Code project folders, read only by local scripts. Nothing was uploaded.
2. **Extraction.** A Python script kept user and assistant messages from the main thread, skipping subagent side chains. It kept owner text, the assistant's end-of-turn reports, and the `git commit`, `git tag`, `git push` and `gh pr/release` commands. A second pass listed edited files and pytest/ruff result lines.
3. **Review.** Each session's goals, decisions, test results and releases were written from those extracts. Outcomes are recorded as the session reported them. Where a session did not establish something, it is marked "Not verified".
4. **Commit and tag checks.**
   - Every hash cited was checked with `git cat-file -t` and `git log --all` in `C:\Projects\PQC`, then matched to the transcript by message and time. Transcript times are UTC; `git log` shows UTC+5:30.
   - Tags and published releases were checked with `git tag` and `gh release list`, read-only.
   - Commits made in the same window by other tools are labelled as such. These include Codex, a separate cloud session and the Antigravity review.

## Redaction rules applied

- **Removed entirely:**
  - secret values of any kind, including keys, tokens, passphrases and PEM text;
  - e-mail addresses, phone numbers and personal data;
  - the owner's local paths and user name;
  - raw tool output and verbatim prompts.
- **Paraphrased:** goals are paraphrased, and only short quotes are kept.
- **People:** referred to by role (owner, mentor).
- **Private keys:** the location of the release private key is given only as "kept offline by the owner".
- **Off-topic work:** academic writing (the owner's internship reports and practice-school presentations) is noted as "unrelated academic writing, omitted".
