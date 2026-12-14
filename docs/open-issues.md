# Open issues

State on 14 December 2026. Owner decisions first, then engineering items.

## Waiting on the company owner

| Item | Detail |
|---|---|
| Repository visibility | `AcxelinQuantum/PQC` and its releases are **public**, while `LICENSE` calls the software confidential and the website says access is by request. The handoff brief asks for a private company repository: making it private is a one-click owner action in GitHub settings, but it also stops anonymous `update` downloads, the Claude plugin marketplace install and GitHub Pages unless the organisation has a paid GitHub plan (its plan is **Not verified**). Decide which is intended |
| QDoor | No QDoor exists in this repository; QGuard is `products/tls`. Confirm whether QDoor is another name for QGuard or a different product kept elsewhere |
| Release signing key custody | The offline private key is still with the developer; move it into the company vault (see [third-party.md](third-party.md)) |
| Personal repositories | `QubitMan-hub/PQCsuite` and `QubitMan-hub/WolfPack-CBOM` hold earlier history already contained in this repository; archive them or transfer them to the organisation |
| Unreleased QIPVPN work | The developer's checkout holds uncommitted "easier setup" work (`serve`, zero-flag and batch `invite`, console batch invitations, `test_easy_vpn.py`) that is on no branch. Decide whether to keep it (push it to a branch and rebase on `main`) or drop it |
| Branch `review/readiness-verify` | 9 commits only on the developer's machine; probably superseded by QReadiness 2.2.0 and QVerify 0.4.0 (**Not verified**). Push to a branch for review, or delete |
| Code signing | QIPVPN desktop installers are not Authenticode-signed or Apple-notarised; needs company certificates |
| OpenVPN GPL | The Windows Setup ships OpenVPN's installer with its licence and a written source offer. Decide whether to keep the offer or ship the source tarball |
| ElevenLabs | Confirm the account and plan allow commercial use of the films |
| AI directories | Claude and OpenAI directory listings need an icon, an approved privacy policy and, for remote listings, a hosted-service decision (`connectors/listing.md`) |

## Engineering

| Item | Detail |
|---|---|
| CI on `main` after the last release | The QReadiness workflow failed on 10 Dec: one browser journey ran its colour-contrast check while an opened section was still fading in (motion added in core 2.1.2). Fixed in the handoff commit by letting animations finish before every accessibility check, in all products' browser tests. QCertificate's two macOS jobs were cancelled, not failed; re-run to confirm |
| Open CodeQL alerts (10) | `py/tarslip` in `core/src/acxelin_core/update.py` (members are validated before extraction, and the `data` filter is used: likely a false positive), `py/clear-text-logging-sensitive-data` in QCertificate `commands.py` (the one-time enrolment token is printed once to the operator on purpose), `py/incomplete-url-substring-sanitization` in QReadiness `remote.py` (the URL is parsed and the host compared exactly), `py/overly-permissive-file` in QIPVPN `setup.py` (two), `packaging/build.py` and core `files.py`, `py/log-injection` in QIPVPN `kme.py`, `py/weak-cryptographic-algorithm` in QReadiness `detectors/quic.py` (QUIC's fixed initial-packet keys), `py/http-response-splitting` in a review test scenario. Each needs a review and either a fix or a dismissal with the reason |
| Production-readiness check | Started on 10 Dec but not finished; no `review/production-readiness.md` exists |
| GHCR images | Cannot be pulled anonymously; customers build from the Dockerfiles |
| Live KMS test | `signers-live.yml` cannot run: no AWS credentials are configured |
| Rollback coverage | Not tested: VPN leases and key agreement across versions, installers over an older install, QReadiness project stores, ACME account state, CAs on KMS or an HSM (`review/upgrade-rollback.md`) |
| Intermittent QIPVPN Windows browser timeout | Seen in CI on 2 Dec; cause not found |

## Known limits (not bugs)

No FIPS 140-3 or NIAP validation. Browsers cannot verify ML-DSA certificates. IKE authentication is not ML-DSA (strongSwan
6.1). HSMs tested only on SoftHSM2. Performance figures come from one 4-vCPU development machine; QGuard as a proxy runs at
about half of direct throughput. All customer testing so far was expert walkthroughs.
