# Inventory

Taken on 14 December 2026 from the repository and GitHub. Re-run the commands at the end to refresh it.

## Repositories

| Repository | Visibility | Role |
|---|---|---|
| https://github.com/AcxelinQuantum/PQC | **Public** (see [open-issues.md](open-issues.md)) | The company repository and the only active one. All five products, core, website, films, connectors |
| https://github.com/QubitMan-hub/PQCsuite | Personal account of the developer | Original home (created 25 Sep 2026) and first GitHub releases. Its history is contained in `AcxelinQuantum/PQC`. Archive or transfer it |
| https://github.com/QubitMan-hub/WolfPack-CBOM | Personal, private | QReadiness's predecessor (Wolf Pack CBOM, 25 to 28 Sep 2026). Frozen; README says it moved. History is contained in `AcxelinQuantum/PQC` |
| https://github.com/AcxelinQuantum/AQPQCSuite | Company, private | Intermediate mirror (29 Sep to 11 Nov 2026). Superseded by `AcxelinQuantum/PQC` |
| https://github.com/AcxelinQuantum/PQC-SECURE-COMM | Company, private | The mentor's earlier AcxelinPQC framework. Feature reference only; no code was copied (CLAUDE.md rule 10) |

The source is already in a company-controlled repository under `github.com/AcxelinQuantum` with full history
(785 commits on `main` when the split was merged, author identity of the developer and of the AI coding agents preserved).
What remains is a visibility decision, not a move.

Admins of `AcxelinQuantum/PQC` (GitHub logins): `Lkishor123`, `QubitMan-hub`, `ranjanquantum`, `ADITYAp2005`.

## Products in scope

| Product | Folder | Package / command | Version on `main` | Latest release tag | Last change |
|---|---|---|---|---|---|
| QReadiness + CBOM | `products/readiness` | `acxelin-qreadiness` | 2.2.0 | `qreadiness-v2.2.0` (10 Dec 2026) | `04e2e9b` |
| QGuard | `products/tls` | `acxelin-qguard` | 3.0.0 | `qguard-v3.0.0` (10 Dec 2026) | `b5f5557` |
| QCertificate | `products/certificate` | `acxelin-qcertificate` | 1.0.0 | `qcertificate-v1.0.0` (10 Dec 2026) | `6271628` |
| QIPVPN (was QVPN) | `products/vpn` | `acxelin-qipvpn` | 2.2.0 | `qipvpn-v2.2.0`, also `qvpn-v2.2.0` (10 Dec 2026) | `9739ed9` |
| QVerify (also handed over) | `products/verify` | `acxelin-qverify` | 0.4.0 | `qverify-v0.4.0` (10 Dec 2026) | `9c7a8f4` |
| Shared core | `core` | `acxelin-core` | 2.1.2 | `core-v2.1.2` (10 Dec 2026) | `72e00cf` |

**QDoor:** there is no QDoor code, package, command, tag or document anywhere in this repository or its history.
QGuard is `products/tls`. Whether "QDoor" is another name for QGuard or a separate product is **Not verified**: ask the owner.

Latest commit on `main` before the handoff: `16d5213` (10 Dec 2026). 41 version tags in total (`git tag`).

## Branches

| Branch | State |
|---|---|
| `main` | The only branch to develop from |
| `origin/customer-journey`, `customer-journey-stage-2`, `customer-journey-stage-3`, `hardening`, `products-split` | Fully merged into `main`; deleted from GitHub on 14 Dec 2026 |
| `review/readiness-verify` (local on the developer's machine, not on GitHub) | 9 commits not in `main` (4 Dec 2026: QReadiness and QVerify hardening, review report). Probably superseded by QReadiness 2.2.0 and QVerify 0.4.0: **Not verified** |
| Other local branches (`ci-fixes`, `claude/*`, `review/all-products`) | Merged; safe to delete |

## Uncommitted work

The developer's checkout (`C:\Projects\PQC`) holds unreleased QIPVPN work that is not on GitHub: "easier setup": an
`acxelin-qipvpn serve` command, zero-flag and batch `invite`, console batch invitations, and a new
`products/vpn/tests/test_easy_vpn.py`. It edits files that QIPVPN 2.2.0 also changed, so it needs rebasing before use.
Whether it passes the tests is **Not verified**. See [open-issues.md](open-issues.md).

## Dependencies

Python 3.11 or newer (installers pick 3.14 down to 3.11). OpenSSL 3.5 or newer, loaded through core's binding.

| Package | Runtime | Optional extras |
|---|---|---|
| acxelin-core | `cryptography>=49` | `mcp`: `mcp==2.3.0` |
| acxelin-qreadiness | `cryptography>=43`, core | `crawler`: tree-sitter and grammars; `aws`: `boto3`; `mcp`; `test`: pytest, jsonschema, referencing |
| acxelin-qguard | `cryptography>=49`, core | `test`: pytest, coverage, hypothesis |
| acxelin-qcertificate | `cryptography>=49`, core | `kms`: `boto3`; `test`: pytest, coverage, acme, certbot (not on Windows) |
| acxelin-qipvpn | `cryptography>=49`, core | `vpn`: `vici`; `desktop`: pystray, pillow; `test` |
| acxelin-qverify | `cryptography>=49`, core | `mcp`; `test` |

System software the products drive, not bundled as Python: strongSwan 6 (QIPVPN site-to-site), OpenVPN 2.6+/2.7 (QIPVPN remote
access), nginx, Apache, HAProxy, PostgreSQL (QGuard `upgrade`). Developer tools: ruff 0.14.0, Playwright 1.56.0, Node with
`axe-core` 4.11.0 (`tools/browser`), Docker for images.

## Licences

- The products: proprietary, "© 2026 Acxelin Quantum, all rights reserved" (`LICENSE` at the root and in each product).
- OpenSSL (Apache-2.0) ships in the Windows release folder: keep its licence file with it.
- OpenVPN (GPL-2.0): the QIPVPN Windows Setup carries OpenVPN's own signed installer (2.7.9) unchanged and installs its
  licence (`COPYING`, `COPYRIGHT.GPL`) and a written source offer in the `OpenVPN` folder (`products/vpn/packaging/build.py`).
  Keep doing this on every desktop release; whether to ship the source tarball instead of the offer was never decided.
- strongSwan (GPL-2.0): installed from the operating system's packages in the gateway image; not redistributed by the installers.
- The release SBOMs (CycloneDX) list every bundled Python wheel and its licence.

## Build tools and CI

GitHub Actions (`.github/workflows`): one workflow per product on Linux, Windows and macOS, `ci.yml`, CodeQL, dependency
audit, Dependabot, Pages and website, performance, soak, upstream checks, live signer tests, and `release-products.yml`.

## Refresh this page

```
git fetch --all --tags
git log -1 --format="%h %ad %s" --date=short origin/main
git branch -a ; git tag --sort=-creatordate | head
gh release list --repo AcxelinQuantum/PQC --limit 10
gh repo view AcxelinQuantum/PQC --json visibility
```
