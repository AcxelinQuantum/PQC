# Testing

## Commands

```
ruff check .
python -m pytest -q core/tests products/tls/tests tools/tests
python -m pytest -q products/certificate/tests
python -m pytest -q products/readiness/tests website/tests
python -m pytest -q products/vpn/tests
python -m pytest -q products/verify/tests
```

| Variable | Effect |
|---|---|
| `ACXELIN_REQUIRE_OPENSSL=3.5` | A missing or different OpenSSL fails the run instead of skipping the tests that need it (CI sets it) |
| `ACXELIN_INSTALL_TEST=1` | Runs the installer tests (they install into a temporary prefix) |
| `ACXELIN_REQUIRE_SOFTHSM=1`, `ACXELIN_SOFTHSM_MODULE` | PKCS#11 tests against SoftHSM2 |
| `ACXELIN_LIVE_KMS_KEY_ID` (+ AWS credentials) | Live AWS KMS signer tests (`signers-live.yml`); skipped without them |
| `ACXELIN_REAL_KILLSWITCH=1` | QIPVPN desktop kill-switch tests that change the firewall; only on a disposable machine |

## Kinds of test

| Kind | Where |
|---|---|
| Unit | `core/tests`, `products/*/tests` |
| Security (each attack refused) | In the same folders; every threat in a product's `docs/threat-model.md` cites its test (`tools/tests/test_threat_model_citations.py` checks the citations) |
| Integration | QGuard against real nginx, Apache, HAProxy, PostgreSQL and certbot (CI, `products/tls/tests/test_scenarios.py`); QIPVPN real strongSwan and OpenVPN tunnels (CI on Linux); Docker images built and run as a customer would; installer tests |
| Quality gate | QReadiness labelled corpus (`products/readiness/bench`): precision and recall must stay 1.0 |
| Held-out evaluations | `products/readiness/heldout` (OWASP Benchmark protocol and results); run on purpose, not in CI |
| UI automation | Playwright journeys for every web console: `products/readiness/tests/browser`, `products/tls/tests/browser`, `products/certificate/tests/browser`, `products/vpn/tests/browser` (console and desktop app pages), with axe-core accessibility checks from `tools/browser`. `website/tests/test_site.py` checks the site and that screenshots are not older than their consoles |
| Repository checks | `tools/tests`: layout and no-cross-import rules, wording, line endings, OpenSSL pin, release gate, signing, supply chain, upgrade and rollback |
| Performance and soak | `performance.yml` (`tools/perf.py`, baselines in `tools/baselines.json`) and `soak.yml` (QGuard `soak.py`) |

QVerify has no console, so it has no browser tests; its CLI and MCP tools are tested directly. There is no native mobile app
in this repository, so no Android UI automation applies here.

## CI

Each product's workflow (`acxelin-<folder>.yml`) runs its tests on Linux, Windows and macOS, a Debian 13 container with the
system OpenSSL 3.5, the installer, and its Docker image. Also: `ci.yml` (ruff, repository checks), CodeQL, the weekly
dependency audit, Dependabot, `website.yml` and `pages.yml`, `upstream.yml` (new OpenSSL/strongSwan/OpenVPN versions),
`signers-live.yml`, `performance.yml`, `soak.yml` and `release-products.yml`.

Last CI state checked: the push of `5452635` on 5 Dec 2026 was green for every product workflow on three systems; the
release workflow was then fixed in `16d5213` (10 Dec 2026). The state of runs after that is **Not verified**.
