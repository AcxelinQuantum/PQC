# Local setup

## Tool versions

| Tool | Version |
|---|---|
| Python | 3.11 to 3.14 (CI uses 3.13 in places) |
| OpenSSL | 3.5 or newer; CI pins the 3.5 line with `ACXELIN_REQUIRE_OPENSSL=3.5` |
| ruff | 0.14.0 |
| Playwright (Python) | 1.56.0, with Chromium (`python -m playwright install chromium`) |
| Node.js | Any current LTS, for `npm ci --prefix tools/browser` (axe-core 4.11.0). Exact version **Not verified** |
| Docker | Only for images and some integration tests |
| strongSwan 6, OpenVPN 2.7 | Only for QIPVPN's real-tunnel tests (Linux) |

## OpenSSL

| System | How |
|---|---|
| Windows | Use the OpenSSL 3.5 folder from any release wheelhouse, or a 3.5 build; set `ACXELIN_OPENSSL` to its `bin` folder |
| macOS | `brew install openssl@3`; set `ACXELIN_OPENSSL` to `$(brew --prefix openssl@3)/lib` if not found |
| Linux | Debian 13 / Ubuntu 25.04 have 3.5; otherwise set `ACXELIN_OPENSSL` and `LD_LIBRARY_PATH` to a 3.5 `lib` folder |

`acxelin-<product> doctor` says whether OpenSSL was found and is new enough.

## Build and install for development

From the repository root, in a fresh virtual environment:

```
python -m venv .venv
.venv\Scripts\activate            # Windows; on macOS/Linux: source .venv/bin/activate
pip install -e ./core -e "./products/readiness[crawler,test]" -e "./products/tls[test]" -e "./products/verify[mcp,test]" -e "./products/vpn[vpn,desktop,test]" -e "./products/certificate[test]" ruff==0.14.0 playwright==1.56.0
python -m playwright install chromium
npm ci --prefix tools/browser
```

There is no compile step. Release builds (wheelhouse, SBOM, signatures) are made by CI; locally:
`python tools/wheelhouse.py` and `python tools/sbom.py` (see `tools/README.md`).

## Test

```
ruff check .
python -m pytest -q core/tests products/tls/tests tools/tests
python -m pytest -q products/certificate/tests
python -m pytest -q products/readiness/tests website/tests
python -m pytest -q products/vpn/tests
python -m pytest -q products/verify/tests
```

Run each product's tests in its own command: same-named test files clash in one run. Details in [testing.md](testing.md).

## Safe example configuration

Every example below contains no secrets and is safe to copy:

| Product | Example |
|---|---|
| QReadiness | `products/readiness/config/example.toml`; sample projects to scan in `products/readiness/examples/` |
| QGuard | `products/tls/config/example.toml` |
| QCertificate | Created by `acxelin-qcertificate init`; see `products/certificate/docs/manual.md` |
| QIPVPN | `products/vpn/config/gateway.toml`, `site-hq.toml`, `site-branch.toml`, `kme.toml` |
| QVerify | `products/verify/config/verify.example.toml`, `challenge-scope.example.toml` |

Secrets are never put in configuration files. They come from environment variables when needed:
`ACXELIN_TLS_CA_PASSPHRASE`, `ACXELIN_TLS_PARENT_CA_PASSPHRASE`, `ACXELIN_VPN_CA_PASSPHRASE`, `ACXELIN_TLS_ENROLL_TOKEN`,
`ACXELIN_TLS_OIDC_TOKEN`, and the PKCS#11 PIN. Data folders can be moved with `ACXELIN_READINESS_HOME`, `ACXELIN_TLS_HOME`,
`ACXELIN_QCERTIFICATE_HOME`, `ACXELIN_VPN_HOME`. `ACXELIN_NO_UPDATE_CHECK=1` turns off the update check.

Keys and certificates made while trying the products are ignored by git (`*.pem`, `*.key`, `/pki/`, `.env`).

## First run

```
acxelin-qreadiness console     # port 8900
acxelin-qipvpn console         # port 8901
acxelin-qguard console         # port 8902
acxelin-qcertificate console   # port 8903
acxelin-qverify --help         # no console
```

Each console opens signed in and starts with guided first steps.
