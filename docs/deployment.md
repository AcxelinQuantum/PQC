# Deployment and rollback

## Releasing a product

1. Set the version in the product's `pyproject.toml` and turn its CHANGELOG's `## Unreleased` into `## X.Y.Z` with upgrade steps.
2. Merge to `main` and wait for that product's workflow to be green.
3. Push tags one at a time, core first, each after the previous release run is green:
   `core-vX.Y.Z`, then `qguard-`, `qcertificate-`, `qipvpn-` (also push `qvpn-vX.Y.Z` at the same commit so QVPN 2.1
   installs can update), `qreadiness-`, `qverify-vX.Y.Z`.
4. `release-products.yml` runs `tools/release_check.py` (tag, version, CHANGELOG and core range must match), the tests,
   builds the wheelhouse and SBOM, writes `SHA256SUMS`, signs the archive with ML-DSA-87 (`RELEASE_SIGNING_KEY`), attests
   build provenance, publishes the GitHub release, builds the GHCR image and, for QIPVPN, the desktop installers.
5. A failed release run is fixed on `main` and the tag moved to the fixed commit; the release is rebuilt in place.

Nothing is uploaded to PyPI (blocked on purpose). The owner decides when to release.

## Installing at a customer

Customers download a release folder from https://github.com/AcxelinQuantum/PQC/releases, verify it (`VERIFY.md`:
`sha256sum -c SHA256SUMS` or `Get-FileHash`), and run `install.cmd` (Windows) or `sh install.sh`. No administrator rights are
needed. `acxelin-<product> update` fetches later releases and refuses any that are unsigned, tampered or older.

## Servers

| Product | Docker | systemd units |
|---|---|---|
| QReadiness | `products/readiness/deploy/Dockerfile`; GitHub Action in `products/readiness/action.yml` | none |
| QGuard | `products/tls/deploy/Dockerfile` | `acxelin-tls-edge.service` |
| QCertificate | `products/certificate/deploy/Dockerfile` | `acxelin-qcertificate-maintain.{service,timer}`, `acxelin-qcertificate-acme-renew@.{service,timer}` |
| QIPVPN gateway | `products/vpn/deploy/Dockerfile` (+ `entrypoint.sh`) | `acxelin-vpn-enroll`, `acxelin-vpn-openvpn`, `acxelin-vpn-ipsec`, `strongswan-pqc`, `acxelin-vpn-ca-maintain.{service,timer}` |
| QVerify | `products/verify/deploy/Dockerfile` (customer-hosted MCP) | none |

Images are Debian 13 with OpenSSL 3.5. GHCR images cannot be pulled anonymously yet, so customers build them from the
Dockerfiles. Consoles in a container run with `console --container`, published on `127.0.0.1` only.

## Rollback

| What | How |
|---|---|
| A product version at a customer | Reinstall the previous release folder (`install.cmd` / `install.sh`); data folders are kept. File formats from the previous line are still read (rule 5), tested by `tools/tests/test_upgrade_rollback.py` against the commits in `tools/baselines.json` |
| QGuard `upgrade` of nginx, Apache, HAProxy, PostgreSQL | `acxelin-qguard upgrade <server> --rollback`; backups are kept across applies. Proven on all four (`review/hardening/qguard-upgrade.md`) |
| QGuard enforcement on a service | Choose **Watch only** for the service in the console (shadow mode serves everyone and reports who would be refused) |
| A bad release | Fix on `main`, move the tag, rebuild the release in place; `update` never installs an older version, so a customer who took the bad one reinstalls a folder |

Not covered by rollback tests (from `review/upgrade-rollback.md`): VPN leases and key agreement across versions, the desktop
installers over an older install, QReadiness project stores, ACME account state, CAs on KMS or an HSM.
