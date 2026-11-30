# Stage 2 QVerify Verify results

QVerify builds as an independent package with CLI, a local console using the shared Acxelin shell, optional stdio MCP, saved JSON reports, user installers, and release packaging. The release gate requires core 1.4.1. No release was created.

## Endpoint evidence

The controlled QGuard and nginx fixtures ran on Ubuntu WSL using OpenSSL 3.5.5. Each run used ordinary TLS 1.3 connections to one address, with no application requests.

| Fixture | Verify policy | Observed outcome |
| --- | --- | --- |
| QGuard strict | strict | X25519MLKEM768 and ML-DSA-87 verified. Classical refusal could not be attributed from the observed alert, so the overall verdict was inconclusive. |
| QGuard transition | hybrid | Passed the required hybrid offer. The classical-only offer also completed. |
| QGuard CNSA 2.0 | cnsa2 | ML-KEM-1024 and ML-DSA-87 verified. Overall verdict stayed inconclusive for the same classical refusal limit. |
| nginx with hybrid groups | hybrid | Passed using X25519MLKEM768. |
| nginx with classical groups only | hybrid | Failed the hybrid policy. The trusted baseline negotiated X25519. |
| example.com and www.cloudflare.com | observe | Both passed the trust and baseline checks in WSL, negotiated X25519MLKEM768 with ECDSA signatures, and accepted the classical-only X25519 offer. Each result describes its sampled route and time. |

The Windows installer and command ran in a separate workspace installation directory. The Windows default trust store gave OpenSSL verify code 20 for `example.com`. The same installed command passed with an explicitly configured trusted CA bundle. No trust bypass was used.

Offline tests checked a valid credential, wrong identity, mismatched key, and authenticated good and revoked issuer staples. A missing staple remained inconclusive. The same report was retrieved through a real MCP subprocess after a console run. Console tests verified one-time tickets, no cookies, Host and Origin refusal, and separation from MCP credentials. Chromium displayed the shared shell, the report, and the verdict pills at 1200 and 390 pixels without horizontal overflow.

## Ruff

Passed on Windows and Ubuntu WSL.

## Test suites

Each suite ran in a separate process. The initial browser suite results include an environment setup failure because the temporary snapshot omitted the existing axe-core fixture. After restoring the pinned fixture, every affected browser suite passed. Rows below report the original full run and the executed browser retry separately.

| Suite | Passed | Failed | Skipped | Skip reason or follow-up |
| --- | ---: | ---: | ---: | --- |
| Core | 218 | 0 | 10 | Windows ACL check and missing SoftHSM, boto3, or live signer configuration. |
| QVerify | 12 | 0 | 0 | Includes Chromium, QGuard, nginx, console, and stdio. |
| QReadiness | 802 | 16 | 2 | Installer opt-in and unavailable TLS 1.2 fixture cipher. Browser retry passed all 46 tests after restoring axe-core. |
| QGuard | 327 | 3 | 5 | Installer/interop opt-in, SoftHSM configuration, and root for PostgreSQL. Browser retry passed all 20 tests after restoring axe-core. |
| QVPN | 310 | 7 | 12 | Linux networking and privilege requirements, strongSwan and WireGuard fixtures, installer and live tunnel opt-ins. Browser retry passed all 15 tests after restoring axe-core. |
| Tools | 58 | 0 | 10 | Installer opt-in and unavailable PowerShell in WSL. |
| Website | 16 | 0 | 0 | Chromium available. |

## Packaging

Built the Python wheel and the cross-platform wheelhouse. The wheelhouse resolver checked the supported Python and platform combinations. Docker Desktop was installed on Windows but its engine was unavailable, and Ubuntu had no Docker executable. The Docker recipe is included, and its local image smoke test remains open.
