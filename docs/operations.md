# Operations

## Day to day

| Task | Command |
|---|---|
| Health check | `acxelin-<product> doctor` (exit 0 ready, 1 warnings with `--strict`, 2 failure, 3 cannot run here) |
| Open a console | `acxelin-<product> console`; already running opens it; `console link` prints a fresh sign-in link |
| Check for updates | `acxelin-<product> update --check`; `update` installs a verified newer release |
| QReadiness in CI | `acxelin-qreadiness scan . --fail-on high --baseline cbom.json` (exit 2 on newly added cryptography) |
| QCertificate upkeep | `acxelin-qcertificate maintain` (renewals, CRL) from the systemd timer or a scheduled task |
| QIPVPN CA upkeep | `acxelin-vpn-ca-maintain.timer`; invite people from the console's People tab |
| Evidence for auditors | `evidence create` / `evidence verify` (signed bundles, SHA-384) |

Console ports: QReadiness 8900, QIPVPN 8901, QGuard 8902, QCertificate 8903. If a port is taken the console uses the next
free one. Consoles are loopback only; reach a remote one through an SSH tunnel, never by exposing the port.

## Where data lives

Each product keeps its data in its home folder (`%LOCALAPPDATA%\Acxelin\...` on Windows, `~/.acxelin/...` or the
`ACXELIN_*_HOME` variable). CA keys and secrets are written owner-only (Windows ACLs set before the first byte). Back up the
CA folders (QCertificate, the VPN's CA) and keep their passphrases in the company vault.

## Logs

Consoles and services log to standard output (journald under systemd). Logs never contain secrets, tokens or URLs with
tickets (rule 7). The MCP gate keeps an audit of tool calls with fixed refusal reasons.

## Keys and rotation

| Key | Where | Owner action |
|---|---|---|
| Release signing key (ML-DSA-87) | Public half: `core/src/acxelin_core/assets/release-key.pem`. Private half: GitHub secret `RELEASE_SIGNING_KEY` and an offline copy held by the owner | Rotate with `python tools/sign_release.py keygen`, commit the new public key, replace the secret, release core first so installed products learn the new key. Record the vault entry, not the value |
| Customer CA keys | Customer machines, KMS or HSM | Customer's responsibility; `maintain` renews certificates |
| AWS credentials for live KMS tests | Not set in the repository (`signers-live.yml` cannot run) | Set `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` secrets and `AWS_REGION`, `ACXELIN_LIVE_KMS_KEY_ID` variables if the live test is wanted |

## Watching the project

GitHub Actions on `main` (product workflows, CodeQL, the weekly dependency audit, `upstream.yml` for new OpenSSL, strongSwan
and OpenVPN versions, the weekly soak). Security reports go to info@acxelinquantum.com with "security" in the subject
(`SECURITY.md`).
