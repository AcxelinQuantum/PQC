# Third-party services and account owners

No credential values are recorded here or anywhere in the repository. Each credential's value belongs in the company vault;
this page says only who owns the account and where the secret is used. Fill the "Vault record" column with the vault's
entry name once it exists.

| Service | Used for | URL | Account owner | Credential and where it lives | Vault record |
|---|---|---|---|---|---|
| GitHub organisation `AcxelinQuantum` | Source, Actions CI, releases, Pages, GHCR images, secrets | https://github.com/AcxelinQuantum/PQC | Org admins: `Lkishor123`, `QubitMan-hub`, `ranjanquantum`, `ADITYAp2005`. Org owner: **Not verified** | Repository secret `RELEASE_SIGNING_KEY` (set 1 Dec 2026); `GITHUB_TOKEN` is automatic | Not verified |
| Release signing key (ML-DSA-87) | Signs every release; `update` checks it | Public key: `core/src/acxelin_core/assets/release-key.pem` | The developer created it; the company owner must hold it from now on | Private key: the GitHub secret above, plus one offline copy held by the developer. **Move the offline copy into the company vault and delete the developer's copy** | Not verified |
| GitHub Pages | The showcase website | https://acxelinquantum.github.io/PQC/ | As GitHub | None | n/a |
| GitHub Container Registry | Product images | `ghcr.io/acxelinquantum/...` | As GitHub | None (images not yet anonymously pullable) | n/a |
| GitHub API | Products' update check (once a day) and `update` downloads | https://api.github.com | As GitHub | None (anonymous) | n/a |
| Microsoft Forms | "Talk to an Expert" contact form on the website (same form as acxelinquantum.com) | Link in `tools/build_site.py` (`CONTACT`) | Company Microsoft 365 tenant; owner **Not verified** | Company Microsoft 365 sign-in | Not verified |
| E-mail `info@acxelinquantum.com` | Contact and security reports | `SECURITY.md` | Company; mailbox owner **Not verified** | Company Microsoft 365 sign-in | Not verified |
| Company website repository | acxelinquantum.com product pages | **Not verified** (a separate repository, branch `master`) | **Not verified** | **Not verified** | Not verified |
| ElevenLabs | Narration and music for the product films (`video/eleven.py`) | https://elevenlabs.io | The developer's account; **Not verified** whether it is a company account | API key in the git-ignored `.env` on the developer's machine (`ELEVENLABS_API_KEY`). Whether the plan allows commercial use is **Not verified** | Not verified |
| AWS KMS (optional) | QCertificate/core KMS signer; live test workflow `signers-live.yml` | https://aws.amazon.com/kms/ | **Not verified**; no AWS account is configured for this repository | Would be secrets `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and variables `AWS_REGION`, `ACXELIN_LIVE_KMS_KEY_ID`; **none are set** | n/a |
| Claude plugin marketplace | QReadiness and QVerify MCP connectors (`/plugin install acxelin-quantum --marketplace AcxelinQuantum/PQC`) | `.claude-plugin/marketplace.json`, `connectors/claude` | Served from the GitHub repository; directory submission not made (`connectors/listing.md`) | None | n/a |
| Codex (OpenAI) | MCP setup for Codex users; used during development for reviews | `connectors/codex` | Developer's own accounts were used for development; **Not verified** | None stored in the repository | n/a |
| OpenVPN Inc. installer | Bundled unchanged in the QIPVPN Windows Setup | https://openvpn.net | n/a | None | n/a |
| SharePoint | Handoff copies for non-developers: `QuantumComputing/Solution Accelerator` (HANDOFF and one page per product), `QuantumComputing/Research Papers` (standards reading list), `QuantumComputing/Videos/PQC` (product films). The repository stays the source of truth | https://acxelinquantum.sharepoint.com/sites/AcxelinQuantum/Shared%20Documents/QuantumComputing/Solution%20Accelerator | Company. The site is a **public** Microsoft 365 group (19 members), so these folders are open to every member; restricting them is the owner's call | Company Microsoft 365 sign-in | n/a |

## To do at handoff

1. The company owner confirms the GitHub organisation owner and adds the people who will maintain the repository.
2. The developer hands the offline release-signing key to the company owner, who stores it in the vault; the developer's
   copy is then deleted. If that cannot be shown, rotate the key (see [operations.md](operations.md)).
3. Decide whether the films keep using the developer's ElevenLabs account or move to a company account; record the vault entry.
4. Record each vault entry name in the table above. Never paste credential values into this repository, SharePoint pages or chat.
