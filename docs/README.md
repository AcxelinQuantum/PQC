# Handoff documentation

Start with the root [README.md](../README.md), then [HANDOFF.md](../HANDOFF.md). These pages add what a new team needs to
take the products over; the detailed product material stays where it was (each product's `README.md`, `docs/manual.md`,
`docs/threat-model.md`, the `review/` reports and `documents/knowledge-transfer.md`).

| Page | What it covers |
|---|---|
| [inventory.md](inventory.md) | Repositories, branches, tags, latest commits, uncommitted work, dependencies, licences, build tools |
| [requirements.md](requirements.md) | What each product must do and the platforms it runs on |
| [architecture.md](architecture.md) | Components and data flows |
| [setup.md](setup.md) | Local setup, exact build and test commands, tool versions, safe example configuration |
| [deployment.md](deployment.md) | Releasing, installing, Docker and systemd, rollback |
| [operations.md](operations.md) | Running the products, consoles, logs, updates, key rotation |
| [testing.md](testing.md) | Unit, integration and UI automation, and what CI runs |
| [third-party.md](third-party.md) | Third-party services, URLs and account owners (no credential values) |
| [open-issues.md](open-issues.md) | Current open issues and decisions waiting on the owner |
| [sessions/](sessions/README.md) | Redacted histories of the Claude Code sessions that built the products |

Anything not checked against the repository or a live service is marked **Not verified**.
