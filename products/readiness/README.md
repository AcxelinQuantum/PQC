# Acxelin QReadiness

Find every piece of cryptography your organisation depends on, see which of it a quantum computer breaks, and know what to migrate first.

Acxelin QReadiness reads source code, configuration, keys and certificates, binaries, container images, dependency manifests, packet captures and live TLS and SSH endpoints. It writes:
- a CycloneDX 1.6 cryptographic bill of materials (CBOM)
- SARIF for code scanning
- a self-contained HTML report that leads with the things to fix now (the critical and high findings outside test code) and ranks
  every finding from critical to ok, with the fix for each; findings only in tests are counted and listed apart

## Install

Python 3.11 to 3.14, on Linux, Windows or macOS. It installs for your user only, without internet access, on Linux (x86-64, ARM), Windows (x64) and Apple-silicon Macs:

1. Download `acxelin-qreadiness-2.2.0-wheelhouse.tar.gz` and `SHA256SUMS` from the [release page](https://github.com/AcxelinQuantum/PQC/releases/tag/qreadiness-v2.2.0).
2. Check the download: `sha256sum -c SHA256SUMS --ignore-missing` should print `OK` (on macOS and Windows, compare the fingerprint by hand; the manual shows how).
3. Unpack it: `tar xzf acxelin-qreadiness-2.2.0-wheelhouse.tar.gz`, then `cd acxelin-qreadiness-2.2.0-wheelhouse`.
4. Install: `sh install.sh`, which puts `acxelin-qreadiness` on your PATH. On Windows, double-click `install.cmd` (it needs no PowerShell settings; in a terminal, `.\install.cmd`).

The installer picks your newest Python from 3.11 to 3.14 (and says how to get one if there is none), brings OpenSSL 3.5 on Windows, adds QReadiness Console to the Start menu (the application list on Linux), runs `acxelin-qreadiness doctor` and says what to do next. Run it again to repair or upgrade; it closes a running console first. `sh install.sh --uninstall` (or `install.cmd -Uninstall`) removes it.

## Update

`acxelin-qreadiness update` installs the newest release: it downloads it from GitHub, checks Acxelin's ML-DSA-87 signature and every file's SHA-256, and runs its installer; it refuses anything it cannot verify. `--check` only says whether there is one. Without internet access, download the new release folder and run its installer as above; your settings and data stay. The console looks for a newer release at most once a day (one request to api.github.com) and shows "Update available" in its corner; set `ACXELIN_NO_UPDATE_CHECK=1` to turn that off.

For a virtual environment of your own: `pip install ./core ./products/readiness`.

## Use

| Task | Command |
|---|---|
| Scan a repository | `acxelin-qreadiness scan PATH` (then open `readiness-out/report.html`) |
| Include live endpoints | `acxelin-qreadiness scan PATH --tls api.example.com:443 --ssh bastion.example.com` |
| Grade endpoints A to F | `acxelin-qreadiness grade hosts.txt --html grades.html` (live probes are paced: `--rate N`, `--workers N`, `--aggressive`; exits 3 when a host cannot be reached) |
| Track findings, owners and endpoint history in a browser (the first run guides you: choose a folder, scan it, read the report) | `acxelin-qreadiness console` |
| Use the same local workspace from an MCP client | `acxelin-qreadiness mcp` with the optional MCP extra |
| Evidence for an audit | `acxelin-qreadiness report --certs certs/ --targets hosts.txt --cbom readiness-out` |
| Check against standards | `acxelin-qreadiness scan PATH --policy nist-ir-8547 --policy cnsa-2.0 --fail-on-policy` |
| Fail CI only on new cryptography | `acxelin-qreadiness scan . --baseline cbom.json --fail-on high` |
| One view of many systems | `acxelin-qreadiness merge out-a out-b other-tool.cbom.json --name "Example Bank"` |
| See what this machine can scan | `acxelin-qreadiness doctor` |

Outputs land in `readiness-out/`: `cbom.json`, `readiness.sarif`, `findings.json` (every detection and its verdict), `relationships.json` (call relationships) and `report.html`. The report has a button that downloads the migration plan as `migration.csv`. The terminal and the console count the same scan the same way; `scan --verbose` also shows how the scan decided.

See [Local MCP](docs/manual.md#local-mcp) for installation, client setup, and workspace limits.

To mark a line that uses cryptography for something other than security (a cache key, a checksum), add `acxelin:ignore` with the reason in a comment on that line or the line above.

## Configure

Put settings in `.acxelin-readiness.toml` at the root of the scanned folder. The keys are the long option names with underscores. `config/example.toml` lists them all.

## Full TLS handshakes

Grades, accepted groups and SSH algorithms need nothing extra. To read the certificate of a server that offers only post-quantum key exchange, Acxelin QReadiness completes a real TLS 1.3 handshake through OpenSSL 3.5 or newer. Point `ACXELIN_OPENSSL` at the folder that holds it; `doctor` says whether it is found. Without it, the report says those certificates were not observed. It never marks them as passing.

## Deploy

- **GitHub Action:** `uses: AcxelinQuantum/PQC/products/readiness@<tag>` with inputs `path`, `fail-on`, `baseline`, `args`, `output` and `upload-sarif`.
- **Docker:** build the image yourself from the source (the published images are not public yet): `docker build -f products/readiness/deploy/Dockerfile -t acxelin-qreadiness .`, then `docker run --rm -v "$PWD:/scan" acxelin-qreadiness` (on Linux add `--user "$(id -u):$(id -g)"`, so the scan can write `readiness-out` into your folder).

## Limits

- A missing finding is not proof that cryptography is absent. Code that builds algorithm names at run time, or loads them from outside the scanned files, can be missed.
- Live probes are paced (2 new connections a second to a host and port, one at a time), so scanning many endpoints on one host is slow; `--aggressive` removes the pacing. Pacing is not an authorisation to scan hosts you do not own.
- The quality gate's precision and recall come from a labelled corpus that was tuned on, so they guard against regressions. They are not a claim about unseen code. For code it was never tuned on, see the held-out evaluation (`heldout/README.md`): on OWASP Benchmark for Java v1.2, precision 0.89 and recall 0.85 for its weak-cryptography labels, with the protocol, intervals and what it does not show.
- A live endpoint given by IP address is asked for with no server name. A server that picks its certificate by name (a load balancer, or an Acxelin edge with `sni` routes) may then refuse or show another certificate; give the name it serves instead.

More: `docs/manual.md`, `docs/upgrade.md` (coming from Wolf Pack) and `docs/threat-model.md`.

## Licence

Proprietary: © 2026 Acxelin Quantum, all rights reserved. See `LICENSE`.
