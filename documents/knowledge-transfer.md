# How to read this document

This is the knowledge-transfer guide to Acxelin Quantum's four post-quantum products: **QReadiness**, **QGuard** (with
**QCertificate**, its certificate authority), **QIPVPN** and **QVerify**. Read *Part 1* to understand them, *Part 2* to install
and update them, the product chapters to use them, and *Parts 7 and 8* to change and release them. Each product's manual,
shipped in its release folder, has every option; this guide doesn't repeat them.

Everything here was read from the repository (`AcxelinQuantum/PQC`, branch `main`) on 1 December 2026. Where something is
unfinished or needs a decision, *Part 9* says so.

| Product | Command | Folder | Version on `main` (unreleased) | Latest release |
|---|---|---|---|---|
| QReadiness | `acxelin-qreadiness` | `products/readiness/` | 2.1.0 | `qreadiness-v1.4.0` |
| QGuard | `acxelin-qguard` | `products/tls/` | 3.0.0 | `qguard-v2.1.1` |
| QCertificate | `acxelin-qcertificate` | `products/certificate/` | 1.0.0 | none yet |
| QIPVPN | `acxelin-qipvpn` | `products/vpn/` | 2.2.0 | `qvpn-v2.1.0` |
| QVerify | `acxelin-qverify` | `products/verify/` | 0.3.0 | none yet |
| Shared foundation | `acxelin-core` | `core/` | 2.1.0 | `core-v1.3.0` |

Folders and Python modules keep the products' first names (`products/tls`, `acxelin_tls`), and the 1.x commands
(`acxelin-readiness`, `acxelin-tls`, `acxelin-vpn`) still work through 1.x.

# Part 1: The products in one view

## The problem they solve

Today's internet relies on public-key cryptography (RSA, elliptic curves, Diffie-Hellman). A large enough quantum computer
running Shor's algorithm breaks all of it, and **"harvest now, decrypt later"** makes that a problem today: traffic recorded
now can be decrypted once such a machine exists.

NIST standardised **ML-KEM** (FIPS 203) for key exchange and **ML-DSA** (FIPS 204) for signatures in 2024. The US NSA's
**CNSA 2.0** sets the strongest bar: ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384/512, required for new national-security
purchases from 2027 and everywhere by 2031. NIST deprecates RSA and elliptic curves after 2030 and disallows them from 2035;
the UK, EU, Canada and India have similar timelines.

## The four products

| | QReadiness | QGuard (with QCertificate) | QIPVPN | QVerify |
|---|---|---|---|---|
| **The customer's question** | Where does our cryptography break? | How do we protect traffic that must stay secret, without rewriting our services? | How do we connect offices and people safely? | Do our endpoints really meet the policy we chose? |
| **What it is** | Finds the cryptography in code, configuration, certificates, binaries and live servers, and ranks what to fix first | Sits in front of websites, APIs and databases and makes every connection quantum-safe, with the customer's own CA | Site-to-site IPsec (strongSwan) and remote access (OpenVPN), keys agreed over quantum-safe TLS, plus a desktop app | Checks TLS endpoints and certificates against post-quantum and CNSA 2.0 policies, and tests that systems refuse what they should |
| **How it is used** | Console, command line, CI, AI assistant (MCP) | Console, command line, system service | Console (administrators), desktop app (staff), command line | AI assistant (MCP) and command line |

**2.0 is CNSA 2.0 first.** Every product's 2.0 line defaults to ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384/512. Older 1.x
peers, files, pins and tokens are still accepted and reported as "not CNSA 2.0"; a customer who wants CNSA 2.0 alone turns on
`cnsa2_only`. Wire and cryptographic formats change only in a major release, and that release keeps the previous line
working (CLAUDE.md rule 5).

**They are products, not a service.** The customer installs and runs each one; Acxelin runs nothing, holds no keys and sees
no traffic. Each stands alone: a customer installs only the one they need.

# Part 2: Installing and updating

## Where the software comes from

Releases are on https://github.com/AcxelinQuantum/PQC/releases, one per product. Each has the installer folder
(`acxelin-<product>-<version>-wheelhouse.tar.gz`: wheels for Linux x86-64 and ARM, Windows x64 and Apple-silicon Macs, the
installers, `VERIFY.md` and the manual), `SHA256SUMS`, and a CycloneDX SBOM. QIPVPN also ships desktop installers for Windows,
macOS and Ubuntu/Debian. Nothing goes to PyPI, on purpose. The website (https://acxelinquantum.github.io/PQC/) is a
showcase with no downloads.

## Install

The customer verifies the download (`VERIFY.md`: `sha256sum -c SHA256SUMS`, or `Get-FileHash` on Windows), unpacks it and
runs the installer:

| System | Step |
|---|---|
| Windows | Double-click `install.cmd` |
| macOS, Linux | `sh install.sh` |

The installer needs no administrator rights and changes nothing system-wide. It:

- picks the newest Python from 3.14 down to 3.11, or prints the one command that installs it;
- creates a private environment (`%LOCALAPPDATA%\Acxelin\<folder>` or `~/.acxelin/<folder>`) and installs offline from the
  folder with the product's optional parts (listed in `products/<folder>/extras`);
- on Windows, puts the OpenSSL 3.5 the release folder brings next to the product;
- closes a running console of that product before replacing it;
- puts the command on PATH and adds Start Menu entries in an "Acxelin" folder (the application list on Linux);
- runs `doctor` and prints where to start.

`install.cmd -Uninstall` (or `sh install.sh --uninstall`) removes it, its shortcuts and, once empty, its PATH entry;
certificates and settings stay.

`doctor` prints `ok`, `WARN` or `FAIL` lines with the fix for each, and exits 0 (ready), 1 (warnings, with `--strict`),
2 (a failure) or 3 (this machine can't run it).

## Update

`acxelin-<product> update` finds the product's newest release on GitHub, downloads its installer folder over HTTPS,
checks Acxelin's ML-DSA-87 signature on it (`.sig`) and every file against `SHA256SUMS`, and only then runs that release's
installer. Anything unsigned, tampered or older is refused. `--check` only reports. The consoles and the QIPVPN tray show
**Update available** with an Update button (checked at most once a day, one request to api.github.com, cached in the
product's home folder; `ACXELIN_NO_UPDATE_CHECK=1` turns it off). Customers without internet access keep using release folders.

The signing key's public half lives in `core/src/acxelin_core/assets/release-key.pem`; the private half is the repository
secret `RELEASE_SIGNING_KEY`, used by the release workflow and `tools/sign_release.py`.

## Consoles and ports

Each console is a page on the customer's own computer, opened already signed in:

| Console | Command | Port |
|---|---|---|
| QReadiness | `acxelin-qreadiness console` | 8900 |
| QIPVPN | `acxelin-qipvpn console` | 8901 |
| QGuard | `acxelin-qguard console` | 8902 |

**Guided first run.** Every console opens on numbered first steps that each do real work and end with something working
(QGuard: create the CA, protect a service, start it and check it; QReadiness: choose a folder, scan it, read the report;
QIPVPN: set up the gateway, invite the first person, see them connect). A
step is done when the product can see its result (core's `firstrun.py`), so a restarted console resumes, and the page
cannot tick off a step whose result it can observe. **Settings > Show getting started again** reopens it. Progress is kept in
`first-run.json` in the product's data folder; an existing installation with data starts with it closed.

The customer never chooses a port. Starting a console that is already running opens it; if another program holds the port,
the console takes the next free one and `console link` still finds it. On Windows the port is held exclusively, so no other
program can take a console's connections.

## OpenSSL

The products need OpenSSL 3.5 or newer for post-quantum TLS, loaded through core's binding (never the `openssl` command). Debian
13 and Ubuntu 25.04 have it; on Windows the release folder ships it; on macOS `brew install openssl@3`. `ACXELIN_OPENSSL`
points at another copy. Intel Macs use the Docker images, which customers build from `products/<folder>/deploy/Dockerfile`
(Debian 13, OpenSSL 3.5); consoles in a container run with `console --container`, published on `127.0.0.1` only.

## Using the products from an AI assistant

QReadiness and QVerify are MCP servers (`acxelin-qreadiness mcp`, `acxelin-qverify mcp`), local and over stdio:

- **Claude Code:** `/plugin install acxelin-quantum --marketplace AcxelinQuantum/PQC` (the plugin is in `connectors/claude`).
- **Codex:** `codex mcp add qreadiness -- acxelin-qreadiness mcp` and the same for `qverify` (`connectors/codex`).
- **Customer-hosted HTTPS** (`mcp-https`, OAuth): `documents/customer-hosted-mcp.md`.

The local stdio servers are core's own standard-library server (`mcp_support.StdioServer`), not the MCP SDK: importing the
SDK loaded about 600 modules, which took 23 to 41 seconds on a Windows PC with Defender, longer than Codex waits. They now
answer in about 5 seconds; the SDK still serves the HTTPS transport and drives the tests. Codex's `config.toml` allows a
120 s start anyway. On Windows the installer also puts a real `.exe` next to each `.cmd` wrapper, because a client that
starts a program without a shell cannot run a `.cmd`.

Tools take only configured IDs, never paths or hosts; text from scanned code is labelled untrusted; a refusal has a fixed
`reason` that never repeats the request; QVerify's `challenge_run` needs a person's approval. Neither server contacts Acxelin.
`connectors/listing.md` says what is needed to list them in Claude's and OpenAI's directories.

# Part 3: QReadiness

## What it is

> Find every piece of cryptography your organisation depends on, see which of it a quantum computer breaks, and know what to
> migrate first.

QReadiness reads code, configuration, keys and certificates, binaries and container images, dependency manifests, packet
captures, live TLS and SSH servers (including mail over STARTTLS) and AWS KMS and ACM. It writes a **CBOM** (Cryptography Bill of
Materials, CycloneDX 1.6), ranks what to change first and produces evidence an auditor accepts. It is for engineers and CI,
security and compliance teams, and management (a printable board summary).

![The QReadiness console](screens/qreadiness-console.png)
*The QReadiness console: a scanned project, its things to fix now, owners and trend.*

## What it finds and produces

It recognises algorithms (with parameters, modes and padding), protocols (TLS, SSH, IKEv2, QUIC, mail), certificates, keys
(described, never copied) and crypto libraries, in Python, JavaScript/TypeScript, Java and the JVM languages, Go, C/C++, Rust,
C#, Swift, PHP, Ruby, shell and PowerShell, plus configuration formats, keystores, encrypted-volume headers and lockfiles.

A `scan` writes `readiness-out/`: `cbom.json`, `readiness.sarif` (GitHub code scanning), `findings.json`,
`relationships.json` and `report.html` with a fix for each finding. Other commands grade endpoints (`grade`), write
compliance evidence (`report`), merge many CBOMs into one inventory (`merge`) and record changes over time (`watch`).

## How it decides what matters

The headline is **"things to fix now"**: critical and high findings outside test code. Test-only findings are listed apart
and drop one tier.

| Tier | When |
|---|---|
| Critical | Broken today: legacy algorithms, under 112 bits, ECB mode, signatures over MD5/SHA-1 |
| High | Quantum-breakable key exchange or encryption whose data must stay secret past a quantum computer's arrival (data lifetime + migration time > years left; defaults 10, 5 and 2035) |
| Medium | Other quantum-breakable uses; classical key exchange offered next to a hybrid one |
| Low | Grover-weakened symmetric crypto under 192 bits; non-security uses (HMAC, PBKDF2, OAEP), self-signatures |
| OK | Quantum-safe, or symmetric crypto at 192 bits or more |

Live servers get grades: **A** post-quantum key exchange only, **B** post-quantum offered and classical still accepted,
**C** classical only, **F** unreachable or no TLS. Standards: `nist-ir-8547`, `cnsa-2.0` (only pure ML-KEM-1024 counts for
TLS) and `india-dst`; `report` maps findings to NIST CSF 2.0, DORA and NIS2. Advice is CNSA 2.0 first (ML-KEM-1024, ML-DSA-87,
AES-256, SHA-384/512), with X25519MLKEM768 named as today's practical step for browsers.

## Daily use

**Console** (`acxelin-qreadiness console`): **Projects** (add a folder or GitHub link, scan, things to fix now, trend,
owners, due dates and status per finding, CSV), **Overview** (every project, the services most at risk, deadlines that apply,
the board summary), **Endpoints** (grades and their history) and **What it tracks**.

**Command line:** `scan`, `grade`, `report`, `merge`, `watch`, `doctor`, `console`, `mcp`. In CI, the GitHub Action
`AcxelinQuantum/PQC/products/readiness@qreadiness-v<version>` with `fail-on: high` and a `baseline` CBOM fails only on new
findings. Settings live in `.acxelin-readiness.toml` at the scanned folder's root; a repository's own file can't choose which
hosts or AWS accounts are probed. `acxelin:ignore <reason>` silences one finding.

**MCP:** `projects`, `scan`, `findings` (critical first, with what a quantum computer does to each, the fix and the first
place to change), `finding`, `compliance` (missed, upcoming and unverified deadlines), `changes`, `cbom` and `grade` for
operator-configured endpoints. A scan also reports, by path and line only, text in the code that addresses AI assistants.

## Limits, stated honestly

- No finding isn't proof of absence; names built at run time are missed. Configuration shows what is offered, not used.
- The labelled corpus is a regression floor, not a claim about unseen code. On OWASP Benchmark Java (482 tests, run once)
  precision was 0.890 and recall 0.846.
- An endpoint given by IP address gets no SNI, so it may show a different certificate.

## Inside, and where to change things

The pipeline (`pipeline.py`) **detects** (one module per source in `detectors/`), **verifies** (each kind of evidence has a
confidence; 0.6 and above is accepted) and **ranks** (`rank.py`). `catalog.py` knows every algorithm; `compliance.py` the
standards and deadlines; `cbom.py` and `report.py` write the outputs; `workspace.py`, `console.py` and `console.html` are the
console; `readiness_mcp.py` the MCP server.

**The quality gate:** `bench/corpus/` holds deliberately weak code and `bench/truth.json` the expected findings;
`tests/test_quality_gate.py` requires precision and recall of 1.0. Labels change only in a `truth:` commit the owner approves.

| Change | Where |
|---|---|
| A detector | A module in `detectors/`, called from `pipeline.detect()`; add it to `coverage.py` `SOURCES`; corpus files and `truth.json` in a `truth:` commit |
| An algorithm | `catalog.py`; check `rank.py`, `compliance.py`, `remedy.py`, `examples.py` |
| A standard or deadline | `compliance.py`, `evidence.py`, the manual |
| The console | `console.html` with data from `console.py` and `workspace.py`; terminal and console counts must match (a test compares them) |

# Part 4: QGuard and QCertificate

> Since QGuard 3.0, QCertificate is a product of its own (`acxelin-qcertificate`, `products/certificate/`, its own console on port
> 8903), and QGuard has no certificate authority: it takes the certificates you give it. `acxelin-qguard ca X` is now
> `acxelin-qcertificate X`. What follows describes both; the console tabs and commands are split as their manuals say.

## What it is

> Software you install in front of your websites, APIs and databases so every connection to them is quantum-safe, with your
> own certificate authority built in, and without changing the services.

One command, `acxelin-qguard`, runs:

- **The guard** (`edge`): in front of any TCP service, it does post-quantum TLS 1.3 itself; the service behind it runs
  unchanged. A connection that can't meet the policy ends; nothing falls back silently.
- **QCertificate**: the customer's own CA. It issues, renews and revokes ML-DSA certificates (ML-DSA-87 by default in 2.0),
  keeps the revocation list fresh, and enrols machines over EST and ACME. Public CAs don't issue ML-DSA certificates yet.
- **The console** for the everyday work.

![The QGuard console](screens/qguard-console.png)
*The QGuard console: protected services, what connected, and what needs attention.*

## The key ideas

| Protection (policy) | Key exchange | Certificates | Use for |
|---|---|---|---|
| `strict` (the default) | X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768, and pure ML-KEM-1024 (since 2.1, so CNSA 2.0 clients get in) | ML-DSA | Internal apps, partner APIs, databases |
| `transition` | The post-quantum groups, plus classical for older clients | Any | Public websites: browsers can't verify ML-DSA yet, so they get a public certificate while still using hybrid key exchange |
| `cnsa2` | ML-KEM-1024 only | ML-DSA-87 throughout the chain; AES-256-GCM only | National-security systems |

- **Watch only, then enforce:** a service can start in `shadow` mode; QGuard serves everyone and reports who would be
  refused. When nobody would be, the console offers **Turn on enforcement**.
- **Forwarded headers:** for web apps behind it, QGuard replaces any forwarded headers the visitor sent with its own, and
  refuses ambiguous requests (the shapes behind request smuggling).
- **Partners** get a client certificate from QCertificate; revoking it cuts them off.

## First run and daily use

`acxelin-qguard console`: create the CA (a name and a passphrase, kept in memory only), then **Protect your first service**
(its kind, the address people use, where it runs now, and optionally **CNSA 2.0 only**). The console issues the certificate,
writes the settings and can start QGuard; **Check a connection** says outright whether a connection is CNSA 2.0. `acxelin-qguard try` is a one-minute tour without the console.

The console's tabs: **Overview** (every service and what needs attention: expiring certificates, a stale revocation list,
services ready to enforce), **Services**, **QCertificate** (issue, renew, revoke, downloads, one-time enrolment tokens, ACME
account keys, the authority), **Check a connection** and **Settings**. It writes the same `edge.toml` the guard reads; a running
guard applies changes within seconds without dropping unchanged routes.

## Production

- **Linux:** install into `/opt/acxelin-tls` and use the systemd units in `deploy/systemd/` (the guard, and `ca maintain`
  daily, which keeps the revocation list fresh).
- **Docker:** build the image yourself; it runs as uid 10001 with `/data` as its volume.
- **Windows:** run `edge --config …` as a scheduled task at start-up.

Ports: the guard on 443 or 8443, status and metrics on loopback 9100 (Prometheus at `/metrics`), EST 9443, CRL publishing
8080, ACME on loopback 14000.

## Limits, stated honestly

- Browsers can't verify ML-DSA certificates or present ML-DSA client certificates; public sites need `transition`.
- No HTTP/2 serving; forwarded headers cover HTTP/1.x. Downloads are PEM only.
- A revoked partner keeps access until the guard has the new CRL (at once on the CA machine, within 60 s elsewhere).
- KMS, HSM and signing-command keys are tested on SoftHSM2 only, not on real HSMs or cloud accounts.

## Where to change things

| Change | Where |
|---|---|
| A policy | `policies.py`, `shadow.py`, `connection.py`; tests `test_downgrade.py`, `test_shadow.py` |
| A console screen | `console.py` (`TLSConsole`, registered in `build()`), `console.html`; browser journeys in `tests/browser/` |
| A route setting | `edge.Route` and `validate()`, `checks.py`, the CLI flag in `edge_commands.py`, `config/example.toml` |
| CA commands | `ca_commands.py`, `acme.py`; the CA itself is core's `pki/` |

# Part 5: QIPVPN

## What it is

> Links your offices to each other and your people to your network, with keys agreed over quantum-safe connections using your
> own certificates, and a revoked office or person cut off within seconds.

QIPVPN keeps trusted tunnel software and adds what it lacks: strongSwan IPsec between sites and OpenVPN 2.7 for people, with
every key agreed over TLS 1.3 with ML-KEM and ML-DSA certificates from the customer's own CA, rotated often and cut off on
revocation.

![The QIPVPN console](screens/qvpn-console.png)
*The QIPVPN console: people, their invitations and who is connected.*

## The key ideas

**Sites:** each pair of Linux gateways agrees keys over ML-DSA mutual TLS (port 7443) and derives an IKE pre-shared key and a
post-quantum PPK (RFC 8784); IKE itself uses hybrid or pure ML-KEM (profiles `standard`, `high`, `cnsa2-rfc9370`, `cnsa2`).
Keys are re-agreed hourly. Two 2.0 gateways agree ML-KEM-1024, ML-DSA-87 and AES-256.

**People:** an OpenVPN gateway with TLS 1.3, ML-KEM-1024, ML-DSA-87 certificates and an AES-256-GCM data channel. Each person
gets a single-use **invitation file** (`NAME.acxinvite`); the desktop app enrols them (EST, port 9443) and connects. The
gateway decides every connection itself (who is allowed, a stable address, routes and access rules), cuts off a revoked
certificate within seconds, and reports each connection as CNSA 2.0 or not. Computers enrolled by 1.x still connect;
`cnsa2_only = true` admits CNSA 2.0 alone.

**WireGuard**, QVPN 1.x's remote access, is gone in 2.0: it can't meet CNSA 2.0. A 1.x customer upgrades by running
`acxelin-qipvpn setup` for an OpenVPN gateway and sending everyone a new invitation (the CHANGELOG lists the steps).

**Failing closed:** revocation is checked every 15 seconds; an expired revocation list refuses everyone; a computer that
stops re-agreeing keys is removed. `outage_grace_minutes` can keep people connected through a key-service outage while the
revocation list is usable.

**Also:** `acxelin-qipvpn kme` is an ETSI GS QKD 014 key server, so firewalls that ask for keys that way (Juniper, Fortinet,
Palo Alto) get post-quantum keys; access rules limit a person to some networks; a classical fallback for one partner is
labelled **NOT QUANTUM SAFE** everywhere.

## First run and daily use

1. The administrator opens `acxelin-qipvpn console`, which creates the CA.
2. `acxelin-qipvpn setup vpn.acme.example --route 192.168.10.0/24` makes the remote-access gateway, its certificate and a
   checked `gateway.toml`, and prints how to start it.
3. In the console's **People** tab, **Invite** downloads `alice.acxinvite`. Alice installs the desktop app and OpenVPN,
   opens the invitation, chooses a passphrase and presses **Connect**. The tray shield turns green: **Protected**.
4. Sites: a `site.toml` for each (examples in `config/`), `acxelin-qipvpn up --config site.toml` or the systemd units, then
   add each in the console's **Sites** tab.

The console shows sites (tunnels, key exchange, quantum-safe or not, revoke), people (invitations, who is connected,
revoke, activity) and health. The desktop app is a tray shield (green Protected, amber Connecting, red Not protected) with a
window to connect and disconnect, optional full tunnel with a kill switch (Windows Firewall, Linux, macOS), and start at login.

![The QIPVPN desktop app](screens/qvpn-app.png)
*The desktop app a person uses to connect.*

## Production

Gateways run on Linux, from the Docker image (it builds strongSwan with ML-KEM and includes OpenVPN) or with the systemd units
in `deploy/systemd/` (strongSwan, a site, the OpenVPN gateway, enrolment, daily `ca maintain`); each unit starts only if its
settings file exists. Ports: UDP 500/4500 (IKE), the OpenVPN gateway's port, TCP 7443 (site key agreement), 9443 (enrolment),
loopback 9101/9102 (status), 8901 (console).

## Limits, stated honestly

- IKE authenticates with keys derived from ML-DSA mutual TLS, not ML-DSA certificates, because strongSwan 6.1 can't load them.
- No phones, and not the IKEv2 clients built into operating systems.
- The desktop installers aren't code-signed yet (SmartScreen and Gatekeeper warn). OpenVPN itself is installed separately.
- Tested in Linux network namespaces, on a real Windows PC and on GitHub's Windows and macOS runners; not on customer networks,
  mixed-version gateways or real Juniper, Fortinet or Palo Alto gateways.

## Where to change things

| Change | Where |
|---|---|
| Settings and profiles | `__init__.py` (`Site`, `Peer`, `PROFILES`), `config/*.toml`, `setup.py` |
| Remote access | `openvpn.py` (gateway, client, profiles) |
| Key agreement | `agreement.py`: its labels are a wire format, don't change them |
| Tunnels, kill switch, elevation | `platforms.py` |
| Console, app, tray | `console.py`/`.html`, `app.py`/`.html`, `desktop.py`; browser tests in `tests/browser/` |
| Installers, image, units | `packaging/`, `deploy/` |

# Part 6: QVerify

## What it is

> Checks your TLS endpoints and certificates against a post-quantum policy, and tests that your own systems refuse what they
> should, through your AI assistant.

A migration plan says which servers must offer ML-KEM and which certificates must move to ML-DSA; QVerify checks that they
do. It is used through an AI assistant (MCP) and the command line; it has no console, by decision. Errors name the
missing file (`verify.toml`, `challenge-scope.toml`) and the manual section that shows how to write it, and `doctor` says
whether both exist.

## The key ideas

**Verify** connects to each endpoint in the operator's inventory (`verify.toml`) with ordinary TLS 1.3 handshakes, validates
the certificates locally and gives a verdict per check:

| Policy | Requires |
|---|---|
| `observe` | Nothing; reports what was negotiated |
| `transition` | A hybrid ML-KEM group; classical certificates and classical-only clients allowed |
| `strict` | A hybrid group and ML-DSA certificates; refuses a classical-only client |
| `cnsa2` | ML-KEM-1024, ML-DSA-87 and TLS_AES_256_GCM_SHA384; refuses everything else |

**Challenge** sends negative tests (a classical-only offer, a forbidden group or signature, missing or bad client
certificates) to hosts listed in the operator's scope file and checks each is refused. Only scoped hosts are touched, every
test is audited before it is sent, and a run started by an assistant needs a person's approval
(`acxelin-qverify challenge-approve TARGET`) that names the target, expires and counts runs.

**MCP tools:** `verify_inventory` (endpoints, policies with what each requires, Challenge targets, the newest reports),
`verify_endpoint`, `verify_credential`, `verify_result`, `challenge_cases`, `challenge_run` (destructive, needs approval) and
`challenge_result`. Reports are saved, so every answer has a run ID.

## Limits, stated honestly

- A pass says the system refused what it should from where QVerify ran, at that moment; it isn't proof of security.
- TLS 1.3 only, through OpenSSL: no TLS 1.2 tests and no forged signatures.

## Where to change things

| Change | Where |
|---|---|
| Policies and verdicts | `verification.py` |
| Challenge scope, approval and tests | `challenge.py` |
| Inventory and the MCP service | `service.py`, `cli.py`; the HTTPS transport is core's `mcp_remote.py` |

# Part 7: The shared foundation (acxelin-core)

`core/` holds mechanisms only: no product names, policies or commands. It works with nothing else installed.

| Module | Provides |
|---|---|
| `openssl.py` | The binding to OpenSSL 3.5+ (Python's `ssl` can't choose TLS 1.3 groups or report the one negotiated) |
| `tls.py`, `server.py` | Policies, TLS contexts, a threaded TLS server with limits, CRL checks and certificate hot reload |
| `pki/` | The CA (ML-DSA or SLH-DSA, ML-DSA-87 by default), CRLs, signers (key file, AWS KMS, signing command, PKCS#11), EST, OCSP, OIDC |
| `console.py`, `shell.py` | The console access contract and the shared page shell |
| `firstrun.py` (+ `acxFirstRun` in `assets/shell.js`) | Every console's guided first run: steps done by observable state or marked by the product, resumable, reopenable |
| `mcp_support.py`, `mcp_remote.py` | MCP: the gate (rate limit, audit, fixed refusal reasons), signed page cursors, untrusted labels, the standard-library stdio server; the OAuth HTTPS transport (MCP SDK) |
| `files.py` | Atomic writes and owner-only secrets (Windows ACLs set before the first byte) |
| `evidence.py` | Evidence bundles (`acxelin-evidence/2`, SHA-384), optionally ML-DSA-signed |

**The console contract** (CLAUDE.md rule 7, enforced and tested): loopback only; the browser opens with a single-use ticket
in the URL fragment, exchanged for a session token in `sessionStorage` (no cookies); Host and Origin checks; 10 wrong
attempts a minute lock an address out; the page's script is pinned by its hash; no secrets in URLs or logs.

# Part 8: Working on the repository

## Layout

| Folder | Holds |
|---|---|
| `core/`, `products/*/` | The foundation and the four products: source, tests, docs, deploy files, installers |
| `connectors/` | The Claude plugin and Codex setup for the MCP servers, and the directory listing checklist |
| `website/` | The showcase site, built by `tools/build_site.py` |
| `video/` | The product films |
| `documents/` | The release-verification guide (shipped as `VERIFY.md`), the film script, this guide |
| `tools/` | Site build, release gate, wheelhouse, SBOM, screenshots, browser test kit, repository checks |

## The rules (CLAUDE.md)

1. No product imports another; core works alone.
2. Python only; cryptography through `cryptography` and core's OpenSSL binding, never the `openssl` command.
3. Must work on Windows.
4. Tests first; every security behaviour has a test showing the attack refused. Never weaken a test to pass.
5. CNSA 2.0 first in 2.0; formats change only in a major release, which keeps the previous line working (QIPVPN's
   removal of WireGuard is the owner's one exception).
6. QReadiness's corpus is a quality gate; `truth.json` changes only in owner-approved `truth:` commits.
7. The console contract (*Part 7*).
8. Customer-facing pages use Acxelin's style; "© 2026 Acxelin Quantum, all rights reserved".
9. Releases per product by tag, core first; the owner decides when; nothing goes to PyPI.
10. The mentor's AcxelinPQC repository is a feature reference only.
11. A stage is done only on executed evidence; failures and skips are reported with their causes.

## Developer setup and tests

```
pip install -e ./core -e "./products/readiness[crawler,test]" -e "./products/tls[test]" -e "./products/verify[mcp,test]" -e "./products/vpn[vpn,desktop,test]" ruff==0.14.0 playwright==1.56.0
npm ci --prefix tools/browser
ruff check .
python -m pytest -q core/tests products/tls/tests tools/tests
python -m pytest -q products/readiness/tests website/tests
python -m pytest -q products/vpn/tests
python -m pytest -q products/verify/tests
```

Run each product's tests separately (same-named test files clash). On Linux set `ACXELIN_OPENSSL` and `LD_LIBRARY_PATH` to
an OpenSSL 3.5 lib folder. CI runs every product on Linux, Windows and macOS, with real nginx, PostgreSQL and other peers for
QGuard, real strongSwan and OpenVPN tunnels for QIPVPN, Docker images, CodeQL and a weekly dependency audit.

## Releasing

1. Set the version in `pyproject.toml` and turn the CHANGELOG's section into `## X.Y.Z`.
2. Push tags one at a time, core first: `core-vX.Y.Z`, then `qguard-`, `qvpn-`, `qreadiness-`, `qverify-vX.Y.Z`, each after
   the previous release run is green.
3. `release-products.yml` checks the tag against the version and CHANGELOG, runs the tests, builds the wheelhouse and SBOM,
   writes `SHA256SUMS`, signs build provenance, publishes the GitHub release, builds the images and, for QIPVPN, the desktop
   installers. A failed run is fixed and the tag moved; the release is rebuilt in place.

## Website, films and security reports

The site deploys on every push to `main`; its screenshots are real console output (`python tools/capture_screens.py`), and its
tests fail when one is older than its console. The films are built with `python video/build.py <film>`; renders stay out of
git. Vulnerabilities go to info@acxelinquantum.com with "security" in the subject; each product's `docs/threat-model.md` is
the starting point.

# Part 9: Open items

| Where | What |
|---|---|
| Releases | Core 2.0.0, QReadiness 2.0.0, QGuard 2.0.0, QIPVPN 2.0.0 and QVerify 0.2.0 are on `main` but not released. Release by pushing the tags in order (*Part 8*) |
| Distribution | The repository and its releases are public, while the licence calls the software confidential and the website says access is by request. Decide which is intended |
| Update signing key | `update` refuses every release until the key exists: run `python tools/sign_release.py keygen PRIVATE.pem`, commit the public key it writes, put PRIVATE.pem's text in the secret `RELEASE_SIGNING_KEY`, keep the file offline. Prove the release workflow's new steps with a test tag |
| Code signing | The QIPVPN desktop installers aren't signed (Authenticode, Apple notarisation) |
| Container images | GHCR images can't be pulled anonymously yet, so customers build them |
| AI directories | The Claude plugin needs the logo as its icon, an approved privacy policy and a submission in Claude's portal; remote listings (Claude, OpenAI) need a hosted service decision (`connectors/listing.md`) |
| Films | Confirm the ElevenLabs plan allows commercial use before wider publication |

# Glossary

| Term | Meaning |
|---|---|
| **CBOM** | Cryptography Bill of Materials (CycloneDX 1.6) |
| **CNSA 2.0** | The NSA's suite and deadlines: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512 |
| **CRL** | Certificate revocation list |
| **EST**, **ACME** | Protocols machines use to get certificates (RFC 7030, RFC 8555) |
| **Harvest now, decrypt later** | Recording encrypted traffic today to decrypt once a quantum computer exists |
| **Hybrid key exchange** | A classical and a post-quantum exchange together (for example X25519MLKEM768), safe if either holds |
| **KME** | The key server firewalls ask for keys over ETSI GS QKD 014 |
| **MCP** | Model Context Protocol: how an AI assistant calls a product's tools |
| **ML-KEM**, **ML-DSA** | The NIST post-quantum key-exchange and signature standards (FIPS 203, FIPS 204) |
| **mTLS** | Mutual TLS: both sides present certificates |
| **PPK** | Post-quantum preshared key mixed into IKE (RFC 8784) |
| **SARIF** | The format code-scanning tools read |
| **Shadow mode** | QGuard serves everyone and reports who would be refused |
