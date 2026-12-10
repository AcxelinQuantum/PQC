# Changelog

## 3.0.0

- **The certificate authority is its own product now: Acxelin QCertificate** (`acxelin-qcertificate`, released as
  `qcertificate-vX.Y.Z`, with its own console). QGuard has no certificate authority: it uses the certificates you give it, from
  QCertificate or any CA that signs with ML-DSA. No wire or file formats change: settings files (`edge.toml`), certificates, keys,
  CRLs and the authority QGuard 2.x made keep working, and 2.x and 3.0 edges talk to each other as before.
- Removed: `acxelin-qguard ca ...` (every subcommand), `doctor --ca`, the console's QCertificate tab, creating and unlocking an
  authority in the console, and the console issuing a service's certificate. `acxelin-qguard ca X` is refused in one sentence
  that prints `acxelin-qcertificate X`.
- Console: **Protect a service** asks for the service's certificate (`chain.pem`) and key; with client certificates, for the
  authority's `ca.crt` and its `crl.pem`. **Check a connection** trusts public authorities or a CA file you name, and takes a client
  certificate by its files. The first screen is the console itself, with **Your servers**.
- `acxelin-qguard bundle` takes `--cert` and `--key` (and `--client-ca` with `--crl` for `--mtls`), copies them into the bundle and
  refuses a certificate that does not name `--host`; it no longer makes a CA.
- Upgrade steps:
  1. Install Acxelin QCertificate where you issue certificates (it uses the authority QGuard 2.x made, unchanged).
  2. In scripts and scheduled jobs, replace `acxelin-qguard ca` with `acxelin-qcertificate`; on Linux, replace the
     `acxelin-tls-maintain` and `acxelin-tls-acme-renew@` units with QCertificate's (its CHANGELOG).
  3. `bundle` commands gain `--cert` and `--key`. Services the console already protects keep their certificates; nothing to do.
- Console: CNSA 2.0 only waits behind More options in the service form (it opens there for a service that already uses it); Remove and Stop QGuard are set apart from the other actions; copied commands confirm with a pulse. Needs acxelin-core 2.1.2. Nothing to do when upgrading.
- Console, bundles, CLI and docs: QGuard's service form strips surrounding quotes from pasted Windows paths and validates that `cert`, `key`, `client_ca` and `client_crl` are valid matching PEM files (and rejects unconfigured encrypted keys) before saving `edge.toml`; damaged `edges.json` no longer breaks Settings; `bundle` accepts IP address SANs and verifies that `--key` exists and matches `--cert`; `update` honours `ACXELIN_TLS_HOME`; `evidence` closes its TLS context after handshakes; Dockerfile exposes console port 8902; `README.md` removes the outdated "does not serve HTTP/2" statement and `docs/manual.md` updates Windows `install.cmd`/OpenSSL instructions and removes the stale CA-key troubleshooting row. No upgrade action required.
- Settings: an `[edge]` table where `[[edge]]` belongs, or `metrics = "HOST:PORT"` where a `[metrics]` table belongs, gave a
  traceback in `edge`, `doctor --config` and the console; it is now refused in one sentence. `doctor --config` no longer prints
  "edge configuration loads" above FAIL lines for missing files.
- `ocsp_staple`: after a certificate was renewed in place, the edge kept stapling the answer about the old certificate to the
  new one, and refused the refreshed answer as being for another certificate until it was restarted; a reload now follows the
  renewed certificate.
- `forwarded_headers`: a bare CR or a NUL inside a chunk size line or a trailer is refused with 400, as it already was in the
  headers; some servers end a line at a bare CR, and the edge and the app would then disagree on where a request ends.
- `upgrade`: on Windows in another language (netstat says ABHÖREN, not LISTENING) no listening service was found, and process
  names outside the console's code page could stop the scan; listeners are now told by their remote port 0 and read in the
  console's code page. Without `ss` (macOS) the listening services come from `lsof` (tested with captured `lsof -F` output, not
  run on macOS; without root it sees only the current user's processes). A second `--apply` that changed other files replaced
  the first one's backups, so `--rollback` left the first files changed; backups now accumulate until `--rollback`. No upgrade action required.
- Installers: reinstalling on Windows with `ACXELIN_OPENSSL` set removes any stale `.exe` launcher that would shadow the `.cmd` wrapper; falling back from optional extras prints a notice instead of dropping them silently; `install.sh --uninstall` stops running consoles/apps before removing the install folder. No upgrade action required.

## 2.1.1

- New: `acxelin-qguard upgrade` makes the TLS servers you already run negotiate post-quantum key exchange, with no proxy, CA or
  new certificates. Step 1, `acxelin-qguard upgrade`, lists every listening service on the machine with the key exchange it
  negotiates (TLS, and PostgreSQL's and MySQL/MariaDB's own TLS requests) and what to do. Step 2, `acxelin-qguard upgrade --apply`,
  fixes nginx, Apache, HAProxy and PostgreSQL 18+ in place: ML-KEM groups go first in a pinned list (your own groups stay after
  them, so classical clients still connect), TLS 1.3 is switched on where it was off, and PostgreSQL, which is classical by
  default, gets `ssl_groups`. Each change is backed up in `~/.acxelin-tls/upgrade-backups`, checked with the server's own test,
  reloaded, checked live, and rolled back if any step fails; `acxelin-qguard upgrade SERVER --rollback` undoes it. Measured: no
  extra hop, so throughput is the server's own (nginx: 3,639 to 3,889 requests/s; handshake +0.3 ms). Certificates are untouched,
  so this is not CNSA 2.0; for that, partner mTLS or a server that cannot be changed, put QGuard in front as before.
- New in the console: **Your servers** does the same in a page. It lists every service on the computer with its key exchange;
  **Upgrade all fixable** changes nginx, Apache, HAProxy and PostgreSQL in one click (four real servers in 19 s), each with an
  **Undo** button; **Protect with QGuard** fills the service form for anything else; **Check another address** checks any
  website, API, PostgreSQL or MySQL/MariaDB address. It is offered on the first screen too, before any certificate authority.
  Without administrator rights it shows the one command to run instead of failing.
- Settings has an **Appearance** choice: Automatic (follows the system), Light or Dark. It is kept in the browser.

- Linux/macOS installer: use an older supported Python when the newest one cannot create a virtual environment. No upgrade action required.

- Partner API onboarding offers mutual TLS as an explicit choice. Existing routes retain their client-certificate requirements and listen address on edit. Watch mode can use an existing server certificate. Enforcement tells administrators which clients may lose access and blocks a move to transition through a service type edit. To roll back, choose **Watch only**, then restore the existing server certificate and key paths if needed. Review the policy and mutual TLS selections before saving.
- The console serializes settings and process-control changes and refuses stale browser edits. Reopen the service before retrying a refused save. Check a connection verifies the server certificate chain before displaying the CNSA 2.0 label. No certificate reissue is needed to keep using a supported legacy chain under `strict` or `transition`.
- `connect --json` prints an error object on standard output when a connection fails. Scripts can parse standard output after checking the exit code. The nonzero exit code and standard error diagnostic are preserved.
- A refused key share now points to the configured TLS groups. The shared server diagnostic previously said `strict` required a hybrid, even though it accepts pure ML-KEM-1024. No policy changes are needed.
- HTTP/1.x forwarding reuses buffers contained within a request body. It caps data held before an HTTP upgrade at 64 KiB. WebSocket clients should wait for HTTP 101 before sending application data. No settings migration is required.

## 2.1.0

- `strict` also admits pure ML-KEM-1024, listed after the hybrids: a CNSA 2.0 client (one offering only ML-KEM-1024) was refused
  by every default service. Clients that offer a hybrid still get it; classical clients are still refused. Shadow mode no
  longer counts ML-KEM-1024-only clients as would-be refusals. Nothing to do when upgrading.
- Console: the guided first run (create the authority, protect a service, start QGuard and check it) now uses the shared
  first-run steps: it resumes after a restart, ends when a check of a protected service is quantum-safe, and
  Settings > Getting started shows it again. Progress is kept in `first-run.json` in the console's data folder.
- Console: protecting an app, partner API or other service offers "CNSA 2.0 only" (policy `cnsa2`), and Check a connection
  says whether the connection is CNSA 2.0 (ML-KEM-1024, an ML-DSA-87 certificate and AES-256).
- Windows: the installer also puts `acxelin-qguard.exe` in the bin folder, for programs that start it without a shell, and
  says that installing takes one to three minutes. Run the installer again to get it.

## 2.0.0

- `install.sh` (Linux, macOS) closes the product's console still running from the old install before replacing it, as
  `install.ps1` does on Windows. Nothing to do when upgrading.
- `ca acme-renew` rotates ML-DSA server keys and renews certificates through QCertificate ACME http-01. To upgrade a Certbot CSR installation, prepare the combined `tls.pem` bundle, point the edge at it, and schedule renewal with the new systemd timer or a Windows scheduled task. See the manual for the account key and webroot setup.

- `acxelin-qguard update` installs the newest release: it downloads the release's wheelhouse from GitHub, checks Acxelin's ML-DSA-87 signature (`.sig`) and every file against `SHA256SUMS`, and runs its installer; a release without a valid signature is refused. `--check` only reports. The console shows "Update available" with an Update button, after looking at most once a day (one GET to api.github.com, cached in its home folder); `ACXELIN_NO_UPDATE_CHECK=1` turns that off. A running edge keeps its version until it is restarted.
  Upgrade: the first update to this version is made from its release folder as before; later ones can use `update`.
- Installing: double-click `install.cmd` on Windows (no execution-policy step). The installer picks the newest Python from 3.11 to 3.14 and gives the one `winget` command when there is none, checks that the environment was made (on Linux, says which `python3.X-venv` package to add), installs the same optional parts from a checkout as from a release folder, closes a running console before replacing it, and adds QGuard Console to the Start menu (the application list on Linux). Uninstalling removes them, and takes the bin folder off PATH once it is empty. The command wrappers name `%LOCALAPPDATA%` instead of a fixed path, so user names outside the console's code page work.
- Windows: the release folder brings OpenSSL 3.5, and the installer puts it next to the product; nothing to set.
- The release folder and the installer include AWS KMS signing (`[kms]`).
- HTTP/2: a route with `http2 = true` offers `h2` (ALPN) and relays the decrypted bytes unchanged to a target that speaks HTTP/2
  without TLS (h2c, prior knowledge); clients that do not ask for `h2` are relayed as before. It is refused with
  `forwarded_headers`, which rewrites HTTP/1.x only. Needs acxelin-core with ALPN (`Context.set_alpn`, `Connection.alpn`).
  Upgrade: nothing changes until a route sets `http2 = true`; point its `target` at the app's h2c port.

CNSA 2.0 by default, without locking out existing customers. Needs acxelin-core 2.0.

- The console's default port is 8902 (was 8900, which QReadiness also uses), and a busy port no longer stops it.
  Upgrade: a Docker console publishes `-p 127.0.0.1:8902:8902`, or keep 8900 with `--port 8900`.
- **Behaviour change:** `ca issue`, `ca csr` and ACME's `make_csr` default to ML-DSA-87 (was ML-DSA-65). Certificates already
  issued keep working; `--algorithm ML-DSA-65` still issues the old kind.
- `--ca-fingerprint` and `ca enroll --guide` ask for the CA's SHA-384 fingerprint; a SHA-256 pin is still accepted.
- Security: under `cnsa2` every certificate signature in the peer's chain (servers, and mTLS clients) must be ML-DSA-87; a chain
  with an ML-DSA-44 or ML-DSA-65 link is refused after the handshake and logged. The edge's own chain is checked at start.
- Shadow mode under `cnsa2` with a certificate that cannot enforce it: `doctor` warns, the edge logs it at start, and the
  console's **Turn on enforcement** says why instead of leaving the old settings running.
- Every policy puts TLS_AES_256_GCM_SHA384 first, so two 2.0 peers use AES-256; `strict` and `transition` still accept
  ChaCha20-Poly1305 and AES-128-GCM for older clients, `cnsa2` only AES-256.
- Fixed: `bundle --ca` with an intermediate CA trusts its root (`root.crt`) in `edge.toml` and the README, and leaves an
  existing CA's CRL lifetime alone.
- Fixed: `evidence create --connect` records a client the server refuses after the handshake as refused.
- Fixed: `ca renew --out NEWDIR` of an encrypted key needs `--key-passphrase-env`, as a renewal in place does.
- Fixed: `connect --policy cnsa2` to a server without ML-KEM-1024 or ML-DSA-87 says so, instead of blaming the CA.
- Fixed: the console with a relative `--home` writes settings whose paths resolve; **Start QGuard** works when the settings have
  no `[metrics]` (it gives QGuard a loopback status address; `edge --metrics` now applies with `--config` when the file names none).
- The console walks a first-time customer through three steps (create the certificate authority, protect a service, start
  QGuard), with the step to do now marked. Every form says what to enter, where to find it and why, marks what is required,
  optional or defaulted, and shows only the settings that apply to the kind of service. Overview puts **Needs attention**
  first; QGuard on this computer, with nothing to start, no longer shows before a service exists. Errors on the first screens
  appear next to the button, not at the top of the page. No setting or capability was removed.
- Fixed: `console link` exits non-zero when it prints no address, and `console --no-browser` without a terminal prints where
  the console runs and how to get a sign-in address (the ticket itself is still printed only to a terminal).

## 1.4.0

- Fixed: `bundle`'s README says how to build the QGuard image its compose file names, since that image isn't published yet,
  and `doctor` points at the console's QCertificate tab to renew.
- **The console protects services.** It is rebuilt around five places: Overview, Services, QCertificate, Check a connection
  and Settings. First run creates QCertificate, then protects the first service. A service is chosen by kind (public website,
  internal app or API, partner API, database or other); the console issues its certificate and writes the settings file the
  QGuard service reads (default `edge.toml` in the console's folder; `console --settings FILE` for another). Settings you wrote
  by hand are kept, comments are not. Watch mode, then **Turn on enforcement**; each service shows what the running QGuard
  sees, including who watch mode would refuse and why. **Start QGuard on this computer** runs it until it is a system
  service. Downloads add one PEM file with the full chain and key; devices get one-time enrolment tokens and ACME account keys,
  shown once.
- New route setting `forwarded_headers = true` (`edge --forwarded-headers`): for web apps, QGuard adds `X-Forwarded-For`,
  `-Proto` and `-Host` to each HTTP/1.x request and removes any the visitor sent; ambiguous requests (the shapes behind request
  smuggling) get 400. Off by default; the console turns it on for websites, apps and partner APIs.
- The edge and `doctor --config` warn about a served certificate that is expired, not yet valid or ends within 14 days, and
  about `transition` without a public certificate, which browsers show as "Your connection is not private".
- **Behaviour change:** a client that rejects the server's certificate (a browser, usually) is counted as
  `client_distrusts_certificate` in `/status` and `/metrics`, no longer as `handshake_failed`, which now counts only clients the
  server refused.
- `connect`: `--ca` is optional (without it, the public authorities this computer trusts); a failed connection is explained;
  key types are named and a verdict line is added. `--json` keeps its fields and adds `verdict` and `peer_key_name`.
- Errors in words, with the next step: a port in use, a missing certificate or key file, an encrypted key without its
  passphrase, a missing OpenSSL (with Windows and macOS install advice). `try` ends at the console without log lines.
  Scheduling advice names Task Scheduler on Windows.
- The systemd units run `acxelin-qguard` (unit and folder names are unchanged). The manual shows how to install for them,
  what the maintenance timer needs, and how to run QGuard at start-up on Windows; it no longer tells you to pull a container
  image that cannot be pulled yet.

## 1.3.0

- Renamed: Acxelin TLS is now Acxelin QGuard. The command and package are `acxelin-qguard`; `acxelin-tls` still works through 1.x and says so on
  stderr. Release tags are `qguard-vX.Y.Z`, downloads `acxelin-qguard-1.3.0-wheelhouse.tar.gz`, the image `ghcr.io/acxelinquantum/acxelin-qguard`.
  The certificate authority inside it is called QCertificate. Data folders, settings files, service names and every output format are unchanged.

## 1.2.0

- Fixed: an ACME order whose signing failed for a reason other than its request (a KMS or HSM out of reach) goes back to
  "ready" with a "server internal" answer, so the client can finalize again; it stayed "processing" for good. `ca publish` and
  `ca acme` started on every interface name this machine instead of `0.0.0.0`, also in the ACME directory's URLs (give
  `--base-url` for another name).
- Fixed: `doctor --config` reads relative paths from the configuration file's folder, as the edge does; `connect --send`
  understands `\r`, `\n` and `\t`, so the manual's example works; `ca acme --days`, `ca maintain --renew-within` and `ca list
  --expiring` refuse 0 and negative numbers; `ca serve` asks for the CA passphrase once; a bundle made with `--ca` names the
  real CA file in its README; changing the `[metrics]` address while the edge runs says that it needs a restart.
- `evidence create` and `evidence verify`: one signed zip with the build (and whether the installed files still match the wheel), the configuration, `doctor`'s findings, the routes' certificates (public parts), live handshakes (`--connect`) and the edge's counters (`--status`), for an audit or a pilot. Keys and passphrases never go in. See the manual, "Evidence for an audit or a pilot".

## 1.1.1

- **Behaviour change:** policy `cnsa2` offers and accepts pure ML-KEM-1024 (`MLKEM1024`) only, no longer `SecP384r1MLKEM1024`: NSA's CNSA 2.0 FAQ (ver. 2.2, October 2026) counts a hybrid as CNSA 2.0 only where NSA named it, and it names no TLS hybrid. A client that offers only the P-384 hybrid is refused by a `cnsa2` route, and shadow mode says so.

## 1.1.0

- Found in a first-time customer test: `doctor` fails a route whose certificate its policy cannot use (cnsa2 with an ML-DSA-65 certificate passed `doctor` and then stopped the edge), and warns when a stapled OCSP answer is missing or ends within a day; `ca renew` says when the folder the certificate was issued to still holds the old one and how to renew in place; `connect` shows the stapled OCSP answer.
- `ca init --pkcs11-module LIBRARY --pkcs11-token LABEL --pkcs11-key LABEL [--pkcs11-generate]` keeps the CA key in a PKCS#11 token (needs core with `pkcs11`; the PIN is read from `ACXELIN_PKCS11_PIN`).
- Short-lived certificates: `ca issue --hours N` (and `ca renew --hours N`) issue certificates that live for hours. `ca maintain` now renews a certificate in the last 30 days of its life, or in the last third if its life is shorter, and `--renew-within-hours` sets the window in hours (the old `--renew-within DAYS` still works). A renewal of a certificate that lived up to 7 days keeps its lifetime; longer ones still renew for 397 days. `ca maintain` says when nothing needed renewing, and `doctor` says how often `ca maintain` must run and warns about a certificate that is due.
- **Behaviour change:** `doctor` no longer counts every certificate expiring within 30 days as a problem; it warns about certificates that are due for renewal (in their last 30 days, or the last third of a shorter life).
- ACME dns-01 and wildcard names: `ca acme --dns-command ARG...` runs your command to read the TXT records of `_acme-challenge.NAME` (no shell, 15 seconds, 64 KB, no secrets in its environment). With it the service offers dns-01, and `*.` names, which only dns-01 can prove. Without it nothing changes. Names are now checked to be plain ASCII DNS names before an order is accepted. Authorizations made by 1.0.x and earlier get a dns-01 token the first time they are looked at.
- OCSP stapling: `ca ocsp` writes a signed answer about a certificate and a route's `ocsp_staple` sends it to clients that ask, following the file as it is refreshed and never sending a stale, forged or wrong-certificate one. Fails open (no staple) and says why in the log. It does not replace the CRL for client certificates.
- Enrol with a company sign-in: `ca oidc` sets up the identity provider (issuer, audience, signing keys, allowed domains and groups) and `ca enroll --oidc` takes the ID token from `ACXELIN_TLS_OIDC_TOKEN` (never from the command line) and gets a client certificate named by the person's email. See the manual, section 9, for what is and is not covered.
- One port, several services: routes that listen on the same address are chosen per connection by the server name (`sni`, exact or `*.example.com`) and application protocol (`alpn`) in the ClientHello, which is read without being consumed. The most specific route wins, one route may be the default, each keeps its own certificate, policy, client-certificate rule and limits, a name nothing serves is closed and counted, and routes can be changed while running. Mistakes (two routes asking for the same thing, two defaults, a bad name) are named when the configuration loads. A route alone on its port with no `sni` or `alpn` is served exactly as before.

- Security: ACME http-01 never fetches from cloud metadata addresses (AWS, GCP and Alibaba, IPv4 and IPv6), even with
  `--allow-local-validation`; a challenge fetch has 15 seconds in all, so a server trickling its answer cannot hold it; at
  most 32 validations run at once; an account holds at most 300 unfinished orders, and orders and authorizations 30 days
  past their expiry are dropped from `state.json`.
- Security (with core 1.2.0): revoking a certificate revokes its EST renewals; revoked clients are cut off after a
  configuration reload; one /24 or /64 holds at most `max_per_client` connections at any load; a connection where neither
  side sends anything within `first_data_timeout` (30 seconds, new) after the handshake is closed, so idle connections cannot
  hold every slot for the hour of `idle_timeout`.
- Security: the ACME server allows 16 connections from one network and closes each 60 seconds after it opened, so one machine
  trickling requests can no longer shut out every ACME client.
- Security: the console removes `ACXELIN_TLS_CA_PASSPHRASE` from its environment once read, so the browser it opens and
  everything that browser starts do not inherit it, and the launch ticket is no longer on the browser's command line.
- Shadow mode: `shadow = true` (or `--shadow`) on a `strict` or `cnsa2` route serves every client as `transition` would and logs which
  ones the policy would refuse, with their address and what they offered (key exchange groups and signature schemes), so you can
  see who enforcing would break before it does. Counters in `/metrics`, `"shadow": true` in `/status`. It reads only the client's
  first message and keeps no name, certificate, key share or data. It enforces nothing. Off by default; nothing changes unless set.
- Security: `edge --mode originate` listens on 127.0.0.1 by default, and warns when told to listen elsewhere: anyone who
  reaches an originate port is tunnelled in with the edge's client certificate. It listened on every interface before.
- Security: revocation follows core: a certificate an intermediate CA revoked is refused even when the root's CRL is the one
  configured, and the root's CRL can revoke the intermediate (concatenate both CRLs into the `crl` file).
- A route with `crl` needs `ca` and `require_client_cert = true`; without them the CRL checked nothing. `idle_timeout`,
  `handshake_timeout`, `max_connections`, `max_per_client` and `max_rate_per_client` are range-checked.
- **Behaviour change:** relative paths in a configuration file are read from the file's folder, so the systemd unit finds them. An edge that was started from another folder with relative paths used to look for the files in that folder; use absolute paths, or start it as before from the file's folder, to see no difference.
- Renewing a certificate whose key is encrypted needs `--key-passphrase-env` (the console refuses it), so the new key stays
  encrypted.
- `connect` reports a server that refused the client certificate instead of a successful handshake.
- The PROXY header names an IPv4 client of a dual-stack listener as TCP4 with its plain IPv4 address.
- `serve --crl` without `--ca` says what is missing instead of a traceback.

- Windows: `install.ps1` writes its command wrapper in the console code page, so a user name such as José keeps its
  path. ASCII turned it into `Jos?`.

## 1.0.2

- Console: type the CA passphrase twice, so a typo is caught before the CA exists. An issued server certificate shows where its
  files are and the `acxelin-tls edge` command that uses them, with a Copy button. Errors scroll into view.

## 1.0.1

- Windows: `install.ps1` no longer stops at Python's `>>>` prompt on computers with the `py` launcher (Python from
  python.org or the Microsoft Store). It passed `py` its `-3` one character at a time.

## 1.0.0

First release of Acxelin TLS.

- Post-quantum TLS 1.3 and mutual TLS in front of any TCP service (`acxelin-tls edge`), with an ML-DSA certificate authority
  (`acxelin-tls ca ...`), EST and ACME enrollment.
- A console for the CA, edges and health.
- Metrics are named `acxelin_tls_*`.
- No outbound contact with GitHub or Acxelin Quantum.
- Deploys with Docker, systemd or the installers.
- A full manual (`docs/manual.md`), shipped in the release folder with the README, licence, example settings and systemd units.
