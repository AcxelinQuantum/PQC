# Changelog

## 2.2.0

- Console: Remove from QReadiness, Remove token and Remove (CMDB owners) are smaller and set apart from Scan and the other actions. Nothing to do when upgrading.
- Installers: reinstalling on Windows with `ACXELIN_OPENSSL` set removes any stale `.exe` launcher that would shadow the `.cmd` wrapper; falling back from optional extras prints a notice instead of dropping them silently; `install.sh --uninstall` stops running consoles/apps before removing the install folder. No upgrade action required.
- Packaging and docs: include the `mcp` extra in the QReadiness Dockerfile and the `crawler` extra in `action.yml`; skip SARIF upload in `action.yml` when `scan` exits with a usage error; align `docs/manual.md` and `README.md` with `install.cmd`, `watch --config`, Appearance in Settings, and current extras. No upgrade action required.
- Console, MCP and `doctor`: the folder browser returns a resolved home path so clicking Home works when `$HOME` traverses a symlink; `mcp --endpoint` accepts IPv6 (`[::1]:8443`) and TLS schemes (`smtp://`, `mqtts://`, etc.); `doctor` reports the QReadiness version and AWS/hosted-MCP availability. No upgrade action required.
- CLI reliability: `mcp-https` gives plain messages when optional server dependencies or files are missing; `update` honours `ACXELIN_READINESS_HOME`; `scan` accepts mixed-case GitHub URLs; `watch` writes `changes.json` atomically and reports a damaged previous `cbom.json` without a traceback. No upgrade action required.
- Input validation: reject boolean, NaN or out-of-range numeric settings and CLI options (`--threshold`, `--shelf-life`, `--migration`, `--timeout`), and validate `--tls` and `--ssh` targets (including port range and `coaps://`) before scanning. No upgrade action required.
- Linux/macOS installer: use an older supported Python when the newest one cannot create a virtual environment. No upgrade action required.
- Scans skip QReadiness's own output folder when it sits in the scanned project; files this account cannot open count
  against coverage instead of as analysed; findings in tests no longer decide where the project is exposed; `watch` says
  when nothing changed.
- Scans no longer follow Windows junctions (which could reach outside the scanned folder, or loop back into it) and read only
  regular files, so a named pipe or device in the folder (Linux, macOS) no longer stops a scan. No upgrade action required.
- CODEOWNERS and CMDB path patterns are matched in linear time: a repository's CODEOWNERS with many `**` could hang the
  console's results. Matching is otherwise unchanged. No upgrade action required.
- No traceback on damaged inputs: a cut-off `.tar.gz` (or a tar with an odd `manifest.json`) is scanned as a file; `merge`,
  `report --cbom` and the console's CBOM import skip another tool's properties, evidence and metadata of the wrong shape; an
  `--owners` CSV with a cell over 128 KB is a message. No upgrade action required.
- The CBOM lists an endpoint probed twice (`--tls host --tls host:443`, or in the settings file and on the command line) as one
  service, so its bom-refs stay unique and it validates as CycloneDX 1.6. No upgrade action required.
- A GitHub link whose host is written in capitals (`https://GitHub.com/owner/repo`) is downloaded instead of refused as not
  a GitHub link. No upgrade action required.
- The console leaves out only its own workspace and history files when its folder sits inside a scanned project, not every
  file with the same name. No upgrade action required.
- Settings has an **Appearance** choice (Automatic, Light or Dark) with acxelin-core 2.1.1 or later. Nothing to do when upgrading.

## 2.1.0

- MCP: the local server is a standard-library stdio server and answers in about 5 seconds instead of 23 to 41 on a
  Windows PC; the tools and their answers are unchanged. On Windows the installer also puts `acxelin-qreadiness.exe` in the
  bin folder, so MCP clients that start it without a shell find it, and says that installing takes one to three minutes.
  Run the installer again to get it.
- The console's first run is three guided steps: **Choose a folder to scan**, **Scan it**, **Read the report**. The folder is
  picked by clicking through the folders on this computer (from your home folder; on Windows the drives too), or by typing
  or pasting its path. The browser lists folder names only, is read-only, and refuses `..`, files, missing folders,
  network shares, and symbolic links and junctions (it neither lists nor follows them); the chosen folder then follows the
  usual scan rules. Progress is kept in `first-run.json` in the console's home folder, so a restarted console resumes;
  the run closes itself when the report is opened. **Skip getting started** closes it, and **Settings** (a new tab) has
  **Show getting started again**. The GitHub link and CBOM import are still on the first page.
- Upgrade: nothing to do. A console that already has saved scans starts with getting started closed.

## 2.0.0

- MCP: a second `scan` or `grade` while one is running is refused as `busy` instead of queueing, so a client that retries after a timeout does not start scan after scan; reading saved results never waits on a scan. The `severity` filter ignores case.
- `install.sh` (Linux, macOS) closes the product's console still running from the old install before replacing it, as
  `install.ps1` does on Windows. Nothing to do when upgrading.
- The console's first run says what to enter and what happens next: each repository in the chosen folder is one click
  from its scan, a scan shows which of its three steps it is on, and results open with **Start here**, the first actions,
  before the detail. Priorities, places and owners are explained where they appear; evidence, filters, owners, exports and
  every section stay as they were. The at-a-glance numbers are no longer boxes inside a box.
- The console opens the one already running instead of failing, and moves to a free port when another program holds
  its own.
- `acxelin-qreadiness update` installs the newest release: it downloads the release's wheelhouse from GitHub, checks Acxelin's ML-DSA-87 signature (`.sig`) and every file against `SHA256SUMS`, and runs its installer; a release without a valid signature is refused. `--check` only reports. The console shows "Update available" with an Update button, after looking at most once a day (one GET to api.github.com, cached in its home folder); `ACXELIN_NO_UPDATE_CHECK=1` turns that off.
  Upgrade: the first update to this version is made from its release folder as before; later ones can use `update`.
- Installing: double-click `install.cmd` on Windows (no execution-policy step). The installer picks the newest Python from 3.11 to 3.14 and gives the one `winget` command when there is none, checks that the environment was made (on Linux, says which `python3.X-venv` package to add), installs the same optional parts from a checkout as from a release folder, closes a running console before replacing it, and adds QReadiness Console to the Start menu (the application list on Linux). Uninstalling removes them, and takes the bin folder off PATH once it is empty. The command wrappers name `%LOCALAPPDATA%` instead of a fixed path, so user names outside the console's code page work.
- Windows: the release folder brings OpenSSL 3.5, and the installer puts it next to the product; nothing to set.
- Messages that said `pip install "acxelin-qreadiness[...]"` now say to run the installer again, which includes those parts.

- MCP: findings carry `threat`, `quantum_vulnerable`, `why`, `fix` and `fix_first`; `finding` adds the example, effort and
  uncertainty; `findings` adds `test_only_by_severity`; `scan` reports `instructions_to_ai` (path and line only); refusals
  carry a fixed `reason`.
- MCP: findings rank critical first and add exact `algorithm` and `include_tests` filters, location counts and test flags,
  `broken_today`, and an explicit production-count scope. Hybrid TLS 1.3 reports that quantum vulnerability depends on
  the negotiated exchange. `projects` and the first findings page surface the scan's AI-instruction warnings.
- MCP: `scan` reports `previous_snapshot_id`, `changes` defaults to it and returns an empty comparison for a first scan,
  and schema refusals name the accepted fields. `projects.endpoints` lists configured IDs for `grade`.
- MCP: CBOM pages carry 4 KiB chunks with byte and component counts. Compliance reports distinguish missed, upcoming,
  and unverified entries, with undated rows excluded from overdue totals. When upgrading a client, start a fresh CBOM
  or findings page and use compliance `status` for deadline reporting.
- Requires acxelin-core 2.0 (CNSA 2.0 first; SHA-384 pins and evidence).

- Added: Java that reads an algorithm name from the project's own configuration is resolved: `getProperty("key")` (with or
  without a default; `Properties`, `System`, Spring's `Environment`) and `@Value("${key}")`, passed to a JCA `getInstance`
  directly or through a variable or field of the same file, against `.properties` files and Spring `application*`/`bootstrap*`
  YAML inside the scanned folder. The finding is placed at the use and names the configuration file and line; its evidence is
  `property` (confidence 0.8). Only a key a file sets is resolved, and a key set in several files gives each value unless the
  code names the file it loads. Not read: `-D` flags, environment variables, profiles, configuration servers, files outside
  the scan. Python's configparser is not followed. Upgrade: nothing to do; scans of such projects gain findings, and a CBOM
  or SARIF consumer that lists evidence kinds sees `property`.
- Held-out evaluation (OWASP Benchmark for Java v1.2, `heldout/README.md`): a second, registered evaluation scans the
  tests with the benchmark's properties files. There, recall is 1.000 [0.985, 1.000] (was 0.846 [0.797, 0.884] with the
  tests alone, which is unchanged); precision is 0.906 [0.866, 0.934] counting high findings and 1.000 [0.985, 1.000]
  counting critical only, the latter because 27 ECB fallback literals now rank high, not from better detection. One
  synthetic Java benchmark; not a rate for other code.
- Changed: advice is CNSA 2.0 first: ML-KEM-1024, ML-DSA-87, AES-256-GCM and SHA-384/512 in recommendations, fixes, examples
  and endpoint actions. X25519MLKEM768 for browsers and mlkem768x25519-sha256 for OpenSSH are still named as today's practical
  step, marked "quantum-safe, not CNSA 2.0". ChaCha20-Poly1305 is no longer recommended. Detection, priorities and grades are
  unchanged.
- Fixed: CNSA 2.0 rules are overdue only after the end of the deadline year (2032 for the default 2031), as for NIST and India.
- Fixed: the console's and MCP's saved CBOM no longer carries `acxelin:policy` tags from evaluating every compliance profile;
  it matches the CBOM `scan` writes.
- Fixed: `mcp` honours `ACXELIN_READINESS_HOME`, as `console` and `watch` do.
- Fixed: on Windows, output redirected to a cp1252 file no longer crashes `scan` on non-Latin names, so `--fail-on` still runs.
- Fixed: `watch --on-change` warns and keeps watching when the command cannot start.
- Fixed: `.acxelin-readiness.toml` saved with a byte order mark is read; an imported CBOM line of `1e400` counts as no line.
- Fixed: port 0 is refused as an endpoint target, and the console refuses targets that are not text.


- Added optional local MCP access to registered repositories, saved findings, compliance, changes and CBOM,
  plus grading of operator configured TLS endpoints. MCP shares the console workspace and count logic.
- Added customer-hosted HTTPS MCP access to saved evidence with OAuth and per-subject workspaces.

## 1.5.0

- Docs: `docs/upgrade.md` covers the rename from Acxelin Readiness to QReadiness and uses today's command.
- Fixed: an open finding with long source paths or example code no longer pushes the findings table past its area on a laptop screen. Paths break after a slash and example code wraps, so **Assign an owner** stays in view.
- Changed: no more 0 to 100 readiness score. An average of priorities rose whenever harmless cryptography was added. The
  terminal, the report, the console's projects, Overview and board summary now lead with the **things to fix now**: the
  critical and high findings outside test code, with how many of each, and its trend over the last scans. Endpoints no longer
  show a score either. Kept for tools that read them, with their meaning unchanged and no longer shown: `summary.score` in the
  console's saved results and `assessment.json`, and `summary.score` in `grade --json` and the endpoint history file. New
  alongside: `summary.headline` (`fix_now`, a count per priority, `findings`, `test_only`).
- Changed: one word, *findings*, for what a scan finds. Findings only in test code are counted apart and listed under **Only in
  tests** in the terminal, the report and the console, never mixed into the things to fix now. The terminal used to list them
  among the others; `--fail-on` still counts them at their lowered priority, as before. A test compares the console's and the
  terminal's counts and lists for the same scan.
- Changed: the terminal's first line no longer shows the pipeline counts (`detectors ... raw -> verify ... -> rank`); `scan
  --verbose` (new) shows them. The terminal no longer draws ■□ bars, which PowerShell 5.1 showed as boxes. The report's top
  tiles show the things to fix now, the findings, those only in tests and what was read; "CRQC" and "Mosca" are gone from
  results and help, replaced by "a quantum computer able to break today's public-key cryptography". `scan --help` describes
  the command in plain words. A `--fail-on` failure says `finding(s)` instead of `asset(s)`.
- Fixed: a TLS certificate this computer cannot verify no longer reads "a private CA, or a TLS-inspecting proxy". The result
  says "This computer couldn't verify the certificate" with OpenSSL's reason (`certificate has expired`, `unable to get local
  issuer certificate`, ...) and, for an expired certificate in a path whose server certificate is valid, that this computer's
  trust store is the likely cause. Endpoint results carry the reason as `trust_error` and `trust_code`. A TLS-inspecting proxy
  is named only when two or more hosts all answer with a certificate from one issuer this computer has no root for.
- Breaking for scripts: `grade` exits 3 when any endpoint could not be reached or graded (it exited 0). Every result is still
  printed and written first. `python -m acxelin_readiness` now exits with the command's status, as `acxelin-qreadiness` does.
- Fixed: a missing input file is named in plain words (`hosts.txt does not exist`) instead of `[Errno 2] ...`.
- Changed in the console's CSV: the Status column uses the words the page shows (`To do`, `In progress`, `Accepted risk`)
  instead of `open`, `in_progress`, `exception`. The tracking API and the saved workspace keep the old values.
- Fixed: bcrypt, Argon2 and other libraries with nothing quantum-vulnerable in them are marked "not needed" in the console's
  library list and the report, and the board no longer asks their suppliers for post-quantum dates.
- Console: a project can be removed (after confirming; its saved results and tracking go, the repository is not touched), the
  repositories folder can be changed from the Projects page, and a GitHub link whose first download fails is not kept as a
  project. Each endpoint keeps its own dated history (`endpoints-hosts.json` in the console's folder, new): a check no longer
  replaces the hosts it did not check, "what changed" compares a host with its own last result, and a host can be forgotten.
  Errors from a form appear next to the field, starting with that field's label (the tracking API's messages now do too).
  "Scan every project" shows which project it is on and a progress bar at once. Times show in the viewer's time zone, with
  UTC on hover. The page fits a 390 px screen without sideways scrolling, and long folder paths wrap. "See the change" is
  now "Example fix", as the snippet is generic.
- Docs: the manual no longer tells you to pull the container image, which is not public yet; build it from the source.

## 1.4.0

- Renamed: Acxelin Readiness is now Acxelin QReadiness. The command and package are `acxelin-qreadiness`; `acxelin-readiness` still works through 1.x and says so on
  stderr. Release tags are `qreadiness-vX.Y.Z`, downloads `acxelin-qreadiness-1.4.0-wheelhouse.tar.gz`, the image `ghcr.io/acxelinquantum/acxelin-qreadiness`.
  Data folders, settings files, service names and every output format are unchanged.
- Breaking for the GitHub Action: the repository moved, so the Action is now `AcxelinQuantum/PQC/products/readiness@<tag>`.
  Change `uses:`; the inputs are the same. Release downloads are on the PQC repository's release pages.

## 1.3.0

- Fixed: on a machine without OpenSSL 3.5, `grade` and the endpoint scans name what the server did (a refused port, an unknown
  name, a mail server without STARTTLS) instead of only "OpenSSL too old", and stop after one connection to a refused port.
- Breaking for code scanning: SARIF rule IDs no longer carry Wolf Pack's initials. `WP-<algorithm>` is now `ACX-<algorithm>`,
  `WP-ALERT` is `ACX-ALERT`, and the pattern rules `WPC001` to `WPC005` are `ACX-P001` to `ACX-P005`. GitHub treats them as new
  rules: the open alerts close once and open again under the new IDs at the first upload, and their dismissals do not carry over.
- Fixed: a constant declared inside a function no longer reaches a same-named value in another function; one at the left margin
  still reaches the whole file. Rust unit tests in `#[cfg(test)] mod` blocks count as tests. `grade` stops after one
  connection when a port is refused or a name does not resolve (it made seven).
- Fixed, found on real projects:
  - SLH-DSA certificates are "ready (FIPS 205)" in `report --certs`, not quantum-vulnerable.
  - `PqDsa` (as in rcgen) is not read as DSA.
  - `jwt.sign` with an algorithm held in a variable is not called HMAC-SHA256; with no algorithm at all it still is.
  - Snippets show the line as written, not with constants inlined into it.
  - Two curves on one line (`['ES384', 'ES512']`) stay two findings.
  - `merge` counts the share of quantum-safe algorithms per variant, as `scan` does, so the two agree.
  - SARIF leaves out results whose place is not a file (captures, SSH, AWS, mail).
  - NIST IR 8547's 2030 date is given only for 112-bit keys; RSA-4096 and P-384 say "disallowed after 2035".
  - SHA-1 has no `parameterSetIdentifier` of 1 in the CBOM; `ES256K` is ECDSA on secp256k1.
- Mail servers are graded: `smtp://host` (port 25) and `submission://host` (587) say EHLO and STARTTLS before each TLS check, in
  `grade`, `report --targets`, `scan --tls` and the console. A server that does not offer STARTTLS is graded F and says so.
  Web-only scanners do not look at mail, which carries much of what an organisation must keep secret.

## 1.2.1

- **Behaviour change:** CNSA 2.0 follows NSA's CNSA 2.0 FAQ (ver. 2.2, October 2026). The dated milestones are 2027 (new acquisitions), 2030 (equipment that cannot do it phased out) and 2031 (mandatory), replacing NSA's 2022 dates of 2030 and 2033; the default `cnsa_deadline` is 2031, not 2033. For TLS only pure ML-KEM-1024 counts as CNSA 2.0, not the SecP384r1MLKEM1024 hybrid. The evidence report counts LMS and XMSS as compliant for signing firmware and software only, and no longer counts XMSS^MT as XMSS (a name prefix match).

## 1.2.0

- **Behaviour change:** only folders named `test`, `tests`, `__tests__` and `spec`, matched as whole folder names, count as test code by themselves. Before, many other names and parts of names did (`benchmark`, `examples`, `fixtures`, `testing`, `testcode` through `benchmark`, `*_test.go` and more), which could lower critical findings in production code. Add your own with `test_paths` in `.acxelin-readiness.toml` or `--test-path`. Test code still only lowers priority; nothing is hidden. Precision and recall on the labelled corpus are unchanged.
- The console's new **What it tracks** tab, and a website page of the same name, list every kind of cryptographic asset Readiness records, every algorithm it knows with its quantum verdict, strength and replacement, and every place it looks. Both are built from the product (`acxelin_readiness.coverage` and the algorithm catalogue), and a test keeps the list of places equal to the manual's table.
- Found in a first-time customer test: `scan --tls` completes the handshake through OpenSSL 3.5 (`ACXELIN_OPENSSL`) when Python's TLS library cannot, so it reads the certificate of post-quantum-only servers (an Acxelin edge with policy cnsa2 was reported without its certificate), as the README already said; without OpenSSL 3.5 the note says it would. The README points to the held-out evaluation and says that endpoints given by IP address are asked for with no server name. A quiet scan (`-q`) whose `--fail-on` or `--fail-on-policy` gate fails says why on stderr; before, CI saw only exit code 2.
- `--changed-since` no longer reports every tracked file as changed on Windows: with `core.autocrlf` the index holds LF while the file on disk has CRLF, which the hash check added in this release counted as an edit (the whole repository was scanned). A real edit is still a change.
- The project workspace read waits out the brief PermissionError Windows raises while another thread replaces the file (a console overview failed with it on Windows).
- Security: a GitHub download follows redirects only to the same host or to GitHub's own hosts, never elsewhere on the
  network. A capture over 512 MB is refused with advice instead of being read into memory. A scan stopped with SIGTERM
  (systemd, `docker stop`, a CI timeout) removes its downloaded and unpacked files, as Ctrl+C does; a killed one (SIGKILL)
  still cannot.
- Security: `scan --changed-since` no longer runs anything the scanned repository's git settings name. It ran `git diff`
  against the working tree, which starts the repository's `core.fsmonitor` command and clean filters, so scanning a hostile
  repository with its `.git` folder ran its code. Changed files are now found from the index and by hashing files directly.
- Changed: `tls`, `ssh` and `aws` in a scanned folder's own `.acxelin-readiness.toml` are not used, so a repository cannot
  choose which hosts or AWS accounts your machine reaches. Give the file with `--config` to use them.
- Security: hostile files are bounded instead of hanging or crashing a scan: a jar repeating a constant millions of times
  (one finding per distinct constant, 4 MB per class, 512 MB and 50,000 entries per archive, and the console's stop and time
  limit checked inside it); an OCI index that leads back to itself; a container image listing one layer many times or
  unpacking past 512 MB or 50,000 files (the scan notes where it stopped); layer names that are not names; a damaged JKS
  keystore; a pcapng with an empty interface block; a C# line that made a pattern backtrack for hours; CBOM fields of the
  wrong type in `merge`.
- Security: live probes have one deadline per probe, not per read, and an SSH banner or first packet has a size limit, so a
  server sending a byte at a time or an endless banner cannot stall `grade` or `scan --tls`/`--ssh`.
- CSV exports quote any cell holding a semicolon, so a spreadsheet that splits at semicolons cannot make a formula of part of it.
- Security: a Python file with a line over 5,000 characters is split line by line instead of with the standard tokenizer. On
  Python 3.11 the tokenizer took 20 seconds for one 40,000-character line with an unterminated quote (twice that on a slower
  machine), so a hostile repository could stall a scan. The rest of the file is still read; docstrings in such a file are
  not told apart from other strings. Python 3.12 and later were not affected.
- Breaking: live probes (`scan --tls` and `--ssh`, `watch`, `grade`, `report --targets`, the console's endpoint scans) are paced by
  default. Each host and port gets at most 2 new connections in any second and one at a time, and `grade`, `report` and the console
  probe 4 endpoints at once (was 16, unpaced). Grading one TLS endpoint opens about twenty connections, so it now takes about ten
  seconds, and many endpoints on one host take proportionally longer. Grades are unchanged. For the old behaviour pass
  `--aggressive` (16 workers, no pacing; `aggressive = true` in the settings file; `"aggressive": true` in a console request), or
  set `--rate N` (0 for no limit) and `--workers N`. A scan prints how it is pacing and, when it finishes, how many connections
  it opened to each host and port. An endpoint that waits more than five minutes for its turn is graded F with that reason.
- `grade` and `report` take `--config FILE`; `rate`, `workers` and `aggressive` are new settings.

- The console follows the repository's `.acxelin-readiness.toml` (exclusions, years of secrecy, migration years, threshold),
  as `scan` does; a GitHub download's own file is not trusted.
- Board summary: the trend compares the same projects then and now, and "nothing to change" is never listed as an action.
- Third-party libraries are listed per version, so an old version is not hidden behind a newer one.
- A file whose name merely contains "test" (attestation.py, latest/) is not treated as a test.
- `report --certs` names ECDSA, DSA and EdDSA keys correctly (DSA and RSA under 2048 bits need action now) and reads DER files.
- Owners spreadsheets: a UTF-8 byte order mark, Windows-1252 text, ServiceNow criticality ("1 - most critical"),
  backslashes and `./` in paths all work. A CODEOWNERS `dir/*` rule matches only that folder's own files.
- Findings only in tests are not counted as new or gone after a rescan.
- A damaged workspace is kept aside and the console starts with an empty one; a damaged settings file asks for the folder again.
- Line numbers such as "12-14" in another tool's CBOM are read; a GitHub organisation import stops at 200 and says how many
  it left out; a project with an RC2 finding no longer stops the console from opening.

## 1.1.0

- IoT and industrial systems: OPC UA security policies (Basic128Rsa15 to ECC_curve448) are read from code, by their URI, and from
  configuration (`securityPolicy: Basic256Sha256`, `<SecurityPolicyUri>`) as the algorithms each uses; endpoints can be written
  as `mqtts://`, `amqps://`, `ldaps://` and other TLS schemes, which give their usual port, and `coaps://` is pointed at a capture.
- `report --cbom` rates another tool's CBOM: a component without Readiness's own priority gets one estimated from its algorithm,
  with its NIST IR 8547 status, as `merge` and the console already did. It gave an empty report before.
- A packet capture's notes name the conversations that were not TLS, DTLS, QUIC, SSH or IKE, so a capture of a protocol the
  reader does not know no longer reads as "0 handshakes" alone.
- Scheduled scans: `acxelin-readiness watch` scans again every few hours (or once, from cron, a systemd timer or Windows
  Task Scheduler), writes `changes.json` with the findings that appeared and disappeared, and can run a command when anything
  changed. The console says what is new since the last scan.
- AWS: `scan --aws REGION` reads KMS keys and ACM certificates with the caller's credentials, list and describe calls only, and
  ranks them like any other finding (the new `aws` extra, included in the release folder and the Docker image).
- Services: a CMDB export may name each path's business service; findings show it, the console filters by it, and the CSV
  carries it.
- How long data stays secret: a CMDB export's `keep secret (years)` column sets, per path, the years used for harvest-now risk
  (default 10), in the console from the next scan and with `scan --owners`. Its `importance` column weighs services in the ranking.
- How hard each change is: every finding says whether fixing it means changing a setting, reissuing a key or certificate,
  upgrading a library, changing code or replacing a vendor component, and "Why it matters" counts them.
- Third-party libraries: the Overview lists the cryptography libraries each project depends on and whether they support
  post-quantum algorithms.
- `--policy india-dst`: India's DST roadmap, quantum-vulnerable cryptography due by the end of 2029 (`india_deadline` to change it).
- Console: a start page with three clear choices, summary cards for the numbers that matter, sections named by the question they
  answer instead of "descriptive" and "prescriptive", a quieter owner prompt, the downloads grouped, and the endpoint grades
  explained before the first check.
- Console Overview: every project side by side, one button to scan them all, every repository of a GitHub organisation added at
  once, business services ranked across projects, and the results of scheduled scans (`watch --home`).
- Board summary: one printable page for directors from every project's latest scan (level and trend, findings that need action,
  harvest-now and 2030 exposure, progress, the first five actions, the services most at risk), marked provisional when projects
  are unscanned or coverage is under 80%.
- Deadlines that apply to you: choose countries (US, UK, EU, Canada, India) and sectors on the Overview; their dated milestones
  are listed with sources and the next one goes on the board summary. The board also gives the weakest project and the share of
  remaining changes that need no code (crypto-agility).
- Endpoints: publicly trusted TLS certificates are checked against the CA/Browser Forum's shorter lifetimes (200 days from
  15 March 2026, 100 from 15 March 2027, 47 from 15 March 2029); certificates over the limit, or that renewal by hand will not
  keep up with, are named, with automated renewal (ACME) as the action. Certificates now record their issue date and lifetime.
- Before and after: a rescan lists the findings no longer found and the new ones, by name and priority.
- Fix examples: findings in Python, Java, Go, JavaScript, TypeScript and nginx show a short before and after in that language.
- Console polish: a search box for findings (`/`), confirmation before removing a token or an owner list, a message when
  something is saved, numbers aligned in tables, and the GitHub and import forms tucked under one heading.
- Owners loaded from a CMDB export are kept when the project is scanned again; they were dropped before.
- Endpoints: RC4, 3DES and Diffie-Hellman under 2048 bits are offered by raw ClientHello and named with their suite and size
  ("DHE 1024-bit (DHE-RSA-AES128-SHA)"), with a risk and a recommendation of their own; a server that speaks TLS 1.2 only with
  such suites is graded C, not F, and no longer described as TLS 1.0 or 1.1 only. The probe now sends key shares for
  X25519MLKEM768 and X25519 as browsers do, so the negotiated group is the one a browser gets (an OpenSSL that cannot read the
  key-share marks is offered the plain list). An SSH server that still offers a DSA host key says so.
- Captures: connections are kept apart by the name the client asked for (SNI), so sites sharing an address no longer merge,
  and the size of a DHE prime is read from the ServerKeyExchange.
- Fewer false alarms, each found scanning a real project: `arc4random` is a random generator, not RC4 (Go); `des.NewTripleDESCipher`
  is 3DES and not also DES (Vault); a TLS version named next to `SSL_OP_NO_TLSv1` is being switched off (OpenSSL); a constant
  ending in `_PREFIX` is not a secret (Django); `testing/` packages and `testing.go` or `testutil` files are tests (Kubernetes,
  Vault); a folder of one-root-per-file certificates is a trust store (`/usr/share/ca-certificates`); the hash of a
  self-signature is not asked to be re-signed. A finding weak in only some places says how many ("at 1 of 9 places").
- Memory: the project-wide Python index keeps function bodies only in files that name a crypto library and keeps call sites
  cut down to what values need; over 5,000 Python files it indexes only crypto files and their direct imports and importers,
  and the scan says so. Home Assistant's 20,000 files no longer run out of memory. Scans no longer print Python's warnings
  about other projects' code or cryptography's about unusual certificates.
- Endpoints, from a run against real servers: a server that speaks only TLS 1.0 or 1.1 is graded C with those versions named
  (it was graded F, "handshake failed"); when the TLS 1.0 and 1.1 check gets no answer the result says it could not be
  checked instead of reporting none (a hang-up is asked once more before it counts as a refusal); negotiated group names
  match the accepted list (`X25519`, not OpenSSL's `x25519`); a TLS 1.2-only server no longer lists its protocol version
  as an accepted group; SSH host keys carry no made-up expiry (`days_left` is empty, not 9999).
- Ruby: the OpenSSL and Digest libraries are read (RSA, EC and Ed25519 keys, HMAC, ciphers, TLS versions, PBKDF2), and
  quoted strings in Ruby, shell and PowerShell files are now checked like those in other languages.
- PHP: the openssl extension (key types, curves, signature hashes, ciphers) and `hash`, `hash_hmac` and `hash_pbkdf2`.
- Shell scripts: `openssl genrsa`, `genpkey`, `req -newkey`, `ecparam`, digest flags and `enc` ciphers, and `ssh-keygen`.
- Terraform: a curve on the line after a key (`ecdsa_curve = "P384"`) belongs to that key; ACM's `EC_prime256v1` is read.
- Captures: IKEv1 Main and Aggressive Mode exchanges are read: the responder's chosen cipher, hash (as the HMAC-based PRF),
  Diffie-Hellman group and authentication method (RSA or ECDSA signatures; pre-shared keys name no algorithm).
- A TLS cipher suite's trailing hash is reported as HMAC with that hash (the record MAC or the PRF), with the hash beside it.
- Console, calmer results: findings with nothing to change fold behind one button; progress shows as a bar that fills as
  fixes and accepted risks land ("3 of 27 findings that need work are done"); long lists of findings under a risk or a
  recommendation show the first eight and the rest on request; what a finding could not see moves into its details.
  An endpoint graded from raw ClientHello messages says so under its negotiated group.
- Binary (DER) private keys in PKCS#1, PKCS#8 or SEC1 form, encrypted ones included, DER public keys, and certificate
  requests in DER or PEM are found like PEM keys; before, only DER certificates were. Files ending `.p8` and `.pk8` are read.
- Captures: DTLS 1.0, 1.2 and 1.3 handshakes (WebRTC, VPN clients, CoAP) are read, their fragments put back together, and
  graded with the cryptography of the TLS each is built on. Captures of raw IP frames (link types 228 and 229, as taken on
  tunnel and VPN interfaces) are read. A TLS 1.2 suite with RSA key transport (`TLS_RSA_WITH_AES_128_CBC_SHA`) now names
  RSA, and a cipher suite's MAC or PRF hash is not rated as broken. IKEv2 HMAC-SHA1-160 and HMAC-MD5-128 integrity are named.
- Import a CBOM: names from CycloneDX's published examples are rated as their algorithm earns: `RSA-PKCS1-1.5-SHA512-2048`
  is not read as 512-bit RSA, AES with a 192- or 256-bit key is ok, `SHA512withRSA` is recognised and `MD5withRSA` is
  critical, and known protocols (`TLSv1.2`) are rated. A CBOM whose tool has no name says "another tool".
- Endpoints: on a machine whose OpenSSL is older than 3.5, a server that speaks TLS 1.3 was graded C ("classical only")
  because the check fell back to TLS 1.2. It is now graded from raw ClientHello messages, which need no new OpenSSL, and
  says so; a server with no TLS 1.3 is still graded C.
- SHA-1 (or MD5) used only inside HMAC, PBKDF2, RSA-OAEP or MGF1 is rated low, not broken: these need no collision
  resistance. RSA with OAEP over SHA-1 is no longer called a signature over SHA-1. SHA-1 anywhere else is unchanged.
- Java's `RSA/ECB/...` transformation no longer counts as ECB mode (Java's name for a single RSA block), so RSA is not
  told to switch to AES-GCM. `AES/ECB/...` is still critical.
- A finding lists its places in real code before its places in tests. `regress/`, `regression/` and `test-*` folders
  count as tests. Deprecated DSA keys no longer print warnings during a scan.
- Console: results now read as four analyses, each named on the page and reachable from an "At a glance" summary:
  Descriptive (what was found: a priority or grade bar and the table), Diagnostic (why: what each priority or grade means,
  what puts findings at risk, how they were seen, score, coverage and trend), Predictive (what can happen if nothing
  changes) and Prescriptive (what we recommend). Projects gain the predictive and prescriptive lists that endpoints had:
  broken today, recordable now and readable later, forgeable later, the NIST IR 8547 dates, Grover-weakened, fixes that did
  not land, overdue or expired items and unread files; recommendations are grouped by the change to make, worst first.
- Owners: a finding suggests its owner from the repository's CODEOWNERS file, read as GitHub reads it, or from a CMDB
  export (a CSV of path patterns and owners) loaded per project. The CMDB export comes first, and an owner set by hand
  always wins. A finding with no owner reads "No owner · review needed". The CSV export names the owner's source.
- Coverage beside the score: for a project, the share of source and configuration files fully analysed (files over 2 MB and
  Python that could not be parsed are not); for endpoints, the share that could be graded. It is shown in the console, kept
  in the score history and printed by `scan`. When coverage falls by 10 points or more, the console says the score rests
  on less than the scan before.
- Console: each finding says how it was seen (negotiated, offered, in code, configured, or supported only), how sure the scan
  is (high, medium, low), and what it could not see (a key size, a curve, a mode, a hash, or any observed use). The CSV
  export carries the same three columns.
- Console: **Import a CBOM** turns another tool's CycloneDX CBOM (CodeQL's, for one) into a project with priorities, tracking,
  history and a score. Tiers come from its `acxelin:*` properties or are estimated from the algorithm; unknown names are
  counted, not rated. Imports are kept owner-only in the console's folder.
- Console: findings move through To do, Planned, In progress, Fixed and Accepted risk. Each change of status, owner or due date
  is kept in the finding's history (the last 50). A finding marked Fixed that a later scan still finds is flagged, and the
  page counts findings by status. Workspaces from earlier versions keep their statuses.
- Encrypted volumes: LUKS 1 and 2 (also inside qcow2), qcow2's built-in AES, BitLocker, encrypted macOS disk images and
  `/etc/crypttab` plain-mode entries report their cipher, key size and key derivation, read from the header without a
  passphrase. AES-128 volumes and qcow2's own AES show up for migration.
- Files over 256 MB, which no detector reads in full, no longer count towards the scan's size limit, so a folder with a
  disk image still scans. A finding in a large file no longer makes the scan read the whole file to look for an ignore
  comment: a 3 GB image took 50 s.
- Packet captures: QUIC and IKEv2 handshakes are read alongside TLS and SSH. For QUIC, the TLS handshake inside the
  Initial packets (protected only by keys anyone can derive, RFC 9001) gives the negotiated group, suite and SNI. For
  IKEv2, the IKE_SA_INIT exchange gives the chosen cipher, PRF, integrity and key exchange, including ML-KEM as an RFC 9370
  additional key exchange, and whether the initiator offered it. These endpoints are named `pcap://FILE/quic/HOST:PORT`
  and `pcap://FILE/ike/HOST:PORT`.
- Fixes from a review:
  - `--changed-since` refuses a ref that starts with `-`. Such a ref could pass options to git and write a file.
  - `--changed-since` no longer misses changed files with non-ASCII names. Missing them let `--fail-on` pass.
  - `merge` reads other tools' CBOMs: the CycloneDX 1.4 tools list, missing or numeric names, and non-object entries. A file
    that is not a CBOM gets a message instead of a traceback.
  - `merge DIR` skips its own earlier output.
  - Old `wolfpack:*` properties print their one-line warning, as `docs/upgrade.md` says.
  - A damaged `--history` line is dropped, and history values are escaped in the page.
  - An SSH server announcing a zero-length packet is refused at once. Before, the reader read until the server stopped.
  - `report --certs` lists certificates whose key type the library cannot load.
  - The workspace retires the oldest findings no longer observed, instead of refusing every save after 5,000.
  - SARIF locations are percent-encoded URIs.
  - The GitHub Action passes `args` such as `--exclude *.min.js` unexpanded.
  - `grade` and `report` say when they cannot write their output.
  - The Windows installer writes its wrapper in the console code page, so a user name such as José keeps its path.
  - Temporary copies, including downloaded private repositories, are removed when a scan stops early.
  - Container images: a layer can no longer delete or write outside the unpack folder. Whiteouts such as `.wh..`, and on
    Windows names with backslashes or drive letters, did. A truncated layer becomes a note, and a tar whose
    `manifest.json` is not from `docker save` is scanned as a plain archive.
  - One file never ends a scan: a Python file nested too deeply to parse, a malformed `package.json`, `pyproject.toml`
    or `Cargo.toml`, and a capture cut short by its snap length are each skipped, the capture with a note.
  - A `cache_size` or similar next to an algorithm is no longer read as an RSA key size, which had raised a false
    critical. `size: 2048` (as cert-manager writes it) is still read.
  - NIST IR 8547 deadlines apply after their year, as the draft says. RSA-2048 is deprecated from 2031, not 2030.
  - A certificate signed with its own key type keeps its signature algorithm in the CBOM. The same certificate in two
    files is one component with two occurrences, so bom-refs stay unique.
  - Certificates signed with SHA-224 (RSA or ECDSA), MD2 with RSA, or SLH-DSA name their signature.
  - SHA-512/224 and SHA-512/256 are their own algorithms, rated by their output. SHA-512/224 is quantum-weakened, like
    SHA-224; it was reported as quantum-safe SHA-512. CBOMs name them `SHA-512/224` and `SHA-512/256` instead of `SHA-512`.
  - A reference such as `a/server.key` marks only that key as deployed. Before, another `server.key` elsewhere in the
    repository could be marked instead.
  - JavaScript key generation reads only its own call's options: a neighbouring call's `modulusLength` or `namedCurve`
    no longer attaches to the wrong key. RSA gets a size and EC a curve, never the other way round.
  - Java classes written with their package (`new java.security.spec.ECGenParameterSpec(...)`) are read like imported
    ones.
  - String literals are found in one pass. An opening quote followed by many escaped quotes took 5 s per line.
  - Large repositories scan in linear time: 400 Java files took 44 s and now take 6 s, and one file with 8,000 hash
    calls went from 10 s to under 2 s. A 40 KB line of dotted names no longer takes 20 s.
- Exports: `report` also writes `assessment.csv`, and the console has **Download CSV** for findings and endpoint grades.
  Formula-like cells are neutralised. Every HTML report and the console print cleanly to PDF through the browser.
- Evidence rows name the NIST CSF 2.0, DORA (Delegated Regulation (EU) 2024/1774) and NIS2 Art. 21(2)(h) controls they
  support, in `assessment.json` (`frameworks`), the CSV and the report. They are not a compliance verdict.
- Keystores: PKCS#12 (`.p12`, `.pfx`) and Java keystores (`.jks`, `.jceks`, `.keystore`, `.truststore`) are read without a
  password. Findings show what protects them (40-bit RC2, 3DES, RC4, SHA-1, MD5, or PBKDF2 with AES), the certificates they
  hold in the clear, and private-key entries named by their certificate. The CBOM gives such keys the format `PKCS#12`, `JKS`
  or `JCEKS` instead of `PEM`.
- A 0-100 readiness score for each project scan and endpoint check, with its trend in the console (the last 30, as a line
  and a table). Projects average their listed findings' priorities; endpoints count A 100, B 50, C 0 and leave out F.
  Console assessment summaries gain `score`; endpoint checks are kept in `endpoints-history.json` in the console's folder.
- Scan a GitHub repository by link, in the console (**Add from GitHub**, no folder needed) or with `scan https://github.com/OWNER/REPO`.
  Private repositories use a read-only token: saved owner-only by the console, or `GITHUB_TOKEN` on the command line, and
  sent only to `api.github.com`. Downloads and unpacking are size-limited and keep regular files only. A downloaded
  repository's `.acxelin-readiness.toml` is not read.
- Console, Endpoints: below the grades, **What can happen** (if nothing changes) and **What we recommend** (most urgent first),
  each naming the endpoints it applies to. They are rules from what the check observed, not forecasts: expired and expiring
  certificates, classical-only key exchange, classical fallback, TLS 1.0 and 1.1, untrusted certificates, unreachable hosts
  and classical certificate keys.
- Console fixes: the priority counts and the asset total no longer include test-only findings the table does not list; after a
  restart, the highlighted repository is the one whose results show; choosing a folder keeps its registered repositories and
  never shows another folder's results (it is refused while a scan runs); SSH host keys no longer show "9999 days left", and an
  expired certificate says so.
- A bare IPv6 address such as `::1` is the address on the default port; it was read as host `:` on port 1. A port on IPv6
  needs brackets: `[::1]:8443`.
- An endpoint that fails unexpectedly keeps its `host:port` name, so the next check compares it.

## 1.0.2

- Console: the Endpoints tab works before you choose a folder. **Add and scan** adds a repository and scans it in one step.
  Choose an asset to see each file and line it was found on; choose a priority to show only those. Track a finding as
  accepted risk with a reason and an end date. Due dates use a date picker, and errors scroll into view.

## 1.0.1

- Windows: `install.ps1` no longer stops at Python's `>>>` prompt on computers with the `py` launcher (Python from
  python.org or the Microsoft Store). It passed `py` its `-3` one character at a time.

## 1.0.0

First release of Acxelin Readiness, from Wolf Pack CBOM 1.4.1 (its history is in `CHANGELOG-history.md`). See
`docs/upgrade.md`.

- One product: `scan`, `grade`, `report`, `merge`, `doctor` and a console for projects and endpoints.
- CBOM merges keep each system's observations; certificates match by fingerprint; secrets never merge.
- CNSA 2.0 reports AES of unknown key size as unverified instead of compliant.
- The GitHub Action lives at `products/readiness`; the old `wolf-pack` path is removed.
- A full manual (`docs/manual.md`), shipped in the release folder with the README, licence and example settings.
