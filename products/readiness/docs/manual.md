# Acxelin QReadiness manual

Acxelin QReadiness finds every piece of cryptography your organisation depends on, shows which of it a quantum computer breaks, and ranks what to migrate first. It writes a CycloneDX 1.6 cryptographic bill of materials (CBOM), SARIF for code scanning, and a report a manager can read.

This manual covers installing it, a first scan in five minutes, the everyday work, running it in CI, and what to do when something goes wrong. Acxelin QReadiness installs and runs on its own; it needs no other Acxelin product.

## 1. What you get

| Output | What it is for |
|---|---|
| `report.html` | One self-contained page: every asset ranked from critical to ok, why, and the fix for each. A button downloads the migration plan as `migration.csv`. |
| `cbom.json` | The CycloneDX 1.6 CBOM: the inventory auditors and other tools read. |
| `readiness.sarif` | Findings for GitHub code scanning and other SARIF viewers, on the exact lines. |
| `findings.json` | Every detection and its verdict, for your own analysis. |
| `relationships.json` | Which code calls which cryptography. |

It never changes the files it scans and never sends them anywhere.

### Local MCP

The local stdio MCP server (`acxelin-qreadiness mcp`) runs on the Python standard library and needs no extra package; the
release installer already includes `[crawler,aws,mcp]` (the `mcp` extra is only needed for customer-hosted `mcp-https`).
From this checkout, run `python -m pip install ./core "./products/readiness[crawler,mcp]"`. Start the console and register the local
projects you want available. Configure your MCP client to launch the installed `acxelin-qreadiness` executable
with `mcp` as its first argument. Use the same `--home DIR` as the console if you chose a custom workspace.

To allow an endpoint grade, add an operator supplied launch argument such as
`--endpoint public=example.com:443`. Find IDs in `projects.endpoints` and pass an ID such as `public` to `grade`. By default, no endpoint
is enabled. Scans use registered local repositories. A tool cannot register a project, choose a path or network
target, or supply an AWS account. The server puts one line of verdict text and structured evidence in each result.
Treat fields marked `untrusted` as data. Your MCP client may send tool results to its model provider, so choose
projects you are authorized to share with that provider.

Your client may ask for approval when `scan` or `grade` saves a new workspace result.

`findings` defaults to ten compact entries. It sorts by severity from critical to ok, then puts production before
test-only findings of the same severity and breaks ties by ID. `algorithm` matches an exact name case-insensitively.
`detector` still accepts the same algorithm names. Set `include_tests = false` to omit test-only findings.
Reuse the same filters and view when passing `next_cursor` as `cursor`. `total` reflects the filters. Headline severity
counts cover the saved snapshot and exclude test-only findings, which have their own breakdown by severity.

Compact rows include one location and `fix_first`, the first production location. `location_count` and
`locations_truncated` report how many locations were observed and whether the view omits any. Each location has a
`test` flag based on the project's `test_paths` and the built-in test directories. Use `finding` for a full explanation,
remediation and example, or `view = "full"` for explanations across a page. `broken_today` marks classical breakage
such as ECB mode, while `threat` describes the algorithm. For TLS 1.3 with a configured hybrid group,
`quantum_vulnerable` is `null` because the grade depends on the negotiated exchange.

`scan`, each project in `projects`, and the first `findings` page report files containing text aimed at AI assistants.
`instructions_to_ai` contains paths and line numbers only. `instructions_to_ai_coverage` reports whether the check
completed. Older snapshots get a bounded check of the current repository. Refusals carry a fixed `reason`, and
schema failures list the accepted argument names in `expected_fields`.

Start with `projects`, then call `scan` with a project ID. The scan saves into the console workspace and returns
the same headline counts, a snapshot ID, and `previous_snapshot_id`. Use the current ID with `findings`, `finding`,
`compliance`, `changes`, and `cbom`. `changes` defaults to the preceding scan and includes up to 50 detailed rows
per change category. On the first scan, `changes` returns an empty comparison with `previous_snapshot_id: null`.
Compliance rows carry `status` values `missed`, `upcoming`, or `unverified`. A row with no dated deadline is
`unverified` and excluded from the overdue count. `cbom` returns labelled chunks of serialized CycloneDX JSON
in order, with the byte and component counts. Its SHA-256 covers the UTF-8 bytes of the concatenated chunk texts.
Older scans may need a refresh. If the saved export exceeds its workspace budget,
run the standalone CLI to export the full artifact. Page size defaults to 25 and is limited to 100.

The service runs over local stdio under your account, using the console's workspace but separate from its
browser sessions. Tool calls share a rate budget for that workspace. Audit events are appended to
`mcp-audit.jsonl` in the workspace. The audit records tool names and outcomes without copying inputs or results.

For remote read access to saved evidence, see the [customer-hosted guide](../../../documents/customer-hosted-mcp.md)
in this checkout or `docs/customer-hosted-mcp.md` in the release folder.

## 2. Before you start

- **Python 3.11 to 3.14**, on Linux, macOS or Windows. Nothing else is needed for scanning code, configuration, keys, binaries and dependency files.
- **OpenSSL 3.5 or newer** only to read the certificate of a server that offers nothing but post-quantum key exchange (section 7). Without it, everything else still works.

## 3. Install

The release folder installs on Linux (x86-64 and ARM), Windows (x64) and Macs with Apple silicon, with Python 3.11 to 3.14. On an Intel Mac, build the Docker image (below).

Get two files from the [release page](https://github.com/AcxelinQuantum/PQC/releases/tag/qreadiness-v2.1.0) and save them in one folder:

- `acxelin-qreadiness-2.1.0-wheelhouse.tar.gz`: the program, with everything it needs, so it installs without internet access, including the code crawler that follows values through JavaScript, TypeScript, Java and Go
- `SHA256SUMS`: a fingerprint of every file in the release

Then open a terminal in that folder. On Windows, use PowerShell.

**Step 1: check the download.** This confirms the file is exactly the one we published, not damaged or changed on the way. It only reads the file.

On Linux:

```
sha256sum -c SHA256SUMS --ignore-missing
```

You should see the file's name followed by `OK`.

On macOS:

```
shasum -a 256 acxelin-qreadiness-2.1.0-wheelhouse.tar.gz
```

On Windows:

```
Get-FileHash .\acxelin-qreadiness-2.1.0-wheelhouse.tar.gz
```

On macOS and Windows this prints the file's fingerprint, a long string of letters and numbers. It should match the one next to the file's name in `SHA256SUMS` (capital or small letters do not matter). If the check fails, delete the file and download it again. Do not install it.

Optional: if you use the GitHub command line, `gh attestation verify acxelin-qreadiness-2.1.0-wheelhouse.tar.gz --owner AcxelinQuantum` shows that our release workflow built the file. You should see `Verification succeeded`.

**Step 2: unpack it.** The same two lines work in PowerShell:

```
tar xzf acxelin-qreadiness-2.1.0-wheelhouse.tar.gz
cd acxelin-qreadiness-2.1.0-wheelhouse
```

**Step 3: install.** Still in that folder:

| System | Run |
|---|---|
| Linux, macOS | `sh install.sh` |
| Windows | Double-click `install.cmd` (or in a terminal, `.\install.cmd`) |

On Windows, `install.cmd` needs no PowerShell execution-policy change.

The installer checks your Python, brings OpenSSL 3.5 on Windows, puts `acxelin-qreadiness` on your PATH, runs `acxelin-qreadiness doctor` and says what to do next. To remove it, run `sh install.sh --uninstall` (or `install.cmd -Uninstall`). Your scan results stay where they were written.

**With Docker instead:** build the image from the source download (the repository's root folder), and give it a short name:

```
docker build -f products/readiness/deploy/Dockerfile -t acxelin-qreadiness .
```

The images on GitHub's container registry are not public yet, so pulling them fails; build your own until they are.

## 4. Your first scan in five minutes

### Step 1: scan a folder

```
acxelin-qreadiness scan path/to/your/project
```

The terminal leads with the things to fix now, then lists every finding, most urgent first (shortened here):

```
acxelin-qreadiness 1.5.0  payments-api
public-key findings already quantum-safe: 1 of 6   hybrid post-quantum key exchange seen: yes
coverage: 6 of 6 source and configuration files analysed (100%)

6 things to fix now (3 critical, 3 high), of 17 findings.
  critical TLS 1.1                          deployed configuration       1 place                TLS 1.3 with ML-KEM-1024 (X25519MLKEM768: not CNSA 2.0)
  critical AES-ECB                          application code             2 places               Switch to AES-256-GCM (authenticated, randomized)
  critical MD5                              application code             1 place                SHA-384 or SHA-512
  high     RSA-2048                         deployed key or certificate  3 places               ML-KEM-1024 for encryption, ML-DSA-87 for signatures
  medium   ECDSA-P-256                      application code             2 places               ML-DSA-87 (or hybrid ECDSA+ML-DSA during transition)
  ok       X25519MLKEM768                   deployed configuration       1 place
```

The things to fix now are the critical and high findings outside test code. Findings only in test code are counted apart and
listed after the others under **Only in tests**, in the terminal, the report and the console alike. `--verbose` adds a line
on how the scan decided: how many detections it made, accepted, held back and ranked.

### Step 2: open the report

Open `readiness-out/report.html` in a browser. Start with the critical and high rows: each names the file and line, why it ranks there, and what to replace it with.

### Step 3: add your live servers

```
acxelin-qreadiness scan path/to/your/project --tls api.example.com:443 --ssh bastion.example.com
```

Live endpoints show what your servers actually negotiate, which configuration files alone cannot.

Grading one TLS endpoint takes about twenty connections (a browser-style hello, one hello per key-exchange group, old-version and
weak-suite checks, a trust check). So live probes are paced by default: at most 2 new connections a second to any one host and
port, one at a time, and four endpoints at once. The scan prints a line saying so, and when it finishes, how many connections it
opened to each host and port. A grade is the same either way; a paced scan is slower (one endpoint takes about ten seconds).
`--rate N` sets the connections a second (0 for no limit), `--workers N` how many endpoints are probed at once, and
`--aggressive` removes the pacing and probes 16 endpoints at once, as earlier versions did. Use it only on hosts you own and
whose monitoring you have told: the burst looks like a scan to an intrusion detection system and adds load to a production
server. `scan` and `watch` probe their endpoints one after another unless you give `--workers`.

### Step 4: keep the CBOM

`readiness-out/cbom.json` is your inventory. Keep it: the next scan compares against it (section 6).

## 5. Everyday tasks

| Task | Command |
|---|---|
| Scan a repository | `acxelin-qreadiness scan PATH` |
| Scan a GitHub repository | `acxelin-qreadiness scan https://github.com/OWNER/REPO` (a branch: `…/tree/BRANCH`) |
| Scan this computer's keys and certificates | `acxelin-qreadiness scan ~/.ssh`, `scan /etc/ssl` or, on Windows, a folder of exported `.pfx` files |
| Scan a container image | `docker save IMAGE -o image.tar`, then `acxelin-qreadiness scan image.tar` |
| Include live endpoints | `acxelin-qreadiness scan PATH --tls HOST:443 --ssh HOST` (paced; `--rate`, `--workers`, `--aggressive`) |
| Read handshakes from a packet capture | `acxelin-qreadiness scan PATH --pcap traffic.pcapng` |
| Read AWS KMS keys and ACM certificates | `acxelin-qreadiness scan PATH --aws eu-west-1` |
| Scan again every day and report what changed | `acxelin-qreadiness watch PATH --every 24` |
| Rank by how long each system's data stays secret | `acxelin-qreadiness scan PATH --owners owners.csv` (see Owners) |
| Grade endpoints A to F | `acxelin-qreadiness grade hosts.txt --html grades.html` |
| Evidence for an audit | `acxelin-qreadiness report --certs certs/ --targets hosts.txt --cbom readiness-out` |
| Check against standards | `acxelin-qreadiness scan PATH --policy nist-ir-8547 --policy cnsa-2.0 --policy india-dst` |
| One view of many systems | `acxelin-qreadiness merge out-a out-b other.cbom.json --name "Example Bank"` |
| Leave out folders | `acxelin-qreadiness scan PATH --exclude generated --exclude "*.min.js"` |
| See what this machine can scan | `acxelin-qreadiness doctor` |

### Mark a line that is not about security

A hash used as a cache key or a checksum is not a security risk. Add `acxelin:ignore` with the reason in a comment on that line or the line above:

```
digest = hashlib.md5(body).hexdigest()  # acxelin:ignore cache key, not security
```

The finding is kept as *suppressed* in `findings.json`, so the decision stays visible.

### Grade endpoints

`acxelin-qreadiness grade hosts.txt` grades each TLS and SSH endpoint in the file (one `host:port` per line), paced as described in step 3 (`--rate`, `--workers`, `--aggressive`). A TLS protocol
can be written as its scheme, which gives its usual port: `mqtts://broker` (8883), `amqps://` (5671), `ldaps://` (636),
`imaps://` (993), `pop3s://` (995), `smtps://` (465), `ftps://` (990), `sips://` (5061). CoAP over DTLS (`coaps://`) cannot be
checked live: record its traffic and read it with `scan --pcap`.

Mail servers that start TLS inside SMTP are graded too: `smtp://mx.example.com` (port 25, where other mail servers deliver to
yours) and `submission://mail.example.com` (587, where your people send from). Each connection says EHLO and STARTTLS first, then
the TLS checks run as for any endpoint. A server that does not offer STARTTLS is graded F, with that reason: mail to it travels
unencrypted unless the sender insists. Your MX hosts are the names `nslookup -type=mx example.com` lists.

| Grade | Means |
|---|---|
| **A** | post-quantum key exchange only |
| **B** | post-quantum key exchange, with a classical fallback |
| **C** | classical TLS 1.3, or TLS 1.2 |
| **F** | nothing answered, or no TLS |

`grade` exits with status 3 when any endpoint could not be reached or graded, after printing and writing every result, so a
script never reads an unreachable host as graded.

Each TLS endpoint is also checked against this computer's trusted root certificates. When that fails, the result says
**This computer couldn't verify the certificate**, with the reason OpenSSL gave, such as `certificate has expired` or
`unable to get local issuer certificate`. That describes this computer's view: if the server's own certificate is valid, an
expired certificate in the path this computer built usually means an outdated root in its trust store, and browsers and other
computers may accept the site. Open the address in a browser or check from another computer; if they accept it, update this
computer's roots (Windows Update, or the `ca-certificates` package). A TLS-inspecting proxy is named only on its own evidence:
two or more hosts all answering with a certificate from one issuer that this computer has no root for.

### The evidence report

`acxelin-qreadiness report` maps what you give it to NIST IR 8547 and CNSA 2.0 on one page, ordered by what to do first:

- `--certs DIR`: every certificate in a folder of PEM files (algorithm, expiry, whether it needs ML-DSA-87)
- `--targets HOST ...`: endpoints, graded now (paced like `grade`, with the same `--rate`, `--workers`, `--aggressive` and `--config`)
- `--cbom PATH` (repeatable): a scan's output folder, or any CycloneDX CBOM, including the exported inventory of another system

It writes `report.html`, `assessment.json` and `assessment.csv` to the folder given with `-o` (default `readiness-report`).

Each row also names the control it is evidence for: NIST CSF 2.0 (PR.DS-02 for endpoints, PR.AA-03 for certificates, ID.RA-01
for code), DORA's ICT risk management standard (Delegated Regulation (EU) 2024/1774, Art. 6 encryption or Art. 7 key
management) and NIS2 Art. 21(2)(h) (cryptography). These show what the evidence supports. They are not a compliance verdict:
an auditor judges the controls as a whole.

Every HTML report has a **Print or save as PDF** button, which uses your browser's own print dialog, and printing leaves out
the controls. In the console, **Download CSV** exports a repository's findings (with owners and due dates) or the endpoint
grades. CSV cells that a spreadsheet would run as a formula (starting with `=`, `+`, `-` or `@`) are prefixed with `'`.

### Shorter certificate lifetimes

Grading endpoints also checks each publicly trusted TLS certificate against the CA/Browser Forum's limits for its issue date
(Ballot SC-081v3: 398 days, then 200 days from 15 March 2026, 100 from 15 March 2027 and 47 from 15 March 2029). A certificate
longer than its date allows is named as a risk, and one that lasts longer than the next step allows is named too, because
renewing by hand will not keep up; the action is to automate renewal (ACME). Certificates this computer does not trust (a
private CA) are left out, as the limits apply only to public ones.

### Read AWS keys and certificates

`--aws REGION` (repeatable, or `aws = [...]` in the settings) lists the region's KMS keys and ACM certificates with your
usual AWS credentials and ranks each key type like any other finding, at `aws://kms/REGION/KEY` or `aws://acm/REGION/ID`.
It needs the `aws` extra (the release installer and the Docker image include it; run the installer again if `doctor` says `boto3` is missing) and
only these read permissions: `kms:ListKeys`, `kms:DescribeKey`, `acm:ListCertificates` and `acm:DescribeCertificate`. It never
asks for key material or certificate bodies. A region the credentials cannot read becomes a note, and certificates that have
expired or expire within 30 days are named in the notes.

## 6. Running it in CI

Scan on every pull request, and fail only when someone adds new cryptography at a tier you care about:

```
acxelin-qreadiness scan . --baseline cbom.json --fail-on high
```

`--baseline` compares with the CBOM you kept, so old findings do not block new work. `--changed-since origin/main` scans only the files a pull request changes. With `-q` the scan prints nothing on success; when a gate fires it still prints why (`failing: 2 finding(s) at high or worse introduced since the baseline`) on stderr and exits 2.

**GitHub Actions:**

```
- uses: AcxelinQuantum/PQC/products/readiness@<tag>
  with:
    path: .
    fail-on: high
    baseline: cbom.json
    upload-sarif: true
```

**Docker** (any CI): `docker run --rm -v "$PWD:/scan" acxelin-qreadiness`. On Linux, add `--user "$(id -u):$(id -g)"` so the scan can write `readiness-out` into your folder.

### Test code

A finding only in test code is lowered one step in priority and counted apart: it is not one of the things to fix now, and the
terminal, the report and the console list it under **Only in tests**. It is never hidden: it stays in the report, the CBOM
and `findings.json`, and `--fail-on` still sees it at its lowered priority. Folders named `test`, `tests`, `__tests__` or `spec` are test code, matched as whole folder names, so `testcode`, `latest` or `contests` are not. Name anything else in `test_paths` (or `--test-path`): a name glob such as `benches` or `*_test.go` matches any folder or file name, and a path such as `qa/load` matches that folder and everything in it.

### Settings

Put settings in `.acxelin-readiness.toml` at the root of the scanned folder, so every scan of it uses the same ones. The keys are the long option names with underscores:

```
exclude = ["generated", "*.min.js"]
test_paths = ["benches", "*_test.go"]  # also test code: lowers priority, never hides
shelf_life = 10                       # years the protected data must stay secret
migration = 5                         # years your migration will take
crqc_year = 2035                      # assumed year a quantum computer can break today's public-key cryptography
fail_on = "high"
rate = 2                              # live probes: new connections a second to one host:port (0 for no limit)
workers = 4                           # live probes: endpoints probed at once
aggressive = false                    # true: no pacing and 16 workers, as before pacing was added

[policy]
profiles = ["nist-ir-8547", "cnsa-2.0"]
forbid = ["MD5", "SHA-1"]
min_bits = {RSA = 3072}
require_hybrid = true
```

`tls`, `ssh` and `aws` in a scanned folder's own settings are not used, so a repository cannot choose which hosts or AWS
accounts your machine reaches: give the file with `--config` to use them, or pass them as options. `config/example.toml` lists every setting. `grade` and `report` read `rate`, `workers` and `aggressive` from a file given with `--config`; a command-line option wins over the file.

### Scheduled scans

`watch` scans, keeps the latest results in its folder (`-o`, default `readiness-watch`), and writes `changes.json`: the
findings that appeared and the ones no longer found since its previous scan. To also check live endpoints (`tls`, `ssh`)
or AWS regions (`aws`) from a settings file on each run, pass `--config FILE` (those keys are not read from a scanned
folder's own `.acxelin-readiness.toml`).

```
acxelin-qreadiness watch PATH --every 24 --on-change "notify-team"
```

`--on-change` runs a command when something changed, with `ACXELIN_READINESS_CHANGES` set to the path of `changes.json`.
To let the system's scheduler start it instead, use `--once`: from cron, a systemd timer, or Windows Task Scheduler
(`schtasks /create /sc daily /tn Readiness /tr "acxelin-qreadiness watch C:\code\shop --once"`). The first scan only sets the
starting point. Each run is also added to `watch.json` in the console's home folder (`--home`, default
`ACXELIN_READINESS_HOME` or `~/.acxelin-readiness`), so the console's Overview lists it.

## 7. The console

```
acxelin-qreadiness console
```

Your browser opens, already signed in. The first time, it walks you through three steps:

1. **Choose a folder to scan**: click through the folders on this computer, starting at your home folder (on Windows,
   the drive buttons reach the other drives), until the one you want is shown at the top, then choose **Scan this
   folder**. To type or paste a path instead, open **Type or paste a path instead**. A GitHub link or another tool's CBOM
   can be used here too. The console lists folder names only, never file contents; it does not follow symbolic links or
   junctions, and refuses paths with `..`, files, missing folders and network shares.
2. **Scan it**: the scan starts straight away and shows which of its steps it is on; you can stop it.
3. **Read the report**: **Open the report** shows the results, and getting started closes.

Each step is done when its work is: a step counts once a project is added or a scan is saved, so a restarted console
resumes where you stopped. **Skip getting started** closes it; **Settings**, **Show getting started again** opens it at
the first step not done. A console that already had scans before this version starts with it closed.

After that, the console has these parts:

| Part | What you do there |
|---|---|
| **Projects** | Add a folder or a GitHub link, scan it, cancel a running scan (the previous result is kept), see the things to fix now and their trend, remove a project, and change the repositories folder. |
| **Overview** | Every project side by side, scan them all with one button, add every repository of a GitHub organisation, the business services most at risk, and the scheduled scans. |
| **Endpoints** | Check hosts; each host keeps its own dated results, and what changed compares it with its own last check. See what can happen if nothing changes and what to do first, and export the CBOM. |
| **What it tracks** | Every kind of asset, every algorithm with its verdict, and every place the scan looks. |
| **Settings** | **Show getting started again** and **Appearance** (Automatic, Light or Dark). |

A folder chosen in getting started becomes a project, and the folder that holds it becomes the repositories folder, so
the folders beside it can be added from **Projects** in one click.

Times are shown in your computer's time zone; hover one for the same time in UTC. When the console refuses something you
typed, it says why next to that field, in that field's words.

The console listens only on this machine. From a remote server, forward a port and ask for a fresh link:

```
ssh -L 8900:127.0.0.1:8900 server
acxelin-qreadiness console link --port 8900
```

In Docker, start it with `--container` and publish the port on loopback only:

```
docker run -d --name readiness -v readiness:/data -p 127.0.0.1:8900:8900 acxelin-qreadiness console --container
docker exec -it readiness acxelin-qreadiness console link
```

### Many repositories at once

**Overview** lists every project with its things to fix now, critical and high findings, and what changed since the scan before
("2 fixed · 1 new"). **Scan every project** first adds each repository in the chosen folder that is not yet a project, then
scans them one after another, showing which one it is on and a progress bar; a repository that fails is named and the rest
carry on. **Add every repository of a GitHub
organisation** takes a name such as `acme` (or its link) and adds each repository except archived ones and forks, up to 200;
private ones need the token saved under Projects. Services are ranked across all projects by their critical, then high,
findings.

To try it without your own code, choose the `products/readiness/examples` folder of the source download: it holds three
small sample systems (`payments-api`, `customer-portal`, `batch-jobs`) with deliberate old cryptography.

**Board summary** turns the same data into one printable page for directors: the things to fix now across every project and
how that number moved since the scans before (comparing the same projects), how many projects are scanned, how many findings
protect data that can be recorded now and read later, how many NIST IR 8547 (draft) wants replaced by 2030 to 2035, how much of
the work is done, what the rest takes, the first five actions with the projects they apply to, and the services most at risk.
It is marked **provisional** when some projects are not scanned or a project's coverage is under 80%, and it says that owners,
budget and vendor commitments are for the board to confirm. It also names the project with the most to fix, and
crypto-agility: the share of the remaining changes that need no code change (a setting, a new key or certificate, or a library
upgrade).

### Removing a project, changing the folder

**Remove from QReadiness**, beside **Scan repository**, takes the chosen project off the list after you confirm. Its saved
results, owners and tracking are deleted; a repository on this computer is never touched, and it can be added again. A
GitHub download or an imported CBOM, which the console keeps in its own folder, is deleted with it. A GitHub link that cannot
be downloaded the first time (it does not exist, it is private and no token is saved, or GitHub cannot be reached) is not kept
as a project; the message next to the link box says why.

**Change folder**, under the list of repositories, points the console at another folder of repositories. The projects of the
old folder stay saved and come back when you choose it again.

**Deadlines that apply to you**, on the Overview, takes the countries (United States, United Kingdom, European Union, Canada,
India) and sectors (enterprise, government, critical infrastructure, national security) you operate in, lists their dated
milestones with a link to each source, and puts the next one on the board summary. Until you choose, it shows NIST IR 8547.
The dates were checked against each source in October 2026; some are guidance or drafts, so confirm which bind you. Australia
is not listed yet: its milestones could not be checked against the ASD's own pages.

### Before and after

After a rescan, a project shows what is no longer found and what is new, side by side, each with its priority. "No longer
found" means the scan did not see it, which is usually a fix but can also be a file that was not read.

### An example fix in your language

Findings in Python, Java, Go, JavaScript, TypeScript or nginx files show **Example fix in …**: a short, generic before and after
for weak hashes, RSA and ECDSA signatures (ML-DSA), ECDH and X25519 (ML-KEM), old ciphers (AES-GCM) and old TLS versions.
They show the shape of the change, not a patch for your code; ML-DSA and ML-KEM need a cryptography release that has them, Java 24 or
later, or Go 1.24 or later.

### Finding your way

Projects with more than five findings have a search box (press `/`) that matches the algorithm, file, owner or service.
Saving a status, an owner list or a token says so at the top of the page, and removing a saved token, an owner list, a project
or an endpoint asks first. A value the console refuses is explained next to its field, starting with that field's label (for
example "Why it is accepted: say why this risk is accepted").

### Importing another tool's CBOM

**Import a CBOM** takes a CycloneDX file from another tool, such as CodeQL, and shows it as a project: the same table,
tracking and history. Priorities come from the file's own `acxelin:*` properties when it has them, otherwise from
the algorithm alone, and the page says so. Names the catalogue does not recognise are counted, not rated. Nothing in the
file is re-checked: it describes what the other tool found. Importing a file with the same name again replaces it and
compares, like a rescan. Files up to 16 MB; for larger ones, use `acxelin-qreadiness merge`.

### Owners

Each finding suggests an owner and says where it came from:

1. An owner you set on the finding.
2. A CMDB export: under **Owners from a CMDB export**, a CSV whose first row has a `path` (or `pattern`) column and an
   `owner` (or `team`, `owned by`, `support group`) column, and optionally a `service` (or `application`) column naming the
   business service. Paths are CODEOWNERS patterns, and the last matching row wins. Two more columns are optional:
   `keep secret (years)` (how long the data at that path must stay secret) and `importance` (`critical`, `high`, `medium` or
   `low`: how much the business depends on that service).
3. The repository's `CODEOWNERS` file (in `.github/`, the root or `docs/`, as GitHub looks for it).

A finding none of these covers reads **Assign an owner**. When the export names services, each finding shows its service,
buttons above the findings show only one service's, and the CSV download carries a service column.

**Keep secret (years)** changes the ranking from the next scan. A finding that protects data is high (harvest now, decrypt
later) when the years its data must stay secret plus the years a migration takes (5) reach past the year a quantum computer is
assumed (2035); otherwise it is medium. Without the column every path counts as 10 years. Chat messages kept for one year drop
to medium; health records kept for 25 stay high, and the finding says the years came from the CMDB export. On the command line,
`scan --owners owners.csv` does the same.

**Importance** ranks services: each service's findings are weighted by priority (critical 8, high 4, medium 2, low 1) and
multiplied by its importance (critical 4, high 3, medium 2, low 1; none given counts as medium). A critical-importance payments
service with three high findings comes before a low-importance intranet with one critical one.

### How hard each change is

Under each finding's action, the console also says what fixing it takes, judged by the hardest place it was seen outside tests:
**Change a setting** (a configuration file or a server), **Reissue a key or certificate** (a key file, keystore or cloud key),
**Upgrade a library** (a dependency manifest), **Change code**, with the number of files, or **Replace a vendor component** (a
binary). "Why it matters" counts them. It is a first estimate of the work, from where the finding was seen, not a measure of
how the code is built.

### Third-party libraries

The Overview lists, folded away, the cryptography libraries every project depends on, which projects use each, and whether it
supports post-quantum algorithms, with a note for libraries that are unmaintained. A library that only hashes passwords or does
symmetric cryptography (bcrypt, Argon2, an AES or SHA package) is marked **not needed**: there is nothing quantum-vulnerable in
it to migrate, so it is not on the board's list of suppliers to ask. It covers libraries QReadiness recognises in dependency
manifests and binaries; ask the suppliers of the others, and of the ones marked **not yet**, for their plans.

### How a finding was seen

Under each finding's action, the console says how it was seen, strongest first:

- **Negotiated:** in a live check or a capture.
- **Offered:** accepted by a live server but not chosen.
- **In code:** called, or set as a constant. A Java call whose algorithm name is read from a `.properties` file or Spring
  `application.yml` in the scanned folder counts here too, and its evidence names that file and line.
- **Configured:** in configuration, or as a key or certificate.
- **Supported only:** imported, named, or present in a library, with no use seen.

It also gives the scan's confidence (from the strength of its evidence) and anything it could not see, such as an RSA
key's size or an AES mode. A finding with "not seen: observed use" may never run.

### Tracking a finding

Choose **Assign an owner** on a finding to give it an owner, a due date and a status: **To do**, **Planned**, **In
progress**, **Fixed** or **Accepted risk** (with a reason and an end date). Every change of status, owner or due date is
kept under **History**, the last 50 per finding. A finding marked Fixed that a later scan still finds reads **Fixed, still
found**; once a scan no longer sees it, it moves to the findings no longer observed, still marked Fixed. The line above
the table counts the findings at each status.

### Things to fix now

A project's result leads with one number: the **things to fix now**, its critical and high findings outside test code, with
how many of each. Below it, the findings outside test code add up to the counts by priority, and the findings only in tests are
counted apart. There is no 0 to 100 score: an average of priorities rose whenever harmless cryptography was added, so it could
say "better" when nothing was fixed. The things to fix now only fall when something that needs fixing goes away.

Under **Why it matters**, the console shows that number over the last 30 scans (hover a point for its date, or open the table)
and the scan's coverage: the share of source and configuration files fully analysed (files over 2 MB, and Python that could not
be parsed, are not). Fewer things to fix can also mean less was read, so when coverage falls by 10 points or more since the scan
before, the console says so. Finding no cryptography is not proof there is none.

### Endpoints, host by host

Each check adds a dated result to every host it checks and leaves the other hosts' last results in place, so checking three
unreachable hosts no longer hides the grades you had. The table lists every host with when it was last checked and its earlier
checks; "Changed since the scan before" compares each host with its own previous result. **Forget** removes a host and its
history after you confirm. For endpoints, coverage is the share of hosts that could be graded.

### GitHub repositories

Paste a link such as `https://github.com/OWNER/REPO` under **Add from GitHub**. You don't need a folder for it. Each scan
downloads the repository again through GitHub's API, so the results always describe what is on GitHub now, and nothing in it
is run. The download is limited to 256 MB, and the unpacked files to 512 MB and 50,000 files. Links, absolute paths and paths
that leave the folder are left out.

For a private repository, create a fine-grained token with read-only **Contents** access to it and save it under **Private
repositories**. The token is stored on this computer, readable only by you. It is sent only to `api.github.com`, never to
the host GitHub redirects the download to, and never shown again. **Remove token** deletes it. On the command line, set
`GITHUB_TOKEN` instead. There is deliberately no flag, because flags are visible to other users of the machine.

A downloaded repository's own `.acxelin-readiness.toml` is ignored, so a stranger's repository cannot choose which hosts
your computer probes. Pass `--config` to use settings you trust.

### What it tracks

The **What it tracks** tab lists the five kinds of asset QReadiness records (algorithms, protocols, certificates, keys and key material, libraries), every algorithm it knows with its verdict, strength and replacement, and every place it looks. The website shows the same list.

### Full TLS handshakes

Grades, accepted groups and SSH algorithms need nothing extra. To read the certificate of a server that offers only post-quantum key exchange, Acxelin QReadiness completes a real TLS 1.3 handshake through OpenSSL 3.5 or newer, in `scan --tls` and in `grade`. Point `ACXELIN_OPENSSL` at the folder that holds it; `doctor` says whether it is found. Without it, the report says those certificates were not observed. It never marks them as passing.

## 8. How a finding becomes a result

1. **Detectors** report everything they see, noisily: calls, imports, constants, names, configuration, keys, certificates, binaries, dependencies and live endpoints.
2. **Verification** gives each detection a confidence from its evidence (a call outweighs a name, and corroboration raises it). Above the threshold (0.6 by default) it is *accepted*; below, *quarantined*. Known false patterns are *rejected*, and lines marked `acxelin:ignore` are *suppressed*.
3. **Ranking** groups accepted detections into assets and gives each a tier (critical, high, medium, low, ok) from the algorithm, its key size, whether it protects data that must stay secret, and your timeline.

### What it reads

| Source | What is read |
|---|---|
| Code | Python, JavaScript, TypeScript, Java, Go, C and C++, Rust, C#, Swift, PHP, Ruby, shell, Dockerfiles and more: calls, imports, constants, names and parameters |
| Configuration | YAML, JSON, TOML, INI, nginx, Apache, sshd, Kubernetes, Terraform: algorithm and cipher lists |
| Keys and certificates | PEM and DER certificates and keys, SSH keys and known hosts. PKCS#12 (`.p12`, `.pfx`) and Java keystores (`.jks`, `.jceks`, `.keystore`, `.truststore`): the algorithms that protect them, read without a password, and the certificates they hold in the clear. A key's algorithm is named from its certificate; key material is never read or written out |
| Encrypted volumes | The cipher, key size and key derivation in a volume's own header, read without its passphrase: LUKS 1 and 2 (also inside qcow2), qcow2's built-in AES, BitLocker, encrypted macOS disk images (`.dmg`, `.sparseimage`) and the plain-mode ciphers in `/etc/crypttab`. Only the first 64 KB of an image is read, and a large image does not count towards the scan's size limit. The BitLocker method is read from the layout the libbde project documents; it is checked against headers built from that description, not against a real volume |
| Binaries and images | Library versions and algorithm strings in compiled files; container images saved with `docker save` or as OCI archives |
| Dependencies | Package manifests and lockfiles of the common ecosystems |
| Live | TLS endpoints (accepted groups, certificate, grade) and SSH servers (algorithm lists, host keys) |
| Captures | Handshakes in `.pcap` and `.pcapng` files: what clients and servers actually negotiated over TLS, SSH, QUIC and IKEv2 (including ML-KEM as an RFC 9370 additional key exchange). QUIC's Initial packets are protected only by keys derived from the connection ID, which is how they are read; nothing after the handshake is |

### Tiers and the timeline

A quantum-vulnerable finding is high, not medium, when the years its data must stay secret plus the years your migration takes
reach past the year a quantum computer able to break today's public-key cryptography is assumed to exist (researchers call this
Mosca's inequality, and such a machine a CRQC, a cryptographically relevant quantum computer). Set the three numbers with
`--shelf-life`, `--migration` and `--crqc-year`, or in the settings file.

### Standards

`--policy nist-ir-8547` flags quantum-vulnerable public-key cryptography with NIST's deprecation (2030) and disallowance (2035) dates, and anything below 112 bits now. `--policy cnsa-2.0` checks the CNSA 2.0 suite (AES-256, SHA-384/512, ML-KEM-1024, ML-DSA-87) with the dates in NSA's CNSA 2.0 FAQ (ver. 2.2, October 2026): required in new acquisitions from 2027, equipment that cannot do it phased out by the end of 2030, mandatory by the end of 2031 (the default `cnsa_deadline`). LMS and XMSS count for signing firmware and software only; HSS and XMSS^MT do not count. For TLS, only pure ML-KEM-1024 counts: the FAQ names no TLS hybrid. A key size that was not observed is reported as unverified, never as compliant. `--policy india-dst` follows the roadmap of
India's DST National Quantum Mission task force (2026): anything broken now is overdue, and quantum-vulnerable public-key
cryptography is due by the end of 2029, the date for critical information infrastructure. Other enterprises have until 2033:
set `india_deadline = 2033` under `[policy]`.

## 9. When something goes wrong

| You see | What it means | What to do |
|---|---|---|
| A finding you know is not a security use | A checksum or cache key, for example. | Mark the line with `acxelin:ignore` and the reason (section 5). |
| Too many findings from generated or vendored code | Those folders are scanned like your own code. | Add them to `exclude` in `.acxelin-readiness.toml`. `vendor/` and `node_modules/` are skipped unless you pass `--include-vendor`. |
| `certificates ... not observed` in the report | The server offers only post-quantum key exchange, and this machine has no OpenSSL 3.5. | Point `ACXELIN_OPENSSL` at OpenSSL 3.5, or run the scan from the Docker image. |
| `Permission denied` writing `readiness-out` in Docker | The image runs as user 10001. | Add `--user "$(id -u):$(id -g)"` on Linux. |
| `The project scan failed` in the console | The folder could not be read. | Check its permissions; `acxelin-qreadiness scan` on the same folder shows details. |
| `This computer couldn't verify the certificate (certificate has expired)` for a site browsers accept | This computer's trusted roots are out of date, so the path it built ends at an expired root. | Update this computer's root certificates (Windows Update, or the `ca-certificates` package), then check again. The grade itself is unaffected. |
| `FILE does not exist` | A file named on the command line (a hosts list, `--owners`) is not there. | Check the path; relative paths start from the folder you run the command in. |
| CI fails on old findings | No baseline was given. | Keep `cbom.json` from a scan of your main branch and pass it with `--baseline`. |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Finished |
| 1 | Bad usage or unreadable input |
| 2 | A gate fired: the `--fail-on` tier was reached, or `--fail-on-policy` found a broken rule |
| 3 | `grade`: at least one endpoint could not be reached or graded (the others are still printed and written) |

## 10. Questions

**Does it change or upload my code?** No. It only reads the files you point it at, and its outputs stay on your machine.

**Can I scan servers I do not own?** Only with written permission from their owner. Live scans connect to the endpoints you name.

**Is a clean report proof there is no weak cryptography?** No. A missing finding is not proof of absence (see Limits).

**Which other tools read the CBOM?** Any tool that reads CycloneDX 1.6. `merge` also combines CBOMs from other tools into one view.

**Does it need any other Acxelin product?** No. It installs and runs on its own, from its own release folder.

## 11. Limits

- A missing finding is not proof that cryptography is absent. Code that builds algorithm names at run time, or loads them from outside the scanned files, can be missed.
- A Java algorithm name read from configuration is resolved only from `.properties` files and simple Spring `application`/`bootstrap` YAML inside the scanned folder, for a key a file sets, used in the same file. `-D` flags, environment variables, profiles chosen at start-up, configuration servers and Python's configparser are not followed; a key set in several files is reported with every value unless the code names the file it loads, since the scan cannot tell which one is deployed.
- The quality gate's precision and recall come from a labelled corpus that was tuned on, so they guard against regressions. They are not a claim about unseen code.
- On code it was never tuned on, the held-out evaluation (`heldout/README.md`, run once, protocol written first) measured precision 0.890 [0.845, 0.923] and recall 0.846 [0.797, 0.884] on OWASP Benchmark for Java v1.2's weak-cryptography labels. Every miss was a test that reads the algorithm name from a properties file outside the scanned files. With that file in the scan (a second registered evaluation, Readiness 2.0.0), recall was 1.000 [0.985, 1.000] and precision 0.906 [0.866, 0.934] counting high findings. That is one synthetic Java benchmark, not a rate for your code.
- A live endpoint given by IP address is asked for with no server name. A server that chooses its certificate by name (a load balancer, or an edge with several routes on one port) may refuse that, or show a different certificate; give the name it serves.
- An algorithm listed in configuration is offered, not necessarily used. Live endpoints and packet captures show what is actually negotiated.
- Pacing is per host name and port as written, in one scan. Several ports on one host each get their own allowance, so the host
  as a whole can see that many times the rate; two names for one address are not merged; two scans at once do not share a limit.
  A paced scan of many endpoints on one host is slower: three endpoints on one host and port took 29 seconds against a local
  server (one took 9.5), and ten would take about a minute and a half. A host that hangs makes it slower still. An endpoint that waits more than five minutes for its turn is graded F
  with that reason. Pacing lowers the chance of tripping an intrusion detection system and the load on the host; it does not make
  a scan unnoticeable, and it is not an authorisation: scan only hosts you own or have permission to test.
