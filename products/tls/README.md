# Acxelin QGuard

Software that makes your websites, APIs and databases quantum-safe: in place, by changing one setting of the nginx, Apache, HAProxy or PostgreSQL they run on, or with QGuard in front of them. The services behind it do not change. Its certificates come from Acxelin QCertificate, our certificate authority (a product of its own), or any certificate authority that signs with ML-DSA.

**What it is:** a product you install and run yourself, delivered as one offline installer folder. It is not a cloud service: it runs on your machines, holds your keys, and never contacts Acxelin Quantum.

It gives one command, `acxelin-qguard`, and three parts:

- **The guard** (called the `edge` in commands and settings) sits in front of a service and lets in only quantum-safe connections (key exchange X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768 or pure ML-KEM-1024; ML-DSA certificates; `cnsa2` admits ML-KEM-1024 only). The service keeps running as it is.
- **Upgrade in place** (`acxelin-qguard upgrade`) makes nginx, Apache, HAProxy and PostgreSQL 18 already running on a computer negotiate post-quantum key exchange, with a backup, the server's own test and an undo.
- **The console** is a local web page for the everyday work: upgrade your servers, protect a service, see what it sees, turn on enforcement, and check any connection.

## Install

You need Python 3.11 to 3.14 and OpenSSL 3.5 or newer. Debian 13 and macOS with `brew install openssl@3` have it; on Windows the release folder brings it. QGuard installs for your user only, without internet access, on Linux (x86-64, ARM), Windows (x64) and Apple-silicon Macs:

1. Download `acxelin-qguard-3.0.0-wheelhouse.tar.gz` and `SHA256SUMS` from the [release page](https://github.com/AcxelinQuantum/PQC/releases/tag/qguard-v3.0.0).
2. Check the download: `sha256sum -c SHA256SUMS --ignore-missing` should print `OK` (on Windows, compare `Get-FileHash` with the file; the manual shows how).
3. Unpack it, `tar xzf acxelin-qguard-3.0.0-wheelhouse.tar.gz`, and open a terminal in the folder.
4. Install: `sh install.sh`. On Windows, double-click `install.cmd` (it needs no PowerShell settings; in a terminal, `.\install.cmd`).

The installer picks your newest Python from 3.11 to 3.14, checks OpenSSL, puts `acxelin-qguard` on your PATH, adds QGuard Console to the Start menu (the application list on Linux) and runs `acxelin-qguard doctor`. Run it again to repair or upgrade; it closes a running console first. `sh install.sh --uninstall` (or `install.cmd -Uninstall`) removes it.

## Update

`acxelin-qguard update` installs the newest release: it downloads it from GitHub, checks Acxelin's ML-DSA-87 signature and every file's SHA-256, and runs its installer; it refuses anything it cannot verify. `--check` only says whether there is one. A QGuard edge keeps running on the old version until you restart it. Without internet access, download the new release folder and run its installer as above; your settings and data stay. The console looks for a newer release at most once a day (one request to api.github.com) and shows "Update available" in its corner; set `ACXELIN_NO_UPDATE_CHECK=1` to turn that off.

## Use it

```
acxelin-qguard console
```

Your browser opens, signed in. **Your servers** lists every service on the computer with its key exchange, and upgrades the ones it can in one click. To put QGuard in front of a service instead, choose what kind of service it is (a public website, an internal app or API, a partner API, or a database), type the address people use and where the service runs now, give its post-quantum certificate and key (from QCertificate or any ML-DSA certificate authority), and start QGuard. Then **Check connection** shows that the connection is quantum-safe.

`acxelin-qguard try` shows the whole idea in one minute, with nothing to set up.

## Public websites

Browsers already use a quantum-safe key exchange, but they only trust certificates from public authorities, and those do not issue quantum-safe certificates yet. Give a public website its ordinary public certificate (such as Let's Encrypt) as well: browsers then connect normally, with a quantum-safe key exchange, the same way Google, Cloudflare and GitHub do today. Without one, visitors see "Your connection is not private". The console asks for it, and says so when it is missing.

## Where it runs

On your own servers, in front of each service, the way nginx or a load balancer would: as a system service on Linux (systemd), as a scheduled task on Windows, or in a container you build. The manual's "Running it in production" section has the steps. The console keeps editing the same settings file the service reads, and the service applies every change within seconds.

## The command line

Everything the console does also works from the command line, for scripts, servers without a browser, and the rare tasks the console leaves out:

| Task | Command |
|---|---|
| Check any connection, such as a public site | `acxelin-qguard connect www.example.com:443 --policy transition` |
| Run QGuard from a settings file | `acxelin-qguard edge --config edge.toml` |
| Upgrade the servers on this computer in place | `acxelin-qguard upgrade`, then `acxelin-qguard upgrade --apply` |
| Check this machine or a settings file | `acxelin-qguard doctor --config edge.toml` |
| nginx, PostgreSQL, pgvector or MQTT behind QGuard, ready to run | `acxelin-qguard bundle nginx --host web.example.com --cert web/chain.pem --key web/key.pem` |
| Certificates: issue, renew, revoke, enrolment | Acxelin QCertificate (`acxelin-qcertificate`) |
| A signed bundle of the setup, for an audit or a pilot | `acxelin-qguard evidence create` |

The manual (`docs/manual.md`) covers every task, including how to watch the quantum-safe handshake in Wireshark.

## Limits

- Browsers cannot verify quantum-safe (ML-DSA) certificates yet, so a public website uses an ordinary public certificate as well, as above.
- HTTP/2 (`http2 = true`) relays `h2` unchanged to an `h2c` upstream and cannot be combined with `forwarded_headers`. There is no PFX export (no tool can write an ML-DSA key into one yet).
- A revoked partner keeps access until the guard has the new revocation list: at once when it reads the authority's own `crl.pem`, within `crl_every` seconds (60 by default) through `crl_url`.
- Upgrade in place changes key exchange only; certificates stay as they are, so it is not CNSA 2.0. OpenSSL older than 3.5, PostgreSQL 17 and older, Java, IIS and cloud load balancers are reported, not changed.

More: `docs/manual.md` and `docs/threat-model.md`.

## Licence

Proprietary: © 2026 Acxelin Quantum, all rights reserved. See `LICENSE`.
