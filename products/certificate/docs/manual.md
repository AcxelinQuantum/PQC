# Acxelin QCertificate manual

Acxelin QCertificate is your own certificate authority, installed on your own machines. It issues the quantum-safe (ML-DSA)
certificates your services, people, devices and partners use, renews and revokes them, keeps the revocation list fresh, and lets
machines enrol themselves over EST and ACME. Nobody outside your organisation holds its key, and it never contacts Acxelin Quantum.

Its certificates work in Acxelin QGuard, in nginx, Apache, HAProxy and PostgreSQL built with OpenSSL 3.5, and in any client that
verifies ML-DSA. QCertificate installs and runs on its own; it needs no other Acxelin product.

## 1. What you get

One installation gives one command, `acxelin-qcertificate`, and three parts:

| Part | What it does |
|---|---|
| **The authority** | An ML-DSA-87 root (or an intermediate under your root), its key encrypted by default or kept in an HSM or KMS. Issues, renews and revokes certificates; re-signs the revocation list (CRL); writes OCSP answers. |
| **Enrolment services** | EST (`serve`), ACME (`acme`) and publishing the CA certificate and CRL over HTTP (`publish`), so machines get and renew their own certificates and servers follow revocations. |
| **The console** | A local web page for the everyday work: create the authority, issue, renew, download and revoke certificates, one-time enrolment tokens and ACME account keys, and the authority's health. |

## 2. Before you start

- **Python 3.11 to 3.14**, on Linux, macOS or Windows.
- **OpenSSL 3.5 or newer** for the EST service and enrolling over it (issuing, revoking and the console need only Python). Debian 13
  and Ubuntu 25.04 have it. On macOS run `brew install openssl@3`. On Windows, the release folder brings it (or run `winget install ShiningLight.OpenSSL.Light`). The Docker image includes it.
- For the console: a web browser on the same machine, or an SSH connection to it.

## 3. Install

The release folder installs on Linux (x86-64 and ARM), Windows (x64) and Macs with Apple silicon, with Python 3.11 to 3.14. On an Intel Mac, use the Docker image.

Get two files from the [release page](https://github.com/AcxelinQuantum/PQC/releases/tag/qcertificate-v1.0.0) and save them in one folder:

- `acxelin-qcertificate-1.0.0-wheelhouse.tar.gz`: the program, with everything it needs, so it installs without internet access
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
shasum -a 256 acxelin-qcertificate-1.0.0-wheelhouse.tar.gz
```

On Windows:

```
Get-FileHash .\acxelin-qcertificate-1.0.0-wheelhouse.tar.gz
```

On macOS and Windows this prints the file's fingerprint, a long string of letters and numbers. It should match the one next to the file's name in `SHA256SUMS` (capital or small letters do not matter). If the check fails, delete the file and download it again. Do not install it.

Optional: if you use the GitHub command line, `gh attestation verify acxelin-qcertificate-1.0.0-wheelhouse.tar.gz --owner AcxelinQuantum` shows that our release workflow built the file. You should see `Verification succeeded`.

**Step 2: unpack it.** The same two lines work in PowerShell:

```
tar xzf acxelin-qcertificate-1.0.0-wheelhouse.tar.gz
cd acxelin-qcertificate-1.0.0-wheelhouse
```

**Step 3: install.** Still in that folder:

| System | Run |
|---|---|
| Linux, macOS | `sh install.sh` |
| Windows | double-click `install.cmd`, or run `.\install.cmd` in PowerShell |

On Windows, `install.cmd` starts `install.ps1` without changing your system execution policy, and installs the bundled OpenSSL 3.5 DLLs next to QCertificate.

The installer checks your Python, finds OpenSSL 3.5, puts `acxelin-qcertificate` on your PATH and runs a health check. A ready machine prints:

```
acxelin-qcertificate 1.0.0, Python 3.13.12
ok    cryptography 50.0.2 issues ML-DSA certificates
ok    OpenSSL 3.5.4 30 Sep 2025 can serve EST and check connections over post-quantum TLS 1.3
```

If OpenSSL 3.5 is in a folder of its own, run `ACXELIN_OPENSSL=/path/to/openssl-3.5/lib sh install.sh`. On Windows, set `ACXELIN_OPENSSL` to the folder that holds its DLLs before running `install.ps1`.

To remove it, run `sh install.sh --uninstall` (or `install.ps1 -Uninstall`). Your certificates and settings stay where you put them.

**With Docker instead:** build the image, which includes OpenSSL 3.5, from the repository at the release's tag, and give it the short name the rest of this manual uses. (A published image is planned; it cannot be pulled yet.)

```
git clone --branch qcertificate-v1.0.0 https://github.com/AcxelinQuantum/PQC && cd PQC
docker build -f products/certificate/deploy/Dockerfile -t acxelin-qcertificate .
docker run --rm acxelin-qcertificate doctor
```

On Windows, clone with `git -c core.autocrlf=false clone ...` so the image's start-up script keeps Linux line endings.

## 4. The console

```
acxelin-qcertificate console
```

Your browser opens, already signed in. The first time, it asks for the authority's name and a passphrase, then helps you issue
your first certificate. The passphrase stays in memory only, so the console asks again after a restart.

| Place | What you do there |
|---|---|
| **Certificates** | Issue a certificate for a service, or for a person, device or partner; download it (a zip of the certificate, chain and CA, or one PEM file with the full chain and key); renew; revoke; refresh the revocation list; renew everything that expires soon. A private key reaches the browser only when you ask for it, and never for a revoked certificate or an encrypted key. |
| **Enrolment** | One-time tokens for devices that enrol themselves (EST), and ACME account keys. |
| **Authority** | Its name, algorithm, validity, folder and fingerprint; download its certificate; lock it; recent activity. |
| **Settings** | Where the authority and the issued certificates are; getting started again; appearance (light or dark); whether this computer and the authority are in good shape. |

Every action is written to an audit log only you can read. The console listens only on the machine it runs on (port 8903). For a
remote machine, forward the port and ask the running console for a fresh link:

```
ssh -L 8903:127.0.0.1:8903 ca-host
acxelin-qcertificate console link --port 8903
```

## 5. From the command line

### Step 1: create the authority

Choose a passphrase for its key; you need it whenever you issue or revoke.

```
acxelin-qcertificate init --name "Example Root CA" --dir pki
```

It prints `created ML-DSA-87 root 'Example Root CA' in pki`. Keep the `pki` folder safe: `pki/ca.key` is the key every
certificate depends on.

### Step 2: issue a certificate for a service

Use the name clients connect to:

```
acxelin-qcertificate issue server web.example.com --dir pki --out web
```

`web/chain.pem` is the certificate with the CA, and `web/key.pem` is its private key.

### Step 3: use it

- **In QGuard:** in its console, **Services**, **Protect a service**, give `web/chain.pem` and `web/key.pem`; or
  `acxelin-qguard edge --cert web/chain.pem --key web/key.pem ...`.
- **In nginx, Apache, HAProxy or PostgreSQL** (OpenSSL 3.5): point its certificate and key settings at the two files.
- **Clients** trust `pki/ca.crt`.

## 6. Everyday tasks

| Task | Command |
|---|---|
| Open the console | `acxelin-qcertificate console` |
| Issue a server certificate | `acxelin-qcertificate issue server NAME --dir pki --out FOLDER` |
| Issue a client certificate (mutual TLS) | `acxelin-qcertificate issue client NAME --dir pki --out FOLDER` |
| List what the authority issued | `acxelin-qcertificate list --dir pki` |
| Renew a certificate into a new folder | `acxelin-qcertificate renew SERIAL --dir pki` |
| Renew into the folder a server already reads | `acxelin-qcertificate renew SERIAL --dir pki --out web` |
| Certify a key made elsewhere | `acxelin-qcertificate sign-csr request.csr --kind server --dir pki --out FOLDER` |
| Revoke a certificate | `acxelin-qcertificate revoke SERIAL --dir pki` |
| Renew what expires soon and refresh the CRL | `acxelin-qcertificate maintain --dir pki` (daily) |
| Check this machine and an authority | `acxelin-qcertificate doctor --dir pki` |

Passphrases come from `ACXELIN_TLS_CA_PASSPHRASE` (the name QGuard 2.x used, kept) or a prompt, never from the command line.

### Client certificates (mutual TLS)

Give each client its own certificate (`acxelin-qcertificate issue client laptop-01 --dir pki --out laptop`). A server that
requires client certificates trusts `pki/ca.crt` and checks `pki/crl.pem`, so a revoked client is refused at its next connection.

### Short-lived certificates

A certificate that lives for a day needs no revocation: it is gone by tomorrow. To use them, issue with hours and renew automatically:

```
acxelin-qcertificate issue server payments.internal --dir pki --hours 24 --out payments
acxelin-qcertificate maintain --dir pki
```

`maintain` renews a short-lived certificate in the last third of its life (a 24-hour certificate at 8 hours) into the same folder, and edges pick the new one up without a restart. A renewal keeps the lifetime. Anything up to 7 days counts as short-lived; longer certificates renew for 397 days, as before. Use `--renew-within-hours N` to choose the window yourself.

What you take on: **something must run `maintain` at least every third of the shortest lifetime** (every 8 hours for 24-hour certificates), on a machine that can reach the CA. If it stops, the services stop when their certificates expire. `acxelin-qcertificate doctor --dir pki` tells you the interval, and warns when a certificate is due and has not been renewed. The CRL still matters for mutual TLS: a revoked client is refused at once, not at expiry, and the CRL (7 days by default) is re-signed every time `maintain` runs.

### Revoke a certificate

```
acxelin-qcertificate revoke 775089c0ad0f5832 --dir pki
```

The CA re-signs `pki/crl.pem`. An edge that reads that file refuses the certificate from its next connection, without a restart. An edge on another machine needs the new CRL: run `acxelin-qcertificate publish` next to the CA and set `crl_url` on the edge, which then fetches it every minute.

### An OCSP answer for a server to staple

Clients that ask can learn that the edge's own certificate is still good (or revoked) from an answer the CA signed, sent inside the handshake, so they do not have to contact the CA.

```
acxelin-qcertificate ocsp --dir pki --cert shop/chain.pem --out shop/staple.der --hours 24
```

and point the server at it: in QGuard, `ocsp_staple = "shop/staple.der"` on the route, with `cert` the `chain.pem` that includes the CA. Run `ocsp` again before the answer ends (daily from cron is enough for 24 hours); QGuard picks up the new file without a restart.

What it does and does not do:

- A missing, unreadable, forged, stale or wrong-certificate file is not sent and does not break the handshake; the edge logs why when it starts. A client that insists on a staple (a "must-staple" policy) would then refuse the edge, so renew the file well before it ends.
- It is about the edge's own certificate. How the edge treats its clients' certificates is still the CRL (`crl`, `crl_url`); this does not replace it.
- The answer is signed with the CA's key file. CAs whose key is in a KMS or behind a signing command are not supported yet.
- There is no OCSP responder service: the answer is a file you refresh. Tested with ML-DSA-signed answers through OpenSSL 3.5 and with this product's own client; not with browsers or other TLS libraries.

## 7. Running it in production

**Linux (systemd).** The release folder's `deploy/systemd` has `acxelin-qcertificate-maintain.service` and its daily timer, which
run `maintain` for an authority in `/var/lib/acxelin-tls/pki` (the folder QGuard 2.x used, so an existing authority keeps
working). It can only do that with the authority's passphrase, which it reads from `/etc/acxelin-tls/ca.env`
(`ACXELIN_TLS_CA_PASSPHRASE=...`, mode 600). That puts the passphrase on the server. Choose one:
- run the timer only on the machine that holds the authority;
- give servers short-lived certificates they renew themselves over EST (section 8), so the passphrase never leaves its machine;
- keep the key in an HSM or KMS (below).

Install it for the system with `ACXELIN_PREFIX=/opt/acxelin-qcertificate ACXELIN_BIN=/opt/acxelin-qcertificate/bin sh install.sh`.

**Windows.** Schedule `acxelin-qcertificate maintain --dir C:\ProgramData\Acxelin\pki` daily with Task Scheduler on the
machine that holds the authority.

**Docker.** Build the image (section 3); it keeps its files in `/data`:

```
docker run -d --name qcertificate -v acxelin-qcertificate:/data -p 127.0.0.1:8903:8903 acxelin-qcertificate console --container
docker exec -it qcertificate acxelin-qcertificate console link
```

### Keeping the CA safe

- The CA key is encrypted by default. Keep the passphrase in your password manager, not on the server.
- Keep the root offline and issue from an intermediate: `acxelin-qcertificate init --name "Example Issuing CA" --parent ROOT_DIR --dir issuing`. If the issuing CA is compromised, the root revokes it and makes a new one. A certificate is only checked against the CRL of the CA that issued it, so give an edge the intermediate's CRL; to let the root's revocation of the intermediate count too, put both in one file: `cat issuing/crl.pem pki/crl.pem > crls.pem`, and use `issuing/chain.pem` as `ca`.
- The CA key can stay in a hardware security module: `--kms KEY_ID` keeps it in AWS KMS (install the `kms` extra), `--signer-command` hands each signature to your HSM's own tool, and `--pkcs11-module LIBRARY --pkcs11-token LABEL --pkcs11-key LABEL` signs inside any PKCS#11 token (add `--pkcs11-generate` to make the key there, sensitive and not extractable). The PIN is read from `ACXELIN_PKCS11_PIN`, never from a file or the command line. The token must offer `CKM_ML_DSA` (PKCS#11 3.2): SoftHSM2 does from its development branch, not in release 2.7.0 or the 2.6.1 that Ubuntu ships. This was run against SoftHSM2 only; none of the three has been run against a real HSM or a cloud account here, so test it with yours first.

## 8. Enrolling many machines

| Service | Command | For |
|---|---|---|
| EST (RFC 7030) | `acxelin-qcertificate serve` | Machines enroll with a one-time token from `token` over post-quantum TLS, and renew with `enroll`. The key never leaves the machine. |
| ACME (RFC 8555) | `acxelin-qcertificate acme` | Standard ACME clients, such as certbot with `--csr`. `eab` makes an external account binding key; `csr` makes a key and CSR. |
| CRL publishing | `acxelin-qcertificate publish` | Serves `ca.crt` and `crl.pem` over HTTP, so edges can follow revocations (`crl_url`). |

Every enrollment attempt is written to an owner-only audit log that never contains the token's secret.

### Automatic ACME renewal (http-01)

First obtain a certificate with `csr` and `certbot certonly --csr`. Keep the registered Certbot account's `private_key.json` from its account directory, or use the registered account's unencrypted RSA or P-256 PEM key. Keep that key owner-only. If the CA requires external account binding, use `eab` when registering the account the first time. A missing or inactive account fails renewal. QCertificate accounts remain valid until deactivated.

In a directory private to the service account, create `tls.pem` by concatenating the issued leaf, its issuing chain from the certificate through the root, and its private key, in that order. Include each certificate only once. For example, if Certbot's full chain includes the root, use `cat fullchain.pem key.pem > tls.pem` with `umask 077` on Linux. On Windows, use `Get-Content -Raw fullchain.pem,key.pem | Set-Content -Encoding ascii tls.pem` inside a folder restricted to that account. Point both the edge's `cert` and `key` at `tls.pem`. If the private key is encrypted, give the edge its key passphrase through its configured environment variable and give renewal the same variable with `--key-passphrase-env`.

Configure an HTTP web server on every DNS name and IP in the certificate to serve `/.well-known/acme-challenge/` from the renewal webroot, reachable by the CA (normally port 80). Only that challenge path needs to be exposed. The ACME API itself uses HTTPS and validates the server name. Use `--server-ca` with a private HTTPS trust file when needed. For a CA and renewal client on the same machine, a numeric loopback ACME API can use HTTP.

```
acxelin-qcertificate acme-renew --dir /var/lib/acxelin-tls/shop --server https://acme.corp.example/directory --account /var/lib/acxelin-tls/acme-account.json --webroot /var/www/acme --within-days 30
```

Run daily. The command defaults to a 30-day window, makes a fresh ML-DSA-87 key for the same names, and atomically replaces `tls.pem` after verifying the issued chain and key. It keeps the old file if renewal fails. Exit status is `0` for renewed or already current, `1` for failure, and `2` for command-line usage errors. Wildcard renewals still need a DNS-capable client workflow.

On Linux, install `acxelin-qcertificate-acme-renew@.service` and `acxelin-qcertificate-acme-renew@.timer` from `deploy/systemd`. For the sample above, create `/etc/acxelin-tls/acme-renew-shop.env` with these settings:

```
ACME_CERT_DIR=/var/lib/acxelin-tls/shop
ACME_SERVER=https://acme.corp.example/directory
ACME_ACCOUNT=/var/lib/acxelin-tls/acme-account.json
ACME_WEBROOT=/var/www/acme
```

Give the `acxelin` user access to the bundle, account and challenge files needed by renewal. For a private HTTPS endpoint, set `SSL_CERT_FILE` to the endpoint's PEM trust file in the same environment file. Run `systemctl daemon-reload`, then `systemctl enable --now acxelin-qcertificate-acme-renew@shop.timer`. Windows scheduling is described in section 7.

### Names no web server answers for, and wildcards (ACME dns-01)

By default the ACME service proves a name by fetching a file over HTTP (http-01), which needs a web server on that name and cannot prove a wildcard. Give the service a command that looks up DNS TXT records and it also offers dns-01, which proves control by a record at `_acme-challenge.NAME` and is the only way to get a wildcard such as `*.corp.example`:

```
acxelin-qcertificate acme --dir pki --allow "*.corp.example" --dns-command dig +short TXT
```

The service appends the name (`_acme-challenge.corp.example`) to your command, which must print the TXT records it finds, one per line (quotes are fine). Any resolver your bank trusts will do; a script that asks your internal DNS is a normal choice. On Windows use `--dns-command powershell -NoProfile -File lookup.ps1`.

The client publishes the record, as certbot does with its manual or DNS hooks. Limits: the command runs without a shell, for at most 15 seconds, may print at most 64 KB, and receives only `PATH`, `HOME` and variables you start with `ACXELIN_DNS_`, never the CA passphrase. If it fails, the client is told to see the CA's log, not what the command said. Names are limited to ASCII letters, digits, hyphens and dots (write international names in punycode). Wildcards need `--allow` to list them. dns-01 is not offered for IP addresses.

### People, with their company sign-in (OIDC)

A person can get a client certificate in their own name with the ID token their identity provider issues, instead of a one-time token you hand out.

```
acxelin-qcertificate oidc --dir pki --issuer https://idp.corp.example --audience acxelin-enroll \
    --jwks-file idp-keys.json --domain corp.example --group pki-users
```

`--issuer` and `--audience` must match the `iss` and `aud` in the tokens. Give the provider's signing keys as a saved file (`--jwks-file`, which you refresh when the provider rotates its keys) or as an https address (`--jwks-url`, fetched at enrolment and kept for five minutes; if it cannot be reached, enrolment is refused). Without `--domain` or `--group`, any account at the provider can enrol, so set at least one.

The person runs, with the token in the environment so it is not on a command line:

```
acxelin-qcertificate enroll https://ca.corp.example:9443 --oidc --cn ana@corp.example --ca-fingerprint SHA384 --out ana
```

The certificate's name must be exactly the name the provider vouches for (the `email` claim, or the claim you chose with `--name-claim`). A token works once. The token must be RS256 or ES256 and signed by one of the provider's keys, for this issuer and audience, not expired, with a verified email; any other algorithm, including `none`, is refused. The CA keeps only a hash of each used token and never writes a token to its logs.

What this does not do: it does not open a browser or run the sign-in for the person; they get the ID token from your provider's own tools. It has been tested against tokens signed by a stand-in provider, not against a real Okta, Entra ID or Keycloak. The token and its signature are classical (RSA or ECDSA); they are checked on the CA, and the certificate it leads to is ML-DSA. Revoking an employee's access at the provider stops new enrolments, not certificates already issued: revoke those with `revoke`.

## 9. Moving from QGuard 2.x

QGuard 2.x had this authority built in (`acxelin-qguard ca ...` and the console's QCertificate tab). Nothing about the authority
changes: its folder, key, passphrase, issued certificates, CRL and the environment variables are the same.

1. Install QCertificate (section 3).
2. Replace `acxelin-qguard ca` with `acxelin-qcertificate` in scripts and scheduled jobs: `acxelin-qguard ca maintain --dir pki`
   becomes `acxelin-qcertificate maintain --dir pki`. QGuard 3.0 refuses the old form and prints the new one.
3. The console finds the authority QGuard 2.x made in `~/.acxelin-tls/ca` by itself; or start it with `--ca DIR`.
4. On Linux, replace `acxelin-tls-maintain.timer` with `acxelin-qcertificate-maintain.timer` (and the ACME renewal units likewise).

## 10. Limits

- Certificates are ML-DSA (or SLH-DSA): browsers cannot verify them yet. For a public website, keep its ordinary public certificate
  for browsers and use QCertificate's for clients that verify ML-DSA (QGuard's public website service does both).
- OCSP answers are files you refresh; there is no OCSP responder service. They are signed with the key file: an authority whose
  key is in a KMS or behind a signing command cannot write them yet.
- KMS, signing-command and PKCS#11 keys were tested against SoftHSM2 and stand-ins, not a real HSM or cloud account.
- OIDC enrolment was tested with a stand-in identity provider, not a real Okta, Entra ID or Keycloak.
