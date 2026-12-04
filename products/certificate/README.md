# Acxelin QCertificate

Your own post-quantum certificate authority, installed on your own machines. It issues the ML-DSA certificates your services,
people, devices and partners use, renews and revokes them, keeps the revocation list fresh, and lets machines enrol themselves
(EST, RFC 7030; ACME, RFC 8555). Nobody outside your organisation holds its key.

**What it is:** a product you install and run yourself, delivered as one offline installer folder. It is not a cloud service and
never contacts Acxelin Quantum. Its certificates work in Acxelin QGuard and in any server or client that verifies ML-DSA (nginx,
Apache, HAProxy and PostgreSQL built with OpenSSL 3.5).

## Install

You need Python 3.11 to 3.14 (and OpenSSL 3.5 or newer for the EST service). It installs for your user only, without internet
access, on Linux (x86-64, ARM), Windows (x64) and Apple-silicon Macs:

1. Download `acxelin-qcertificate-1.0.0-wheelhouse.tar.gz` and `SHA256SUMS` from the [release page](https://github.com/AcxelinQuantum/PQC/releases/tag/qcertificate-v1.0.0).
2. Check the download: `sha256sum -c SHA256SUMS --ignore-missing` should print `OK` (on Windows, compare `Get-FileHash` with the file; the manual shows how).
3. Unpack it, `tar xzf acxelin-qcertificate-1.0.0-wheelhouse.tar.gz`, and open a terminal in the folder.
4. Install: `sh install.sh`. On Windows, double-click `install.cmd`.

`acxelin-qcertificate update` installs newer releases after checking Acxelin's signature on them.

## Use it

```
acxelin-qcertificate console
```

Your browser opens, signed in. The first time, it asks for the authority's name and a passphrase, then helps you issue your first
certificate. From the command line:

```
acxelin-qcertificate init --name "Example Root CA" --dir pki
acxelin-qcertificate issue server web.example.com --dir pki --out web
acxelin-qcertificate maintain --dir pki        # daily: renews what expires soon, re-signs the revocation list
```

Coming from QGuard 2.x: the authority it made keeps working unchanged; `acxelin-qguard ca X` is now `acxelin-qcertificate X`
(the manual's section 9).

## Read more

`docs/manual.md`: installing, the console, everyday tasks, running it in production, enrolment (EST, ACME, OIDC) and limits.

© 2026 Acxelin Quantum, all rights reserved.
