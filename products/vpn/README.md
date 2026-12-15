# Acxelin QIPVPN

Post-quantum site-to-site IPsec and OpenVPN remote access, CNSA 2.0 first. Certificates come from your own certificate
authority (ML-DSA-87 by default), keys are agreed with ML-KEM-1024 when both ends run 2.0, and a gateway cuts off a revoked
site or person within 15 seconds of having the new revocation list. Computers and gateways set up with 1.x keep working on
hybrid ML-KEM and are reported as not CNSA 2.0 until they are upgraded; `cnsa2_only` refuses them.

- **Sites:** strongSwan between Linux gateways, P-384 then ML-KEM-1024 in IKE (`cnsa2-rfc9370`) plus a post-quantum PPK.
- **People:** an OpenVPN gateway (TLS 1.3, ML-KEM-1024, ML-DSA-87, AES-256-GCM) and an invitation file per person; OpenVPN
  GUI on Windows, Tunnelblick on macOS, OpenVPN on Linux. OpenVPN 2.7 is included with the Windows Setup (OpenVPN's own
  installer, run only when it is missing); on macOS and Linux it is installed separately.
- **Administrators:** the certificate authority, a local console, health checks and a CBOM of what the VPN uses.

## Install

The administrator's command line needs Python 3.11 to 3.14 and OpenSSL 3.5 or newer. It installs for your user only, without
internet access, on Linux (x86-64, ARM), Windows (x64) and Apple-silicon Macs:

1. Download `acxelin-qipvpn-2.2.0-wheelhouse.tar.gz` and `SHA256SUMS` from the [release page](https://github.com/AcxelinQuantum/PQC/releases/tag/qipvpn-v2.2.0).
2. Check the download: `sha256sum -c SHA256SUMS --ignore-missing` should print `OK` (on macOS and Windows, compare the fingerprint by hand; the manual shows how).
3. Unpack it: `tar xzf acxelin-qipvpn-2.2.0-wheelhouse.tar.gz`, then `cd acxelin-qipvpn-2.2.0-wheelhouse`.
4. Install: `sh install.sh`, which puts `acxelin-qipvpn` on your PATH. On Windows, double-click `install.cmd` (it needs no PowerShell settings; in a terminal, `.\install.cmd`).

The installer picks your newest Python from 3.11 to 3.14, brings OpenSSL 3.5 on Windows, and adds QIPVPN Console and the Acxelin QIPVPN app to the Start menu (Applications on macOS, the application list on Linux). Run it again to repair or upgrade; it closes a running console or app first. `sh install.sh --uninstall` (or `install.cmd -Uninstall`) removes it.

## Update

`acxelin-qipvpn update` installs the newest release: it downloads it from GitHub, checks Acxelin's ML-DSA-87 signature and every file's SHA-256, and runs its installer; it refuses anything it cannot verify. `--check` only says whether there is one. The Acxelin QIPVPN app shows the same notice in its tray menu; the desktop Setup and disk image are updated by installing the new ones from the release page. Without internet access, download the new release folder and run its installer as above; your settings and data stay. The console looks for a newer release at most once a day (one request to api.github.com) and shows "Update available" in its corner; set `ACXELIN_NO_UPDATE_CHECK=1` to turn that off.

Gateways use the gateway image, which you build from this repository (`deploy/Dockerfile`), or systemd; people use the desktop
app. The manual covers all three.

## First steps

On the Linux machine that will be the gateway:

```
acxelin-qipvpn doctor --gateway
sudo "$(command -v acxelin-qipvpn)" setup vpn.acme.example --gateway --route 192.168.10.0/24
```

`setup --gateway` creates the certificate authority, the gateway's and the enrollment service's certificates and a checked
`gateway.toml` where the shipped systemd units expect them, starts enrollment, the gateway and daily CA maintenance as services,
and prints the command that invites the first person. sudo does not search `~/.local/bin`, where the installer puts the
command, so give its full path as above. Plain `acxelin-qipvpn setup vpn.acme.example` (any system, no root) writes the
files into `./acxelin-vpn`; run `acxelin-qipvpn serve` to start enrollment and the gateway together, and
`acxelin-qipvpn invite alice` (or several names at once: `acxelin-qipvpn invite alice bob`) to create invitation files
without repeating `--dir`, `--enroll` or `--gateway`. `acxelin-qipvpn console` finds `./acxelin-vpn/pki` or
`/var/lib/acxelin-vpn/ca` automatically, and its People tab can invite one or several people and copy or draft the
instructions to send.

On a person's Linux computer, `sudo "$(command -v acxelin-qipvpn)" join alice.acxinvite` enrols, connects and prints
"Protected" with the key exchange and whether the connection is CNSA 2.0; `acxelin-qipvpn status` reports it from any account.

The manual (`docs/manual.md`) covers two sites and a laptop in fifteen minutes, the console, the app and production.
`docs/threat-model.md` says what is and is not protected.

## Limits

- CNSA 2.0 here is the algorithms. Use in National Security Systems also needs validated products (NIAP or CSfC, FIPS 140-3),
  which QIPVPN is not.
- The desktop app runs the computer's own OpenVPN, which must be 2.7 or newer with OpenSSL 3.5 or newer. Tested on Linux and on
  Windows 11 with OpenVPN 2.7.9 (OpenSSL 3.6.5), including a real tunnel; not yet on macOS.
- IKE authenticates with a PSK and a PPK derived from ML-DSA mutual TLS, not with ML-DSA certificates: strongSwan 6.1 cannot load them.
- Phones are not supported. The desktop installers are not code-signed yet.
- `setup --gateway` needs Linux with systemd and root, and copies the environment it runs from to `/opt/acxelin-vpn`; the
  networks behind the gateway still need a route back to the laptops' pool (or NAT on the gateway), which it does not set up.
- A gateway refuses an older certificate for a name only when it can read the CA's `index.json` (the CA on the same machine,
  as `setup` makes it); elsewhere revoke the old certificate.
- **macOS: the tray cannot start the VPN service from the Applications folder**, because any administrator account can replace an
  app there. Start it with `sudo acxelin-qipvpn app` in Terminal (manual, section 12).
- A revoked site or person keeps access until their gateway has the new CRL: up to 15 seconds, plus `crl_every` when it is fetched.
  The revoked person's app learns it when OpenVPN reconnects, moments after the gateway cuts it off.
- The key server for existing firewalls (`kme`, ETSI GS QKD 014) passes a conformance test written from the standard, but has
  not been tried with Juniper, Fortinet or Palo Alto gateways; the manual (section 9) lists what to check on site.
- Tested in Linux network namespaces and on GitHub's Windows and macOS runners, not on your network.

| In this folder | |
|---|---|
| `config/` | a headquarters site, a branch site and an OpenVPN gateway, every setting explained |
| `deploy/` | the gateway image's Dockerfile and the systemd units |
| `packaging/` | how the desktop installers are built |

© 2026 Acxelin Quantum, all rights reserved.
