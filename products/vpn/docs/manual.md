# Acxelin QIPVPN manual

Acxelin QIPVPN connects your sites over IPsec and your people over OpenVPN. Sites agree their keys over post-quantum mutual TLS (hybrid ML-KEM key exchange, ML-DSA certificates from your own certificate authority) and rotate them; people's computers connect with OpenVPN 2.7 over TLS 1.3 with ML-KEM-1024 and ML-DSA-87 certificates from the same authority. Traffic recorded today cannot be decrypted later by a quantum computer that breaks the classical part alone.

This manual covers installing it, two sites and a laptop in fifteen minutes, the everyday work, the console and the desktop app, running it in production, and what to do when something goes wrong. Acxelin QIPVPN installs and runs on its own; it needs no other Acxelin product.

## 1. What you get

| Part | What it does |
|---|---|
| **Site-to-site IPsec** | strongSwan between Linux gateways. The IKE key exchange is hybrid (X25519 + ML-KEM-768, or P-384 + ML-KEM-1024), and a post-quantum pre-shared key (PPK, RFC 8784) agreed over ML-DSA mutual TLS is mixed in. |
| **Remote access** | An OpenVPN 2.7 gateway for people's computers: ML-KEM-1024 key exchange, ML-DSA-87 certificates and AES-256-GCM (CNSA 2.0) first, computers enrolled by 1.x still admitted and reported as not CNSA 2.0. Revoking a person cuts their connection. |
| **The desktop app** | A tray icon on Windows, macOS and Linux that says whether this computer is protected, and a window to join from an invitation file, connect and disconnect. |
| **The certificate authority** | Issues and revokes the ML-DSA certificates gateways, sites and people use, keeps the revocation list fresh, and runs the enrollment service invitations use. |
| **The console** | A local web page for the administrator: each site's tunnels, invitations, who is connected, revocation, and health checks. |

A key agreement that cannot meet the VPN's policy (TLS 1.3, hybrid ML-KEM, ML-DSA) fails. Nothing falls back silently to a key exchange a quantum computer could break.

## 2. Before you start

- **Gateways:** Linux, with strongSwan 6.0.2 or newer built against OpenSSL 3.5 and iproute2 for sites, and OpenVPN 2.7 or newer built against OpenSSL 3.5 for remote access.
- **People's computers:** Windows 10 or 11 (x64), macOS on Apple silicon, or Ubuntu and Debian (x64), with OpenVPN 2.7 or newer. The Windows Setup includes OpenVPN's own installer and runs it when OpenVPN 2.7 is missing; on macOS and Linux, install OpenVPN 2.7 yourself (below). The desktop installers carry everything else, OpenSSL 3.5 included.
- **The command line** (for administrators): Python 3.11 to 3.14 and OpenSSL 3.5 or newer. Debian 13 and Ubuntu 25.04 have it. On macOS run `brew install openssl@3`; on Windows, the release folder brings it (or run `winget install ShiningLight.OpenSSL.Light`).
- **A network plan:** the gateways' public addresses, the subnets behind each site, the address pool for remote access, and firewall openings for UDP 500 and 4500 (IPsec), UDP 1194 (OpenVPN), TCP 7443 (the sites' key agreement) and TCP 9443 (enrollment).

## 3. Install

### The command line, for administrators

The release folder installs on Linux (x86-64 and ARM), Windows (x64) and Macs with Apple silicon, with Python 3.11 to 3.14. On an Intel Mac, use the Docker image.

Get two files from the [release page](https://github.com/AcxelinQuantum/PQC/releases/tag/qipvpn-v2.2.0) and save them in one folder:

- `acxelin-qipvpn-2.2.0-wheelhouse.tar.gz`: the program, with everything it needs, so it installs without internet access
- `SHA256SUMS`: a fingerprint of every file in the release

The desktop installers for people's computers are on the same page; section "The desktop app, for people" below covers them.

Then open a terminal in that folder. On Windows, use PowerShell.

**Step 1: check the download.** This confirms the file is exactly the one we published, not damaged or changed on the way. It only reads the file.

On Linux:

```
sha256sum -c SHA256SUMS --ignore-missing
```

You should see the file's name followed by `OK`.

On macOS:

```
shasum -a 256 acxelin-qipvpn-2.2.0-wheelhouse.tar.gz
```

On Windows:

```
Get-FileHash .\acxelin-qipvpn-2.2.0-wheelhouse.tar.gz
```

On macOS and Windows this prints the file's fingerprint, a long string of letters and numbers. It should match the one next to the file's name in `SHA256SUMS` (capital or small letters do not matter). If the check fails, delete the file and download it again. Do not install it.

Optional: if you use the GitHub command line, `gh attestation verify acxelin-qipvpn-2.2.0-wheelhouse.tar.gz --owner AcxelinQuantum` shows that our release workflow built the file. You should see `Verification succeeded`.

**Step 2: unpack it.** The same two lines work in PowerShell:

```
tar xzf acxelin-qipvpn-2.2.0-wheelhouse.tar.gz
cd acxelin-qipvpn-2.2.0-wheelhouse
```

**Step 3: install.** Still in that folder:

| System | Run |
|---|---|
| Linux, macOS | `sh install.sh` |
| Windows | double-click `install.cmd`, or run `.\install.cmd` in PowerShell |

On Windows, `install.cmd` starts `install.ps1` without changing your system execution policy, and installs the bundled OpenSSL 3.5 DLLs next to QIPVPN.

The installer checks your Python, finds OpenSSL 3.5, puts `acxelin-qipvpn` on your PATH and runs a health check. A laptop prints:

```
acxelin-qipvpn 2.2.0, Python 3.13.12
ok    OpenSSL 3.5.9 29 Sep 2026 can agree keys over post-quantum mutual TLS
WARN  This machine is not set up as an IPsec gateway (fine for a laptop)
```

If OpenSSL 3.5 is in a folder of its own, run `ACXELIN_OPENSSL=/path/to/openssl-3.5/lib sh install.sh`. To remove it, run `sh install.sh --uninstall` (or `install.ps1 -Uninstall`). Your certificates and settings stay where you put them.

### A gateway

**With Docker (recommended):** the gateway image has strongSwan 6.1, OpenSSL 3.5 and OpenVPN 2.7.9, both built in the image against that OpenSSL from their pinned release tarballs (Debian 13's own OpenVPN is 2.6, too old). IPsec and the OpenVPN tunnel live in the host's kernel, so the container shares the host's network (`--device /dev/net/tun` too, for OpenVPN). Build the image yourself from the repository at the release's tag, on Linux or macOS (or in WSL), from the repository's root folder:

```
git clone --branch qipvpn-v2.2.0 https://github.com/AcxelinQuantum/PQC.git
cd PQC
docker build -f products/vpn/deploy/Dockerfile --tag=acxelin-qipvpn .
docker run --rm acxelin-qipvpn doctor
```

The published copy of the image cannot be pulled yet; build it as above until it can.

**On the host, with systemd:** install strongSwan 6.0.2+ built against OpenSSL 3.5 into `/opt/strongswan` (the gateway image's Dockerfile, `deploy/Dockerfile`, shows the build), then install Acxelin QIPVPN with its gateway option from the release folder:

```
sudo python3 -m venv /opt/acxelin-vpn
sudo /opt/acxelin-vpn/bin/pip install --no-index --find-links . "acxelin-qipvpn[vpn]"
sudo cp deploy/systemd/* /etc/systemd/system/
```

Section 8 says which unit runs what.

### The desktop app, for people

| System | File | How to install |
|---|---|---|
| Windows 10/11 (x64) | `Acxelin-QIPVPN-2.2.0-Setup.exe` | Run it and follow the steps. Leave **Show Acxelin QIPVPN in the tray when I log in** ticked to start it at login. OpenVPN 2.7 is included with the Setup: when this computer does not have OpenVPN 2.7 or newer, a page says so and the Setup runs OpenVPN's own installer, unchanged and signed by OpenVPN Inc. (OpenVPN 2.7.9 and its network drivers). OpenVPN's licence (GPL version 2) and where to get its source are in the `OpenVPN` folder of the install folder. Removing Acxelin QIPVPN leaves OpenVPN installed; remove it in **Settings > Apps**. |
| macOS (Apple silicon) | `Acxelin-QIPVPN-2.2.0.dmg` | Open it and drag the app to Applications. Install OpenVPN 2.7 with `brew install openvpn`, or Tunnelblick. |
| Ubuntu, Debian (x64) | `acxelin-vpn_2.2.0_amd64.deb`, a separate download on the release page (it is not inside the wheelhouse folder) | `sudo apt install ./acxelin-vpn_2.2.0_amd64.deb`. The package needs `openvpn (>= 2.7)`: Ubuntu 26.04 has it; Debian 13 and Ubuntu 24.04 have 2.6, so add [OpenVPN's own repository](https://community.openvpn.net/openvpn/wiki/OpenvpnSoftwareRepos) (`stable`) first. When the release page has no `.deb`, install the wheelhouse with `sh install.sh` (section 3), install OpenVPN 2.7 as above, and connect with `sudo "$(command -v acxelin-qipvpn)" join alice.acxinvite`, or open the window with `sudo "$(command -v acxelin-qipvpn)" app`. |

The installers are not code-signed yet, so the first launch shows a warning. Check the installer first, the same way as in Step 1 above, with its own file name. On Windows, SmartScreen says "Windows protected your PC": choose **More info**, then **Run anyway**. On macOS, open **System Settings > Privacy & Security** and choose **Open Anyway**.

## 4. A gateway and a laptop in one step

For remote access only, one command sets up the gateway on the machine laptops will connect to:

```
acxelin-qipvpn setup vpn.acme.example --route 192.168.10.0/24 --dns 192.168.10.53
```

It creates the certificate authority in `acxelin-vpn/pki` (asking for its passphrase, or reusing the one already there),
issues the gateway's ML-DSA certificate, writes the CRL and a `gateway.toml` it has checked, and prints the three commands
that follow: start the enrollment service, start the gateway, and invite the first person. `--full-tunnel` sends all of the
laptops' traffic through the gateway; `--address` gives its public IP when laptops should not use the name. Running it again
changes nothing unless you add `--force`, and never replaces the certificate authority.

**For a gateway that keeps running**, on the Linux machine itself, add `--gateway` and run it with sudo, by its full path
(sudo does not look in `~/.local/bin`, where the installer puts the command; `command -v acxelin-qipvpn` prints the path):

```
sudo "$(command -v acxelin-qipvpn)" setup vpn.acme.example --gateway --route 192.168.10.0/24
```

It lays everything out where the shipped systemd units expect it (section 8): the certificate authority in
`/var/lib/acxelin-vpn/ca`, with its key encrypted and the passphrase in `/etc/acxelin-vpn/ca.env` (root only, read by the
services); `gateway.toml`, the gateway's certificate and the enrollment service's in `/etc/acxelin-vpn`; the program copied to
`/opt/acxelin-vpn` (unless one is installed there already), the `acxelin` service user, and IP forwarding when you give routes.
Then it starts `acxelin-vpn-enroll`, `acxelin-vpn-openvpn` and the daily `acxelin-vpn-ca-maintain.timer`, and prints the
`invite` command for the first person, so nothing needs its own terminal. Without root it prints the command to run; on Windows
and macOS it says the gateway needs Linux. An existing `/etc/acxelin-vpn/gateway.toml` is never replaced without `--force`,
which keeps the CA and its passphrase; run it with `--force` after upgrading QIPVPN to copy the new program to `/opt`. The
networks behind the gateway still need a route back to the laptops' pool through it (or NAT on the gateway).
`sudo acxelin-qipvpn doctor --gateway` checks the machine first: OpenVPN 2.7 built with OpenSSL 3.5, the tun device, IP
forwarding, and that UDP 1194 and TCP 9443 are free.

The gateway is OpenVPN 2.7 or newer with OpenSSL 3.5 or newer, on Linux, as root (it creates `tun0`). Invite people as
`setup` prints; an invitation names the gateway by the host of `--gateway`, or by `--server-name` when its certificate has
another name. On Linux, `sudo "$(command -v acxelin-qipvpn)" join alice.acxinvite` enrols and then runs OpenVPN, printing one
line when the computer is protected, with the key exchange, the gateway's certificate and whether it is CNSA 2.0 (OpenVPN's own
log only with `-v`); `acxelin-qipvpn status`, from any account, reports the tunnel it holds; on Windows and macOS it enrols and writes `qvpn.ovpn` next to the device folder, which you import into OpenVPN
GUI or Tunnelblick. The desktop app does it all in its window instead: open the OpenVPN invitation, choose a passphrase, and it
runs the computer's OpenVPN, showing the key exchange, the gateway's certificate and whether the connection is CNSA 2.0.
`acxelin-qipvpn openvpn-profile` writes the profile for a computer enrolled earlier.

What the gateway admits:

| Setting | Key exchange | Certificates | Cipher |
|---|---|---|---|
| default | ML-KEM-1024 first; hybrid ML-KEM (X25519MLKEM768 and others) for older clients | ML-DSA-87 first; ML-DSA-65 and -44 from 1.x | TLS_AES_256_GCM_SHA384, AES-256-GCM data |
| `cnsa2_only = true` | ML-KEM-1024 only | ML-DSA-87 only | the same |

Every connection appears in the console's status and in `/metrics` as CNSA 2.0 or not (`acxelin_vpn_openvpn_clients`), so you
can see who still needs a new certificate or a newer OpenVPN before you turn `cnsa2_only` on. The gateway labels a connection
once OpenVPN has logged its handshake (for up to 5 seconds after admitting it; a connection whose handshake is never logged is
then reported as not CNSA 2.0, "unreported"); with `cnsa2_only` OpenSSL admits nothing else, so every connection is CNSA 2.0.

Each device needs its own invitation. Two devices using the same certificate name replace each other at every reconnect; the
gateway logs which name, both addresses and why, and its status shows `replaced_another_device` for that person. When a new
invitation for the same name is redeemed, the gateway (on the CA's machine, where it reads the CA's `index.json`) refuses the
older certificate as `replaced`, and that device's app says a newer invitation was used elsewhere and stops retrying. A gateway
on another machine relies on the CRL: revoke the old certificate there. The gateway decides every
connection over OpenVPN's management interface on 127.0.0.1, protected by a password it makes at each start; a revoked
certificate is refused at connection and cut off within `crl_every` seconds.

### Using your QCertificate authority

If you already run Acxelin QCertificate, QIPVPN can issue from that certificate authority instead of making its own:
both products keep their CA in the same acxelin-core format. Point QIPVPN at the folder `acxelin-qcertificate init --dir` made
(here `C:\acxelin\qcert`, or `/etc/acxelin/qcert` on Linux), and give QIPVPN that CA's passphrase:

```
$env:ACXELIN_VPN_CA_PASSPHRASE = "the QCertificate passphrase"     # Linux and macOS: export ACXELIN_VPN_CA_PASSPHRASE=...
acxelin-qipvpn setup vpn.acme.example --ca C:\acxelin\qcert --route 192.168.10.0/24
acxelin-qipvpn ca serve --dir C:\acxelin\qcert --cert acxelin-vpn\gateway\chain.pem --key acxelin-vpn\gateway\key.pem
acxelin-qipvpn invite alice --dir C:\acxelin\qcert --enroll https://vpn.acme.example:9443 --gateway vpn.acme.example:1194
acxelin-qipvpn console --ca C:\acxelin\qcert
```

`setup --ca` makes no second CA: `gateway.toml` names the QCertificate's `ca.crt` and `crl.pem`, and every other `ca`
command takes the same folder with `--dir`. Without `ACXELIN_VPN_CA_PASSPHRASE`, QIPVPN asks for the passphrase.

What sharing means:

- **One revocation list.** Revoking a certificate in either product revokes it for both, and both read the same `crl.pem`.
  Keep `acxelin-qipvpn ca maintain` or `acxelin-qcertificate maintain` running (one is enough) so the list never goes stale; a gateway
  whose CRL has expired lets nobody in.
- **One passphrase and one key.** Whoever can issue for QGuard can issue for the VPN, and the reverse. Store the passphrase
  once, where both administrators get it, and back up the folder once.
- **Any client certificate of the CA can reach the gateway** unless the gateway lists its people. QGuard's mTLS client
  certificates come from the same CA, so set `users = ["alice", "bob"]` in the gateway's `[openvpn]`: a certificate that is not
  listed is refused ("not allowed").

To stop sharing later, make a CA for QIPVPN (`acxelin-qipvpn ca init`), run `setup --force` with it and send everyone a new invitation.

### Upgrading from 1.x

QIPVPN has no WireGuard remote access: it refuses a 1.x WireGuard invitation and a `[wireguard]` gateway file, and says
what to do. Sites (IPsec) are not affected: a 1.x site and a 2.0 site agree a hybrid ML-KEM group, and the 2.0 site's status
(`key_agreement` for that peer) and log say the session is not CNSA 2.0 until the other site is upgraded and has an ML-DSA-87
certificate. A 2.0 site whose peers all use a CNSA 2.0 profile refuses a 1.x site.

1. Run `acxelin-qipvpn setup` for an OpenVPN gateway. Point it at your existing certificate authority (its `pki` folder), so
   people's certificates stay valid; open UDP 1194.
2. Start it with `acxelin-qipvpn gateway --config gateway.toml` (or `acxelin-vpn-openvpn.service`), and stop the 1.x WireGuard
   gateway.
3. Send everyone a new invitation (`acxelin-qipvpn invite`, or the console's People tab, where you give the OpenVPN gateway's
   name once). On each computer, open it in the desktop app; `acxelin-qipvpn uninstall` removes a boot service the 1.x client
   installed.
4. Watch the console: computers enrolled by 1.x connect with ML-DSA-65 and show as not CNSA 2.0. When everyone shows CNSA
   2.0, set `cnsa2_only = true`.

The rest of this section sets up two sites as well, step by step.

## 4b. Two sites and a laptop in fifteen minutes

These steps connect headquarters (`hq.acme.example`, 203.0.113.10, subnet 10.1.0.0/16) to a branch (`branch1.acme.example`, 198.51.100.7, subnet 10.2.0.0/16), and give Alice's laptop access through an OpenVPN gateway at headquarters (`vpn.acme.example`). Replace the names and addresses with yours. `config/` in the release folder has the three configurations used here, with every setting explained.

### Step 1: create the certificate authority

Choose a passphrase for its key; you need it whenever you issue, invite or revoke. Keep it in `ACXELIN_VPN_CA_PASSPHRASE` for the session, or let each command ask.

```
acxelin-qipvpn ca init --name "Acme VPN Root" --dir pki
```

It prints `created ML-DSA-87 root 'Acme VPN Root' in pki; gateways and people trust pki/ca.crt, gateways check pki/crl.pem`. Keep the `pki` folder safe: `pki/ca.key` is the key every certificate depends on.

### Step 2: issue the gateways' certificates

A `site` certificate for each IPsec gateway, named as in its configuration, with its public address:

```
acxelin-qipvpn ca issue site hq.acme.example --san 203.0.113.10 --dir pki --out pki/issued/hq
acxelin-qipvpn ca issue site branch1.acme.example --san 198.51.100.7 --dir pki --out pki/issued/branch1
acxelin-qipvpn ca issue server vpn.acme.example --san vpn.acme.example --dir pki --out pki/issued/vpn
acxelin-qipvpn ca issue server ca.acme.example --san ca.acme.example --dir pki --out pki/issued/enroll
```

The last two are for the OpenVPN gateway and the enrollment service. Each folder gets `chain.pem` (the certificate with the CA, what a gateway presents) and `key.pem`. Copy each gateway's folder, `pki/ca.crt` and `pki/crl.pem` to that gateway; the CA key stays where it is.

### Step 3: start both sites

On each gateway, put its configuration (`config/site-hq.toml`, `config/site-branch.toml`) in `/etc/acxelin-vpn/site.toml` with your paths, and start it:

```
docker run -d --name vpn --network host --cap-add NET_ADMIN -v /etc/acxelin-vpn:/etc/acxelin-vpn:ro acxelin-qipvpn
```

The container starts strongSwan, then `acxelin-qipvpn up`. The branch connects to headquarters' key agreement service on port 7443, both sides load the agreed keys into strongSwan, and the tunnel comes up. On either gateway:

```
docker exec vpn acxelin-qipvpn status --config /etc/acxelin-vpn/site.toml
```

On headquarters it lists one line per peer, then each child tunnel, in this form:

```
branch1.acme.example ESTABLISHED  CURVE_25519 + ML_KEM_768         PPK yes  up 41s
  net            INSTALLED    AES_GCM_16_256 in 5880 B / out 5880 B
```

An established IKE session is not proof on its own. Send real traffic between the subnets, and check that the byte counters move.

### Step 4: start the enrollment service and the OpenVPN gateway

The enrollment service is where invitations enroll, next to the CA:

```
acxelin-qipvpn ca serve --dir pki --cert pki/issued/enroll/chain.pem --key pki/issued/enroll/key.pem
```

On the headquarters gateway, put `config/gateway.toml` in `/etc/acxelin-vpn/gateway.toml` with your pool, routes and DNS, and start the OpenVPN gateway. It listens on UDP 1194, with its status on 9102, so it can run beside the site's key agreement on 7443 and 9101:

```
docker run -d --name ovpn --network host --cap-add NET_ADMIN --device /dev/net/tun -v /etc/acxelin-vpn:/etc/acxelin-vpn \
  acxelin-qipvpn gateway --config /etc/acxelin-vpn/gateway.toml
```

### Step 5: invite Alice

```
acxelin-qipvpn invite alice --dir pki --enroll https://ca.acme.example:9443 --gateway vpn.acme.example:1194
```

```
wrote alice.acxinvite: it lets alice enroll once before 2026-10-20T15:04:40+00:00 and then connect to vpn.acme.example:1194.
Send it through a channel you trust (it holds a one-time token and the CA fingerprint the device will trust).
```

The file holds the enrollment address, the CA fingerprint the laptop will trust, the OpenVPN gateway and its name, and a one-time token, so Alice does not copy four values by hand. It is valid for 24 hours (`--hours` changes that). If the gateway's `users` list is not empty, add `alice` to it.

### Step 6: Alice connects

Alice installs the desktop app (section 3), opens it, chooses **Choose the invitation file**, picks `alice.acxinvite`, chooses a passphrase for this computer's key (at least 8 characters), and presses **Connect**. Alice's computer asks once for administrator approval, because the VPN changes the computer's network. The window then says **Protected**, and the tray shield turns green.

Without the app: `acxelin-qipvpn join alice.acxinvite`. It enrolls (the key is made on the laptop, never leaves it, and is stored encrypted), then runs OpenVPN on Linux (in an administrator terminal), or writes `qvpn.ovpn` for OpenVPN GUI or Tunnelblick on Windows and macOS.

## 5. Everyday tasks

| Task | Command |
|---|---|
| Open the console | `acxelin-qipvpn console` |
| Invite a person | The console's People tab, or `acxelin-qipvpn invite NAME --dir pki --enroll URL --gateway HOST:PORT` |
| See or cancel invitations not used yet | The console's People tab |
| Revoke a person or a site | The console (People, Sites), or `acxelin-qipvpn ca revoke SERIAL --dir pki` (serials from `ca list`) |
| List what the CA issued | `acxelin-qipvpn ca list --dir pki` |
| Renew what expires soon and refresh the CRL | `acxelin-qipvpn ca maintain --dir pki` (daily) |
| See a site's tunnels | `acxelin-qipvpn status --config site.toml` (add `--json`) |
| Check strongSwan supports ML-KEM | `acxelin-qipvpn check` |
| See whether this computer is protected | `acxelin-qipvpn status` (add `--details` for the algorithms) |
| Disconnect this computer and lift the kill switch | `acxelin-qipvpn disconnect` |
| Check a CA folder or a configuration | `acxelin-qipvpn doctor --ca pki --config site.toml` |
| Export the VPN's cryptography for an audit | `acxelin-qipvpn inventory --config site.toml --config gateway.toml --cbom vpn-cbom.json` |

Passphrases come from `ACXELIN_VPN_CA_PASSPHRASE` or a prompt, never from the command line.

**Which CA folder.** The commands above use `./pki` unless you give `--dir`. The console keeps its own CA in `~/.acxelin-vpn/console/ca` (its Health tab shows the folder). When there is no `./pki` but the console has a CA, a command says where the console's CA is instead of failing; add `--dir` with that folder to use it. `ca init` still makes `./pki`, and says that this is a second CA.

### Revoke someone

```
acxelin-qipvpn ca revoke 763320879c3df003 --dir pki
```

Or, in the console, **Revoke** next to a person (People) or **Revoke site** under a site's tunnel (Sites); both ask once more before they change anything. Either way the CA re-signs `pki/crl.pem`, and then:

| Who notices | How long |
|---|---|
| A gateway that reads that `crl.pem` | It cuts the revoked site's tunnel, or the revoked person's OpenVPN connection, within 15 seconds (it checks every 15 seconds; measured within 20 s until a site's tunnel closed), and refuses the person at every new connection. |
| A gateway on another machine | It needs the new CRL: set `crl_url` in its configuration, and it fetches the list every `crl_every` seconds (60 by default), so add up to that. |
| The revoked person's app, tray and `acxelin-qipvpn status` | As soon as OpenVPN reconnects after the gateway cut it off, moments later: the gateway answers `revoked`, and the app says **Not protected**, revoked, and stops trying. |

### Limit what a person can reach

By default everyone in `users` is told every route in `routes`. To give a person only some of them, add a table to the gateway configuration:

```
[openvpn.access]
"alice@acme.example" = ["192.168.10.0/24"]
"bob@acme.example" = ["192.168.30.0/24", "192.168.40.0/24"]
```

Each network must lie inside `routes`, the person must be in `users` (if you use it), and IPv4 only. People with no entry get all routes, as before. Check the result with `acxelin-qipvpn access show --config gateway.toml`.

Two things make it true. The person's computer is told only their networks when it connects. And on a Linux gateway that manages its interface, the gateway loads packet-filter rules (nftables) that drop everything from their tunnel address that is not going to one of their networks, including other people's addresses and the gateway itself. The rules are loaded before the person is told their address; if they cannot be loaded the person is refused, and the gateway will not start without `nft` when anyone is restricted. A change to the table takes effect at once, and a change whose rules cannot be loaded is not applied.

Limits: the enforcement is Linux only. Where `manage_interface = false` (a gateway you run yourself, or on another platform) the gateway cannot load rules: run `acxelin-qipvpn access rules --config gateway.toml` and load the output into your own firewall, and re-run it when someone gets their first address. Without the rules the routes are advice, which anyone can bypass. The rules apply to traffic that crosses the gateway; they do not look inside it. Full-tunnel gateways cannot use `access`.

### Split tunnel or full tunnel

By default only the gateway's `routes` go through the tunnel, and other internet traffic uses the normal network. With `full_tunnel = true` in the gateway's `[openvpn]`, all of the laptops' traffic goes through the gateway, and laptops get a kill switch: nothing leaves the computer except through the tunnel and OpenVPN's own packets to the gateway (an iptables chain on Linux, a pf anchor on macOS, Windows Firewall on Windows). It stays in place while OpenVPN reconnects, and a reconnect needs no DNS: the app resolves the gateway's name once, before the kill switch goes on, and restarts OpenVPN with those addresses (`remote ADDRESS PORT`) while `verify-x509-name` still checks the gateway's certificate name. If the gateway's address changes while a laptop is connected, disconnect and connect again. `acxelin-qipvpn disconnect` lifts it. NAT for the forwarded traffic is yours to set up on the gateway.

### A partner gateway that cannot do hybrid ML-KEM

Every peer does hybrid ML-KEM by default and a peer that cannot is refused. For a partner's gateway that is not Acxelin QIPVPN and cannot do it yet, you can allow a classical fallback **for that one peer**. There is no site-wide switch.

```
[[peer]]
name = "partner-gw.example.com"
address = "203.0.113.50"
local_subnets = ["10.1.0.0/16"]
remote_subnets = ["10.50.0.0/16"]
initiate = true
classical_fallback = true
fallback_psk_file = "/etc/acxelin-vpn/partner.psk"   # agreed with the partner; owner-only; 32+ bytes
fallback_ppk_file = "/etc/acxelin-vpn/partner.ppk"   # optional: an RFC 8784 PPK, if the partner supports it
```

The tunnel uses the best the partner can do, in this order: hybrid ML-KEM (quantum safe), then classical with the PPK, then plain classical. Anything below hybrid is **NOT QUANTUM SAFE**, and the product says so: one warning line in the log when the tunnel reaches it, `"quantum_safe": false` and the tier in `/status`, `acxelin_vpn_tunnel_quantum_safe` 0 and `acxelin_vpn_tunnel_tier` in the metrics, the `acxelin:quantum-safe` = false property on the tunnel in the CBOM, and a red **Not quantum safe** badge in the console.

What you take on: the keys are static files, agreed with the partner out of band and not rotated; the partner has no ML-DSA certificate, so a revoked partner is not cut off by the CRL (remove the peer instead); and traffic over a classical tunnel can be recorded now and read by a future quantum computer. `classical_fallback` cannot be used with a CNSA 2.0 profile (`cnsa2-rfc9370` or `cnsa2`). Tested with a stand-in for strongSwan, not yet against another vendor's gateway; to check yours, set the peer up as above, bring it up, and read `/status`: `tier` says what was negotiated.

### Profiles

| Profile | IKE key exchange | Encryption |
|---|---|---|
| `standard` (default) | X25519 + ML-KEM-768 | AES-256-GCM |
| `high` | P-384 + ML-KEM-1024 | AES-256-GCM |
| `cnsa2-rfc9370` (CNSA 2.0) | P-384, then ML-KEM-1024: NSA's CNSA 2.0 form for IKEv2 | AES-256-GCM, SHA-384 |
| `cnsa2` (older) | ML-KEM-1024 only; kept so running sites keep their tunnels, with a warning | AES-256-GCM, SHA-384 |

Set `profile` per `[[peer]]`. Both sides of a tunnel must use the same one.

`cnsa2-rfc9370` is the form NSA's CNSA 2.0 FAQ (ver. 2.2, October 2026) gives for IKEv2 (p. 29): a P-384 exchange first, then ML-KEM-1024 (RFC 9370), because ML-KEM-1024's
large key does not fit IKEv2's first, unencrypted message well. The key agreement between gateways allows only ML-KEM-1024, ML-DSA-87
certificates and AES-256. The older `cnsa2` uses ML-KEM-1024 alone, which is not NSA's IKEv2 form; it still works, the gateway
warns at start, and both gateways of a tunnel move to `cnsa2-rfc9370` together. Every peer of the site must use a CNSA 2.0 profile (they share
one key agreement service), and both gateways need ML-DSA-87 certificates: `acxelin-qipvpn ca issue site NAME --algorithm ML-DSA-87`.
A gateway with another certificate refuses to start and says why. For remote access, the OpenVPN gateway's `cnsa2_only = true`
admits only ML-KEM-1024 and ML-DSA-87 (section 4).

### For an audit

`acxelin-qipvpn inventory` writes what the VPN uses as a CycloneDX 1.6 CBOM: tunnels, key exchanges, ciphers, certificates, and whether a PSK and a PPK are present (type and size only, never a value). Any CBOM tool reads it.

`evidence create` puts a site or gateway's build, configuration, doctor findings, certificates (public parts), this CBOM and what
it reports while running into one zip, signed with an ML-DSA key from your CA; `evidence verify` checks every file and the signature:

```
acxelin-qipvpn evidence create --config hq.toml --status http://127.0.0.1:9101 --sign-cert auditor/chain.pem --sign-key auditor/key.pem --out hq-evidence.zip
acxelin-qipvpn evidence verify hq-evidence.zip --ca pki/ca.crt
```

Keys, passphrases and a partner's pre-shared keys never go in. `verify` fails on any changed, added or removed file, a signature
that does not match, or a signer whose certificate does not chain to your CA; it does not check revocation.

## 6. The console

```
acxelin-qipvpn console
```

Your browser opens, already signed in. If there is no certificate authority yet, the console creates one for you. It asks for the CA key's passphrase and keeps it in memory only, so it asks again after a restart.

| Tab | What you do there |
|---|---|
| **Sites** | **Connect two offices** issues both gateways' site certificates and downloads one zip with a folder for each gateway: its `site.toml` (CNSA 2.0 profile `cnsa2-rfc9370`), certificate chain, key, CA and CRL. The zip holds both private keys: copy each folder only to its own gateway's `/etc/acxelin-vpn/`, then delete it. Then add each running gateway by its status address (`metrics` in its `[site]`) to see its tunnels: state, key exchange, encryption, whether the PPK is in use, the last key rotation, traffic and the peer's certificate. Steps at the top say what is done and next; a gateway that does not answer, or a tunnel that is not up, says what to check. **Revoke site** revokes a peer site's certificate with the console's CA, as `ca revoke` does; the site then shows **Revoked**. **Remove** only stops the console reading a site. Both ask once more; an unconfirmed click lapses after 6 seconds and says so. |
| **People** | Getting started, the first time: set up your gateway, invite the first person, see them connect, each ticked off when it is done (Settings shows it again). The first time, give the OpenVPN gateway's name; the enrollment address and port follow from it (a gateway `acxelin-qipvpn setup` made next to the console's CA is found by itself). Then invite a person and download their invitation file. Invitations not used yet are listed with when they were made; **Cancel** makes one unusable (the enrollment service refuses it). Add the gateway by its status address to see who is connected now and since when, and the gateway's uptime. Revoke a person in two clicks; the gateway cuts them off within 15 seconds (section 5). |
| **Health** | Whether this computer can run the console and its CA, whether the CA, its CRL and its certificates are in good shape, and whether every site and gateway answers. Every problem says what to do. It also shows the CA folder, for the command line's `--dir`. |

Invitations and revocations, from the console or the command line, are written to `audit.jsonl` in the CA folder, which only you can read. The People tab shows the latest of them together with enrollments, refused enrollments and renewals from the enrollment service's log beside it. Each gateway keeps its own access history in `audit.jsonl` next to its address leases (connected, refused and why, cut off after a revocation, disconnected), and the People tab merges it in. No token, key or passphrase is written. Each laptop keeps its own `audit.jsonl` of kill-switch changes in its kill switch's folder; the app's connection details and `acxelin-qipvpn status --details` show the last one.

The console listens only on the machine it runs on. For a remote server, forward a port and ask the running console for a fresh link:

```
ssh -L 8901:127.0.0.1:8901 server
acxelin-qipvpn console link --port 8901
```

Run the second command in that SSH session, then open the address it prints on your laptop.

## 7. The desktop app

1. A shield appears in the system tray (the Windows taskbar corner, the macOS menu bar, the Linux panel). Green with a tick is **Protected**, amber is **Connecting**, red is **Not protected**, grey is disconnected or not set up. Hover over it for the words.
2. The Acxelin QIPVPN window opens. The first time, open the invitation file, choose a passphrase for this computer (at least 8 characters), and press **Connect**. Next time, enter only the passphrase. A file that is not an invitation is refused with a message, and the invitation stays unused. The window opens only from the tray (or the address `acxelin-qipvpn app` prints); opened any other way, it says so.
3. The tray menu has **Open Acxelin QIPVPN**, **Disconnect**, **Start at login** and **Quit and disconnect**. Closing the window leaves the VPN connected.

| The window says | Meaning |
|---|---|
| **Protected** | OpenVPN's tunnel is up. The next line names the key exchange and whether the connection is CNSA 2.0; the connection details add the gateway's certificate algorithm. |
| **Connecting** | OpenVPN is connecting, or reconnecting after the connection dropped. |
| **Not protected** | The gateway could not be reached or refused this computer; the reason follows, with the gateway's address. It retries on its own; with a full tunnel, internet traffic stays blocked meanwhile. A revoked computer stops retrying and says so: disconnect, then open the new invitation your administrator sends. |

Only the background VPN service runs with administrator rights; the tray and the window run as you. The tray starts that service only from a copy of Acxelin QIPVPN that ordinary users cannot change (the Windows Setup and the Linux package are). From a copy installed for one user it refuses and says so, because otherwise anything running as that user could become the administrator. On a Mac the tray cannot start the service from Applications, which any administrator account can change: run `sudo "$(command -v acxelin-qipvpn)" app` in Terminal. While the window or `join` holds the tunnel with administrator rights, `acxelin-qipvpn status` from your own account reads its state from the status file it keeps in `/run/acxelin-vpn` (`/var/run/acxelin-vpn` on macOS, `%ProgramData%\Acxelin\vpn` on Windows), which holds no secret. The window is served only on 127.0.0.1 and opens only from a one-time address. It never offers to save your passphrase. On Linux, the tray menu needs a desktop with AppIndicator support (GNOME with its AppIndicator extension, KDE and most others); without it, clicking the shield opens the window, and Disconnect is in the window.

**Without the installer:** `acxelin-qipvpn app`, in an administrator terminal, serves the same window in your browser. Either way the computer needs OpenVPN 2.7 (the Windows Setup includes it); the window links to it when it is missing.

## 8. Running it in production

**Docker.** Run the gateway image with `--network host --cap-add NET_ADMIN` and `/etc/acxelin-vpn` mounted. With no command it runs the site in `/etc/acxelin-vpn/site.toml`; `gateway --config /etc/acxelin-vpn/gateway.toml` runs the OpenVPN gateway instead (add `--device /dev/net/tun`). Add `--restart unless-stopped`.

**systemd.** `setup NAME --gateway` (section 4) installs and starts the remote-access units below in one step. By hand, `deploy/systemd` has:

| Unit | Runs | Reads |
|---|---|---|
| `strongswan-pqc.service` | strongSwan's charon from `/opt/strongswan` | |
| `acxelin-vpn-ipsec.service` | `acxelin-qipvpn up`, after strongSwan | `/etc/acxelin-vpn/site.toml` |
| `acxelin-vpn-openvpn.service` | `acxelin-qipvpn gateway` (OpenVPN) | `/etc/acxelin-vpn/gateway.toml` |
| `acxelin-vpn-enroll.service` | `acxelin-qipvpn ca serve`, as user `acxelin` | `/var/lib/acxelin-vpn/ca`, `/etc/acxelin-vpn/enroll` |
| `acxelin-vpn-ca-maintain.timer` | `acxelin-qipvpn ca maintain` daily, as user `acxelin` | `/var/lib/acxelin-vpn/ca` |

The CA's passphrase for the last two goes in `/etc/acxelin-vpn/ca.env` as `ACXELIN_VPN_CA_PASSPHRASE=...`, readable by root only. Each unit starts only when the file it reads exists, so enable all of them and only the right ones run.

**Before going live**, run `acxelin-qipvpn doctor --strict --ca pki --config /etc/acxelin-vpn/site.toml`. It exits 0 only when nothing needs attention. Then test on the real network: sleep and wake, a Wi-Fi change, a gateway restart, DNS and IPv6, a revocation and the kill switch, on the laptops and systems you actually use.

### Keeping the CA safe

- The CA key is encrypted by default. Keep the passphrase in your password manager, not on a gateway.
- Run the CA and the enrollment service on a machine of their own, not on a gateway. Gateways need only `ca.crt`, the CRL (or `crl_url`) and their own certificate.
- `ca maintain` must run daily: a gateway whose CRL has expired refuses every peer.

### Monitoring

With `metrics = "HOST:PORT"`, a site serves `/metrics` (Prometheus) and `/status` (JSON); so does the OpenVPN gateway.

| Metric | Meaning |
|---|---|
| `acxelin_vpn_tunnel_up{peer}` | 1 while the site's tunnel to that peer is installed |
| `acxelin_vpn_bytes_total{peer,direction}` | traffic through the tunnel |
| `acxelin_vpn_events_total{event}` | key agreements, rotations, refusals and revoked peers |
| `acxelin_vpn_openvpn_clients{cnsa2}` | people connected now, CNSA 2.0 or not |
| `acxelin_vpn_openvpn_events_total{event}` | connections, refusals, revoked and replaced devices |
| `acxelin_vpn_tunnel_in_grace{peer}` | 1 while that peer is running on its last keys under the outage grace (below) |
| `acxelin_vpn_tunnel_grace_remaining_seconds{peer}` | seconds until the grace's hard cap, only while in grace |

`events_total{event="grace_used"}` counts how many times a peer entered the grace. `/status` shows the same per peer: `in_grace`, and while in grace `grace_elapsed_s`, `grace_remaining_s` and `grace_cap_s`.

### Riding out a key agreement outage

This concerns sites. The VPN fails closed when key agreement stops: a site's tunnel is cut after three rotations plus two minutes without a key agreement. So an outage of the key agreement service, or a partition between the sites, of longer than that disconnects them, although nobody was revoked. (People's computers have no separate key agreement: OpenVPN takes their keys from its own TLS session.)

`outage_grace_minutes` lets you accept a longer outage. It is **off (0) by default**, which behaves exactly as described above. Set it on a `[[peer]]` of a site, to a number of minutes between 0 and 1440 (24 hours):

```toml
[[peer]]
rotate_minutes = 60
outage_grace_minutes = 30     # needs crl = "..." in [site]
```

- **The cap is hard.** A peer whose last key agreement is older than the normal limit plus the grace is cut, whatever else is happening, even if the key agreement service never comes back. Nothing extends it.
- **Revocation is never delayed.** Revocation is checked first, every 15 seconds, grace or not. A peer revoked while in the grace is cut at the next pass, as soon as the gateway has the new CRL.
- **It needs a usable CRL.** The grace applies only while the CRL is present, signed by your CA and not expired, and `outage_grace_minutes` above 0 needs `crl` to be set. If the CRL is missing, damaged or expired, nothing shows that the silent peer is not revoked, so the normal limit applies at once. A site peer also gets no grace for a certificate the controller has not seen since it started.
- **You can see it.** Each entry into and exit from the grace is one warning line in the log, never one per pass. The `/status` page served at `metrics = "HOST:PORT"` shows `in_grace` with the time elapsed and remaining; the metrics above export the same.

**The trade-off.** A peer in the grace keeps running on keys that are older than the design intends: the IPsec PSK and PPK from the last key agreement. Recorded traffic is not exposed by this alone: to use the longer window, an attacker who recorded it would also have to hold that old pre-shared key, which is exactly what the post-quantum key agreement protects. What the grace does weaken is the speed at which a stolen device or key stops being useful when the gateway cannot learn of the revocation: the gateway acts on the CRL it has, so a certificate revoked during an outage that also keeps the new CRL from reaching the gateway (`crl_url` unreachable) stays up until the CRL arrives or the cap ends, whichever is first. The cap you choose is therefore the longest you accept that. A CRL file also expires (`ca crl` signs one for seven days by default), and once it has, the grace ends.

**How to choose.** Start from the longest outage you want to ride out without a call to the on-call engineer, and no longer than you would accept for a revoked site to stay connected if the CRL could not reach the gateway. Begin with the shortest value that covers the outages you have actually had, and raise it only with evidence. Sites that rotate every 60 minutes already tolerate a silent peer for three hours and two minutes before the grace starts; they need a grace only for longer outages. Keep the CA's `ca maintain` daily so the CRL is always current.

**Limits to know before relying on it.**

- For sites, the grace only stops this software from cutting the tunnel. strongSwan's own lifetimes still apply: it keeps rekeying with the last two PPKs it holds, which has not been tested over a long outage here.
- Tests exercise the logic with a stand-in for charon; it has not been run through a real outage between two machines.

## 9. How keys are agreed

1. **Mutual TLS.** One side connects to the other's key agreement service (port 7443) over TLS 1.3 with a hybrid ML-KEM group (X25519MLKEM768, SecP384r1MLKEM1024 or SecP256r1MLKEM768). Both present ML-DSA certificates from your CA, checked against the CRL. Anything else is refused.
2. **Keys from the session.** Both sides derive the same secrets from that TLS session (an RFC 5705 exporter): the IKE PSK, the PPK and its id. Nothing secret crosses the network. (People's computers do not use this: OpenVPN takes its data-channel keys from its own TLS 1.3 session.)
3. **Rotation.** Sites agree new keys every `rotate_minutes` (60 by default). A site that stops re-agreeing is cut after three missed rotations, or later if you set `outage_grace_minutes` (section 8).
4. **Revocation.** A revoked certificate gets no new keys, and its tunnel is cut.

### Keys from quantum key distribution (site-to-site)

Sites joined by a QKD link can mix its keys into their IPsec keys. Each site names its key server (KME), its secure
application entity (SAE) ID and the client certificate it uses there, and each peer names the other side's SAE ID:

```
[site]
qkd_kme = "https://kme-hq.acme.example:8443"
qkd_sae_id = "SAE_HQ"
qkd_cert = "/etc/acxelin-vpn/qkd/chain.pem"
qkd_key = "/etc/acxelin-vpn/qkd/key.pem"
qkd_ca = "/etc/acxelin-vpn/qkd/kme-ca.crt"

[[peer]]
name = "branch1.acme.example"
qkd_sae_id = "SAE_BRANCH1"
```

At every key agreement the initiating site asks its key server for a new 256-bit key for the peer (ETSI GS QKD 014, over
mutual TLS 1.3) and sends only the key's ID; the peer asks its own key server for the key with that ID. Both mix it into the
keys from the post-quantum TLS session with HKDF-SHA384. The QKD key adds to those keys and never replaces them, so a QKD link
alone cannot set a tunnel's keys. If the key server cannot be reached, or a peer configured for QKD arrives without a QKD key,
the agreement fails and the tunnel keeps its previous keys until it can renew. This has been tested against a simulated key
server, not against real QKD hardware; key servers that offer only TLS 1.2 are not supported yet.

### Keys for the gateways you already have (ETSI GS QKD 014)

Many firewalls already ask a key server for keys over ETSI GS QKD 014: Juniper SRX and MX, Fortinet FortiGate and Palo Alto,
among others (check your model and release in the vendor's documentation). `acxelin-qipvpn kme` is such a key server. Run one at
each site, beside its gateways, and point each gateway at its own site's server; the tunnels stay the gateways' own.

```
acxelin-qipvpn ca issue site kme-hq.acme.example --dir pki --out kme
acxelin-qipvpn kme --config /etc/acxelin-vpn/kme.toml
```

`config/kme.toml` explains every setting. `saes` lists this site's gateways by SAE ID, which is the common name of the client
certificate each gateway presents; `sae_ca` is the CA that signed those certificates, and `tls_cert` is the certificate the
gateways see, usually from the same classical PKI. Each `[[kme.peer]]` is another site's key server and the gateways behind it;
one side of each pair gives `keyring` and dials.

Every `rotate_minutes` the two servers agree a new shared secret over post-quantum mutual TLS (hybrid ML-KEM, ML-DSA
certificates from your CA, checked against the CRL), and keep the last four. A gateway asks its server for keys for a gateway at
the other site and sends only the key IDs in its IKE exchange; the other gateway asks its own server for the same IDs. Each key
is derived with HKDF-SHA384 from the secret its ID names and both gateways' SAE IDs, and each ID is handed out once at each site.

This is post-quantum key delivery through the QKD interface, not quantum key distribution. The link between a gateway and its
own key server uses whatever TLS the gateway speaks (TLS 1.2 or 1.3, usually with classical certificates): keep it on the site's
own network, as you would a QKD key server.

**What has and has not been tested.** A conformance test drives the key server as ETSI GS QKD 014 V1.1.1's client does: Get
status, Get key and Get key with key IDs, each by GET and by POST, over TLS 1.2 and 1.3 with a client certificate, every response
checked against the standard's data formats, and the errors 400, 401 and 503 with the standard's JSON error body (a mandatory
extension it cannot honour is refused, not ignored). It has **not** been tried with a Juniper, Fortinet or Palo Alto gateway, on
their hardware or their virtual appliances. Vendors differ in what they do around the standard, so before production an engineer
should check, on site, with the gateway's own model and release:

1. The gateway's TLS to the key server: which TLS versions, cipher suites and certificate key types it offers, and whether it
   sends a client certificate whose common name is the SAE ID you put in `saes` (some vendors use another field or a
   configured name). The key server's own certificate must have the name or address the gateway dials in its SAN.
2. Which calls it makes: GET or POST, which `size` (bits) and `number` it asks for, and whether it sends `extension_mandatory`
   (refused here), `additional_slave_SAE_IDs` (refused: `max_SAE_ID_count` is 0) or a path prefix other than `/api/v1/keys/`.
3. The key IDs it carries in IKE: that the peer gateway asks the other site's server for exactly those IDs, with `dec_keys`, and
   that each ID is asked for once (a second request is refused with 400).
4. What it does with an error or no keys yet (503): whether it retries, falls back to its normal IKE keys, or drops the tunnel,
   and that rekeying after `rotate_minutes` and after a key server restart works.
5. That both gateways end up with the same key: the tunnel comes up and carries traffic, and the key server logs show the keys
   delivered (`kme` logs every refusal with its reason).

Send us what you find, and the vendor's request and response logs if anything is refused.

## 10. When something goes wrong

| You see | What it means | What to do |
|---|---|---|
| `this machine's OpenSSL ... is too old` | The key agreement needs OpenSSL 3.5 or newer. | Install it (section 2), or use the gateway image or the desktop installers, which include it. |
| `cannot reach charon at unix:///var/run/charon.vici` | strongSwan is not running, or `vici` points elsewhere. | Start `strongswan-pqc`, or use the gateway image, which starts it. |
| `ML-KEM key exchanges: none` from `check` | strongSwan was built without OpenSSL 3.5 or its `ml` plugin. | Use strongSwan 6.0.2+ built as in `deploy/Dockerfile`. |
| `charon did not start; run the container with --network host --cap-add NET_ADMIN` | The container cannot reach the host's IPsec. | Add both options. |
| A tunnel stays `CONNECTING` | The key agreement port or IPsec's UDP 500 and 4500 are blocked, or the names in the configuration differ from the certificates. | Open the ports; `name` must equal the certificate's name. `doctor --config` checks the files. |
| **Not protected** with `revoked` in the app | This computer's certificate was revoked. | Ask the administrator for a new invitation. |
| Every peer is refused after a week | The CRL has expired, and the VPN fails closed. | Run `acxelin-qipvpn ca maintain --dir pki` now, and schedule it daily. |
| A peer shows `in_grace` in `/status`, or the log says `running on its last keys under the outage grace` | Key agreement with it has stopped, and `outage_grace_minutes` is keeping it up on its last keys. It will be cut when the grace ends. | Find out why key agreement stopped: the key agreement service on port 7443, the network between the two sides, or the CA's CRL. Everything returns to normal at the next key agreement. |
| `stopped renewing its key; the outage grace does not apply because the CRL cannot be used` | The CRL is missing, damaged or expired, so nothing shows the silent peer is not revoked. | Run `acxelin-qipvpn ca maintain --dir pki` and make sure the gateway has the new CRL. |
| `The CA key is locked` in the console | The console restarted and forgot the passphrase. | Enter the passphrase again. |
| `doctor` exits 2 | A check failed. | The line marked `FAIL` names the problem and the fix. |
| `would run code with administrator rights that an ordinary user can change` | The tray was started from a copy installed for one user. | Use the Windows Setup, the Linux package, or a copy an administrator installed under `/opt` (section 3). |

### Exit codes

`doctor` exits 0 when everything passes, 1 on warnings with `--strict`, 2 when a check fails, and 3 when this machine cannot run Acxelin QIPVPN. `status` exits 0 only when protected. Other commands exit 1 with one line on stderr when they fail.

## 11. Questions

**Is OpenVPN itself post-quantum?** OpenVPN 2.7 with OpenSSL 3.5 is: the gateway admits ML-KEM key exchange only (ML-KEM-1024 first, hybrid ML-KEM for older computers, never a classical group) and ML-DSA certificates, and the data-channel keys come from that TLS 1.3 session.

**Do phones work?** Not yet. Phones and the IKEv2 clients built into operating systems cannot do the post-quantum key agreement.

**Can I keep my existing strongSwan?** Yes, if it is 6.0.2 or newer and built against OpenSSL 3.5. `acxelin-qipvpn check` says whether it offers ML-KEM.

**How fast does a revocation take effect?** At the gateway, within 15 seconds when it reads the CRL file, for sites and people alike, plus up to `crl_every` seconds (60 by default) where it fetches the CRL with `crl_url`. The person's own app and `status` say so as soon as OpenVPN reconnects, moments after the gateway cuts it off. Section 5 has the measured times.

**Does it contact the internet?** Only the addresses you configure: peers, gateways, the enrollment service and a `crl_url`. It never contacts Acxelin Quantum.

**Does it need any other Acxelin product?** No. It installs and runs on its own, from its own release folder.

## 12. Limits

- A peer with `classical_fallback` may run a classical tunnel, which is NOT QUANTUM SAFE; the site is quantum safe only for the peers that negotiated hybrid ML-KEM.
- People's computers need OpenVPN 2.7 or newer built with OpenSSL 3.5 (included with the Windows Setup, installed separately on macOS and Linux); older builds cannot do ML-KEM.
- IKE does not sign with ML-DSA certificates: strongSwan 6.1 cannot load them (checked with `deploy/mldsa_ike_check.py`). IKE authenticates with a PSK, and mixes in a PPK, both derived from ML-DSA mutual TLS between the gateways.
- Phones are not supported.
- The desktop installers are not code-signed yet.
- **macOS: the tray cannot start the VPN service from the Applications folder.** An app you drag there belongs to you, and any
  administrator account can rename or replace an app in that folder, so starting it with administrator rights would let other
  software running as you become the administrator. The tray refuses and says so. On a Mac, start the service yourself in
  Terminal with `sudo acxelin-qipvpn app`, which serves the same window in your browser (section 7). A proper fix needs a separately
  installed, root-owned helper, which is not built yet.
- The outage grace (section 8) keeps sites connected on their last keys for up to the time you set, at most 24 hours. It never outlasts the CRL, and a certificate revoked while the new CRL cannot reach the gateway stays connected until the CRL arrives or the cap ends.
- A revoked site or person keeps access until their gateway has the new CRL: up to 15 seconds, plus `crl_every` when it is fetched.
- The tunnels have been tested in Linux network namespaces and on GitHub's Windows and macOS runners, not on your network. Test on your own laptops and gateways before a wide rollout.
