# Changelog

## Unreleased

- Easier setup, running and invitations: added `acxelin-qipvpn serve` to start the EST enrollment service and OpenVPN gateway together from one `gateway.toml` (auto-detected from `./acxelin-vpn`, `.`, console home or `/etc/acxelin-vpn`); `acxelin-qipvpn invite alice [bob ...]` now auto-reads `gateway.toml` so no flags are needed, supports inviting multiple people at once with `--out-dir`, and prints ready-to-send recipient instructions; `acxelin-qipvpn console` auto-detects `./acxelin-vpn/pki` and `/var/lib/acxelin-vpn/ca`; the console People tab supports comma-separated batch invitations (downloaded as a zip) plus one-click Copy instructions and Draft email buttons (no tokens in URLs). No wire or file format changes; no upgrade action required.

## 2.2.0

- Renamed: Acxelin QVPN is now **Acxelin QIPVPN**. The command and package are `acxelin-qipvpn`; `acxelin-qvpn` (2.1) and
  `acxelin-vpn` (1.x) still run and say so on stderr. Release tags are `qipvpn-vX.Y.Z`, downloads
  `acxelin-qipvpn-2.2.0-wheelhouse.tar.gz` and `Acxelin-QIPVPN-2.2.0-Setup.exe`, the image `ghcr.io/acxelinquantum/acxelin-qipvpn`.
  Nothing on the wire or on disk changes: invitations, profiles, `gateway.toml`, folders (`~/.acxelin-vpn`, `/etc/acxelin-vpn`),
  systemd unit names, the Windows firewall rules and the `Acxelin VPN` app file names are as before, so 2.1 and 2.2 work
  together on either side. Upgrade steps:
  1. `acxelin-qvpn update` on 2.1 finds this release (it is also published as `qvpn-v2.2.0`) and installs it in place; or run
     the 2.2 installer, which replaces the 2.1 copy. The Windows Setup upgrades the app in place and renames its Start menu entry.
  2. Change scripts and scheduled jobs that call `acxelin-qvpn` to `acxelin-qipvpn` when convenient; the old name keeps working
     through 2.x. Containers: pull `ghcr.io/acxelinquantum/acxelin-qipvpn` instead of `acxelin-qvpn`.
  3. Watch for `qipvpn-v` releases from now on.
- Needs acxelin-core 2.1.1 or later.
- Linux/macOS installer: use an older supported Python when the newest one cannot create a virtual environment. No upgrade action required.
- An invitation for a gateway reached by IP address also carries the name on the gateway's certificate
  (`--server-name`), so the joining computer checks the right name; removing the command-line copy on Windows no longer
  removes the desktop app's start-at-login entry.
- Settings has an **Appearance** choice (Automatic, Light or Dark) with acxelin-core 2.1.1 or later. Nothing to do when upgrading.
- Console: the People table drops the Traffic and Key renewed columns, which OpenVPN never filled, and shows each connection's key exchange (with CNSA 2.0 marked); Revoke and Remove are set apart; copied commands confirm with a pulse. The VPN window crossfades its shield when the state changes and pulses once when protected; nothing moves with reduced motion. Nothing to do when upgrading.
- Console, desktop, CLI and manual: the console now removes `ACXELIN_VPN_CA_PASSPHRASE` from the process environment after reading it (so the browser it opens cannot inherit it); headless `console` prints the non-ticket address and `console link` command, and `console link` off a terminal exits non-zero; console and desktop update checks watch `qipvpn-v` releases; `ca init`/`issue`/`maintain`/`list` reject non-positive `--days`/`--renew-within`/`--expiring`; `status` handles a damaged laptop status file cleanly; CLI help and `docs/manual.md` reference standalone `acxelin-qcertificate` (instead of removed `acxelin-qguard ca`), Windows `install.cmd` and bundled OpenSSL 3.5. No upgrade action required.
- Console: run with sudo on `setup --gateway`'s CA (as its first run says), it now gives the files it writes back to the CA's
  service user, as `invite` and `ca` already did; before, the first invitation made the enrollment service unable to read its
  tokens, so every invitation failed. No upgrade action required; if enrollment already fails this way, run
  `sudo chown -R acxelin: /var/lib/acxelin-vpn/ca`.
- Per-user access: a branch site (`[openvpn.sites]`) listed in `[openvpn.access]` is now limited for the hosts behind it too, not
  only for its own tunnel address. Run `acxelin-qipvpn access rules` again if you load the rules yourself.
- Invitations are made only for certificate names the gateway admits (up to 64 letters, digits, `.`, `-`, `_` and `@`, starting
  with a letter or digit); before, `invite` and the console made invitations for names such as `bob smith` or `-alice` that
  enrolled and were then always refused. An invitation without a valid expiry time is refused in words instead of a traceback.
- `setup` checks the gateway it will write before writing anything, so a route, pool or name the gateway refuses no longer
  leaves a half-made gateway that needs `--force`; a route written with host bits (`192.168.10.1/24`) is written as its network.
- The VPN window and tray: Disconnect and Quit stop OpenVPN at once (they waited 15 seconds first, so the tray reported a time-out);
  a disconnect while OpenVPN was restarting no longer leaves it running; an invitation opened without a file name stays in the
  VPN folder; the window's lock file is never opened through a link (it runs as root from the person's folder on Linux and macOS).
- The Windows kill switch restores a profile whose outbound default was Allow as Allow (it restored NotConfigured).
- Sites: cutting a peer no longer unloads the keys of another peer whose name starts with that peer's name and a dash
  (`branch` and `branch-2`). The gateway's `/status` no longer fails now and then while people connect or disconnect.
- `evidence` and `access` refuse a 1.x `[wireguard]` gateway file with what to do, as `gateway` and `doctor` do.
- Installers: reinstalling on Windows with `ACXELIN_OPENSSL` set removes any stale `.exe` launcher that would shadow the `.cmd` wrapper; falling back from optional extras prints a notice instead of dropping them silently; `install.sh --uninstall` stops running consoles/apps before removing the install folder. No upgrade action required.

## 2.1.0

From the customer-journey audit (QVPN 2.0 on Ubuntu with new users). No wire or file format changes: 2.0 gateways, computers,
invitations, profiles and `gateway.toml` files keep working with 2.1 on either side.

- Fixed: the gateway labelled CNSA 2.0 connections "an unreported certificate and an unreported key exchange: quantum-safe but
  not CNSA 2.0" (and `cnsa2: false` in status and metrics) when OpenVPN's management event arrived before its log line about the
  handshake, mostly on reconnects. A connection is now labelled once that line is read, for up to 5 seconds, and only then
  reported as not CNSA 2.0 if it never comes; status shows `cnsa2: null` meanwhile and metrics count it in neither series. The
  log reader also reads OpenVPN 2.7's `key agreement:` form and a peer prefixed with its name (`alice/203.0.113.5:50000`). With
  `cnsa2_only = true` every connection is CNSA 2.0, since OpenSSL admits nothing else.
- The console has a guided first run on acxelin-core's first-run steps, on the People tab: **Set up your gateway** (writes the
  gateway's certificate and checked `gateway.toml` next to the console's CA, `POST /api/gateway/setup`; on Linux it also shows
  the `setup --gateway` command with a Copy button, since starting services needs root), **Invite the first person** (done once
  an invitation is made or a person has a certificate) and **See them connect** (done when a gateway the console reads shows
  someone connected). Each step is done when its result can be seen, never because the page says so; progress survives a
  restart; the run closes itself when done, and Settings (a new tab) has **Show getting started again**. A console whose CA
  already has people starts with it closed. The console also reads `/etc/acxelin-vpn/gateway.toml` when it is opened on
  `setup --gateway`'s CA (`--ca /var/lib/acxelin-vpn/ca`).
- `setup NAME --gateway [--route CIDR ...]`, as root on Linux: the CA in `/var/lib/acxelin-vpn/ca` (key encrypted, passphrase in
  `/etc/acxelin-vpn/ca.env`, root only), the gateway's and enrollment service's certificates and `gateway.toml` in
  `/etc/acxelin-vpn`, the program in `/opt/acxelin-vpn`, the `acxelin` user, IP forwarding when there are routes, and the
  shipped units installed and started (`acxelin-vpn-enroll`, `acxelin-vpn-openvpn`, `acxelin-vpn-ca-maintain.timer`); it
  prints the first `invite` command. Without root it prints the command to run; off Linux it says so. An existing gateway is
  not replaced without `--force`, which keeps the CA. Plain `setup` is unchanged. The units now ship inside the package too.
- `join` on Linux holds the tunnel as the app does and prints one line when protected, with the key exchange, the gateway's
  certificate and whether it is CNSA 2.0; OpenVPN's own log only with `-v`. A refusal ends it with words and exit code 1.
- `status` finds a tunnel held by `join` or by the app running as root, from any account: both keep a status file (no secrets)
  in `/run/acxelin-vpn` (`%ProgramData%\Acxelin\vpn` on Windows), refreshed every 10 seconds.
- Where QVPN says to use sudo, it prints the command's absolute path (`sudo /home/you/.local/bin/acxelin-qvpn join ...`): sudo's
  `secure_path` does not include a per-user install. "Start here" now leads with `doctor` and `setup NAME --gateway`, not `ca init`.
- `doctor --gateway` (implied by an `[openvpn]` `--config`) checks that the machine can be the gateway: OpenVPN 2.7 built with
  OpenSSL 3.5 or newer, `/dev/net/tun`, IP forwarding, and UDP 1194 and TCP 9443 free or held by the running services.
- Same-name devices: the gateway logs which name was replaced, from which address, by which, and that two devices sharing one
  identity keep replacing each other; status shows `replaced_another_device` and the access history a `replaced` entry. When a
  new invitation for the same name has been redeemed, a gateway that can read the CA's `index.json` refuses the older
  certificate (`AUTH_FAILED,replaced`), and that computer's app says why and stops retrying.
- Running `acxelin-qvpn app` again right after Ctrl+C waits for the stopping window instead of failing with "the connection was
  reset by the other side"; after 20 seconds it says the old one may still be stopping.
- Generated configurations: `persist-key` is gone (OpenVPN 2.7 always keeps the key and logged it as deprecated) and the client
  profile has `auth-nocache`. `join`, the app and the window name an OpenVPN older than 2.7 and say how to install 2.7 on this
  system, including OpenVPN's repository for Debian 13 and Ubuntu 24.04.
- `invite` and `ca` commands run as root on a CA folder owned by the service user give the files they wrote back to that user,
  so the enrollment service can still read its tokens; `invite` with sudo leaves the invitation file to the person who ran it.
- Docs: the manual says the Linux `.deb` is a separate download on the release page (not in the wheelhouse folder), with the
  wheelhouse route when it is missing.

Upgrade: install as before. On a gateway set up by hand, nothing changes. To move it to services, run
`sudo "$(command -v acxelin-qvpn)" setup NAME --gateway --route ...` on the gateway; it makes a new CA in
`/var/lib/acxelin-vpn/ca`, so either send everyone a new invitation, or copy your CA folder there first (owned by `acxelin`,
passphrase in `/etc/acxelin-vpn/ca.env` as `ACXELIN_VPN_CA_PASSPHRASE=...`) and the existing certificates keep working. After
each later upgrade run it again with `--force` to copy the new program to `/opt/acxelin-vpn`. Profiles written by 2.0 keep
`persist-key`; regenerate them with `openvpn-profile` (or reconnect in the app) to drop the warning.

## 2.0.0

CNSA 2.0 first. Remote access is OpenVPN only; site-to-site stays strongSwan IPsec, and 1.x sites keep working.

- `acxelin-qvpn update` installs the newest release: it downloads the release's wheelhouse from GitHub, checks Acxelin's ML-DSA-87 signature (`.sig`) and every file against `SHA256SUMS`, and runs its installer; a release without a valid signature is refused. `--check` only reports. The console shows "Update available" with an Update button, after looking at most once a day (one GET to api.github.com, cached in its home folder); `ACXELIN_NO_UPDATE_CHECK=1` turns that off. The Acxelin QVPN app shows it in its tray menu (the desktop Setup opens its release page).
  Upgrade: the first update to this version is made from its release folder as before; later ones can use `update`.
- Installing: double-click `install.cmd` on Windows (no execution-policy step). The installer picks the newest Python from 3.11 to 3.14 and gives the one `winget` command when there is none, checks that the environment was made (on Linux, says which `python3.X-venv` package to add), installs the same optional parts from a checkout as from a release folder, closes a running console or app before replacing it, and adds QVPN Console and the Acxelin QVPN app to the Start menu (Applications on macOS, the application list on Linux). Uninstalling removes them, and takes the bin folder off PATH once it is empty. The command wrappers name `%LOCALAPPDATA%` instead of a fixed path, so user names outside the console's code page work.
- Windows: the release folder brings OpenSSL 3.5, and the installer puts it next to the product; nothing to set.
- The release folder and the installer include the desktop app (`[desktop]`); messages that said `pip install "acxelin-qvpn[...]"` now say to run the installer again.
- WireGuard remote access is removed. A 1.x WireGuard invitation is refused by `join` and the app, and a `[wireguard]` gateway
  file by `gateway` and `doctor`, each in one sentence that says what to do (below). The WireGuard key agreement label, the
  `connect` and `install` commands, `invite --transport` and `--keep-minutes`, and the gateway image's and the Linux package's
  `wireguard-tools` are gone; `uninstall` still removes the boot service a 1.x client installed.
- OpenVPN is the remote-access gateway (`[openvpn]`, what `setup` makes): TLS 1.3 with ML-KEM-1024, ML-DSA-87 certificates from
  the VPN's CA, TLS_AES_256_GCM_SHA384 and an AES-256-GCM data channel. The gateway decides every connection itself (allowed
  people, a stable address each, routes and access rules) over OpenVPN's password-protected management interface, cuts off a
  revoked certificate within `crl_every` seconds, refuses everyone while its CRL cannot be used, and reports each connection
  as CNSA 2.0 or not. Computers enrolled by 1.x (ML-DSA-65) still connect; `cnsa2_only = true` admits ML-KEM-1024 and ML-DSA-87
  alone. systemd runs it as `acxelin-vpn-openvpn.service` (it replaces `acxelin-vpn-wireguard.service`).
- `invite` makes OpenVPN invitations; the gateway's name is the host of `--gateway`, or `--server-name` when its certificate has
  another name. `join` connects with OpenVPN on Linux and writes a profile for OpenVPN GUI (Windows) or Tunnelblick (macOS)
  elsewhere; `openvpn-profile` writes one for an enrolled computer.
- The console's People tab asks one thing, the name people's computers reach the gateway by. A gateway made by `setup` next to
  the CA is read by itself, with nothing to type. Settings saved by 1.x (a WireGuard gateway) no longer count: the tab asks for
  the OpenVPN gateway's name before it invites anyone.
- The console's Sites tab walks a first-time administrator through connecting two sites: **Connect two offices** issues
  both gateways' site certificates from the console's CA and downloads one zip with a folder for each gateway (its
  `site.toml` with the CNSA 2.0 profile `cnsa2-rfc9370`, certificate chain, key, CA and CRL); then how to start each
  gateway, and adding it by its status address. Steps show what is done and what is next; a gateway that does not answer, or
  a tunnel that is not up, says what to check. Every field says what it needs. The zip holds both private keys: copy each
  folder only to its gateway.
- Fixed: a revocation message speaks of the person's connection, and `console.run()` defaults to 8901, as the command does
  (it said 8900, QReadiness's port).
- `install.sh` (Linux, macOS) now closes a console or app still running from the old install before replacing it, as
  `install.ps1` does on Windows; a test reinstalls over a running console and checks it stopped and its settings stayed.
- Fixed: `acxelin-qvpn desktop --launcher` failed on a Windows account without a Start menu Programs folder; it now creates
  that folder (and `~/Applications` on macOS, `~/.local/share/applications` on Linux) first.
- Under the full-tunnel kill switch, OpenVPN's restarts connect to the gateway addresses resolved before the kill switch went
  on (`remote ADDRESS PORT`, the same addresses the kill switch lets through), so a reconnect never needs DNS;
  `verify-x509-name` still pins the gateway's certificate name.
- The console opens the one already running instead of failing, and moves to a free port when another program holds
  its own.
- The desktop app (tray and VPN window) runs this computer's OpenVPN 2.7 (the OpenVPN installer on Windows, Tunnelblick or
  Homebrew on macOS, the distribution's on Linux), restarts it when it stops, renews the computer's certificate within 30 days
  of its end, shows the key exchange, certificate and whether the connection is CNSA 2.0, and says so when the gateway refuses
  the computer (revoked, not allowed). Full-tunnel connections get a kill switch on Linux, macOS and Windows (Windows Firewall),
  resolved once so a blocked DNS cannot stop it, and its changes go in the computer's audit log. Disconnecting asks OpenVPN to
  stop, so it removes its routes and address, and the gateway pushes `topology subnet` and `route-gateway`, without which a real
  adapter would not come up. The app's states are Protected, Connecting, Not protected and Disconnected (Degraded was
  WireGuard's). `acxelin-qvpn disconnect` disconnects the running window or tray and lifts the kill switch.
- The Windows Setup includes OpenVPN 2.7.9: OpenVPN's own installer (`OpenVPN-2.7.9-I002-amd64.msi`, unchanged, signed by
  OpenVPN Inc., pinned by SHA-256 in `packaging/build.py`), which it runs silently with OpenVPN, its service and its drivers
  (`ADDLOCAL=OpenVPN,Drivers,Drivers.OvpnDco,Drivers.TAPWindows6`) only when OpenVPN 2.7 or newer is missing, after a page that
  says so. OpenVPN's licence (GPLv2) and a written source offer are installed in the `OpenVPN` folder. Removing QVPN leaves
  OpenVPN installed. `doctor` and the app say on Windows that OpenVPN comes with the Setup. The macOS disk image and the Linux
  package do not include it; the Linux package now depends on `openvpn (>= 2.7)` (Ubuntu 26.04, or OpenVPN's own repository
  on Debian 13 and Ubuntu 24.04).
  Upgrade: nothing to do; a computer that already has OpenVPN 2.7 keeps it, and one with 2.6 is upgraded by OpenVPN's installer.
- Site key agreement puts CNSA 2.0 first: two 2.0 gateways agree ML-KEM-1024, ML-DSA-87 and AES-256; a 1.x gateway still
  agrees a hybrid ML-KEM group. Sites with a CNSA 2.0 profile on every peer keep admitting CNSA 2.0 alone. A site's status now
  reports each peer's last key agreement (`key_agreement`: group, certificate, cipher, `cnsa2`), and the log says when it was not
  CNSA 2.0. Tested against the released 1.3.0 in both directions (X25519MLKEM768 or SecP384r1MLKEM1024 with ML-DSA-65).
- `setup --ca DIR` uses an existing certificate authority, such as QGuard's QCertificate folder (both use acxelin-core's CA
  format), instead of making `pki`; `ca`, `invite` and `console --ca` take the same folder. The two products then share one
  revocation list and one passphrase; list the gateway's `users` so QGuard's client certificates are not admitted (manual,
  "Using your QCertificate authority").
- `kme` (ETSI GS QKD 014) is checked by a conformance test that drives it as the standard's client does. Two mismatches it
  found are fixed: a request with `extension_mandatory` is refused with 400 and the unsupported names in `details` (it was
  ignored), and a GET `enc_keys` whose `number` or `size` is not a whole number is refused with 400 (it fell back to the
  default). Not yet tried with Juniper, Fortinet or Palo Alto gateways; the manual lists what to check on site.
- `ca issue` makes ML-DSA-87 certificates by default (was ML-DSA-65); existing certificates keep working.
- Invitations accept the CA's SHA-384 fingerprint (core 2.0) as well as the SHA-256 one in 1.x invitations.
- The gateway image includes OpenVPN 2.7.9, built from its pinned release tarball against the image's OpenSSL 3.5 (Debian 13's
  package is 2.6); the image build fails unless it reports 2.7 with OpenSSL 3.5 or newer. Requires acxelin-core 2.0.

### Upgrade from 1.x

Sites need nothing beyond the new release. For remote access, which was WireGuard in 1.x:

1. On the gateway machine, run `acxelin-qvpn setup` for an OpenVPN gateway, pointing `--dir` at a folder whose `pki` is your
   existing certificate authority, so people's certificates stay valid. Open UDP 1194.
2. Start it (`acxelin-qvpn gateway --config gateway.toml`, or enable `acxelin-vpn-openvpn.service`), and stop and remove the
   1.x WireGuard gateway and its `acxelin-vpn-wireguard.service`.
3. Send everyone a new invitation (`acxelin-qvpn invite`, or the console's People tab after giving it the OpenVPN gateway's
   name). Each person installs OpenVPN 2.7 and opens the invitation in the Acxelin QVPN app. On a computer where the 1.x client
   ran as a boot service, `acxelin-qvpn uninstall` removes it.
4. Computers enrolled by 1.x show as not CNSA 2.0 in the console. When everyone shows CNSA 2.0, set `cnsa2_only = true`.

## 1.4.0

- Fixed: `setup` writes the remote-access gateway on 7444 with its status on 9102, as the manual, the example settings and the
  console say; it used 7443 and 9101, the site-to-site ports, so it clashed on a machine that also runs a site. Gateways set up
  earlier keep their settings. The gateway's systemd unit makes `/var/lib/acxelin-vpn` again, the folder its settings write to.
- Fixed: with someone connected, the People table no longer runs past its area, which hid the **Revoke** button. "Since" now sits under the Connected pill, and traffic shows ↓ and ↑ on two lines.
- Console, People: invitations not used yet are listed with when they were made, and **Cancel** makes one unusable (its one-time
  token is spent in the CA's `tokens.json`, marked `cancelled`, so the enrollment service refuses it). The gateway field suggests
  port 7444, the WireGuard gateway's, and says 7443 is the site-to-site port.
- Console, Sites: **Revoke site** revokes a peer site's certificate with the console's CA (the same revocation as `ca revoke`), and a
  revoked site shows **Revoked** even after its tunnel is gone. **Remove** and both revokes ask once more; an unconfirmed click
  lapses after 6 seconds and says so.
- Console, Health: advice for the administrator's machine only (no WireGuard, IPsec or desktop-app advice there), every problem says
  what to do, and the CA folder is shown. `doctor` fits its advice to what it checks (a CA folder: the administrator's machine; a
  configuration: a gateway), never suggests pip to a desktop-installer copy, and its summary counts every line it prints. Exit codes
  are unchanged.
- The command line keeps `./pki` as its default CA folder. When `./pki` is not there and the console has a CA, `ca` and `invite`
  commands say where the console's CA is and to add `--dir`; `ca init` says when it makes a second CA.
- The desktop app: its header says Acxelin QVPN; opened without a launch address it shows "Open Acxelin QVPN from its tray icon"
  instead of a set-up screen; a file that is not an invitation gets a message that stays. A new device key's passphrase needs at
  least 8 characters, in the app and in `join`, checked before the one-time invitation is used.
- A revoked laptop stops asking the gateway and says to ask for a new invitation; "traffic stays blocked" is said only for a full
  tunnel. Connection and enrollment failures name the address tried. `status` reports a window started with `app --no-apply`.
- One statement of revocation timing everywhere: the gateway within 15 seconds (plus `crl_every` with `crl_url`); the person's app
  and `status` at the next key renewal, within 2 minutes.
- The systemd units run `/opt/acxelin-vpn/bin/acxelin-qvpn`; unit names and folders are unchanged. `ca issue --help` says a
  `server` certificate is for the WireGuard gateway or the enrollment service.
- Docs: build the gateway image yourself; the published image cannot be pulled yet.

## 1.3.0

- Renamed: Acxelin VPN is now Acxelin QVPN. The command and package are `acxelin-qvpn`; `acxelin-vpn` still works through 1.x and says so on
  stderr. Release tags are `qvpn-vX.Y.Z`, downloads `acxelin-qvpn-1.3.0-wheelhouse.tar.gz`, the image `ghcr.io/acxelinquantum/acxelin-qvpn`.
  The desktop app keeps its file names (`Acxelin VPN.exe`, `Acxelin VPN.app`, the `acxelin-vpn` .deb) so an upgrade replaces it; its window, tray and shortcuts say Acxelin QVPN. Data folders, settings files, service names and every output format are unchanged.

## 1.2.0

- `acxelin-vpn kme`: a key server for gateways that ask for keys over ETSI GS QKD 014 (Juniper SRX and MX, Fortinet FortiGate,
  Palo Alto and others). The key servers of two sites agree a new shared secret over post-quantum mutual TLS every
  `rotate_minutes`; a gateway gets keys by `enc_keys`, the gateway at the other site gets the same keys by ID with `dec_keys`,
  each once. Keys of 128 to 1024 bits, up to 16 per request. Tested with this product's own ETSI 014 client, not yet with a
  vendor's gateway. See the manual, "Keys for the gateways you already have".
- Fixed: a full-tunnel laptop renews its keys with DNS blocked by its kill switch; before, it used fresh name lookups and lost
  the tunnel for good when its DNS server was unreachable.
- Fixed: when the address pool is full, the address of someone not connected (revoked or gone) is reused, so people who left
  cannot keep the pool full; a laptop refused for a full pool is told so.
- Fixed: `config/gateway.toml` uses ports 7444 and 9102, so it runs beside the headquarters site (7443, 9101) as the manual
  describes; the manual's invitation uses 7444.
- Fixed: `doctor` no longer fails a gateway `setup` just made because its WireGuard key does not exist yet (it is created on
  first start); `setup` checks the pool, routes and DNS before writing anything; `rotate_minutes` is limited to 1440, the
  most a laptop accepts; a tunnel that stays silent after new keys is rebuilt instead of re-agreeing keys every 5 seconds.
- `evidence create` and `evidence verify`: one signed zip with a site's or gateway's build, configuration, `doctor`'s findings, certificates (public parts), its CBOM and what it reports while running (`--status`). Keys, passphrases and a partner's pre-shared keys never go in.

## 1.1.1

- New profile `cnsa2-rfc9370`, the form NSA's CNSA 2.0 FAQ (ver. 2.2, October 2026) gives for IKEv2: a P-384 exchange, then ML-KEM-1024 (RFC 9370), with AES-256-GCM and SHA-384. The older `cnsa2` (ML-KEM-1024 alone) is not NSA's IKEv2 form; it still loads and works unchanged in 1.x so running tunnels stay up, and the gateway warns at start. Move both gateways of a tunnel to `cnsa2-rfc9370` together: the two profiles do not negotiate with each other.

## 1.1.0

- On Windows the client waits until the tunnel service has loaded the gateway as its peer before it carries on. The service answers before it has applied its configuration, so a key set at once could find no peer (seen in CI as an empty `wg show`).
- Classical fallback for a partner gateway that cannot do hybrid ML-KEM: `classical_fallback = true` on that one `[[peer]]` (off by default, no site-wide form) with a static `fallback_psk_file` and an optional `fallback_ppk_file`. It offers hybrid ML-KEM first, then classical with the RFC 8784 PPK, then plain classical. Anything below hybrid is labelled NOT QUANTUM SAFE in the log, `/status` (`quantum_safe`, `tier`), the metrics (`acxelin_vpn_tunnel_quantum_safe`, `acxelin_vpn_tunnel_tier`), the CBOM (`acxelin:quantum-safe`) and the console. Every other peer's strongSwan configuration is unchanged byte for byte.
- **Behaviour change:** when a laptop's key renewal fails while its tunnel still works, it stays on its last key, shown as **Degraded** in the tray, the window and `status`, for at most `keep_minutes` (15 by default, 0 to 1440; set per person with `invite --keep-minutes` or per computer with `connect --keep-minutes`; 0 restores dropping at once). Before, it dropped a working tunnel within seconds. A revoked computer, or a gateway that cannot read its revocation list, is cut off at once; with a full tunnel, a timed-out agreement drops at once (the tunnel is dead). Client only: nothing on the wire changed; `keep_minutes` is an optional invitation field older apps ignore.
- Found in a first-time customer test: the commands `setup` prints quote paths with spaces, so they work when copied (a folder such as `C:\Users\First Last` broke them); `access` shows who is limited when no action is given; messages, comments and the manual no longer assume a person's gender.
- Per-user route sets: `[wireguard.access]` limits a person to some of the gateway's `routes`. The person is told only those networks, and a Linux gateway that manages its interface loads nftables rules that drop everything else from their tunnel address (forwarded traffic and traffic to the gateway itself) before they hear their address; if the rules cannot be loaded they are refused, and the gateway will not start without `nft`. `acxelin-vpn access show` and `access rules` show who is limited and print the rules for a firewall you run yourself. Changes apply while running; one whose rules cannot be loaded is not applied. People with no entry are unchanged. The refusal a laptop sees when the gateway says no now lists the usual reasons.

- A revoked laptop is told it was revoked on Windows too: the gateway now reads the laptop's request before it refuses, because closing with it unread makes Windows reset the connection and drop the refusal (the laptop saw "key agreement message missing").
- The tray's app window is opened through the owner-only launch page too, so no launch ticket is on any command line.
- Security: the console and `acxelin-vpn app` open the browser through an owner-only page, so the launch ticket is not on
  the browser's command line, where other users of the machine could read it.
- Security: everything a gateway sends that goes into the laptop's WireGuard configuration (address, routes, DNS, endpoint,
  rotation) is checked to be exactly what it claims to be. A newline there used to add a command that wg-quick runs as root, so
  whoever could answer as the gateway could run code on the laptop.
- Security: revoking a person in the console happens under the CA lock that renewals take, so a renewal racing the revocation
  cannot leave a valid certificate behind.
- Security: `sudo acxelin-vpn join` hands the device folder back to the person without following links planted in it; before,
  a link let a local user take ownership of any file.
- A key agreement message must arrive within 5 seconds in all, so peers that send a byte at a time cannot hold the key
  agreement service.
- A failed call to the QKD key server no longer ends a site's key agreement for good; it is retried like any other failure.
- Status and metrics on an address other than this machine's log a warning: they answer without a login and list every person.
- Security fix: the tray app and `acxelin-vpn install` no longer run code that an ordinary user can change with administrator
  rights. When the VPN was installed for one user (the default of `install.sh` and `install.ps1`, or `pip install --user`), the
  tray started the VPN service as root or administrator from that user's own Python and folders, and passed it the user's
  import path, and `acxelin-vpn install` made a boot service that ran them as root or SYSTEM. Anything running as that user
  could change those files, then wait for the administrator prompt or the next boot, and become the administrator. Now both
  refuse, and say why, unless the interpreter, every folder it imports from and the folder OpenSSL is loaded from can be
  written only by administrators; the elevated process and the boot service start with `-I`, so they ignore `PYTHONPATH`, the
  user-site folder and the current folder. Affected: every earlier release with the desktop app or `acxelin-vpn install`, when
  installed for one user. Also fixed: on Windows the elevated process took OpenSSL from `ACXELIN_OPENSSL` or `PATH`, which the
  user controls, so the Windows Setup was affected too (the packaged launcher now replaces `ACXELIN_OPENSSL` instead of keeping
  a value already set, and elevation needs it set); the Windows boot script moved from `ProgramData`, where users can make
  folders, to `Program Files` (run `acxelin-vpn install` again to move it). The Linux package (`/opt/acxelin-vpn`) installs
  where users cannot write. On macOS the tray no longer starts the service from Applications, which any administrator account
  can change: run `sudo acxelin-vpn app`. The Windows and macOS rules are checked by unit tests, not on those systems.
  `sudo acxelin-vpn app`, run by an administrator on purpose, is unchanged.
- Outage grace, opt-in: `outage_grace_minutes` (0 to 1440, default 0, which behaves exactly as before) in `[wireguard]` and on a
  site's `[[peer]]` keeps a person or peer that has stopped agreeing keys on its last keys for up to that long past the normal
  limit, instead of removing them after 6.5 minutes (remote access) or cutting the tunnel after three rotations plus two
  minutes (sites). The cap is hard; the grace applies only while the CRL is present, signed by your CA and not expired (it needs
  `crl`); revocation is checked first and is never delayed. `/status` and the metrics show who is in grace and for how long
  (`in_grace`, `acxelin_vpn_wireguard_client_in_grace`, `acxelin_vpn_tunnel_in_grace`, `events_total{event="grace_used"}`),
  and the log has one warning line on entering and one on leaving. A running gateway applies a changed value without a restart.
  Limits: for remote access the computer's own software still takes its tunnel down when its key agreement fails, and a gateway
  restart is not covered. Tested with stand-ins for `wg` and charon; `docs/outage-drill.md` and `tools/outage_drill.sh` are how
  to try it on two real machines (not yet run).
- A CRL file that disappears while the gateway or a site is running is now treated like any unusable CRL: laptops and peers that
  stopped renewing are still removed or cut. Before, the check failed with a file error and removed no one in that pass.
- `/status` of a site gains `in_grace` for every peer (false unless the outage grace is in use).
- `acxelin-vpn setup NAME`: a remote-access gateway in one step: the CA (or the existing one), the gateway's certificate, the
  CRL and a checked `gateway.toml`, then the commands that start enrollment and the gateway and invite the first person.
- Console, People: traffic, when each person's key was last renewed (and the last handshake), gateway uptime, and an access
  history from each gateway (connected, new device, refused and why, cut off, disconnected) beside the administrator's own
  actions. Gateways keep that history in an owner-only `audit.jsonl` next to their leases; key renewals are not logged.
- Site-to-site keys from quantum key distribution: with `qkd_kme` and the other `qkd_` settings in `[site]` and `qkd_sae_id`
  on a peer, a key from the site's QKD key server (ETSI GS QKD 014, over mutual TLS) is mixed into the IPsec PSK and PPK with
  HKDF-SHA384. It adds to the post-quantum keys and never replaces them; a missing QKD key stops the agreement instead of
  weakening it. Tested against a simulated key server, not real QKD hardware.
- A new invitation now replaces a revoked or expired device certificate, in `join` and in the app. Before, it was ignored once
  the device had a certificate.
- Laptops renew their own certificate within 30 days of its end, so they keep working past a year.
- Security: a gateway whose CRL cannot be used still removes laptops that stopped renewing their key. Before, they kept their
  last key until the CRL was fixed.
- Security: one person can no longer take over another's WireGuard key, and the service log of the desktop app never follows
  a link planted in its folder.
- A revoked laptop is told it was revoked (the app and `status` say so) instead of "key agreement message missing".
- A gateway whose `name` differs from its certificate refuses to start: the laptops would derive a different key.
- `acxelin-vpn disconnect` stops a running `join`, app or service instead of being undone at the next rotation.
- Under the kill switch, reconnecting uses the gateway's addresses resolved before DNS was blocked.
- Revoked people's addresses return to the pool; new `sites` subnets get routes on a live reload; the console uses `./pki`
  when it exists; a container without forwarding says to add `--sysctl net.ipv4.ip_forward=1`.

- A strict profile, `profile = "cnsa2"`: only the NSA's CNSA 2.0 suite. IKE and ESP use ML-KEM-1024 alone with AES-256-GCM
  and SHA-384, and the gateways' key agreement allows only ML-KEM-1024, ML-DSA-87 certificates and AES-256; a gateway whose
  certificate is not ML-DSA-87 refuses to start. Every peer of a site uses it or none. The CBOM lists the strict key agreement
  separately. Checked by unit tests; not yet run against strongSwan in the two-site test.
- Windows: `install.ps1` writes its command wrapper in the console code page, so a user name such as José keeps its
  path. ASCII turned it into `Jos?`.

## 1.0.2

- Console: create the certificate authority in the console instead of the command line. The People tab asks where
  invitations point first, before the invite form. Errors scroll into view.

## 1.0.1

- Windows: `install.ps1` no longer stops at Python's `>>>` prompt on computers with the `py` launcher (Python from
  python.org or the Microsoft Store). It passed `py` its `-3` one character at a time.

## 1.0.0

First release of Acxelin VPN.

- Site-to-site IPsec and WireGuard remote access, with the certificate authority commands the VPN needs:
  `ca init`, `issue`, `revoke`, `crl`, `maintain`, `list` and `serve` (the enrollment service invitations use).
- An administrator console for sites, people and health: see each tunnel and its algorithms, invite a person and download their
  invitation, see who is connected, and revoke someone.
- `acxelin-vpn inventory --cbom` writes the VPN's cryptography as a CycloneDX 1.6 CBOM, without any key or secret in it.
- The key agreement uses TLS 1.3 only, hybrid ML-KEM key exchange (X25519MLKEM768, SecP384r1MLKEM1024 or
  SecP256r1MLKEM768) and ML-DSA certificates.
- Deploys with the gateway Docker image (strongSwan 6.1, OpenSSL 3.5), systemd units, or the installers. The desktop app ships as
  a Windows Setup, a macOS disk image and a Linux package.
- `doctor --json`, for scripts and the installer check.
- The app and `status` say when the key was last renewed, warn in words when renewals stop, and count failed renewals.
- One audit log beside the CA for invitations and revocations from the console and the command line; the People tab merges in
  enrollments and renewals. Each laptop logs its own kill-switch changes.
- A full manual (`docs/manual.md`), shipped in the release folder with the README, licence, example settings and systemd units.
