# Threat model

## What Acxelin QIPVPN protects

Traffic between your sites, and between people's computers and your network, against an attacker who records it now and
decrypts it later with a quantum computer (harvest now, decrypt later), against one who sits in the middle of a key agreement,
and against one who holds a certificate you have revoked.

## What is tested

| Threat | Defence, and the test that shows it |
|---|---|
| Recording IPsec traffic to break it later | the IKE key exchange is hybrid ML-KEM, and a PPK from ML-DSA mutual TLS is mixed in (`test_vpn`, real tunnels in network namespaces in CI) |
| Recording remote-access traffic to break it later | OpenVPN's TLS 1.3 admits ML-KEM key exchange only (ML-KEM-1024 first, hybrid ML-KEM for 1.x computers, never a classical group) with ML-DSA certificates, and takes the data-channel keys from that session (`test_openvpn::test_the_server_puts_cnsa_first_and_never_offers_classical_key_exchange`, real tunnels on Linux, macOS and Windows in CI) |
| A man in the middle of the key agreement | TLS 1.3 with a hybrid ML-KEM group and ML-DSA certificates from your CA on both sides; a classical or wrong-role peer is refused |
| Replaying a key agreement | keys come from that session's TLS exporter, bound to both names and a fresh tag |
| A revoked site or person | no new keys or connections, and the tunnel or connection is cut within 15 seconds of the CRL reaching the gateway; an unusable CRL refuses everyone (`test_openvpn::test_a_revoked_certificate_is_refused_and_a_connected_one_is_cut_off`, `test_openvpn::test_a_crl_that_cannot_be_used_lets_nobody_in`) |
| Traffic leaking while a full tunnel is down | the kill switch blocks it, and on Linux it fails closed at every instant while its rules change: the new chain is in place before the old one goes (`test_vpn_platforms::test_linux_fails_closed_while_the_rules_change`). The macOS anchor is checked by what it writes and by pf itself in CI (`RealPfTest`); the Windows Firewall switch blocks and restores for real in CI (`test_openvpn_system`). Reinstalling over a running console is tested (`test_install::test_reinstalling_over_a_running_console_stops_it_and_keeps_its_settings`: the installer closes it, the new install answers, its CA and settings stay); no test yet installs over a running tunnel with the kill switch on |
| Secrets in an export | the CBOM records PSK and PPK type and size only; a test searches it for every key, token and passphrase as bytes, hex, base64 and PEM (`test_inventory`) |
| A web page attacking the console or the app window | loopback host names and same-origin requests only, no cookies, one-time launch links, lockout after ten wrong attempts (`test_console`, core console tests) |
| A user changing code that the VPN runs with administrator rights | the tray refuses to start anything as root or administrator unless the interpreter, every folder it imports from and the folder OpenSSL loads from can be written only by administrators, and what they start ignores `PYTHONPATH`, the user-site folder and the current folder; on Windows OpenSSL must come from a named folder, never `PATH` (`test_elevation`, `test_protected_location` in core) |
| An old gateway during an upgrade | the exporter labels and contexts are pinned, and both ends of one session derive the same keys (`test_agreement::test_labels_and_contexts_are_pinned`, `test_agreement::test_one_session_gives_both_sides_the_same_keys`). This pins today's constants; no test runs a gateway from the previous release against this one yet |
| A key agreement outage cutting every site, and the opt-in grace that rides it out being used to keep a revoked site connected | `outage_grace_minutes` is off by default and capped at 24 hours; the cap is hard however long the outage lasts (`test_vpn::test_the_cap_is_hard_however_long_the_control_plane_stays_away`); a peer revoked inside the grace is cut at the next pass (`test_vpn::test_a_peer_revoked_inside_the_grace_window_is_cut_at_the_next_pass`); a missing, damaged or expired CRL cancels it (`test_vpn::test_a_crl_that_cannot_be_used_cancels_the_grace`) |

## What is not covered

- **OpenVPN on people's computers** is installed separately and must be 2.7 or newer with OpenSSL 3.5; the app and `doctor` say so, but cannot vouch for the build.
- **The CA machine.** Whoever holds the CA key can issue certificates and join the VPN. Keep it encrypted, off the gateways.
- **Invitations in transit.** An invitation holds a one-time token for 24 hours. Send it through a channel you trust; whoever
  uses it first enrolls.
- **The computers themselves.** Malware on a laptop or gateway sees traffic before it is encrypted.
- **The outage grace** (`outage_grace_minutes`, off by default) keeps a silent site on keys older than designed. It does not make recorded traffic easier to decrypt without the old pre-shared key, and it never delays a revocation the gateway knows about, but a certificate revoked while the new CRL cannot reach the gateway stays connected until the CRL arrives or the cap ends. It ends when the CRL expires. Tested with a stand-in for charon, not through a real outage.
- **Phones** are not supported.
- **Validation on your network.** Tunnels were exercised in Linux network namespaces with strongSwan 6.1 and OpenSSL 3.5.9, and
  on GitHub's Windows and macOS runners, not on customer networks or hardware.
- **Running the VPN as root from a per-user install.** `sudo acxelin-qipvpn gateway` or `up`, started by an administrator, runs
  whatever that install contains with root's rights, and nothing stops it: install gateways as root under `/opt/acxelin-vpn`
  (the manual shows how), as the systemd units expect. The product's own elevation (the tray) is the part
  that refuses.
- **The elevation rules on Windows and macOS** are tested with their folder and ownership rules in unit tests, not on those
  systems. On Windows the rule is "inside Program Files or the Windows folder", a rule about default permissions: some folders
  there are writable by users, and a path that does not exist yet passes. On macOS the tray refuses to elevate at all from
  Applications, because any administrator account can rename an app there. Posix ACLs, mount options and network file systems
  are not checked. The check is made before the prompt, not again when the process starts.
