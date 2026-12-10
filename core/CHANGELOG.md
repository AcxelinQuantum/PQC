# Changelog

## 2.1.2

- CA `maintain`: after a certificate was renewed in place and the new one revoked (for example after a key compromise) while the old one was still valid, `maintain` issued a fresh key and certificate into that folder; a folder whose newest certificate is revoked is now left alone. A certificate signed from a request (CSR, EST, ACME) is no longer judged by a `cert.pem` in the current folder when deciding whether it is due. Nothing to do when upgrading.
- Console shell: motion and interaction rules every console shares. A short pulse confirms what just succeeded (`acxMotion.pulse`), a changed control label crossfades through a blur (`acxMotion.swap`), new results and alerts are revealed through a mask, opened details expand from where they were clicked, a wide table or the tabs give a little past their end and spring back, the sections around a form being filled recede slightly, primary buttons are 44 px targets and destructive ones (`.destructive`) are smaller and set apart, and rarely used options sit in `details.more`. Nothing moves with reduced motion. Nothing to do when upgrading.
- Windows: OpenSSL library discovery skips directories on `PATH` that cannot be listed (`PermissionError`/`OSError`) instead of crashing `doctor` and TLS handshakes.
- Consoles: `console link`, and a console starting on a busy port, sent the automation token from `console.token` to whatever
  program held the port, so another local user listening there first could take it and use the console. The console now first
  proves it holds the token (`POST /api/hello`, an HMAC bound to its own port, so it cannot be relayed from another port), and
  the token goes only to it. Upgrade step: restart any console started by an older release before using `console link` with it.
- `evidence verify` printed a traceback for a bundle whose files were changed inside the zip (a broken checksum or compressed
  data); it now reports the bundle as damaged. `evidence create --sign-key` with an encrypted key and no passphrase, or a
  passphrase for a plain key, says so instead of a traceback. Nothing to do when upgrading.

## 2.1.1

- Windows: making a secret owner-only in a folder whose name has letters outside the console's code page (`pki ü`) printed a
  UnicodeDecodeError traceback, because `icacls` answers in the OEM code page; it is now read that way.
- A refused handshake under `strict` names exactly what each policy accepts: an ML-KEM hybrid such as X25519MLKEM768 or pure
  ML-KEM-1024 for strict and transition, ML-KEM-1024 only for cnsa2.
- Consoles: a light or dark appearance can be chosen instead of following the system (`acxTheme` in the shell); the choice
  is kept in the browser's localStorage and holds no secret.
- Nothing to do when upgrading.

## 2.1.0

- `acxelin_core.firstrun`: a console's guided first run as numbered steps that each do real work. A step is done when the
  product can see its result, or when the product marks it after the work succeeded; the page cannot tick off a step whose
  result is observable. Progress is kept in `first-run.json` in the product's data folder, so a run resumes after a restart,
  and Settings reopens it. The page draws the steps with `acxFirstRun` from the shared shell script.
- A refused handshake under `strict` names ML-KEM-1024 as accepted, matching QGuard 2.1.

## 2.0.0

- Remote MCP: a flood of invalid tokens no longer locks out people already signed in. A token that passed introspection before is checked again once the 60-second budget is spent; only a token never seen before waits for the next minute. A malformed or slow identity-provider reply is an invalid token (401), never a 500, and a whole exchange has an 8-second deadline. The public metadata is served without checking a token, and a resource URL written with `:443` works.
- MCP refusals add `cooldown`, `scope_invalid` and `busy`, so an assistant is told what to do next. `RATE_LIMITED` says how many seconds to wait (`retry_after`), and a `Gate` can keep a separate `budget`.
- ALPN: `Context.set_alpn(protocols)` offers them (client) or agrees the first of them the client offers (server, none when it
  offers none of them); `Connection.alpn` is what was agreed. Nothing changes for contexts that do not call it.
- `update`: finds a product's newest GitHub release, checks at most once a day (cached; `ACXELIN_NO_UPDATE_CHECK=1` turns it off), and installs a release only when its archive carries a valid ML-DSA-87 signature by the release key in `assets/release-key.pem` and every file matches `SHA256SUMS`. Consoles take an `update.Notice` with `App.offer`, which adds the corner notice and its button.
- OpenSSL on Windows is also found in the program's own `openssl` folder (where the installers put the bundled copy) and in `C:\Program Files\OpenSSL-Win64\bin`, without `ACXELIN_OPENSSL`; a build whose version resource says it is older than 3.5 is passed over.

CNSA 2.0 first, with 1.x kept working:

- Consoles never stop on a busy port: a second start of the same console opens the running one (`AlreadyRunning`,
  `reopen`), another program on the port moves the console to a free one, recorded in `console.port` for `console link`.
  On Windows the port is held with SO_EXCLUSIVEADDRUSE: no other program can bind it and take the console's connections.
  On macOS consoles bind without SO_REUSEADDR, which there let a `--container` (0.0.0.0) console start on a port another
  loopback listener held and never receive its connections; it now stops with the busy port, as on Linux and Windows.
- TLS servers drain unread handshake records (at most 0.25 s and 64 KiB) before closing a failed handshake, as clients
  already did, so the refusal alert is not lost to a TCP reset on Windows.
- MCP: `Refused(reason)` gives a DENIED result a fixed `reason` (`unknown_id`, `out_of_scope`, `malformed`,
  `needs_approval`); other invalid input is `invalid`. Neither repeats the request.
- MCP: `Pager(key_file)` keeps its key in an owner-only file, so page cursors survive a server restart; a stale cursor is
  refused as `stale_cursor`. `Refused("malformed", expected=...)` lists the tool's declared fields.
- `CA.issue`, EST enrolment and re-enrolment make ML-DSA-87 keys unless another algorithm is asked for (was ML-DSA-65).
- EST puts CNSA 2.0 first: two 2.0 peers agree ML-KEM-1024, ML-DSA-87 and TLS_AES_256_GCM_SHA384. A 1.x client still
  enrols on a hybrid ML-KEM group. `est.serve(..., cnsa2_only=True)` admits CNSA 2.0 alone.
- New pins, tokens and records use SHA-384: the CA fingerprint (`est.fingerprint`), EST enrolment tokens, OIDC replay
  records, OCSP certificate IDs, MCP page cursors (HMAC-SHA384), remote MCP token records, and the console's
  `sha384-` Content-Security-Policy hash. A SHA-256 CA pin and EST tokens made by 1.x still work, with a warning for the pin.
- Evidence bundles are `acxelin-evidence/2`, with SHA-384 file digests. `acxelin-evidence/1` bundles still verify, with a
  note that an older release made them.
- Kept: passphrase-protected keys use PKCS#8 PBES2 with AES-256-CBC and a PBKDF2-HMAC-SHA256 PRF, the only PBES2
  choice `cryptography` offers; wheel RECORD hashes stay SHA-256 as the wheel format requires.

## 1.4.1

- Added optional MCP stdio setup, shared tool rate limits and auditing, bounded result pages, and labelled external text.
- Exposed the peer TLS handshake signature name and certificate rejection code through the OpenSSL binding.
- Added an HTTPS MCP resource server that checks externally issued OAuth tokens and isolates workspace access by subject.
  It refuses tokens whose `nbf` or `iat` is in the future, limits introspection per client address while still accepting
  recently introspected tokens, caps tool calls across workspaces, and refuses a group- or world-readable secret or key on POSIX.

## 1.4.0

- Fixed: a certificate's lifetime is exact. Issuing read the clock twice, so a 24-hour certificate could come out a second short.
- For the product rework:
  - `tls.public_roots` writes the public authorities this computer trusts, including Ubuntu's one-file-per-authority folder.
  - Servers count a client's "certificate not trusted" alert as `client_distrusts_certificate`.
  - `http.explain` and `openssl.not_found` say what to do next (a port in use, a reserved port, installing OpenSSL on Windows or macOS).
  - EST tokens can be listed and cancelled.

## 1.3.0

- Fixed: `CA.renew` refuses a certificate signed from a request (CSR, EST, ACME) unless given `out`, since its key is with
  whoever asked for it, and refuses a CA certificate. `expiring(current=True)` counts only the newest certificate per folder
  and leaves out expired ones; the VPN's `doctor` uses it, so a renewed certificate is no longer reported as expiring.
- Fixed: a refused `localhost` connection reports the refusal on machines without IPv6; `explain` reads the socket error inside
  a urllib error; an OpenSSL folder whose libssl does not match its libcrypto is reported in words, not as a traceback.
- `acxelin_core.evidence`: evidence bundles. A zip whose `manifest.json` lists every file with its SHA-256, optionally signed with an ML-DSA key (`manifest.sig`, `signer.pem`); `verify` reads it in memory without unpacking, and reports any changed, added or removed file, a bad signature, or a signer that does not chain to the given CA. A part holding a private key is refused. `installed()` checks an installed distribution's files against its wheel's RECORD.

## 1.2.0

- Found in a first-time customer test: a passphrase typed where a serial goes is no longer repeated in the error; a misspelled setting names the one that was probably meant; a client whose server hangs up mid-handshake gets one "handshake failed" and a hint (another server name, or a refused client); a route on a shared port logs its address and the names and protocols it serves; "needs an ML-DSA-87 certificate"; a full disk while issuing says the certificate is recorded and how to write its files or withdraw it, instead of only "No space left on device".
- A CA key can live in a PKCS#11 token (`signer.json` type `pkcs11`, `acxelin_core.pki.pkcs11`): the token signs with ML-DSA (`CKM_ML_DSA`), the key is made sensitive and not extractable, and the PIN is read from an environment variable and refused in the file. Tested against SoftHSM2 built from its development branch; not against a hardware HSM.
- `CA.issue(hours=...)` and `CA.renew(hours=...)` for short-lived certificates; `CA.maintain` without a window renews a certificate when `CA.due` says so (the last 30 days of its life, or the last third if shorter), and takes `renew_within_hours`. A renewal of a certificate that lived up to 7 days (`SHORT_LIVED`) keeps its lifetime; longer ones renew for 397 days as before. `CA.lifetime`, `CA.remaining` and `CA.due` are new. `CA.issue` and `CA.renew` now take `days=None` where they took `397`; passing `days` and `hours` together is an error.
- OCSP stapling: `acxelin_core.pki.ocsp` signs an OCSP answer (good, or revoked with time and reason) for a certificate with the CA's key (ML-DSA, through OpenSSL 3.5, checked end to end) and checks one (signature, certificate, validity); `Context.set_staple` sends an answer in the handshake to clients that ask, `Context.request_staple` and `Connection.staple` are the client side. A provider that fails never fails a handshake. KMS and signing-command CAs are not supported yet.
- OIDC enrolment (`acxelin_core.pki.oidc`): EST accepts `Authorization: Bearer <ID token>` as the credential for a client certificate in the person's own name. The token (RS256 or ES256 only) is checked against the provider's keys, issuer, audience, expiry, verified email, allowed domains and groups; the name in the request must be the name the token vouches for; a token works once (a hash is kept until it would have expired). Without `oidc.json` a bearer token is refused. Tested with a stand-in provider; no real provider has been used.
- `Router`, `client_names` and `Server(bind=False)` / `Server.adopt`: several servers behind one listening address, chosen per connection by the server name and application protocol in the ClientHello (read without consuming it). Used by Acxelin TLS for routes that share a port. `Server.adopt` is the part of the accept loop that applies the connection limits and starts the handshake.

- **Rollback limit:** a CA that has recorded an EST renewal (`replaces` in `index.json`, added so that revoking one certificate revokes its renewals) cannot be read by core 1.1.0 or older: they stop on the unknown field. CAs without EST renewals are written as before and stay readable both ways (tested in `tools/tests/test_upgrade_rollback.py`). Roll back before enabling EST renewal, or keep a copy of the CA folder.
- Consoles open from the owner-only launch page (`console.launch_page`): opening the page itself (GET /, a top-level
  navigation) is accepted from another site, since the browser calls a file:// redirect cross-site. Every API call still
  has to be same-origin with a session token, and the page is still refused inside another site's frame.
- Security: revoking a certificate also revokes every certificate renewed from it over EST, and the one it was renewed from.
  Before, a thief with a client's key could renew it, and revoking the stolen certificate left the renewed copy valid. A
  renewal now records the serial it replaces in `index.json` (the `replaces` field); certificates renewed before 1.2.0 carry
  no link. A renewal keeps the presented certificate's lifetime, and only a certificate this CA issued can renew.
- Security: EST refuses a request whose common name is over 64 characters, or with names over 253 characters or more than 100
  of them, before anything is written to the audit log; strangers could fill the CA's disk through it without a token.
- Security: connections still open when a server stops accepting (an edge route changed by a configuration reload) are
  checked against the CRL until they end; before, a revoked client stayed connected.
- Security: connection caps count a whole /24 (IPv4) or /64 (IPv6) as one client, and apply at all times to other machines,
  not only once half the connections are taken. This machine's own connections are held to them only from half full.
- Security: `serve_http` (CRL publishing, metrics, status) and `GuardedHTTPServer` allow 128 connections, 16 from one
  network, and close each 30 seconds after it opened, so a few machines trickling requests cannot take every thread or file.
- Security: console launch tickets reach the browser through an owner-only page (`console.open_in_browser`), not on its
  command line, where other users of the machine could read them.
- The accept loop survives an unexpected error, and a connection that cannot get a thread gives its slot back; the CRL caches
  shared by connection threads are locked.
- Security: an EST renewal checks the presented certificate and signs its replacement in one step under the CA lock, so a
  revocation can no longer fall between the check and the signature and leave a freshly signed certificate valid.
- `files.protected_location` says whether code is where only administrators can write it, with `files.windows_protected` for the
  Windows rule (Program Files and the Windows folder). Products use it before starting anything with administrator rights.
- Security: a certificate is cleared only by a CRL from the CA that issued it. Before, a root's CRL also cleared a certificate
  an intermediate CA had revoked. `Revocation.check` and `check_revocation` take the certificate's issuer for this.
- A CRL file may hold several CRLs (an intermediate's and the root's), so the root's list revokes an intermediate and every
  certificate under it.
- TLS sessions resumed without a verified chain are checked against the issuing CAs seen in earlier full handshakes, so
  clients of an intermediate CA are no longer refused on resumption.
- When a CRL comes from a CA that is not in the CA file, the error names it and says to give the chain.
- Day and hour counts on the command line are limited to 36,500, so `inf` or a huge number is refused instead of crashing.

## 1.1.0

- Consoles read a request's body only after its session is checked (sign-in excepted), so an unauthenticated request never
  has a body parsed or awaited. A route can take a larger body than the default (`App(..., limits=...)`).
- Consoles: requests without a credential no longer count towards the lockout, and a signed-in session keeps working while
  wrong tokens from the same address are locked out. Before, a page on another local port could lock the real user out with
  ten image loads. Fetches marked `Sec-Fetch-Site: same-site` (another local port) are refused like cross-site ones.
- `console link` never sends the automation token through an HTTP proxy.
- A deeply nested JSON body answers 400, and an unexpected error in a route answers 500 with a generic message (the log gets
  the error type only). Before, the connection dropped with a traceback.
- Windows: a secret file is made owner-only before its first byte is written. Before, it briefly had the folder's
  inherited ACL.

## 1.0.0

First release of the shared mechanisms behind the Acxelin products.
