# Changelog

## 1.0.0

- New product: Acxelin QCertificate, the certificate authority that was built into QGuard 2.x, now installed and released on its
  own, with its own console (`acxelin-qcertificate console`, port 8903). Everything QGuard 2.x's `ca` commands did, as top-level
  commands: `init`, `issue`, `renew`, `sign-csr`, `revoke`, `crl`, `maintain`, `list`, `token`, `ocsp`, `oidc`, `publish`, `serve`
  (EST), `enroll`, `acme`, `acme-renew`, `eab`, `csr`; plus `doctor` and `update`.
- No format changes: an authority made by QGuard 2.x (its folder, key, passphrase, issued certificates, CRL, EST tokens and ACME
  account keys) is used as it is. Upgrade steps from QGuard 2.x:
  1. Install QCertificate.
  2. Replace `acxelin-qguard ca` with `acxelin-qcertificate` in scripts and scheduled jobs; QGuard 3.0 refuses the old form and
     prints the new one. `ACXELIN_TLS_CA_PASSPHRASE` keeps its name.
  3. The console uses the authority in `~/.acxelin-tls/ca` when it has none of its own; `--ca DIR` names another.
  4. On Linux, replace the `acxelin-tls-maintain` and `acxelin-tls-acme-renew@` units with `acxelin-qcertificate-maintain` and
     `acxelin-qcertificate-acme-renew@` from `deploy/systemd`.
- Settings has an **Appearance** choice: Automatic, Light or Dark.
- Console: an issued certificate shows Copy buttons for its certificate and key paths, to paste into QGuard; the Authority shows its SHA-384 fingerprint (CNSA 2.0) and says when its key is held by an external signer; `acxelin-qcertificate publish` shows as code, not between backticks; a server error while the console opens is shown instead of "This link has expired"; other addresses and validity, and ACME account keys, wait behind More options. Needs acxelin-core 2.1.2. Nothing to do when upgrading.
- Console, CLI and manual: a damaged `crl.pem` no longer locks the user out of the console (`status` and `authority` report `crl_damaged: true` and `crl: null` so Refresh can re-sign it); external signers (KMS/HSM) are reported accurately (`external_signer: true`) in `status` and `authority`; `authority` exposes `fingerprint_sha384` (CNSA 2.0 default, alongside `fingerprint`); `enroll` error text and manual use `SHA384`; `acme --http-port` and `enroll --within-days` validate numeric ranges; `update` honours `ACXELIN_QCERTIFICATE_HOME`; manual updated for Windows `install.cmd` and bundled OpenSSL 3.5. No upgrade action required.
- Installers: reinstalling on Windows with `ACXELIN_OPENSSL` set removes any stale `.exe` launcher that would shadow the `.cmd` wrapper; falling back from optional extras prints a notice instead of dropping them silently; `install.sh --uninstall` stops running consoles/apps before removing the install folder. No upgrade action required.
- Console: the overview no longer counts expired certificates as valid, nor expired or already renewed ones as expiring
  within 30 days. No upgrade action required.
- Console: Renew checks the folder and renews it while holding the CA, so a second click or `maintain` running at the
  same moment cannot renew one folder twice and leave a recorded certificate whose key was overwritten.
- Console: the enrolment command shown with a new token quotes the name, so a name with spaces (`Alice Smith`) works
  when pasted.
- `enroll` into a folder that already holds a key is refused before the CA certificate is fetched; it used to replace
  that folder's `ca.crt` first, which could break the folder's next `--renew`.
- ACME: a request whose nonce, algorithm, key curve or account-binding key id is not text is answered as malformed (400)
  instead of a server error with a traceback in the log.
- ACME: an order whose first name is longer than 64 characters, finalized with a CSR that has no common name (as
  certbot and most clients send it), takes the first name that fits as the common name instead of failing.
- ACME: `--allow` patterns ignore case on Linux and macOS as they already did on Windows (`*.Corp.Example` matches
  `web.corp.example`).
- `doctor`: a certificate signed from a request (CSR, EST, ACME) is no longer judged by a `cert.pem` that happens to be in
  the current folder.

