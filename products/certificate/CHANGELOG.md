# Changelog

## Unreleased

- Console, CLI and manual: a damaged `crl.pem` no longer locks the user out of the console (it reports the damaged CRL so Refresh can re-sign it); external signers (KMS/HSM) are reported accurately in status and Authority; Authority exposes `fingerprint_sha384` (CNSA 2.0 default, alongside `fingerprint`) and displays SHA-384; issued certificate and key paths now have copy buttons for pasting into QGuard; `enroll` error text and manual use `SHA384`; `acme --http-port` and `enroll --within-days` validate numeric ranges; `update` honours `ACXELIN_QCERTIFICATE_HOME`; manual updated for Windows `install.cmd` and bundled OpenSSL 3.5. No upgrade action required.
- Installers: reinstalling on Windows with `ACXELIN_OPENSSL` set removes any stale `.exe` launcher that would shadow the `.cmd` wrapper; falling back from optional extras prints a notice instead of dropping them silently; `install.sh --uninstall` stops running consoles/apps before removing the install folder. No upgrade action required.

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
