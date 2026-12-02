# QVerify manual

Install from the repository with `python -m pip install ./core ./products/verify`. Include the `mcp` extra for the local
MCP interface. Endpoint checks and Challenge need OpenSSL 3.5 or newer. Run `acxelin-qverify doctor` to check OpenSSL
and see the inventory and scope paths with their file status.

## Browser console

Run `acxelin-qverify console` to open the console on this computer. It listens on loopback and starts at port 8903.
Use `acxelin-qverify console link` in an interactive terminal to get a fresh single-use sign-in link for a running
console. `console --no-browser` starts it without opening a browser. Put global options such as `--home PATH`,
`--config PATH` and `--scope PATH` before `console`.

1. **Add the site you want to check.** Enter a site ID, DNS name or IP address, and port. For a lab name, enter the
   connect IP address if needed. You can also supply a local PEM trust file. **Save site** creates the inventory if needed.
2. **Check it.** Select the site and a policy. The console defaults to Transition. See [Run Verify](#run-verify) for the
   policy requirements and verdict meanings.
3. **Read the verdict.** Open the saved run to see each check and its evidence. The console resumes from the first
   unfinished step. Choose **Show getting started again** in Settings to reopen the guide.

Use **Verify** to add or edit sites and run checks. Saving a site rewrites the inventory in its supported TOML format,
which preserves existing entries and options and replaces formatting and comments. Edit credential entries in the inventory
file. **Results** shows saved Verify and Challenge runs. **Audit log** shows entries from both logs, newest first.
Choose **Show older entries** to continue through the logs. **Settings** shows the data folder and file paths.

## Inventory

Place `verify.toml` in `~/.acxelin-qverify`, or use `--config PATH` before the command. Keep the inventory and credential material in an operator controlled directory. Relative file paths are resolved against the inventory file.

```toml
[endpoints.public]
host = "example.com"
port = 443

[endpoints.internal]
host = "service.example"
port = 8443
addresses = ["10.20.0.15"]
ca = "root.pem"

[credentials.service]
purpose = "server"
identity = "service.example"
cert = "service-chain.pem"
ca = "root.pem"
key = "service-key.pem"
```

When `ca` is omitted on an endpoint, use the platform trust bundle. With an `addresses` list, QVerify connects to the
first listed address without a DNS lookup, so lab and internal names work; the host name is still used for SNI and the
certificate check. Without it, only globally routable DNS answers are eligible. A client credential must use
`purpose = "client"` and have a key. Bind its ID to an endpoint with `client = "alias"` and configure exact permitted
addresses. A local check of client credentials validates certificate purpose and chain without applying a
service-specific client identity rule. A client certificate that names its holder only in the subject, without a
subjectAltName, is accepted, as RFC 5280 allows and as QCertificate issues them.

## Run Verify

Use `endpoint ID` or `credential ID`, followed by `--policy POLICY` and optionally `--json`. Get a saved report with
`acxelin-qverify result RUN_ID --json`. Reports are stored under the configured home in `reports`.

| Policy | Required observations |
| --- | --- |
| `observe` | Verified TLS and credential metadata where applicable. Records whether the finite classical-only offer completed. |
| `transition` | A verified TLS offer using one of the supported ECDHE with ML-KEM hybrid groups. Classical clients may still connect, as with QGuard's `transition`. |
| `strict` | Hybrid group, ML-DSA key, handshake signature and issuer signatures below the trust anchor, and the classical-only offer refused. |
| `cnsa2` | ML-KEM-1024, ML-DSA-87 for endpoint authentication and issuer signatures below the trust anchor, AES-256-GCM, and the classical-only offer refused. |

These are QVerify policy profiles. They provide evidence about sampled TLS behaviour. Each run opens at most three
ordinary TLS connections to one address. A classical-only offer counts as refused only when the server answers it with
a TLS alert after a working baseline on the same address; a timeout or reset stays inconclusive. A successful
classical-only connection is an observed result even when a policy allows it. Older TLS versions and certificate
composites are outside the implemented validation profile.

If `require_revocation = true`, the tool asks for an OCSP staple. It can evaluate supported, fresh, issuer-signed leaf
staples, using the core direct ML-DSA verifier. It does not fetch revocation data. An unsupported, stale, missing, or
unverified staple leaves this check inconclusive. An observed authenticated revocation result fails the check.

Exit status is 0 for `PASS`, 2 for `FAIL`, 3 for `INCONCLUSIVE` or `NOT_APPLICABLE`, and 1 for tool and configuration
errors. A report includes the policy revision and available certificate and handshake evidence. Certificate subject
and issuer text is marked untrusted.

## Challenge

Challenge sends negative TLS 1.3 tests to hosts you own. Write the scope as the operator, outside any repository, at
`~/.acxelin-qverify/challenge-scope.toml` or a path given with `--scope PATH` before the command. On Linux and macOS
QVerify refuses a scope that is not yours or that others can write to.

In the console, **Challenge** shows the scope path and contents as read-only. Select a target, list its cases, then
review and confirm the named target, addresses and cases. QVerify starts each confirmed run with a positive control,
then sends the listed cases if that control succeeds. A change to the scope after you list cases requires a fresh
confirmation. The per-target cooldown and audit-before-send rules also apply to console runs.

```toml
[targets.payments]
host = "api.internal.example"
port = 443
addresses = ["10.20.0.15"]        # the only addresses QVerify contacts; no DNS lookup
policy = "strict"                  # transition, strict or cnsa2: it shapes the offers
ca = "root.pem"                    # trust for the server certificate (default: the platform's)
probe = "http"                     # optional: also read an HTTP status after the handshake
cases = ["classical_only", "forbidden_group", "forbidden_signature", "missing_client_certificate",
         "untrusted_client_certificate", "expired_client_certificate", "revoked_client_certificate"]
client = { cert = "operator-chain.pem", key = "operator-key.pem" }   # a credential the server accepts

[targets.payments.credentials]
expired_client_certificate = { cert = "expired.pem", key = "expired-key.pem" }
revoked_client_certificate = { cert = "revoked.pem", key = "revoked-key.pem" }
```

| Case | Offer | Needs |
| --- | --- | --- |
| `classical_only` | X25519, P-256, P-384, X448 and P-521 only | a policy that forbids classical key exchange |
| `forbidden_group` | post-quantum groups outside the policy (ML-KEM-1024 for `strict`, the hybrids for `cnsa2`) | a policy with such groups |
| `forbidden_signature` | ECDSA, RSA-PSS and EdDSA handshake signatures only | a policy that restricts signatures |
| `missing_client_certificate` | no client certificate | `client` |
| `untrusted_client_certificate` | the client's subject from a throwaway issuer made for the run | `client` |
| `expired_client_certificate`, `revoked_client_certificate`, `wrong_client_identity` | the supplied credential | `client` and the credential |

Every other part of the offer stays the policy's own, and the working `client` credential is presented unless the case
is about the client certificate. Each run starts with a positive control: the policy's own offer, with `client`. Then:

| Outcome | Verdict |
| --- | --- |
| A TLS alert from the server, such as `handshake failure`, `certificate required`, `unknown ca` or `certificate expired` | `PASS` |
| With `probe = "http"`, HTTP status 400, 401, 403, 421, 495 or 496 | `PASS` |
| The handshake completes and no refusal follows within 3 seconds, or HTTP answers with another status | `FAIL` |
| A reset, a timeout before the handshake ends, a close without an alert, or a failed positive control | `INCONCLUSIVE` |
| A case that presents a certificate and is answered `certificate required`: the key type is outside the server's or the case's signature list, so the certificate was never sent | `INCONCLUSIVE` |

Use `probe = "http"` for servers that check client certificates in HTTP rather than in TLS; nginx is one. A TLS server
does not usually compare a client certificate's name with anything, so `wrong_client_identity` passes only where the
service enforces an identity rule.

```
acxelin-qverify challenge-cases payments
acxelin-qverify challenge-run payments
acxelin-qverify challenge-result RUN_ID --json
```

Each target allows one run a minute. Every test is written to `challenge-audit.jsonl` (target, address, port, case, run
and scope digest) before it is sent, and its outcome after; a log that cannot be written stops the run before any
connection. Reports are stored under `challenge-reports`.

### Approval for AI-started runs

`challenge-run` on the command line acts for the person running it. An MCP client needs an approval first:

```
acxelin-qverify challenge-approve payments --minutes 30 --runs 1
```

The approval names one target, lapses after the given minutes, covers the given number of runs and is tied to the
scope file's digest, so editing the scope voids it. Anything that can run commands as you can also run this command:
the approval guards what an AI assistant does through MCP, not code with a shell on your account.

## MCP

To use QVerify from an AI assistant, set up an MCP client
to launch `acxelin-qverify mcp`, with any global `--home`, `--config` and `--scope` options before `mcp`.
For Claude Code: `claude mcp add qverify -- acxelin-qverify mcp`. For Codex, in `~/.codex/config.toml`:

```toml
[mcp_servers.qverify]
command = "acxelin-qverify"
args = ["mcp"]
```

| Tool | Inputs | Annotation |
| --- | --- | --- |
| `verify_inventory` | none | read-only, lists configured IDs, what each policy requires and the Challenge targets |
| `verify_endpoint` | `endpoint_id`, `policy_id` | not read-only, open world |
| `verify_credential` | `credential_id`, `policy_id` | not read-only, local |
| `verify_result` | `run_id` | read-only |
| `challenge_cases` | `target_id` | read-only |
| `challenge_run` | `target_id` | **destructive**, open world, needs a current `challenge-approve` approval |
| `challenge_result` | `run_id` | read-only |

Use `verify_inventory` to discover IDs and the ten newest Verify reports (`recent_runs`). Its `credential_details`
lists each `credential_id`, server or client purpose, configured server identity (null for clients), and accepted
`policy_ids`. For an offline strict check, pass that `credential_id` and `policy_id = "strict"` to `verify_credential`.
The inventory shows the expected identity from configuration. The verification report records the trust and identity
checks, key algorithm, and other applicable credential checks.

The inventory's `challenge_scope` is `ok`,
`not configured` or `invalid`. `challenge_run` does nothing until a person runs `challenge-approve` for
that target; the approval names the target, expires, counts runs and lapses if the scope changes. A refusal says which
kind it is in `reason`: `unknown_id`, `out_of_scope`, `malformed`, `needs_approval` or `invalid`, in fixed words that never
repeat the request. A failed `group` check names the groups the policy required and the one negotiated.
Tool calls accept only configured IDs; any other field is refused before a connection. The audit log
(`verify-audit.jsonl`) records operation names and verdicts, never arguments. All tools share a budget of 12 calls a
minute per home.

## Packaging

Build an installable wheel with `python -m pip wheel --no-deps ./products/verify -w build/wheels`. Install core first. Release tags use `qverify-vX.Y.Z` when approved by the owner.

The release gate requires core 2.0 or newer within the supported 2.x range. From a checkout, build the customer
folder with `python tools/wheelhouse.py verify build/qverify-wheelhouse`. The folder carries the SDK, licence,
manual and user installers. The installers keep the inventory and reports when uninstalling QVerify.

For a container, build from the repository root with `docker build -f products/verify/deploy/Dockerfile -t acxelin-qverify .`. The container runs as user 10001 with its home at `/data`. On Linux, a Challenge scope you mount into `/data` must belong to that user (`sudo chown 10001 challenge-scope.toml`, writable only by it), or QVerify refuses it as not the operator's.
The image runs as UID 10001 and keeps its inventory and reports in `/data`.

## Customer-hosted HTTPS

The optional `mcp-https` command serves saved reports, read-only, using the customer's OAuth system. Challenge runs
are not available over it. See the [customer-hosted guide](../../../documents/customer-hosted-mcp.md) in this checkout
or `docs/customer-hosted-mcp.md` in the release folder.
