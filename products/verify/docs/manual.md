# QVerify manual

Install from the repository with `python -m pip install ./core ./products/verify`. Include the `mcp` extra for the local MCP interface. Endpoint checks need OpenSSL 3.5 or newer.

## Configure

Place `verify.toml` in `~/.acxelin-qverify`, or use `--config PATH` before the command. Keep the inventory and credential material in an operator controlled directory. Relative file paths are resolved against the inventory file.

```toml
[endpoints.public]
host = "example.com"
port = 443

[endpoints.internal]
host = "127.0.0.1"
port = 8443
server_name = "service.example"
addresses = ["127.0.0.1"]
ca = "root.pem"

[credentials.service]
purpose = "server"
identity = "service.example"
cert = "service-chain.pem"
ca = "root.pem"
key = "service-key.pem"
```

When `ca` is omitted on an endpoint, use the platform trust bundle. Without an explicit `addresses` list, only globally routable DNS answers are eligible. The service selects one eligible address for all observations in a run. A client credential must use `purpose = "client"` and have a key. Bind its ID to an endpoint with `client = "alias"` and configure exact permitted addresses. A local check of client credentials validates certificate purpose and chain without applying a service-specific client identity rule.

## Run Verify

Use `endpoint ID` or `credential ID`, followed by `--policy POLICY` and optionally `--json`. Get a saved report with
`acxelin-qverify result RUN_ID --json`. Reports are stored under the configured home in `reports`.

| Policy | Required observations |
| --- | --- |
| `observe` | Verified TLS and credential metadata where applicable. Records whether the finite classical-only offer completed. |
| `hybrid` | A verified TLS offer using one of the supported ECDHE with ML-KEM hybrid groups. |
| `strict` | Hybrid group, ML-DSA key, handshake signature and issuer signatures below the trust anchor, and no confirmed classical acceptance. |
| `cnsa2` | ML-KEM-1024, ML-DSA-87 for endpoint authentication and issuer signatures below the trust anchor, AES-256-GCM, and no confirmed classical acceptance. |

These are QVerify policy profiles. They provide evidence about sampled TLS behavior. Each run opens at most three ordinary TLS connections to one address. An ambiguous failed offer cannot prove refusal, so a policy requiring proof of classical refusal remains inconclusive. A successful classical-only connection is an observed result even when a policy allows it. Older TLS versions and certificate composites are outside the implemented validation profile.

If `require_revocation = true`, the tool asks for an OCSP staple. It can evaluate supported, fresh, issuer-signed leaf staples, using the core direct ML-DSA verifier. It does not fetch revocation data. An unsupported, stale, missing, or unverified staple leaves this check inconclusive. An observed authenticated revocation result fails the check.

Exit status is 0 for `PASS`, 2 for `FAIL`, 3 for `INCONCLUSIVE` or `NOT_APPLICABLE`, and 1 for tool and configuration errors. A report includes the policy revision and available certificate and handshake evidence. Certificate subject and issuer text is marked untrusted.

## Console and MCP

Run `acxelin-qverify console` to select configured endpoints, credentials and policies. The console uses Acxelin's existing local sign-in rules. Set up an MCP client to launch `acxelin-qverify mcp`, with any global `--home` and `--config` options before `mcp`. It exposes `verify_endpoint`, `verify_credential`, and `verify_result`. Tool calls accept only configured IDs and save to the same report store. The audit log records operation names and verdicts.

## Challenge evidence

Challenge reviews results collected by an operator from controlled test fixtures. QVerify makes no network connections during
preview, import, or review. Record the fixture identifier, its positive control decision, and the observed decisions. An
unconfirmed decision stays inconclusive. Operator-provided evidence is not an independent attestation.

Create a private scope file as the operator. The default path is `~/.acxelin-qverify/challenge-scope.json`. Use
`--scope PATH` before the command to choose another. A scope names fixture IDs and permits explicit case IDs.

```json
{"version":1,"profiles":{"lab":{"fixture":"gateway","cases":["missing_client_certificate"]}}}
```

For that scope, an evidence file from a controlled fixture has this shape:

```json
{"version":1,"profile_id":"lab","fixture":"gateway","positive_control":"ACCEPTED","cases":{"missing_client_certificate":"REFUSED"}}
```

Run `acxelin-qverify challenge-preview evidence.json`. Review the decisions and the approval digest, then use
`acxelin-qverify challenge-import evidence.json --approve DIGEST` to store the report. The digest covers both files, so
changes require a new preview. Repeating an identical import is refused. The local audit records the import outcome.
Find the saved report by run ID in the console, with `challenge-result RUN_ID`, or with the read-only
`challenge_result` MCP tool. `challenge_cases` lists the cases allowed by a configured profile. Both MCP tools
provide read access only.

## Packaging

Build an installable wheel with `python -m pip wheel --no-deps ./products/verify -w build/wheels`. Install core first. Release tags use `qverify-vX.Y.Z` when approved by the owner.

The release gate requires core 1.4.1 or newer within the supported 1.x range. From a checkout, build the customer
folder with `python tools/wheelhouse.py verify build/qverify-wheelhouse`. The folder carries the SDK, licence,
manual and user installers. The installers keep the inventory and reports when uninstalling QVerify.

For a container, build from the repository root with `docker build -f products/verify/deploy/Dockerfile -t acxelin-qverify .`.
The image runs as UID 10001 and keeps its inventory and reports in `/data`. For the console, use `console --container`
and publish the port on `127.0.0.1`.

## Customer-hosted HTTPS

The optional `mcp-https` command serves saved reports using the customer's OAuth system. See the
[customer-hosted guide](../../../documents/customer-hosted-mcp.md) in this checkout or
`docs/customer-hosted-mcp.md` in the release folder.
