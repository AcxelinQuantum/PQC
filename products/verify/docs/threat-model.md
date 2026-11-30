# Threat model

## What Acxelin QVerify protects

The evidence an operator relies on about a post-quantum TLS migration, and the systems QVerify touches while gathering
it. Two risks drive the design: a report that claims more than was observed, and a test tool turned against hosts its
operator did not choose.

## What is tested

| Threat | Defence, and the test that shows it |
|---|---|
| A tool argument naming a host, address or path | tools accept only configured IDs and declared fields; nothing is contacted (`test_challenge.py::test_tools_cannot_name_hosts_or_widen_scope`, `test_verify.py::test_inventory_rejects_path_and_host_overrides`) |
| DNS pointing a scoped name somewhere else | Challenge contacts only the scope's listed addresses, with no lookup (`test_challenge.py::test_an_address_outside_the_scope_is_never_contacted`) |
| An AI assistant starting Challenge on its own | `challenge_run` is destructive and needs a person's approval that names the target, expires, counts runs and is tied to the scope digest (`test_challenge.py::test_mcp_runs_need_a_human_approval`, `test_challenge.py::test_an_approval_lapses_with_time_or_a_changed_scope`) |
| Others rewriting the scope (Linux, macOS) | a scope not owned by the operator or writable by others is refused (`test_challenge.py::test_a_scope_others_can_write_is_refused`) |
| Tests sent without a record | each test is audited before it is sent; an unwritable log stops the run before any connection (`test_challenge.py::test_every_test_is_audited_before_it_is_sent`, `test_challenge.py::test_an_unwritable_audit_log_stops_the_run_before_any_connection`) |
| Repeated runs loading a host | a per-target cooldown and a per-home tool budget (`test_challenge.py::test_a_run_too_soon_after_the_last_is_refused`) |
| A false PASS from a broken path | refusal needs a working positive control and a named TLS alert or refusing HTTP status; a certificate the server never received does not count (`test_challenge.py::test_without_a_working_positive_control_no_case_is_attributed`, `test_challenge.py::test_a_certificate_the_server_never_received_is_not_counted_as_refused`) |
| Text from a target steering an AI assistant | certificate names come back labelled untrusted and capped; verdicts use fixed text (core `test_mcp_support`) |
| A web page attacking the console | the console accepts only loopback host names and same-origin requests, uses no cookies, and locks out an address after ten wrong attempts (`test_verify.py::test_console_and_stdio_agree_and_enforce_separate_access`) |
| Stolen or replayed OAuth tokens on the customer-hosted server | issuer, audience, expiry, not-before, scope and subject are checked on every call, and floods of bad tokens are limited per address (core `test_mcp_remote`) |

## What is not covered

- **Code with a shell on the operator's account.** It can edit the scope and run `challenge-approve` itself. The
  approval guards what an assistant does through MCP. On Windows the scope's permissions are not checked.
- **The target's own logs.** Challenge connections look like failed clients; tell the team that runs the host.
- **Revocation enforced by closing the connection.** A server that drops a revoked client without a TLS alert leaves
  that case inconclusive, as QGuard does today.
- **TLS 1.2 and older, forged signatures and malformed handshakes.** These need a TLS client that misbehaves on purpose.
