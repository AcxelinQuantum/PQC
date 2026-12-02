# Customer-hosted MCP

QReadiness and QVerify can serve saved evidence through Streamable HTTP over HTTPS. Run the service under an account
that can reach only the workspaces it serves, with write access to them: it keeps its audit log, rate state, page-cursor
key and locks there. The operator configures an external OAuth authorization server and makes
the HTTPS resource reachable from the approved connector. Each authorization subject maps to a separate workspace.
QReadiness exposes projects, findings, compliance, changes, and CBOM evidence. QVerify exposes saved Verify and Challenge
reports and permitted Challenge case metadata.

Install the product with its `mcp` extra. Configure a dedicated OAuth resource and arrange registration of the Claude or
ChatGPT OAuth client at your authorization server. Enable authorization code flow with PKCE for public clients. The
authorization server must grant `mcp:read`, issue tokens for the exact public `/mcp` resource, and support RFC 7662 token introspection.
For an active token its introspection response must include `active`, `iss`, `aud`, `exp`, `sub`, `client_id`, and the space-delimited `scope`.

Create an operator-owned TOML file with settings like these:

```toml
resource = "https://mcp.example.com/mcp"
issuer = "https://identity.example.com"
introspection = "https://identity.example.com/oauth/introspect"
client_id = "saved-evidence-resource"
secret_file = "introspection-secret.txt"
certificate = "server-chain.pem"
key = "server-key.pem"
port = 8443

[workspaces]
"oauth-subject-for-alice" = "alice"
```

Paths resolve relative to the TOML file. The workspace in this example is `workspaces/alice` next to that file.
Use a unique existing directory for each subject. For QReadiness, copy or configure the intended console workspace in
that directory. For QVerify, it contains the chosen evidence folders. Store the TLS key and introspection secret as
owner-only files; on Linux and macOS the server refuses either file if its group or others can read it. Windows
permissions are not read: restrict those files' ACLs yourself. The connector never receives either file.

Run one product per process:

```text
acxelin-qreadiness mcp-https --remote-config remote-readiness.toml
acxelin-qverify mcp-https --remote-config remote-verify.toml
```

The process listens on loopback and uses TLS directly. Configure your ingress or tunnel to preserve the public
`Host` value and verify the origin TLS certificate. Route the resource and `/.well-known/oauth-protected-resource/mcp`
to the same service. Allow traffic only for approved connectors where your ingress supports it, and set ingress rate
limits. The server checks the HTTPS scheme and exact Host and Origin, presents protected resource metadata, and checks
token activity, expiry, not-before, issuer, audience, subject, and scope at each request. The server binds to
127.0.0.1, so behind your ingress every request comes from one address and these limits are global: 30 introspections a
minute and 16 at once. Past either limit a token that passed introspection in the last 60 seconds is served from that
check, and a token that passed it earlier is checked again anyway, so people already signed in keep working; a token
the server has not seen before waits for the next minute. A revoked token can therefore be honoured for up to a minute.
A whole introspection exchange is limited to 8 seconds, and a malformed reply counts as an invalid token. Set rate
limits at your ingress too: they are what keeps a flood of invalid tokens from delaying new sign-ins. At most 8 tool calls run
at once across all workspaces. Workspace tools also apply the local audit
and rate budget. OAuth tokens and console session tokens are separate.

For a custom connector, use the public `resource` URL. Confirm discovery, sign-in, and access to one authorized
report. Confirm a second identity receives only its own evidence.

For an Anthropic directory listing, prepare a reachable connector with OAuth, recognized TLS certificates, and a
privacy policy that explains the evidence the connector can read. Confirm that the connector meets the security and
publication rules before submission. [Anthropic Software Directory Policy](https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy)

For ChatGPT directory review, prepare publisher verification, the plugin name, logo and description, company and
privacy policy URLs, the MCP endpoint and OAuth settings, scanned tool schemas, and representative test prompts
and responses. Include localization details where required. [OpenAI remote MCP review requirements](https://developers.openai.com/plugins/deploy/app-review)

Acxelin-hosted service design remains separate.
