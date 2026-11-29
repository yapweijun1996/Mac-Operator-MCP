# Hosted Claude and ChatGPT clients on one personal Mac

How to publish the personal service so that hosted Claude connectors and ChatGPT
can both use it. This is an owner-managed, unsigned personal deployment, not the
formal installer. Replace `mcp.example.com` with your own hostname; do not commit
real hostnames, account identifiers or tunnel identifiers.

Verified on 2026-11-29 on a fresh Mac mini with the `o1` profile: both clients
connected and read live system status; Claude also ran a shell command through
the terminal tool. A reboot recovery test has not been run.

## What the code does for Claude

The primary `/mcp` endpoint rejects pre-2026 stateless clients by default.
Provisioning sets `primaryLegacyCompatibility` in `personal/edge-service.json`
only when both hold:

- the grant profile is `r1` or `o1`;
- the allowed redirect URIs contain exactly `https://claude.ai/api/mcp/auth_callback`.

It then accepts protocol versions `2025-06-18` and `2025-11-25` on `/mcp` with the
same per-request checks as the owner terminal endpoint, and allows the
`claude.ai` origin. To turn it off, remove both from `edge-service.json` and
restart; removing the redirect URI later does not turn it off by itself.

## Choose the profile first

| Profile | Meaning |
|---|---|
| `r1` | Read only. Home directory content is readable, subject to the built-in secret deny rules |
| `o1` | Full control: whoever signs in can run any command as the owner |

The `r1` deny rules are a deny list. On the verified Mac they still allowed
`~/.cloudflared` (tunnel credentials), several AI client data directories and
`~/.claude.json`. Check your own sensitive files before publishing `r1`.

## Provision

Requires Node 24.7 or newer. Run `npm ci` and `npm run build`, then pick a state
root (`ROOT`) with mode `0700`.

1. Create the account. You type the password; the minimum is 8 characters, so use
   a long random one, especially for `o1`. `o1` needs
   `MAC_OPERATOR_PROJECT_ROOT` set to a git project.

   ```sh
   node packages/auth/dist/cli.js init --dir "$ROOT/auth" --username NAME \
     --redirect-uri https://claude.ai/api/mcp/auth_callback \
     --issuer https://mcp.example.com/ --grant-profile o1
   ```

2. For ChatGPT, add `https://chatgpt.com/connector_platform_oauth_redirect` to
   `allowedRedirectUris` in `auth/auth-config.json`, keeping mode `0600`.
3. Create the loopback TLS files in `$ROOT/tls`, all mode `0600`. A self-signed
   certificate with the public hostname as SAN can serve all of them:
   `edge.crt`, `edge.key`, `auth.crt`, `auth.key`, `origin-ca.crt`.
   The service fails closed at startup without `auth.crt` and `auth.key`.
4. Provision and start:

   ```sh
   node packages/auth/dist/personal-service.js init "$ROOT" "$(git rev-parse --short HEAD)"
   node packages/auth/dist/personal-service.js start "$ROOT"
   ```

Auth listens on `127.0.0.1:3444` and Edge on `127.0.0.1:3443`. Local probes must
send the `Host` header without a port, or Auth answers `403`.

## Publish through a Cloudflare tunnel

Publish only these paths. `/oauth/status` must stay local.

```yaml
ingress:
  - hostname: mcp.example.com
    path: ^/(mcp|\.well-known/oauth-protected-resource(/mcp)?)$
    service: https://127.0.0.1:3443
    originRequest: &mcp-origin
      caPool: /absolute/path/to/origin-ca.crt
      originServerName: mcp.example.com
      httpHostHeader: mcp.example.com
  - hostname: mcp.example.com
    path: ^/(\.well-known/oauth-authorization-server|jwks|register|token|revoke|authorize|oauth/(login|consent|style\.css)|approval(/.*)?)$
    service: https://127.0.0.1:3444
    originRequest: *mcp-origin
  - service: http_status:404
```

Set up both protections **before** adding the DNS record.

1. **Browser paths.** A Cloudflare Access self-hosted application with an
   owner-email-only policy on `/authorize`, `/oauth/login`, `/oauth/consent` and
   `/approval`. Do not put Access on the whole hostname: the AI vendors' servers
   cannot pass an interactive login.
2. **Machine paths.** An IP list holding the vendors' published egress ranges
   ([Claude](https://claude.com/docs/connectors/building/authentication),
   [ChatGPT](https://openai.com/chatgpt-connectors.json)) and a WAF custom rule
   with action Block:

   ```
   (http.host eq "mcp.example.com" and http.request.uri.path in {"/mcp" "/register" "/token" "/revoke"} and not ip.src in $your_ip_list)
   ```

   Leave discovery and `/jwks` unrestricted: the local service fetches `/jwks`
   through the public hostname. The vendor ranges change; refresh the list when a
   client suddenly stops connecting.

Check from a network outside the lists: discovery and `/jwks` return `200`;
`/mcp`, `/register` and `/token` return `403`; browser paths redirect to Access;
`/oauth/status` returns `404`.

## Keep it running

Run the `start` command from a user LaunchAgent with `RunAtLoad` and `KeepAlive`.
The tunnel needs its own agent. `cloudflared service install` without root wrote
a plist with no arguments here; set them to
`cloudflared --config /absolute/config.yml tunnel run`.

To disable, boot out the service agent and move its plist away, then remove the
DNS record and the client connectors.

## Connect and operate

Add `https://mcp.example.com/mcp` as a custom connector with OAuth. Sign in
through Access, then with the Mac Operator account. With `o1`, set write and
delete tools to ask every time in the client: a prompt injection in a page or
file can otherwise drive the terminal without confirmation.

## Known limitations

From a review of the legacy path; none bypasses authentication or tool
authorization:

- an `initialize` carrying `Mcp-Session-Id` skips the revocation probe (tool
  calls are still refused by the Broker);
- `notifications/cancelled` does not abort a call in stateless mode;
- the opt-in is decided at provisioning and not re-checked at startup;
- the origin allow list compares host names only.

GUI tools additionally need Accessibility and Screen Recording permissions,
which this procedure does not grant.
