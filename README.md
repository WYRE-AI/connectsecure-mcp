# connectsecure-mcp

WYRE-owned MCP sidecar for **ConnectSecure (CyberCNS)**. There is no vendor-hosted MCP; Conduit talks to this container over HTTP with gateway S2S auth.

Design: [WYRE-AI/conduit#2960](https://github.com/WYRE-AI/conduit/pull/2960) (`design-docs/connectsecure-cybercns.md`).

## Auth

Gateway mode (`AUTH_MODE=gateway`, default in the image) expects:

| Header | Field |
|--------|--------|
| `X-ConnectSecure-Pod-Url` | Pod origin (`https://podNNN.myconnectsecure.com`) |
| `X-ConnectSecure-Tenant-Name` | Tenant name |
| `X-ConnectSecure-Client-Id` | API client id |
| `X-ConnectSecure-Client-Secret` | API client secret |

The sidecar `POST`s `{podUrl}/w/authorize` with `Client-Auth-Token: base64_utf8(tenant_name + "+" + client_id + ":" + client_secret)`, caches `{access_token, user_id}` keyed by a hash of the four fields for under 2 hours, and sends `Authorization: Bearer` plus `X-USER-ID` upstream. It re-authorizes on HTTP 401.

`portal.myconnectsecure.com` is not an API host. The customer pod URL is normalized, SSRF-checked (no private / link-local / metadata), DNS-pinned, and never followed on redirect. Tokens, secrets, and `Client-Auth-Token` are never logged.

`CONDUIT_S2S_SECRET` is required for HTTP (placeholder values fail closed). Local-only bypass: `MCP_ALLOW_INSECURE_DEV=1` (loopback bind, no S2S).

## Tools

v1 covers companies, agents, assets, vulnerabilities, problems, and risk score (reads), plus the write and destructive tools listed in the design. Scan-credential endpoints are excluded.

Destructive tools are **off** unless `CONNECTSECURE_ENABLE_DESTRUCTIVE=true`.

Jev (TypeSafe) tiers: see `tiers/connectsecure-jev-tiers.json` (`classified-jev`, model `jev-latest`, 2026-12-16). Design’s admin pre-assignment was not used; Jev ratings are authoritative for catalog/`VENDOR_TOOL_CONFIG`.

## Develop

```bash
npm ci
npm test
npm run build
MCP_ALLOW_INSECURE_DEV=1 MCP_TRANSPORT=http npm run start:http
```

## Endpoints

- `POST /mcp` — MCP (requires `X-Gateway-S2S` when `CONDUIT_S2S_SECRET` is set)
- `GET /health` — liveness
