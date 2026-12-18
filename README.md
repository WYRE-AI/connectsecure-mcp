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

`portal.myconnectsecure.com` is not an API host. Before any `Client-Auth-Token` is sent, the pod URL must be **https on port 443** and the hostname must match a built-in ConnectSecure cloud suffix (`*.myconnectsecure.com`, excluding `portal`) or an exact host listed in `CONNECTSECURE_ALLOWED_POD_HOSTS` (comma-separated on-prem hosts). The URL is then SSRF-checked (no private / link-local / metadata), DNS-pinned, and never followed on redirect. Tokens, secrets, and `Client-Auth-Token` are never logged.

`CONDUIT_S2S_SECRET` is required for HTTP (placeholder values fail closed). Local-only bypass: `MCP_ALLOW_INSECURE_DEV=1` (loopback bind, no S2S).

## Tool tiers

Every tool has an explicit tier (`read` | `admin` | `destructive`). Classification was done **by hand** (2026-12-18) with the company rule because Cloudflare Workers AI Clef (`@cf/cloudflare/clef`) was not callable in this environment:

- **read** — non-sensitive reads
- **admin** — writes, and reads that return sensitive customer asset / vulnerability detail
- **destructive** — irreversible ops (also require `CONNECTSECURE_ENABLE_DESTRUCTIVE=true`)

Machine-readable copy: `tiers/connectsecure-tool-tiers.json`. Catalog code: `TOOL_TIER_MAP` in `src/tools/catalog.ts`.

`POST /mcp` **requires** `X-Conduit-Tool-Tiers` (comma-separated). Missing, empty, or unknown-only values are rejected (fail closed). The header can only narrow `CONNECTSECURE_TOOL_TIERS` (default `read,admin`). There is no `unclassifiedToolsRequireAdmin` fallback — unclassified / unknown tiers never grant tools.

| Tool | Tier | Notes |
|------|------|-------|
| `connectsecure_list_companies` | read | |
| `connectsecure_get_company` | read | |
| `connectsecure_list_company_stats` | read | |
| `connectsecure_list_agents` | read | |
| `connectsecure_get_agent` | read | |
| `connectsecure_query_asset_stats` | read | aggregates only |
| `connectsecure_query_problems_summary` | read | aggregates only |
| `connectsecure_query_risk_score` | read | aggregates only |
| `connectsecure_list_asset_view` | admin | customer asset detail |
| `connectsecure_get_asset_view` | admin | customer asset detail |
| `connectsecure_query_assets` | admin | customer asset detail |
| `connectsecure_query_vulnerabilities_details` | admin | vulnerability detail |
| `connectsecure_query_asset_wise_vulnerabilities` | admin | vulnerability detail |
| `connectsecure_query_sw_problems_remediations` | admin | remediation detail |
| `connectsecure_save_company` | admin | write |
| `connectsecure_save_discovery_settings` | admin | write |
| `connectsecure_save_scheduler` | admin | write |
| `connectsecure_external_scan` | admin | write |
| `connectsecure_save_suppress_vulnerability` | admin | write |
| `connectsecure_delete_company` | destructive | default off |
| `connectsecure_delete_suppress_vulnerability` | destructive | default off |
| `connectsecure_reset_agents` | destructive | default off |
| `connectsecure_remove_schedule` | destructive | default off |

Scan-credential endpoints are excluded from tools/list.

## Develop

```bash
npm ci
npm test
npm run build
MCP_ALLOW_INSECURE_DEV=1 MCP_TRANSPORT=http npm run start:http
```

See `.env.example` for env-mode variables.

## Endpoints

- `POST /mcp` — MCP (requires `X-Gateway-S2S` when `CONDUIT_S2S_SECRET` is set; requires `X-Conduit-Tool-Tiers`)
- `GET /health` — liveness
