# Aegis SIEM

![Aegis SIEM console — live dashboard with alert triage, event volume, severity mix and top hosts](SIEM.png)

A centralized Security Information and Event Management platform: collects,
normalizes and stores logs from multiple sources, and (in upcoming phases)
detects threats in real time, raises severity-classified alerts, maps them to
MITRE ATT&CK, groups them into incidents and visualizes everything in a
glassmorphic web console.

**Stack:** Go · PostgreSQL (partitioned) · React + TypeScript (planned) · WebSocket (planned)

## Status

| Phase | Scope | State |
|---|---|---|
| 0 | Server skeleton, config, migrations, JWT + RBAC + API keys + audit log | done |
| 1 | Ingestion API, normalization, partitioned events, agents registry, sample generator | done |
| 2 | Detection engine (stream + threshold + Sigma), alert dedup + risk scoring, WebSocket push, evidence | done |
| 3 | React frontend: dashboard, event explorer, alert triage, rules, admin (open console mode) | done |
| 4 | Incidents + investigation timelines + escalation workflow | done |
| 5 | ATT&CK coverage matrix, bundled Sigma pack, single-binary deployment, muted slate & teal theme | done |

## Install

No prebuilt binaries are published — Aegis is downloaded as source and built
locally. You need:

- [Go](https://go.dev/dl/) **1.25+**
- [Node.js](https://nodejs.org/) **18+** (builds the React console)
- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (runs PostgreSQL)

```bash
git clone https://github.com/IloveSinigang666/SIEM.git
cd SIEM
```

Then pick your path:

- **[Quickstart](#quickstart-windows-powershell)** — dev mode: API + Vite dev server + sample traffic
- **[Deployment](#deployment)** — production: one embedded binary serving UI + API + WebSocket

## Deployment

The Go binary embeds the built React console (`web/embed.go` → `web/dist`):

```powershell
cd web; npm install; npm run build; cd ..
go build -o bin/aegis-server.exe ./cmd/server
.\bin\aegis-server.exe -config config.yaml
# Everything — UI + API + WebSocket — on http://localhost:8090
```

For frontend development, `npm run dev` (Vite, port 5173) proxies `/api` to :8090.

## Layout

```
cmd/server/        the API server (single binary)
cmd/generate/      sample traffic + scripted attack chain
cmd/wsclient/      demo client for the live alert stream
internal/api/      HTTP handlers, auth middleware (JWT, API keys, RBAC)
internal/auth/     bcrypt passwords, JWT sessions, API key minting
internal/config/   YAML config with env overrides
internal/detect/   rule compiler, matcher, Sigma translator, engine, alerting
internal/ingest/   event validation + normalization
internal/models/   shared domain types
internal/store/    PostgreSQL access, migrations, daily partitions
internal/ws/       WebSocket hub (live alerts)
web/               React + TypeScript console (Vite)
deploy/            docker-compose (PostgreSQL)
```

## Quickstart (Windows PowerShell)

```powershell
# 1. Database
docker compose -f deploy/docker-compose.yml up -d

# 2. Server (reads config.yaml; creates admin + schema on first run)
go run ./cmd/server
#    -> listens on :8090

# 3. In another shell: mint an API key for agents (open console mode: no login)
$key = Invoke-RestMethod http://localhost:8090/api/v1/admin/api-keys -Method Post `
  -ContentType application/json -Body '{"name":"agents","scopes":["ingest:write","events:read"]}'
$key.secret   # shown ONCE

# 4. Generate sample traffic + an attack chain (isolated lab environments only)
go run ./cmd/generate -key $key.secret -normal 3000

# 5. Open the web console (dev server proxies /api to :8090)
cd web
npm install
npm run dev
#    -> http://localhost:5173  (the console opens straight to the dashboard)

# 6. Or explore via the API
Invoke-RestMethod "http://localhost:8090/api/v1/events?host=srv-dc-01&outcome=failure&limit=5"
```

## API surface (implemented)

The console ships in **open mode** (`auth.console_open: true`, the default):
console endpoints accept unauthenticated requests from the local UI and are
logged as `local-admin`. The table below describes the auth each endpoint
requires when open mode is disabled (`auth.console_open: false`) — for
API-only or multi-user deployments. Ingestion **always** requires an API key.

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET  | `/api/health` | none | liveness + database check |
| POST | `/api/v1/auth/login` | none | JWT session (email + password) |
| POST | `/api/v1/ingest/events` | API key `ingest:write` | batch event ingestion |
| GET  | `/api/v1/events` | JWT or key `events:read` | query events (from, to, host, category, user, severity, outcome, q, limit, offset) |
| GET  | `/api/v1/events/{id}` | JWT or key `events:read` | single event incl. raw payload |
| GET  | `/api/v1/stats/summary` | JWT or key `events:read` | dashboard aggregates (24h) |
| GET  | `/api/v1/agents` | JWT or key `events:read` | registered agents |
| GET  | `/api/v1/rules` | JWT or key `events:read` | detection rules |
| POST | `/api/v1/rules` | JWT analyst+ | create match/threshold rule |
| PATCH | `/api/v1/rules/{id}` | JWT analyst+ | enable/disable, change severity |
| DELETE | `/api/v1/rules/{id}` | JWT admin | delete rule |
| POST | `/api/v1/rules/sigma/import` | JWT analyst+ | import Sigma YAML |
| GET  | `/api/v1/alerts` | JWT or key `events:read` | alert triage list (status, severity, limit, offset) |
| PATCH | `/api/v1/alerts/{id}` | JWT analyst+ | triage status (new/acknowledged/resolved/closed) |
| GET  | `/api/v1/alerts/{id}/events` | JWT or key `events:read` | evidence events for an alert |
| GET  | `/api/v1/incidents` | JWT or key `events:read` | incident register (status filter) |
| POST | `/api/v1/incidents` | JWT analyst+ | create incident, optionally escalating `{alert_id}` |
| GET  | `/api/v1/incidents/{id}` | JWT or key `events:read` | detail bundle: incident + alerts + timeline |
| PATCH | `/api/v1/incidents/{id}` | JWT analyst+ | workflow status (open→investigating→contained→closed), summary |
| POST | `/api/v1/incidents/{id}/notes` | JWT analyst+ | add analyst note to timeline |
| POST | `/api/v1/incidents/{id}/alerts` | JWT analyst+ | link an existing alert |
| GET  | `/api/v1/ws?token=JWT` | JWT | live alert stream (WebSocket) |
| POST | `/api/v1/admin/api-keys` | JWT `admin` | mint API key (secret shown once) |
| GET  | `/api/v1/admin/api-keys` | JWT `admin` | list keys (metadata only) |

## Design notes

- **Partitioned events**: `events` is `PARTITION BY RANGE (ts)` with daily
  partitions created on demand; BRIN index on time, btree on host/category/user.
- **Ingest contract**: agents POST batches of JSON; every event is validated
  (severity set, outcome set, IP syntax, port range, future timestamps) and
  normalized; invalid events are rejected per-item with reasons; the exact raw
  payload is kept for forensics.
- **Keys**: only a SHA-256 hash of an API key is stored; secrets are shown once.
- **Open console mode**: `auth.console_open` (default `true`) drops the login
  screen — console endpoints treat unauthenticated requests as a local admin
  and audit them as `local-admin`. Agents are unaffected: ingestion always
  requires an API key with the `ingest:write` scope. Set it to `false` to
  enforce JWT + RBAC on every console endpoint (API-only deployments).
- **Audit**: logins (ok/denied), key creation and rule/alert mutations are recorded in `audit_log`.
- **Detection**: two evaluation models. Stream rules (`match`/`sigma`) run per
  event in memory at ingest; `threshold` rules aggregate over sliding windows
  **anchored to event time** (so backdated/replayed batches still correlate)
  with a per-entity cooldown to avoid alert storms.
- **Sigma**: imported YAML is translated to internal matchers. Supported:
  wildcards, `|contains/startswith/endswith/re/all` modifiers, list values
  (OR via branch expansion), and conditions `selection`, `a or b`, `1 of x*`,
  `all of x*`, `selection and not filter`. Tags map to ATT&CK tactics and
  techniques (`attack.t1110.001` -> `T1110.001`).
- **Alerts**: deduped by (rule, entity) while open within a 10-minute window
  (event_count accumulates, last_seen/risk refresh). Risk score = severity
  weight + asset criticality (dc/db hosts weigh more) + frequency, capped 100.
  Evidence events (up to 50) link every alert to raw data.
- **WebSocket**: `alert.new` / `alert.updated` messages broadcast to all
  connected consoles; auth via `?token=` because browsers cannot set headers
  on WS handshakes.
- The scripted attack in `cmd/generate` runs a demo scenario:
  `185.220.101.7` scans, brute-forces `svc_backup` on `srv-dc-01`, dumps LSASS
  and stages an encoded PowerShell payload on `ws-finance-04`. The 5 seeded
  starter rules catch every stage; watch them live with `cmd/wsclient`.
