# HookRelay

**Event-Driven Webhook Delivery & Dead-Letter Queue (DLQ) Platform** written in **Go** — ships as a **single static binary** with **HMAC-SHA256 signed payloads**, **SQL-enforced `Idempotency-Key` deduplication**, **concurrent worker pool with exponential backoff & jitter**, **1-click DLQ replay**, **SSRF outbound protection**, **W3C `traceparent` + Prometheus `/metrics`**, and an **embedded real-time Operations Console**.

[![CI](https://github.com/muhammaddani/hookrelay/actions/workflows/ci.yml/badge.svg)](https://github.com/muhammaddani/hookrelay/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Single Static Binary](https://img.shields.io/badge/Build-Single%20Static%20Binary-22c55e)](#quick-start)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

---

## Embedded Operations & DLQ Console

![HookRelay Operations & Dead-Letter Queue Console](docs/dashboard.png)

---

## Architecture

```mermaid
flowchart LR
    Prod["Producer Service"] -->|"POST /api/v1/events + API key + Idempotency-Key"| API["HookRelay HTTP API"]
    API --> Auth["Bearer Auth (admin token / tenant API key)"]
    Auth --> RL["Per-Tenant Sliding-Window Rate Limiter"]
    RL --> Store[("Transactional SQL Store\n(Endpoints, Events, Deliveries, DLQ)")]

    Store -->|"Atomic Leased Claim (due or abandoned)"| Pool["Concurrent Worker Pool (N Goroutines)"]
    Pool --> SSRF["Outbound SSRF Guard"]
    SSRF --> Sign["HMAC-SHA256 Signer + W3C traceparent"]
    Sign -->|"HTTP POST"| Dest["Tenant Webhook Endpoint"]

    Dest -->|"2xx"| Delivered["DELIVERED"]
    Dest -->|"5xx / 429 / Timeout"| Retry{"Attempts < Max?"}
    Retry -->|"Yes"| Backoff["RETRY_SCHEDULED (Exp Backoff + Jitter / Retry-After)"]
    Retry -->|"No"| DLQ["DEAD_LETTER (1-Click Replay API / UI)"]

    API -.-> Obs["Prometheus /metrics + Embedded Ops Console (/)"]
```

---

## Key Production Capabilities

- **Authenticated, Tenant-Scoped API:** Every API route and `/metrics` requires a bearer token. Tenant API keys are stored as hashes and only reach their own tenant's data. Endpoint secrets are returned once, at creation.
- **Secrets Encrypted at Rest:** Endpoint signing secrets are stored with AES-256-GCM, bound to their endpoint. The key comes from the environment and is never written to the database.
- **Crash Recovery:** Workers hold deliveries under a lease. If the process dies mid-delivery, the delivery is attempted again once the lease expires (50 seconds by default).
- **HMAC-SHA256 Signed Webhooks & Replay Protection:** Every outbound request carries `X-HookRelay-Timestamp`, `X-HookRelay-Signature: v1=<hmac>`, and `X-HookRelay-Delivery-ID`, verified in constant time (`crypto/subtle`) with configurable replay tolerance.
- **Transactional Idempotency Keys:** `UNIQUE(tenant_id, idempotency_key)` deduplicates producer retries atomically, preventing duplicate downstream webhook fan-outs.
- **Concurrent Worker Pool & Backoff with Jitter:** Configurable `N` worker goroutines with exponential backoff + jitter, `429 Retry-After` support, and graceful `SIGINT`/`SIGTERM` drain.
- **Dead-Letter Queue (DLQ) & 1-Click Replay:** Exhausted deliveries move to `DEAD_LETTER` and can be replayed via `POST /api/v1/deliveries/{id}/replay` or the embedded Operations Console (`/`).
- **SSRF Protection:** Blocks loopback, private, link-local, reserved, and cloud metadata IPs (`169.254.169.254`) by default. The address is checked as each connection opens, so a DNS answer that changes after registration cannot bypass it. Redirects are never followed.
- **Bounded Requests:** Request bodies over 1 MiB are rejected with `413 Request Entity Too Large`.
- **Observability:** Structured JSON logging (`log/slog`), W3C OpenTelemetry `traceparent` header propagation, and native Prometheus **`GET /metrics`**.

---

## Quick Start

### Run Locally (Single Static Binary)

```bash
go build -o hookrelay ./cmd/hookrelay
export HOOKRELAY_ADMIN_TOKEN=$(openssl rand -hex 32)
export HOOKRELAY_ENCRYPTION_KEY=$(openssl rand -hex 32)  # keep a copy, see below
./hookrelay --listen 127.0.0.1:8090 --workers 16 --allow-private
```

Open the embedded Operations Console at `http://127.0.0.1:8090/` and sign in with the admin token. If `HOOKRELAY_ADMIN_TOKEN` is not set, HookRelay generates a token for that run and prints it to stderr. It refuses to start without one when listening on a non-loopback address.

### Encryption Key

`HOOKRELAY_ENCRYPTION_KEY` is 64 hex characters (32 bytes) and encrypts the endpoint signing secrets in the database. HookRelay does not start without it, or with a different key than the database was created with.

- **Store a copy of the key apart from database backups.** If it is lost, the stored secrets cannot be recovered and every endpoint must be registered again in a new database. A backup and the key together reveal the secrets.
- Only signing secrets are encrypted. Event payloads and destination URLs are stored as they are.
- The key cannot be changed yet for an existing database.

To change the signing secret of an endpoint, stop HookRelay, write the new value to `secret` in the `endpoints` table, and start it again. The new value is encrypted at startup. Deliveries that were already queued keep the old secret.

### Authentication

Send credentials as `Authorization: Bearer <token>`. `/health` and the console page itself are public.

| Credential | Access |
|---|---|
| Admin token (`HOOKRELAY_ADMIN_TOKEN`, at least 16 characters) | Everything, for all tenants, including `/metrics`, `/api/v1/stats` and `/api/v1/keys` |
| Tenant API key (`hrk_…`) | Endpoints, events, deliveries and replay of its own tenant. `tenant_id` may be omitted |

Manage tenant keys with `POST /api/v1/keys`, `GET /api/v1/keys` and `DELETE /api/v1/keys/{id}`. A key's value is shown only when it is created. HookRelay does not terminate TLS, so put it behind an HTTPS proxy when it is reachable from a network.

Prometheus needs the admin token to scrape `/metrics`:

```yaml
scrape_configs:
  - job_name: hookrelay
    authorization:
      credentials_file: /etc/prometheus/hookrelay-token
    static_configs:
      - targets: ["127.0.0.1:8090"]
```

### Register an Endpoint & Ingest an Idempotent Event

```bash
# 1. Issue an API key for the tenant, then copy "key" from the response
curl -sS -X POST http://127.0.0.1:8090/api/v1/keys \
  -H "Authorization: Bearer $HOOKRELAY_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"tenant_id":"acme"}'
export HOOKRELAY_API_KEY=hrk_...

# 2. Register a webhook destination. The response is the only place its signing secret appears
curl -sS -X POST http://127.0.0.1:8090/api/v1/endpoints \
  -H "Authorization: Bearer $HOOKRELAY_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"tenant_id":"acme","url":"http://127.0.0.1:8090/health","event_types":["invoice.paid"],"max_attempts":3}'

# 3. Ingest an event with an Idempotency-Key (retrying returns 200 OK without duplicate delivery)
curl -sS -X POST http://127.0.0.1:8090/api/v1/events \
  -H "Authorization: Bearer $HOOKRELAY_API_KEY" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: inv-2026-001" \
  -d '{"tenant_id":"acme","event_type":"invoice.paid","payload":{"invoice_id":"inv_001","amount":250000}}'
```

### Run via Docker Compose

```bash
export HOOKRELAY_ADMIN_TOKEN=$(openssl rand -hex 32)
export HOOKRELAY_ENCRYPTION_KEY=$(openssl rand -hex 32)  # keep a copy, see below
docker compose up --build
```

The port is published on `127.0.0.1` only.

### Delivery Guarantee

Delivery is **at least once**. If HookRelay stops after a receiver accepted a webhook but before recording it, the webhook is sent again with the same `X-HookRelay-Delivery-ID`, so receivers should deduplicate on that header. An interrupted attempt does not count towards `max_attempts`.

### Upgrading from v0.2.0

Set `HOOKRELAY_ENCRYPTION_KEY` before the first start. HookRelay then encrypts the existing secrets and rewrites the database file, so the plain-text values do not remain in it. This needs free disk space of up to twice the size of the database, and takes longer on a large one.

Back up the database first, and delete that backup once the upgrade works: it still holds the secrets in plain text, like any older one. If others could read such a file, change the secrets. Do not go back to v0.2.0 with an upgraded database, because it would sign webhooks with the encrypted values.

### Upgrading from v0.1.0

The API used to be open, so existing producers, operators and Prometheus scrapers now need a token. `GET /api/v1/endpoints` no longer returns secrets. The database is migrated automatically, and deliveries left `IN_FLIGHT` by an earlier crash are attempted on the first start. If the old API was reachable by others, treat its endpoint secrets as exposed. There is no rotation API yet, so [change them in the database](#encryption-key) and update the receivers.

Requests larger than 1 MiB are now rejected. Webhooks answered with a redirect now count as failed, so register the final URL. Unless `--allow-private` is set, deliveries also ignore `HTTP_PROXY` and `HTTPS_PROXY`, because a proxy would hide the real destination from the SSRF check.

---

## Performance & Load Benchmarks

Micro-benchmarks measured via `go test -run=^$ -bench=. -benchmem ./internal/dispatcher` (Intel i5-10300H, Go 1.27, `CGO_ENABLED=0`):

| Operation | Latency | Throughput | Memory / op |
|---|---:|---:|---:|
| HMAC-SHA256 Payload Signing (`BenchmarkHMACSign`) | **2.67 µs** | ~374,000 ops/sec | 776 B |
| Transactional Event Ingest + Fan-Out (`BenchmarkIdempotentEventIngest`) | **166.4 µs** | ~6,000 events/sec | 4.4 KB |

End-to-end HTTP load testing script included at [benchmarks/k6-load.js](benchmarks/k6-load.js):

```bash
k6 run -e BASE_URL=http://127.0.0.1:8090 -e ADMIN_TOKEN=$HOOKRELAY_ADMIN_TOKEN benchmarks/k6-load.js
```

---

## Development & Testing

```bash
go vet ./...
go test -race -v ./...
go test -run=^$ -bench=. -benchmem ./internal/dispatcher
```

## License

MIT © [Muhammad Dani Noar](https://github.com/muhammaddani)
