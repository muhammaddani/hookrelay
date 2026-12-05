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
    Prod["Producer Service"] -->|"POST /api/v1/events + Idempotency-Key"| API["HookRelay HTTP API"]
    API --> RL["Per-Tenant Sliding-Window Rate Limiter"]
    RL --> Store[("Transactional SQL Store\n(Endpoints, Events, Deliveries, DLQ)")]

    Store -->|"Atomic Claim (PENDING / RETRY_SCHEDULED)"| Pool["Concurrent Worker Pool (N Goroutines)"]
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

- **HMAC-SHA256 Signed Webhooks & Replay Protection:** Every outbound request carries `X-HookRelay-Timestamp`, `X-HookRelay-Signature: v1=<hmac>`, and `X-HookRelay-Delivery-ID`, verified in constant time (`crypto/subtle`) with configurable replay tolerance.
- **Transactional Idempotency Keys:** `UNIQUE(tenant_id, idempotency_key)` deduplicates producer retries atomically, preventing duplicate downstream webhook fan-outs.
- **Concurrent Worker Pool & Backoff with Jitter:** Configurable `N` worker goroutines with exponential backoff + jitter, `429 Retry-After` support, and graceful `SIGINT`/`SIGTERM` drain.
- **Dead-Letter Queue (DLQ) & 1-Click Replay:** Exhausted deliveries move to `DEAD_LETTER` and can be replayed via `POST /api/v1/deliveries/{id}/replay` or the embedded Operations Console (`/`).
- **SSRF Protection:** Blocks loopback, RFC1918 private networks, link-local, and cloud metadata IPs (`169.254.169.254`) by default.
- **Observability:** Structured JSON logging (`log/slog`), W3C OpenTelemetry `traceparent` header propagation, and native Prometheus **`GET /metrics`**.

---

## Quick Start

### Run Locally (Single Static Binary)

```bash
go build -o hookrelay ./cmd/hookrelay
./hookrelay --listen 127.0.0.1:8090 --workers 16 --allow-private
```

Open the embedded Operations Console at `http://127.0.0.1:8090/` or scrape Prometheus metrics at `http://127.0.0.1:8090/metrics`.

### Register an Endpoint & Ingest an Idempotent Event

```bash
# 1. Register a webhook destination
curl -sS -X POST http://127.0.0.1:8090/api/v1/endpoints \
  -H "Content-Type: application/json" \
  -d '{"tenant_id":"acme","url":"http://127.0.0.1:8090/health","event_types":["invoice.paid"],"max_attempts":3}'

# 2. Ingest an event with an Idempotency-Key (retrying returns 200 OK without duplicate delivery)
curl -sS -X POST http://127.0.0.1:8090/api/v1/events \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: inv-2026-001" \
  -d '{"tenant_id":"acme","event_type":"invoice.paid","payload":{"invoice_id":"inv_001","amount":250000}}'
```

### Run via Docker Compose

```bash
docker compose up --build
```

---

## Performance & Load Benchmarks

Micro-benchmarks measured via `go test -run=^$ -bench=. -benchmem ./internal/dispatcher` (Intel i5-10300H, Go 1.27, `CGO_ENABLED=0`):

| Operation | Latency | Throughput | Memory / op |
|---|---:|---:|---:|
| HMAC-SHA256 Payload Signing (`BenchmarkHMACSign`) | **2.67 µs** | ~374,000 ops/sec | 776 B |
| Transactional Event Ingest + Fan-Out (`BenchmarkIdempotentEventIngest`) | **166.4 µs** | ~6,000 events/sec | 4.4 KB |

End-to-end HTTP load testing script included at [benchmarks/k6-load.js](benchmarks/k6-load.js):

```bash
k6 run -e BASE_URL=http://127.0.0.1:8090 benchmarks/k6-load.js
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
