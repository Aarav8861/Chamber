# CHAMBER

[![CHAMBER CI](https://github.com/Aarav8861/Chamber/actions/workflows/ci.yml/badge.svg)](https://github.com/Aarav8861/Chamber/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**C**ircuit-breaking **H**ardened **A**gent **M**CP **B**oundary & **E**nforcement **R**outer

**What happens after an AI agent decides to delete a user, query a database, or call an external tool?**

**CHAMBER** is an open-source security gateway and engineering project for **Model Context Protocol (MCP)** AI agents. It sits between any AI agent/client and upstream MCP tool servers to enforce authentication, access policies, rate limits, SQL tenant isolation, secret redaction, prompt-injection scanning, manifest pinning, and single-use Human-in-the-Loop (HITL) approvals—with live per-tenant configuration and an interactive 3D WebGL dashboard.

![CHAMBER 3D Security Pipeline Dashboard](docs/chamber-3d-dashboard.png)

> **Status note:** CHAMBER is an independent open-source engineering project built to explore MCP agent security and gateway architecture. It has **not** undergone an independent third-party security audit. Local single-machine micro-benchmarks are reported below; multi-VU load benchmarks are pending.

---

## Architecture

CHAMBER uses a two-process design: a **Go** gateway (`:8080`) for protocol validation, auth, RBAC, rate limiting, approvals, proxying, and manifest pinning, plus a **Python FastAPI** sidecar (`:8090`) for SQL AST parsing/rewriting, PII/secret redaction, semantic tool-risk scoring, and prompt-injection checks.

```mermaid
flowchart LR
    Agent["AI Agent / MCP Client"] -->|"Streamable HTTP + JWT/JWKS"| TG["01 TransportGuard<br/>(Origin 403, Batch Block, Header Integrity)"]
    TG --> AUTH["02 JWT / OAuth 2.1 JWKS<br/>(401, aud Binding, Strip Auth)"]
    AUTH --> AUDIT["03 Async AuditLogger<br/>(PostgreSQL)"]
    AUDIT --> OPA["04 Embedded OPA Rego v1<br/>(403, 50ms Timeout, No http.send)"]
    OPA --> CB["05 Redis Lua Breaker<br/>(Sliding Window + 3-State CB, 429 + Retry-After)"]
    CB --> HITL["06 Hybrid HITL Gate<br/>(Patterns + Layer-2 Risk Score, 202 Accepted)"]
    HITL --> PY["07 Python AI / AST Sidecar<br/>(sqlglot Tenant Rewrite + Injection + PII)"]
    PY --> PROXY["08 Multi-Upstream Router & Pin<br/>(Dialer.Control SSRF Lock, SHA-256 Pin 409)"]
    PROXY -->|"MCP JSON-RPC / SSE"| MCP["Upstream MCP Servers<br/>(/mcp, /mcp/{name})"]
```

---

## Key Capabilities

- **Single-Use Human-in-the-Loop (HITL) Approvals:** High-risk calls pause with `202 Accepted` and create a PostgreSQL ticket (`15m` TTL) bound to the caller and SHA-256 payload hash. Approving executes the request **once** (`APPROVED -> CONSUMED`); replaying the same approval returns `403`.
- **Hybrid Tool-Risk Detection:** Combines deterministic glob patterns (`delete_*`, `drop_*`, `transfer_funds`) with a Python semantic risk scorer (`sidecar/guardrails/risk_scorer.py`) that flags unknown destructive tool names (e.g., `purge_account`) for approval.
- **Zero-Restart Live Tenant Config (`10s` TTL cache):** 8 per-tenant settings apply live across Go and Python without restarting the gateway:
  - Rate limit (`budget_max_calls`, `budget_window_sec`) with `Retry-After` headers on HTTP `429`
  - HITL high-risk tool patterns (`hitl_tools`)
  - SQL guardrails (`sql_max_limit`, `tenant_column`, `allowed_tables`)
  - Response protection (`enable_pii_redaction`, `injection_threshold` — passed per request)
- **Dynamic Multi-Upstream Routing (`/mcp/{name}`):** Register and remove upstream MCP servers in PostgreSQL via the Admin API or dashboard.
- **Flexible AuthN:** Supports **OAuth 2.1 / OIDC JWKS** (`RS256` / `ES256` via `CHAMBER_JWKS_URL`) or **HS256 JWT** with `aud` binding and `Authorization` header stripping before upstream forwarding.
- **Interactive 3D Dashboard (`http://127.0.0.1:8095`):**
  - WebGL 3D pipeline twin (Three.js + `OrbitControls`) with clickable pillar inspector cards
  - 10 simulated scenarios (including `8. High-Risk delete_user` + `Replay` test) and a one-click `Run Full 10-Step Demo` mode
  - **Audit Trail** (CSV/JSON export), **HITL Queue**, **Manifest Pins**, **Metrics & Latency**, **OPA Dry-Run Tester**, and **Webhook Alert Tester**
- **Deployment Packaging:** `Dockerfile`, `sidecar/Dockerfile`, `docker-compose.yml`, and a starter Kubernetes Helm chart under `deploy/helm/chamber/`.

---

## Threat Model & Protections

| Threat / Failure Mode | How CHAMBER Handles It | Implementation |
| :--- | :--- | :--- |
| **DNS Rebinding & Batch Smuggling** | Strict `Origin` allowlist (`403`), `Mcp-Method`/`Mcp-Name` body integrity (`400`/`-32020`), JSON-RPC array batch rejection | [transport.go](internal/security/transport.go) |
| **SSRF & Metadata Access (`169.254.169.254`)** | Socket-level `net.Dialer.Control` IP validation defeating TOCTOU DNS rebinding + CGNAT `100.64.0.0/10` block | [transport.go](internal/security/transport.go) |
| **MCP Rug Pulls & Tool Poisoning** | Canonical full-object SHA-256 manifest pinning (`409`) + invisible zero-width/Tag Unicode & injection scan (`403`) | [manifest.go](internal/security/manifest.go) |
| **Token Confusion & Passthrough** | OAuth 2.1 JWKS (`RS256`/`ES256`) or HS256 JWT with `aud` binding (`401`) and `Authorization` stripping before upstream forwarding | [jwt.go](internal/auth/jwt.go), [jwks.go](internal/auth/jwks.go) |
| **Over-Privileged Agents** | Zero-trust embedded Rego v1 (`default allow := false`), `50ms` timeout, `http.send` disabled (`403`) | [opa.go](internal/policy/opa.go), [chamber.rego](policies/chamber.rego) |
| **Runaway Loops & Retry Storms** | Atomic Redis Lua sliding-window budgets (live per-tenant) + `CLOSED`/`OPEN`/`HALF-OPEN` circuit breaker (`429` + `Retry-After`) | [circuit_breaker.go](internal/ratelimit/circuit_breaker.go) |
| **SQLi, `WITH ... DELETE` CTEs & Cross-Tenant Leaks** | `sqlglot` multi-scope AST parser blocking DML/DDL CTEs, enforcing `allowed_tables`, wrapping `WHERE`, injecting `<table>.<tenant_column>`, clamping `LIMIT` | [sql_guard.py](sidecar/guardrails/sql_guard.py) |
| **Paraphrased Tool Poisoning & Shadowing** | Per-request thread-safe calibrated intent scorer + optional local ONNX `protectai/deberta-v3-base-prompt-injection-v2` (`CHAMBER_ENABLE_ONNX=true`) | [injection_detector.py](sidecar/guardrails/injection_detector.py) |
| **Secret & PII Leakage in Tool Outputs** | Scrubs AWS keys, GitHub/OpenAI tokens, JWTs, PEM private keys, DB URIs, emails, and SSNs (toggleable live per tenant) | [pii_redactor.py](sidecar/guardrails/pii_redactor.py) |
| **Unapproved or Replayed Destructive Actions** | Hybrid 2-layer HITL pause (`202`), tenant-scoped admin `/approve`, `15m` TTL, caller + SHA-256 payload binding, atomic single-use consume | [middleware.go](internal/hitl/middleware.go), [risk_scorer.py](sidecar/guardrails/risk_scorer.py) |

---

## Prerequisites

- **Go** 1.22+ (tested on Go 1.27)
- **Python** 3.11+ (tested on Python 3.13)
- **Docker Desktop** (for PostgreSQL 16 and Redis 7)

---

## Quickstart

### Option A — Full Interactive Demo & Dashboard (Fastest)
Starts a mock MCP server (`:9000`), Python sidecar (`:8090`), Go gateway (`:8080`), and the 3D dashboard (`http://127.0.0.1:8095`) together:

```powershell
# 1. Start Redis & PostgreSQL
docker compose up -d

# 2. Set up Python sidecar virtualenv (first time only)
cd sidecar
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
cd ..

# 3. Launch the full stack + interactive dashboard
.\sidecar\.venv\Scripts\python.exe demo\web_demo.py
```
Then open **`http://127.0.0.1:8095`** in your browser.

### Option B — Run Services Individually
```powershell
docker compose up -d
cd sidecar; .\.venv\Scripts\uvicorn server:app --host 127.0.0.1 --port 8090
# In a second terminal:
copy .env.example .env
go run ./cmd/chamber
```
- Health check: `GET http://localhost:8080/healthz`
- Prometheus metrics: `GET http://localhost:8080/metrics`

---

## Demo Walkthrough

- **Single-use approval & replay protection:** Click **`8. High-Risk delete_user`** (`202`) → **Approve as Admin & Execute Once** (`200`) → open **HITL Queue** → click **Replay** on the `CONSUMED` ticket (`403`).
- **SQL AST rewriting & secret redaction:** Click **`6. Trojan-Horse SQL CTE`** (`403`) vs. **`7. Safe SQL + AWS Key Leak`** (`200` with tenant filter, `LIMIT`, and `[REDACTED_AWS_KEY]`).
- **Runaway loops & rug pulls:** Click **`9. Runaway Agent Loop`** (`429` + `Retry-After`) and **`10. Server Rug Pull`** (`409 Conflict`).
- **Live config changes:** Open **Settings & Servers**, edit any of the 8 settings, click **Save Live Config**, and re-run a scenario to observe the updated enforcement.

---

## Testing & Benchmarks

- **Go test suite (10 packages with tests):** Covers JWT/JWKS auth, OPA policy enforcement, sliding-window rate limiting & circuit-breaker recovery (`miniredis`), HITL lifecycle & RBAC, manifest pinning, multi-upstream routing, SSRF/transport checks, proxy SSE handling, metrics, and sidecar client logic.
- **Python test suite (114 tests):** Covers unit, FastAPI server, SQL AST bypasses, PII/secret redaction, cross-server tool shadowing, and adversarial prompt-injection cases.

```powershell
# Go static analysis & tests
go vet ./...
go test ./...

# Python test suite (114 tests)
cd sidecar
.\.venv\Scripts\python.exe -m pytest -v

# k6 load benchmark script (requires k6 CLI + running gateway)
k6 run benchmarks/k6_mcp_load.js
```

### Local Micro-Benchmark (Single-Machine Dev Stack)
Measured sequentially over loopback (`127.0.0.1`) against the running demo stack (Windows, Go gateway `:8080`, Python FastAPI sidecar `:8090`, Docker PostgreSQL 16 + Redis 7, mock MCP `:9000`, 5 warm-up requests excluded). These numbers illustrate the cost difference between the Go-only hot path and requests that cross the Python sidecar—**not** multi-node production capacity.

| Path | Layers Exercised | Samples | p50 | p95 | Mean |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `GET /healthz` | Go HTTP server | 60 | 0.57 ms | 1.00 ms | 1.38 ms |
| `Origin` block (`403`) | TransportGuard | 60 | 0.61 ms | 0.90 ms | 0.65 ms |
| OPA deny (`403`) | TransportGuard + JWT + async Audit + embedded OPA | 60 | 0.86 ms | 1.37 ms | 0.93 ms |
| SQL rewrite + PII redact (`200`) | Full Go pipeline + Redis Lua + HITL + Python `sqlglot` + mock MCP + PII redactor | 40 | 9.89 ms | 11.74 ms | 10.12 ms |

---

## Known Limitations & Trade-Offs

- **Single global webhook target:** Real HITL webhook alerts currently read `CHAMBER_HITL_WEBHOOK_URL` rather than per-tenant notification channels (Slack / Teams / Email / HMAC-signed webhooks). The dashboard's **Webhook Alert Tester** validates URLs on demand.
- **10-second config cache TTL:** Per-tenant config updates propagate within 10 seconds per gateway instance; multi-node deployments would benefit from Redis Pub/Sub cache invalidation for near-instant propagation.
- **Approval consumption vs. exactly-once execution:** Single-use HITL tickets prevent reusing an approval after consumption, but if an approved upstream call succeeds and the network response is lost, safe retries still require upstream idempotency keys.
- **Multi-VU & ONNX benchmarks pending:** Single-machine sequential loopback numbers are reported above. Multi-VU `k6` load tests and `CHAMBER_ENABLE_ONNX=true` `DeBERTa-v3` CPU vs. GPU benchmarks are not yet published.
- **Demo defaults:** `demo/web_demo.py` uses synthetic data (`acme`, mock user `42`, local dev passwords) strictly for local exploration.

---

## License
MIT — see [LICENSE](LICENSE).
