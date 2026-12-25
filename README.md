# CHAMBER

**C**ircuit-breaking **H**ardened **A**gent **M**CP **B**oundary & **E**nforcement **R**outer

CHAMBER is a horizontally scalable, protocol-native security proxy and **enterprise control plane** for **Model Context Protocol (MCP)** AI agents. It sits between any AI agent/client and upstream MCP tool servers to enforce zero-trust auth, policy, rate limits, SQL tenant isolation, secret redaction, prompt-injection defense, manifest pinning, and Human-in-the-Loop (HITL) approvals—with **zero-restart hot-reloadable per-tenant configuration** and a live **Control Plane Dashboard**.

Built with a low-latency **Go** hot path (embedded OPA Rego v1, Redis Lua circuit breakers, PostgreSQL persistence, Prometheus metrics) and a **Python FastAPI** semantic/ML sidecar (`sqlglot` AST rewriting, PII/secret redaction, prompt-injection detection, and Layer-2 semantic tool-risk scoring).

---

## Architecture

```mermaid
flowchart LR
    Agent["AI Agent / MCP Client"] -->|"Streamable HTTP + JWT/JWKS"| TG["01 TransportGuard<br/>(Origin 403, Batch Block, Header Integrity)"]
    TG --> AUTH["02 JWT / OAuth 2.1 JWKS<br/>(401, aud Binding, Strip Auth)"]
    AUTH --> AUDIT["03 Async AuditLogger<br/>(PostgreSQL)"]
    AUDIT --> OPA["04 Embedded OPA Rego v1<br/>(403, 50ms Timeout, No http.send)"]
    OPA --> CB["05 Redis Lua Breaker<br/>(Sliding Window + 3-State CB, 429 + Retry-After)"]
    CB --> HITL["06 Hybrid HITL Gate<br/>(Patterns + Layer-2 AI Risk, 202 Accepted)"]
    HITL --> PY["07 Python AI / AST Sidecar<br/>(sqlglot Tenant Rewrite + Injection + PII)"]
    PY --> PROXY["08 Multi-Upstream Router & Pin<br/>(Dialer.Control SSRF Lock, SHA-256 Pin 409)"]
    PROXY -->|"MCP JSON-RPC / SSE"| MCP["Upstream MCP Servers<br/>(/mcp, /mcp/{name})"]
```

---

## Key Features (v2.1)

- **Multi-Upstream MCP Routing (`/mcp/{name}`):** Dynamically register and remove upstream MCP servers in PostgreSQL via the Control Plane API/UI without restarting the gateway.
- **Zero-Restart Live Tenant Config (10s TTL Cache):** All 8 per-tenant knobs apply live across Go and Python with zero restarts:
  - Rate limit (`budget_max_calls`, `budget_window_sec`) with standard `Retry-After` headers on HTTP `429`
  - HITL high-risk tool patterns (`hitl_tools`)
  - SQL guardrails (`sql_max_limit`, `tenant_column`, `allowed_tables`)
  - Response protection (`enable_pii_redaction`, `injection_threshold` — thread-safe per-request override)
- **Hybrid 2-Layer HITL Approvals:**
  - *Layer 1 (Deterministic):* Glob pattern matching (`delete_*`, `drop_*`, `transfer_funds`)
  - *Layer 2 (Semantic Risk Scorer):* Flags unknown destructive tools (e.g., `purge_account`, `revoke_all_keys`) for human review (`202 Accepted`, `15m` TTL, tenant-scoped admin RBAC, caller + SHA-256 payload binding, atomic single-use consume)
- **Enterprise AuthN:** Supports both **OAuth 2.1 / OIDC JWKS** (`RS256` / `ES256` via `CHAMBER_JWKS_URL`) and HS256 JWTs with strict `aud` binding and `Authorization` header stripping.
- **Interactive Control Plane Dashboard (`http://127.0.0.1:8095`):**
  - 10 one-click **Attack Lab** scenarios with live 8-stage pipeline trace
  - **Audit Trail** with CSV/JSON compliance export
  - **HITL Queue** with one-click Approve, Execute Once, Replay Attack test (`403`), and Deny
  - **Manifest Pins** inspector for canonical SHA-256 rug-pull detection
  - **Settings & Servers** tab with live tenant config, dynamic MCP registry, **OPA Rego Dry-Run Tester**, and **HITL Webhook Alert Tester**
- **Production Packaging:** `Dockerfile`, `sidecar/Dockerfile`, `docker-compose.yml`, and Kubernetes Helm chart under `deploy/helm/chamber/`.

---

## Threat Model & Protections

| Threat / Failure Mode | How CHAMBER Stops It | Implementation |
| :--- | :--- | :--- |
| **DNS Rebinding & Batch Smuggling** | Strict `Origin` allowlist (`403`), `Mcp-Method`/`Mcp-Name` body integrity (`400`/`-32020`), JSON-RPC array batch rejection | [transport.go](internal/security/transport.go) |
| **SSRF & Metadata Theft (`169.254.169.254`)** | Socket-level `net.Dialer.Control` IP validation defeating TOCTOU DNS rebinding + CGNAT `100.64.0.0/10` block | [transport.go](internal/security/transport.go) |
| **MCP Rug Pulls & Tool Poisoning** | Canonical full-object SHA-256 manifest pinning (`409`) + invisible zero-width/Tag Unicode & injection scan (`403`) | [manifest.go](internal/security/manifest.go) |
| **Token Confusion & Passthrough** | OAuth 2.1 JWKS (`RS256`/`ES256`) or HS256 JWT with `aud` binding (`401`) and `Authorization` stripping before upstream forwarding | [jwt.go](internal/auth/jwt.go), [jwks.go](internal/auth/jwks.go) |
| **Over-Privileged Agents** | Zero-trust embedded Rego v1 (`default allow := false`), `50ms` timeout, `http.send` disabled (`403`) | [opa.go](internal/policy/opa.go), [chamber.rego](policies/chamber.rego) |
| **Runaway Loops & Retry Storms** | Atomic Redis Lua sliding-window budgets (live per-tenant) + `CLOSED`/`OPEN`/`HALF-OPEN` circuit breaker (`429` + `Retry-After`) | [circuit_breaker.go](internal/ratelimit/circuit_breaker.go) |
| **SQLi, `WITH ... DELETE` CTEs & Cross-Tenant Leaks** | `sqlglot` multi-scope AST parser blocking DML/DDL CTEs, enforcing `allowed_tables`, wrapping `WHERE`, injecting `<table>.<tenant_column>`, clamping `LIMIT` | [sql_guard.py](sidecar/guardrails/sql_guard.py) |
| **Paraphrased Tool Poisoning & Shadowing** | Per-request thread-safe calibrated intent scorer + optional local ONNX `protectai/deberta-v3-base-prompt-injection-v2` (`CHAMBER_ENABLE_ONNX=true`) | [injection_detector.py](sidecar/guardrails/injection_detector.py) |
| **Secret & PII Leakage in Tool Outputs** | Scrubs AWS keys, GitHub/OpenAI tokens, JWTs, PEM private keys, DB URIs, emails, and SSNs (toggleable live per tenant) | [pii_redactor.py](sidecar/guardrails/pii_redactor.py) |
| **Unapproved Destructive Actions** | Hybrid 2-layer HITL pause (`202`), tenant-scoped admin `/approve`, `15m` TTL, caller + SHA-256 payload binding, single-use consume | [middleware.go](internal/hitl/middleware.go), [risk_scorer.py](sidecar/guardrails/risk_scorer.py) |

---

## Quickstart

### Option A — Full Interactive Demo & Dashboard (Fastest)
Starts Mock MCP (`:9000`), Python Sidecar (`:8090`), Go Gateway (`:8080`), and the Web Control Plane (`http://127.0.0.1:8095`) in one command:

```powershell
# 1. Start Redis & PostgreSQL (requires Docker Desktop)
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
* Health check: `GET http://localhost:8080/healthz`
* Prometheus metrics: `GET http://localhost:8080/metrics`

---

## Interactive Demo Walkthrough (2 Minutes)
1. **Overview & Lab** — Click **`1. Clean tools/list`** (`200`), then **`2. Evil Website Origin`** (`403`), **`6. Trojan-Horse SQL CTE`** (`403`), and **`7. Safe SQL + AWS Key Leak`** (`200` with tenant rewrite + `[REDACTED_AWS_KEY]`).
2. **HITL Pause & Replay Protection** — Click **`8. High-Risk delete_user`** (`202`), click **Approve as Admin & Execute Once**, then click **Test Replay Attack (`403`)**.
3. **Runaway Loop & `Retry-After`** — Click **`9. Runaway Agent Loop`** (`429`, `Retry-After: 30s`).
4. **MCP Rug Pull Defense** — Click **`10. Server Rug Pull`** (`409 Conflict` against the pinned SHA-256 hash in **Manifest Pins**).
5. **Live Zero-Restart Config** — Open **Settings & Servers**, change `sql_max_limit` from `50` to `10` (or toggle PII redaction off), click **Save Live Config**, and re-run **`7. Safe SQL + AWS Key Leak`** to see the change take effect immediately.

---

## Testing & Benchmarks

```powershell
# Go static analysis, unit & integration tests (10 packages)
go vet ./...
go test ./...

# Python unit, server & adversarial red-team suite (114 tests)
cd sidecar
.\.venv\Scripts\python.exe -m pytest -v

# k6 load benchmark (requires k6 CLI + running gateway)
k6 run benchmarks/k6_mcp_load.js
```

## License
MIT — see [LICENSE](LICENSE).
