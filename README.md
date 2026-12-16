# CHAMBER

**C**ircuit-breaking **H**ardened **A**gent **M**CP **B**oundary & **E**nforcement **R**outer

CHAMBER is a horizontally scalable, protocol-native security proxy and guardrail gateway for **Model Context Protocol (MCP)** AI agents. Built with a low-latency **Go** hot path (embedded OPA, Redis Lua circuit breakers, PostgreSQL persistence, Prometheus metrics) and a **Python** semantic/ML sidecar (`sqlglot` AST tenant isolation, PII/secret redaction, and prompt-injection detection).

---

## Architecture

```mermaid
flowchart LR
    Agent["AI Agent / MCP Client"] -->|"Streamable HTTP + JWT"| TG["TransportGuard (Origin 403, Batch Block, Header Integrity)"]
    TG -->|"JWT AuthN (401, aud, Strip Auth)"| OPA["Embedded OPA Rego v1 (403)"]
    OPA -->|"Non-blocking"| AUDIT["Async AuditLogger (PostgreSQL)"]
    OPA -->|"Redis Lua"| CB["Sliding-Window + 3-State Circuit Breaker (429)"]
    CB -->|"High-risk tools"| HITL["Async HITL Gate (202 Accepted, 15m TTL)"]
    HITL -->|"SQL AST Check (250ms)"| PY["Python Guardrail Sidecar (sqlglot + ML + PII)"]
    PY -->|"Safe Rewritten Call"| PROXY["Go Reverse Proxy (Dialer.Control SSRF Lock, SHA-256 Pinning)"]
    PROXY -->|"MCP JSON-RPC / SSE"| MCP["Upstream MCP Server"]
```

---

## Threat Model & Protections

| Threat / Failure Mode | How CHAMBER Stops It | Implementation |
| :--- | :--- | :--- |
| **DNS Rebinding & Batch Smuggling** | Strict `Origin` allowlist (`403`), `Mcp-Method`/`Mcp-Name` body integrity (`400`/`-32020`), JSON-RPC array batch rejection | [transport.go](internal/security/transport.go) |
| **SSRF & Metadata Theft (`169.254.169.254`)** | Socket-level `net.Dialer.Control` IP validation defeating TOCTOU DNS rebinding + CGNAT `100.64.0.0/10` block | [transport.go](internal/security/transport.go) |
| **MCP Rug Pulls & Tool Poisoning** | Canonical full-object SHA-256 manifest pinning (`409`) + invisible zero-width/Tag Unicode & injection scan (`403`) | [manifest.go](internal/security/manifest.go) |
| **Token Confusion & Passthrough** | HS256 JWT verification with `aud` binding (`401`) and `Authorization` header stripping before upstream forwarding | [jwt.go](internal/auth/jwt.go) |
| **Over-Privileged Agents** | Zero-trust embedded Rego v1 (`default allow := false`), `50ms` timeout, `http.send` disabled (`403`) | [opa.go](internal/policy/opa.go), [chamber.rego](policies/chamber.rego) |
| **Runaway Loops & Retry Storms** | Atomic Redis Lua sliding-window budgets + `CLOSED`/`OPEN`/`HALF-OPEN` circuit breaker (`429`) + `25ms` Redis timeout | [circuit_breaker.go](internal/ratelimit/circuit_breaker.go) |
| **SQLi, `WITH ... DELETE` CTEs & Cross-Tenant Leaks** | `sqlglot` multi-scope AST parser blocking DML/DDL CTEs, wrapping `WHERE`, injecting `<table>.tenant_id`, clamping `LIMIT` | [sql_guard.py](sidecar/guardrails/sql_guard.py) |
| **Paraphrased Tool Poisoning & Shadowing** | Calibrated intent scorer + optional local ONNX `protectai/deberta-v3-base-prompt-injection-v2` (`CHAMBER_ENABLE_ONNX=true`) | [injection_detector.py](sidecar/guardrails/injection_detector.py) |
| **Secret & PII Leakage in Tool Outputs** | Scrubs AWS keys, GitHub/OpenAI tokens, JWTs, PEM private keys, DB URIs, emails, and SSNs before LLM ingestion | [pii_redactor.py](sidecar/guardrails/pii_redactor.py) |
| **Unapproved Destructive Actions** | Async HITL pause (`202 Accepted`), admin-only `/approve`, `15m` TTL, caller + SHA-256 payload binding, single-use consume | [middleware.go](internal/hitl/middleware.go), [postgres.go](internal/storage/postgres.go) |

---

## Quickstart

### 1. Start Redis & PostgreSQL
```powershell
docker compose up -d
```

### 2. Start Python Guardrail Sidecar
```powershell
cd sidecar
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
.\.venv\Scripts\uvicorn server:app --host 127.0.0.1 --port 8090
```

### 3. Run CHAMBER Go Gateway
```powershell
copy .env.example .env
go run ./cmd/chamber
```
* Health check: `GET http://localhost:8080/healthz`
* Prometheus metrics: `GET http://localhost:8080/metrics`

---

## Testing & Benchmarks

```powershell
# Go unit & integration tests
go test -race -v ./...

# Python unit, server & 105-case adversarial red-team suite
cd sidecar
$env:PYTHONPATH = "."
.\.venv\Scripts\pytest -v

# k6 load benchmark (requires k6 CLI + running gateway)
k6 run benchmarks/k6_mcp_load.js
```

## License
MIT — see [LICENSE](LICENSE).
