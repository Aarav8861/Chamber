# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **CHAMBER**, please **do not** open a public GitHub issue.

Instead, email **guptaaarav44@gmail.com** with:
- A concise summary of the issue and affected component (e.g., `internal/policy`, `internal/hitl`, `sidecar/guardrails/sql_guard.py`)
- Steps to reproduce or a minimal proof of concept
- Any suggested remediation

I aim to acknowledge reports within **72 hours** and share a remediation plan or status update as soon as the issue is reproduced.

## Scope & Status

CHAMBER is an independent open-source engineering project exploring MCP agent security architecture. It has **not** undergone an independent third-party security audit. Do not deploy it in regulated production environments without your own threat modeling, secrets management, and security review.

Supported areas for reports include:
- AuthN/AuthZ bypasses (JWT/JWKS, OPA Rego policies, admin vs. agent RBAC)
- HITL approval replay or payload-hash mismatch bypasses
- SSRF, DNS rebinding, or transport validation bypasses
- SQL AST tenant-isolation or CTE restriction bypasses (`sql_guard.py`)
- Secret/PII redaction leaks (`pii_redactor.py`) and prompt-injection scanner bypasses
