"""FastAPI server exposing CHAMBER's Python AST, PII redaction, and AI injection guardrails."""

from __future__ import annotations

from fastapi import FastAPI
from pydantic import BaseModel, Field

from guardrails.injection_detector import PromptInjectionDetector
from guardrails.pii_redactor import redact_sensitive_text
from guardrails.risk_scorer import score_tool_risk
from guardrails.sql_guard import SQLPolicyViolation, inspect_and_rewrite_sql

app = FastAPI(title="CHAMBER Guardrail Sidecar", version="0.2.0")
detector = PromptInjectionDetector()


class SQLGuardRequest(BaseModel):
    sql: str
    tenant_id: str
    tenant_column: str = "tenant_id"
    allowed_tables: list[str] = Field(default_factory=list)
    max_limit: int = Field(default=100, ge=1, le=1000)


class SQLGuardResponse(BaseModel):
    allowed: bool
    safe_sql: str = ""
    rewritten: bool = False
    reason: str = ""


class InjectionRequest(BaseModel):
    text: str
    threshold: float = Field(default=0.65, ge=0.0, le=1.0)


class InjectionResponse(BaseModel):
    is_injection: bool
    score: float
    backend: str
    reasons: list[str]


class RedactRequest(BaseModel):
    text: str


class RedactResponse(BaseModel):
    text: str
    redacted_types: list[str]
    redaction_count: int


class RiskRequest(BaseModel):
    tool_name: str
    description: str = ""
    destructive_hint: bool = False
    threshold: float = Field(default=0.65, ge=0.0, le=1.0)


class RiskResponse(BaseModel):
    high_risk: bool
    score: float
    reasons: list[str]


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok", "service": "chamber-sidecar"}


@app.post("/v1/guard/sql", response_model=SQLGuardResponse)
def guard_sql(req: SQLGuardRequest) -> SQLGuardResponse:
    try:
        res = inspect_and_rewrite_sql(
            req.sql,
            req.tenant_id,
            tenant_column=req.tenant_column,
            allowed_tables=req.allowed_tables or None,
            max_limit=req.max_limit,
        )
        return SQLGuardResponse(
            allowed=True,
            safe_sql=res.safe_sql,
            rewritten=res.rewritten,
            reason=res.reason,
        )
    except SQLPolicyViolation as exc:
        return SQLGuardResponse(allowed=False, reason=str(exc))


@app.post("/v1/guard/injection", response_model=InjectionResponse)
def guard_injection(req: InjectionRequest) -> InjectionResponse:
    detector.threshold = req.threshold
    res = detector.predict(req.text)
    return InjectionResponse(
        is_injection=res.is_injection,
        score=res.score,
        backend=res.backend,
        reasons=list(res.reasons),
    )


@app.post("/v1/guard/redact", response_model=RedactResponse)
def guard_redact(req: RedactRequest) -> RedactResponse:
    res = redact_sensitive_text(req.text)
    return RedactResponse(
        text=res.text,
        redacted_types=list(res.redacted_types),
        redaction_count=res.redaction_count,
    )


@app.post("/v1/guard/risk", response_model=RiskResponse)
def guard_risk(req: RiskRequest) -> RiskResponse:
    res = score_tool_risk(
        req.tool_name,
        description=req.description,
        destructive_hint=req.destructive_hint,
        threshold=req.threshold,
    )
    return RiskResponse(
        high_risk=res.high_risk,
        score=res.score,
        reasons=list(res.reasons),
    )
