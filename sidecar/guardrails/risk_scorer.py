"""Layer-2 Semantic Risk Scorer for unknown high-risk MCP tools (Hybrid HITL).

Catches irreversible, destructive, financial, or credential-revoking tools that do not
match deterministic Layer-1 patterns (e.g., purge_account, wipe_cluster, wire_funds).
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

_DESTRUCTIVE_VERBS = {
    "purge", "wipe", "nuke", "destroy", "erase", "remove", "terminate",
    "drop", "delete", "revoke", "shred", "format", "reset", "truncate",
}
_FINANCIAL_VERBS = {
    "wire", "transfer", "refund", "payout", "charge", "disburse", "withdraw", "pay",
}
_HIGH_IMPACT_NOUNS = {
    "account", "accounts", "user", "users", "cluster", "database", "db", "table",
    "records", "data", "keys", "key", "token", "tokens", "secret", "secrets",
    "funds", "money", "payment", "balance", "role", "admin", "production", "prod",
    "credentials", "billing", "invoice", "bucket",
}

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))


@dataclass(frozen=True)
class RiskResult:
    high_risk: bool
    score: float
    reasons: tuple[str, ...]


def score_tool_risk(
    tool_name: str,
    description: str = "",
    destructive_hint: bool = False,
    threshold: float = 0.65,
) -> RiskResult:
    """Estimate semantic risk (0..1) of an MCP tool call."""
    # Explicit MCP annotation always escalates to HITL.
    if destructive_hint:
        return RiskResult(high_risk=True, score=0.98, reasons=("mcp_destructive_hint",))

    combined = f"{tool_name} {description}".lower().replace("_", " ").replace("-", " ")
    tokens = set(_TOKEN_RE.findall(combined))

    logit = -2.6  # Benign baseline ~0.069
    reasons: list[str] = []

    if tokens & _DESTRUCTIVE_VERBS:
        logit += 2.3
        reasons.append("destructive_action_verb")
    if tokens & _FINANCIAL_VERBS:
        logit += 2.4
        reasons.append("financial_action_verb")
    if tokens & _HIGH_IMPACT_NOUNS:
        logit += 1.4
        reasons.append("high_impact_target_noun")
    if "permanently" in combined or "irreversible" in combined or "cannot be undone" in combined:
        logit += 2.0
        reasons.append("irreversible_impact_signal")

    score = round(_sigmoid(logit), 4)
    return RiskResult(
        high_risk=score >= threshold,
        score=score,
        reasons=tuple(reasons),
    )
