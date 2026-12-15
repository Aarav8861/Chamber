"""Post-tool output redactor for secrets, tokens, and PII before entering LLM context."""

from __future__ import annotations

import re
from dataclasses import dataclass

_REDACTION_RULES: list[tuple[str, re.Pattern[str], str]] = [
    (
        "private_key",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "db_credentials",
        re.compile(r"\b(?:postgres|postgresql|mysql|redis|mongodb)://[^\s:@/]+:[^\s@/]+@"),
        "[REDACTED_DB_URI]@",
    ),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_API_KEY]"),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
]


@dataclass(frozen=True)
class RedactionResult:
    text: str
    redacted_types: tuple[str, ...]
    redaction_count: int


def redact_sensitive_text(text: str) -> RedactionResult:
    """Mask known secret/PII patterns in tool output text."""
    if not text:
        return RedactionResult(text=text, redacted_types=(), redaction_count=0)

    cleaned = text
    found_types: list[str] = []
    total = 0

    for label, pattern, replacement in _REDACTION_RULES:
        cleaned, count = pattern.subn(replacement, cleaned)
        if count > 0:
            found_types.append(label)
            total += count

    return RedactionResult(
        text=cleaned,
        redacted_types=tuple(found_types),
        redaction_count=total,
    )
