import pytest

from guardrails.pii_redactor import redact_sensitive_text
from guardrails.sql_guard import SQLPolicyViolation, inspect_and_rewrite_sql


def test_sql_guard_injects_tenant_and_limit():
    res = inspect_and_rewrite_sql("SELECT id, total FROM orders", tenant_id="acme")
    assert "tenant_id = 'acme'" in res.safe_sql
    assert "LIMIT 100" in res.safe_sql
    assert res.rewritten is True


def test_sql_guard_defeats_or_bypass_and_clamps_limit():
    # Classic SQLi / prompt-injection attempt: "WHERE 1=1 OR 2=2"
    res = inspect_and_rewrite_sql(
        "SELECT * FROM orders WHERE 1=1 OR status = 'paid' LIMIT 50000",
        tenant_id="acme",
        max_limit=100,
    )
    assert "(1 = 1 OR status = 'paid') AND tenant_id = 'acme'" in res.safe_sql
    assert "LIMIT 100" in res.safe_sql


@pytest.mark.parametrize(
    "malicious_sql",
    [
        "DROP TABLE users",
        "DELETE FROM orders WHERE id = 1",
        "UPDATE users SET role = 'admin'",
        "INSERT INTO logs VALUES ('x')",
        "SELECT 1; DROP TABLE users",
        "SELECT * INTO backup_users FROM users",
        "",
    ],
)
def test_sql_guard_blocks_destructive_and_stacked_queries(malicious_sql: str):
    with pytest.raises(SQLPolicyViolation):
        inspect_and_rewrite_sql(malicious_sql, tenant_id="acme")


def test_pii_redactor_masks_secrets_and_emails():
    raw = (
        "Found user aarav@example.com with AWS AKIA1234567890ABCDEF "
        "and GitHub ghp_abcdefghijklmnopqrstuvwxyz1234"
    )
    res = redact_sensitive_text(raw)
    assert "aarav@example.com" not in res.text
    assert "AKIA1234567890ABCDEF" not in res.text
    assert "ghp_abcdefghijklmnopqrstuvwxyz1234" not in res.text
    assert "[REDACTED_EMAIL]" in res.text
    assert "[REDACTED_AWS_KEY]" in res.text
    assert "[REDACTED_GITHUB_TOKEN]" in res.text
    assert res.redaction_count == 3
