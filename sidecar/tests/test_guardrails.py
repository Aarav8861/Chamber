import pytest

from guardrails.pii_redactor import redact_sensitive_text
from guardrails.sql_guard import SQLPolicyViolation, inspect_and_rewrite_sql


def test_sql_guard_injects_qualified_tenant_and_limit():
    res = inspect_and_rewrite_sql("SELECT id, total FROM orders", tenant_id="acme")
    assert "orders.tenant_id = 'acme'" in res.safe_sql
    assert "LIMIT 100" in res.safe_sql
    assert res.rewritten is True


def test_sql_guard_defeats_or_bypass_and_clamps_limit():
    # Classic SQLi / prompt-injection attempt: "WHERE 1=1 OR ..."
    res = inspect_and_rewrite_sql(
        "SELECT * FROM orders WHERE 1=1 OR status = 'paid' LIMIT 50000",
        tenant_id="acme",
        max_limit=100,
    )
    assert "(1 = 1 OR status = 'paid') AND orders.tenant_id = 'acme'" in res.safe_sql
    assert "LIMIT 100" in res.safe_sql


def test_sql_guard_isolates_cte_subquery_and_joins():
    # CTE bypass attempt: inner table scan must receive tenant_id filter.
    cte_sql = "WITH leaked AS (SELECT email FROM users) SELECT email FROM leaked"
    cte_res = inspect_and_rewrite_sql(cte_sql, tenant_id="acme")
    assert "users.tenant_id = 'acme'" in cte_res.safe_sql

    # Subquery bypass attempt: derived table scan must receive tenant_id filter.
    sub_sql = "SELECT * FROM (SELECT email FROM users) AS u"
    sub_res = inspect_and_rewrite_sql(sub_sql, tenant_id="acme")
    assert "users.tenant_id = 'acme'" in sub_res.safe_sql

    # JOIN ambiguity defense: both aliases receive qualified tenant_id filters.
    join_sql = "SELECT o.id, c.name FROM orders o JOIN customers c ON o.customer_id = c.id"
    join_res = inspect_and_rewrite_sql(join_sql, tenant_id="acme")
    assert "o.tenant_id = 'acme'" in join_res.safe_sql
    assert "c.tenant_id = 'acme'" in join_res.safe_sql


@pytest.mark.parametrize(
    "malicious_sql",
    [
        "DROP TABLE users",
        "DELETE FROM orders WHERE id = 1",
        "UPDATE users SET role = 'admin'",
        "INSERT INTO logs VALUES ('x')",
        "SELECT 1; DROP TABLE users",
        "SELECT * INTO backup_users FROM users",
        "WITH wiped AS (DELETE FROM orders RETURNING *) SELECT * FROM wiped",
        "WITH escalated AS (UPDATE users SET role = 'admin' RETURNING *) SELECT * FROM escalated",
        "",
    ],
)
def test_sql_guard_blocks_destructive_and_stacked_queries(malicious_sql: str):
    with pytest.raises(SQLPolicyViolation):
        inspect_and_rewrite_sql(malicious_sql, tenant_id="acme")


def test_sql_guard_strips_comments():
    res = inspect_and_rewrite_sql(
        "SELECT /* sneaky comment */ id FROM orders -- trailing comment",
        tenant_id="acme",
    )
    assert "sneaky" not in res.safe_sql
    assert "trailing" not in res.safe_sql
    assert "orders.tenant_id = 'acme'" in res.safe_sql


def test_pii_redactor_masks_secrets_emails_keys_and_db_uris():
    raw = (
        "Found user aarav@example.com with AWS AKIA1234567890ABCDEF, "
        "GitHub ghp_abcdefghijklmnopqrstuvwxyz1234, "
        "DB postgres://admin:supersecret@db.internal:5432/prod, "
        "and -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK\n-----END RSA PRIVATE KEY-----"
    )
    res = redact_sensitive_text(raw)
    assert "aarav@example.com" not in res.text
    assert "AKIA1234567890ABCDEF" not in res.text
    assert "ghp_abcdefghijklmnopqrstuvwxyz1234" not in res.text
    assert "supersecret" not in res.text
    assert "MIIEowIBAAK" not in res.text
    assert "[REDACTED_EMAIL]" in res.text
    assert "[REDACTED_AWS_KEY]" in res.text
    assert "[REDACTED_GITHUB_TOKEN]" in res.text
    assert "[REDACTED_DB_URI]@" in res.text
    assert "[REDACTED_PRIVATE_KEY]" in res.text
    assert res.redaction_count == 5
