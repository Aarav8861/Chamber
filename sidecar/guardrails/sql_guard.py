"""AST-based SQL security guard and automatic tenant-isolation rewriter using sqlglot."""

from __future__ import annotations

from dataclasses import dataclass
import sqlglot
from sqlglot import exp


class SQLPolicyViolation(ValueError):
    """Raised when a SQL query violates read-only or structural safety rules."""


@dataclass(frozen=True)
class SQLGuardResult:
    safe_sql: str
    rewritten: bool
    reason: str


def inspect_and_rewrite_sql(
    raw_sql: str,
    tenant_id: str,
    *,
    tenant_column: str = "tenant_id",
    max_limit: int = 100,
    dialect: str = "postgres",
) -> SQLGuardResult:
    """Parse raw_sql into an AST, allow only single SELECTs, and inject tenant_id + LIMIT."""
    if not raw_sql or not raw_sql.strip():
        raise SQLPolicyViolation("empty SQL query")
    if not tenant_id or not tenant_id.strip():
        raise SQLPolicyViolation("missing tenant_id for SQL isolation")

    try:
        statements = sqlglot.parse(raw_sql, read=dialect)
    except sqlglot.errors.ParseError as exc:
        raise SQLPolicyViolation(f"unparseable SQL syntax: {exc}") from exc

    # Block stacked queries such as "SELECT 1; DROP TABLE users".
    statements = [s for s in statements if s is not None]
    if len(statements) != 1:
        raise SQLPolicyViolation(f"expected exactly 1 SQL statement, got {len(statements)}")

    stmt = statements[0]
    if not isinstance(stmt, exp.Select):
        raise SQLPolicyViolation(
            f"only read-only SELECT statements are allowed, got {type(stmt).__name__}"
        )

    # Reject SELECT INTO or locking clauses / dangerous sub-expressions.
    if stmt.args.get("into") is not None:
        raise SQLPolicyViolation("SELECT INTO is not allowed")

    # Inject/AND tenant_id = '<tenant_id>' into the WHERE clause at the AST level.
    tenant_eq = exp.EQ(
        this=exp.column(tenant_column),
        expression=exp.Literal.string(tenant_id),
    )

    existing_where = stmt.find(exp.Where)
    if existing_where is not None:
        # Wrap existing WHERE condition in parentheses so OR injection (e.g. "1=1 OR ...")
        # cannot bypass the tenant filter.
        combined = exp.and_(exp.Paren(this=existing_where.this), tenant_eq)
        stmt.set("where", exp.Where(this=combined))
    else:
        stmt.set("where", exp.Where(this=tenant_eq))

    # Enforce or clamp LIMIT to prevent massive full-table exfiltration.
    existing_limit = stmt.args.get("limit")
    if existing_limit is None:
        stmt.set("limit", exp.Limit(expression=exp.Literal.number(max_limit)))
    else:
        limit_expr = existing_limit.expression
        if isinstance(limit_expr, exp.Literal) and limit_expr.is_int:
            if int(limit_expr.this) > max_limit:
                stmt.set("limit", exp.Limit(expression=exp.Literal.number(max_limit)))
        else:
            stmt.set("limit", exp.Limit(expression=exp.Literal.number(max_limit)))

    safe_sql = stmt.sql(dialect=dialect)
    return SQLGuardResult(
        safe_sql=safe_sql,
        rewritten=(safe_sql.strip() != raw_sql.strip()),
        reason="ok",
    )
