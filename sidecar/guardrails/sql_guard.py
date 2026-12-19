"""AST-based SQL security guard and automatic tenant-isolation rewriter using sqlglot scopes."""

from __future__ import annotations

from dataclasses import dataclass
import sqlglot
from sqlglot import exp
from sqlglot.optimizer.scope import build_scope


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
    allowed_tables: list[str] | None = None,
    max_limit: int = 100,
    dialect: str = "postgres",
) -> SQLGuardResult:
    """Parse raw_sql into an AST, allow only single SELECTs, and isolate every table scope."""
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

    if stmt.args.get("into") is not None:
        raise SQLPolicyViolation("SELECT INTO is not allowed")

    # Block data-modifying / DDL CTEs or subqueries (e.g. "WITH d AS (DELETE FROM ...) SELECT * FROM d").
    forbidden_nodes = (
        exp.Delete,
        exp.Update,
        exp.Insert,
        exp.Drop,
        exp.Create,
        exp.Alter,
        exp.Command,
        exp.TruncateTable,
    )
    for node in stmt.find_all(forbidden_nodes):
        raise SQLPolicyViolation(
            f"nested {type(node).__name__} operation is not allowed inside SELECT"
        )

    # Enforce optional per-tenant table allowlist across all scopes (CTEs, subqueries, JOINs).
    if allowed_tables:
        allow_set = {t.strip().lower() for t in allowed_tables if t and t.strip()}
        if allow_set:
            # Exclude CTE alias names from the physical table allowlist check.
            cte_names = {cte.alias_or_name.lower() for cte in stmt.find_all(exp.CTE) if cte.alias_or_name}
            for tbl in stmt.find_all(exp.Table):
                tname = tbl.name.lower()
                if tname and tname not in cte_names and tname not in allow_set:
                    raise SQLPolicyViolation(
                        f"table {tname!r} is not in allowed_tables allowlist"
                    )

    root_scope = build_scope(stmt)
    if root_scope is None:
        raise SQLPolicyViolation("unable to resolve SQL query scope")

    # Walk main query, CTEs (WITH ...), and subqueries so no inner table scan escapes isolation.
    for scope in root_scope.traverse():
        if not isinstance(scope.expression, exp.Select):
            continue

        select_node = scope.expression
        predicates: list[exp.Expression] = []
        for alias, source_node in scope.sources.items():
            if isinstance(source_node, exp.Table):
                qualified_col = exp.Column(
                    this=exp.Identifier(this=tenant_column),
                    table=exp.Identifier(this=alias),
                )
                predicates.append(
                    exp.EQ(this=qualified_col, expression=exp.Literal.string(tenant_id))
                )

        if not predicates:
            continue

        combined_tenant = predicates[0]
        for pred in predicates[1:]:
            combined_tenant = exp.and_(combined_tenant, pred)

        existing_where = select_node.args.get("where")
        if existing_where is not None:
            # Wrap existing WHERE in parentheses so "1=1 OR ..." cannot bypass tenant isolation.
            combined = exp.and_(exp.Paren(this=existing_where.this), combined_tenant)
            select_node.set("where", exp.Where(this=combined))
        else:
            select_node.set("where", exp.Where(this=combined_tenant))

    # Enforce or clamp outer LIMIT to prevent massive full-table exfiltration.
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

    # Strip SQL comments so obfuscated comment payloads cannot reach the database.
    safe_sql = stmt.sql(dialect=dialect, comments=False)
    return SQLGuardResult(
        safe_sql=safe_sql,
        rewritten=(safe_sql.strip() != raw_sql.strip()),
        reason="ok",
    )
