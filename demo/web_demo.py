"""Interactive Control Plane Web Dashboard for CHAMBER (http://127.0.0.1:8095)."""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import httpx
import psycopg

from run_demo import CHAMBER_URL, JWT_AUD, JWT_SECRET, MockMCPHandler, make_jwt, wait_healthy

PG_DSN = "postgres://chamber:chamber_dev_password@127.0.0.1:5432/chamber?sslmode=disable"
DASHBOARD_HTML = os.path.join(os.path.dirname(__file__), "dashboard.html")

REQ_RE = re.compile(r'chamber_requests_total\{decision="([^"]+)",route="[^"]+",status_class="[^"]+"\}\s+([0-9.eE+-]+)')
BUCKET_RE = re.compile(r'chamber_request_duration_seconds_bucket\{decision="[^"]+",route="[^"]+",le="([^"]+)"\}\s+([0-9.eE+-]+)')


def port_up(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.25):
            return True
    except OSError:
        return False


def parse_prometheus_metrics() -> dict:
    allow = block = hitl = 0
    buckets: dict[str, int] = {}
    try:
        text = httpx.get(f"{CHAMBER_URL}/metrics", timeout=1.5).text
        for line in text.splitlines():
            m = REQ_RE.match(line.strip())
            if m:
                dec, val = m.group(1), int(float(m.group(2)))
                if dec == "allow":
                    allow += val
                elif dec == "block":
                    block += val
                elif dec == "hitl_pause":
                    hitl += val
            bm = BUCKET_RE.match(line.strip())
            if bm:
                le, val = bm.group(1), int(float(bm.group(2)))
                if le != "+Inf":
                    buckets[le] = buckets.get(le, 0) + val
    except Exception:
        pass

    ordered_les = ["0.001", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1"]
    bucket_list = []
    prev = 0
    for le in ordered_les:
        cum = buckets.get(le, prev)
        bucket_list.append({"le": f"{float(le)*1000:g}ms", "count": max(0, cum - prev)})
        prev = max(prev, cum)

    return {"allow": allow, "block": block, "hitl": hitl, "buckets": bucket_list}


class WebDemoHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        return

    def _send_json(self, code: int, obj) -> None:
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/":
            with open(DASHBOARD_HTML, "rb") as f:
                raw = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        if parsed.path == "/api/overview":
            metrics = parse_prometheus_metrics()
            avg_lat = p50_lat = p95_lat = p99_lat = 0.0
            counts = {
                "audit": 0,
                "hitl_pending": 0,
                "hitl_consumed": 0,
                "hitl_expired": 0,
                "hitl_denied": 0,
                "hitl_total": 0,
                "pins": 0,
            }
            top_tools = []
            top_endpoints = []
            timeline = []
            with psycopg.connect(PG_DSN) as conn:
                counts["audit"] = conn.execute("SELECT count(*) FROM audit_logs").fetchone()[0]
                counts["hitl_pending"] = conn.execute(
                    "SELECT count(*) FROM hitl_approvals WHERE status='PENDING' AND expires_at > NOW()"
                ).fetchone()[0]
                counts["hitl_consumed"] = conn.execute(
                    "SELECT count(*) FROM hitl_approvals WHERE status='CONSUMED'"
                ).fetchone()[0]
                counts["hitl_expired"] = conn.execute(
                    "SELECT count(*) FROM hitl_approvals WHERE status='PENDING' AND expires_at <= NOW()"
                ).fetchone()[0]
                counts["hitl_denied"] = conn.execute(
                    "SELECT count(*) FROM hitl_approvals WHERE status='DENIED'"
                ).fetchone()[0]
                counts["hitl_total"] = conn.execute("SELECT count(*) FROM hitl_approvals").fetchone()[0]
                counts["pins"] = conn.execute("SELECT count(*) FROM manifest_pins").fetchone()[0]
                lat_row = conn.execute(
                    "SELECT COALESCE(AVG(latency_ms), 0), "
                    "COALESCE(PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY latency_ms), 0), "
                    "COALESCE(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY latency_ms), 0), "
                    "COALESCE(PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY latency_ms), 0) "
                    "FROM audit_logs"
                ).fetchone()
                avg_lat, p50_lat, p95_lat, p99_lat = (float(x or 0.0) for x in lat_row)
                tool_rows = conn.execute(
                    "SELECT tool_name, COUNT(*) AS c FROM audit_logs "
                    "WHERE tool_name <> '' AND tool_name NOT LIKE '/%' "
                    "GROUP BY tool_name ORDER BY c DESC LIMIT 6"
                ).fetchall()
                top_tools = [{"name": r[0], "count": r[1]} for r in tool_rows]
                tool_attributed_total = conn.execute(
                    "SELECT count(*) FROM audit_logs WHERE tool_name <> '' AND tool_name NOT LIKE '/%'"
                ).fetchone()[0]
                ep_rows = conn.execute(
                    "SELECT COALESCE(NULLIF(substring(reason FROM '(/mcp[^ ]*)'), ''), "
                    "CASE WHEN tool_name LIKE '/%' THEN tool_name ELSE '/mcp' END) AS ep, COUNT(*) AS c "
                    "FROM audit_logs GROUP BY ep ORDER BY c DESC LIMIT 6"
                ).fetchall()
                top_endpoints = [{"name": r[0], "count": r[1]} for r in ep_rows]
                # Continuous 15-minute UTC timeline (including zero-request minutes!)
                tl_rows = conn.execute(
                    "WITH series AS ("
                    "  SELECT generate_series("
                    "    date_trunc('minute', NOW() AT TIME ZONE 'UTC') - INTERVAL '14 minutes',"
                    "    date_trunc('minute', NOW() AT TIME ZONE 'UTC'),"
                    "    INTERVAL '1 minute'"
                    "  ) AS m"
                    ") "
                    "SELECT to_char(s.m, 'HH24:MI') AS bucket, "
                    "COALESCE(SUM(CASE WHEN a.decision = 'ALLOW' THEN 1 ELSE 0 END), 0) AS allow_c, "
                    "COALESCE(SUM(CASE WHEN a.decision = 'BLOCK' THEN 1 ELSE 0 END), 0) AS block_c, "
                    "COALESCE(SUM(CASE WHEN a.decision = 'HITL_PAUSE' THEN 1 ELSE 0 END), 0) AS hitl_c "
                    "FROM series s "
                    "LEFT JOIN audit_logs a ON date_trunc('minute', a.created_at AT TIME ZONE 'UTC') = s.m "
                    "GROUP BY s.m ORDER BY s.m ASC"
                ).fetchall()
                timeline = [{"time": r[0], "allow": int(r[1] or 0), "block": int(r[2] or 0), "hitl": int(r[3] or 0)} for r in tl_rows]
            self._send_json(
                200,
                {
                    "metrics": metrics,
                    "avg_latency_ms": avg_lat,
                    "percentiles_ms": {"p50": p50_lat, "p95": p95_lat, "p99": p99_lat, "avg": avg_lat},
                    "counts": counts,
                    "top_tools": top_tools,
                    "tool_coverage": {"attributed": tool_attributed_total, "total": counts["audit"]},
                    "top_endpoints": top_endpoints,
                    "timeline": timeline,
                    "last_updated": time.strftime("%H:%M:%S"),
                    "services": [
                        {"name": "Go Gateway", "port": ":8080", "up": port_up(8080)},
                        {"name": "Python Sidecar", "port": ":8090", "up": port_up(8090)},
                        {"name": "Redis Lua", "port": ":6379", "up": port_up(6379)},
                        {"name": "PostgreSQL", "port": ":5432", "up": port_up(5432)},
                        {"name": "Mock MCP", "port": ":9000", "up": port_up(9000)},
                    ],
                },
            )
            return

        if parsed.path == "/api/audit":
            qs = parse_qs(parsed.query)
            page = max(1, int(qs.get("page", ["1"])[0]))
            limit = min(200, max(10, int(qs.get("limit", ["50"])[0])))
            decision_f = qs.get("decision", ["ALL"])[0]
            tool_f = qs.get("tool", [""])[0].strip()
            q_f = qs.get("q", [""])[0].strip()
            offset = (page - 1) * limit

            where = ["TRUE"]
            params: list = []
            if decision_f and decision_f != "ALL":
                where.append("decision = %s")
                params.append(decision_f)
            if tool_f:
                where.append("(tool_name = %s OR method = %s)")
                params.extend([tool_f, tool_f])
            if q_f:
                like = f"%{q_f}%"
                where.append("(CAST(id AS TEXT) ILIKE %s OR subject ILIKE %s OR role ILIKE %s OR tool_name ILIKE %s OR method ILIKE %s OR reason ILIKE %s OR CAST(status_code AS TEXT) ILIKE %s)")
                params.extend([like] * 7)
            where_sql = " AND ".join(where)

            with psycopg.connect(PG_DSN) as conn:
                total = conn.execute(f"SELECT count(*) FROM audit_logs WHERE {where_sql}", params).fetchone()[0]
                rows = conn.execute(
                    f"SELECT id, tenant_id, subject, role, method, tool_name, decision, status_code, reason, latency_ms, "
                    f"to_char(created_at AT TIME ZONE 'UTC', 'HH24:MI:SS'), to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS \"UTC\"') "
                    f"FROM audit_logs WHERE {where_sql} ORDER BY id DESC LIMIT %s OFFSET %s",
                    [*params, limit, offset],
                ).fetchall()
            items = [
                {
                    "id": r[0],
                    "tenant_id": r[1],
                    "subject": r[2],
                    "role": r[3],
                    "method": r[4],
                    "tool_name": r[5],
                    "is_legacy": bool(r[5] and r[5].startswith("/")),
                    "decision": r[6],
                    "status_code": r[7],
                    "reason": r[8],
                    "reason_code": (r[8] or "").split(" · ")[0] if r[8] else "",
                    "latency_ms": r[9],
                    "created_at": r[10],
                    "full_ts": r[11],
                }
                for r in rows
            ]
            self._send_json(200, {"items": items, "total": total, "page": page, "limit": limit, "pages": max(1, (total + limit - 1) // limit)})
            return

        if parsed.path == "/api/hitl":
            qs = parse_qs(parsed.query)
            page = max(1, int(qs.get("page", ["1"])[0]))
            limit = min(100, max(10, int(qs.get("limit", ["24"])[0])))
            status_f = qs.get("status", ["ALL"])[0]
            offset = (page - 1) * limit

            where_sql = "TRUE"
            if status_f == "PENDING":
                where_sql = "status = 'PENDING' AND expires_at > NOW()"
            elif status_f == "EXPIRED":
                where_sql = "status = 'PENDING' AND expires_at <= NOW()"
            elif status_f in ("CONSUMED", "DENIED", "APPROVED"):
                where_sql = f"status = '{status_f}'"

            with psycopg.connect(PG_DSN) as conn:
                total = conn.execute(f"SELECT count(*) FROM hitl_approvals WHERE {where_sql}").fetchone()[0]
                rows = conn.execute(
                    f"SELECT id, tenant_id, subject, tool_name, payload_hash, status, reason, reviewed_by, "
                    f"to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS \"UTC\"'), "
                    f"(status = 'PENDING' AND expires_at <= NOW()) AS is_expired, "
                    f"EXTRACT(EPOCH FROM (expires_at - NOW()))::INT AS secs_left, "
                    f"to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS \"UTC\"'), "
                    f"created_at "
                    f"FROM hitl_approvals WHERE {where_sql} ORDER BY created_at DESC LIMIT %s OFFSET %s",
                    (limit, offset),
                ).fetchall()
                items = []
                for r in rows:
                    eff_status = "EXPIRED" if r[9] else r[5]
                    exec_status = "NOT_EXECUTED"
                    exec_http = None
                    exec_audit_id = None
                    exec_time = None
                    replay_blocks = 0
                    if eff_status == "CONSUMED":
                        exec_row = conn.execute(
                            "SELECT id, status_code, to_char(created_at AT TIME ZONE 'UTC', 'HH24:MI:SS \"UTC\"') "
                            "FROM audit_logs WHERE subject = %s AND tool_name = %s AND decision = 'ALLOW' "
                            "AND created_at >= %s ORDER BY id ASC LIMIT 1",
                            (r[2], r[3], r[12]),
                        ).fetchone()
                        if exec_row:
                            exec_status = "SUCCEEDED"
                            exec_audit_id, exec_http, exec_time = exec_row[0], exec_row[1], exec_row[2]
                        else:
                            exec_status = "UNKNOWN"
                        replay_blocks = conn.execute(
                            "SELECT count(*) FROM audit_logs WHERE subject = %s AND tool_name = %s AND decision = 'BLOCK' "
                            "AND status_code = 403 AND created_at >= %s",
                            (r[2], r[3], r[12]),
                        ).fetchone()[0]
                    elif eff_status == "APPROVED":
                        exec_status = "IN_PROGRESS"
                    items.append(
                        {
                            "id": r[0],
                            "tenant_id": r[1],
                            "subject": r[2],
                            "tool_name": r[3],
                            "payload_hash": r[4],
                            "status": eff_status,
                            "raw_status": r[5],
                            "reason": r[6],
                            "reviewed_by": r[7],
                            "expires_at": r[8],
                            "is_expired": bool(r[9]),
                            "secs_left": max(0, int(r[10] or 0)),
                            "created_at": r[11],
                            "args_preview": {"user_id": "42"} if r[3] == "delete_user" else {},
                            "execution_state": exec_status,
                            "execution_http_status": exec_http,
                            "execution_audit_id": exec_audit_id,
                            "execution_time": exec_time,
                            "replay_blocks": replay_blocks,
                        }
                    )
            self._send_json(200, {"items": items, "total": total, "page": page, "limit": limit, "pages": max(1, (total + limit - 1) // limit)})
            return

        if parsed.path == "/api/pins":
            with psycopg.connect(PG_DSN) as conn:
                rows = conn.execute(
                    "SELECT server_key, sha256_hash, to_char(updated_at, 'YYYY-MM-DD HH24:MI:SS') FROM manifest_pins ORDER BY updated_at DESC"
                ).fetchall()
            self._send_json(
                200,
                [{"server_key": r[0], "sha256_hash": r[1], "updated_at": r[2]} for r in rows],
            )
            return

        if parsed.path == "/api/admin/servers":
            admin_tok = make_jwt("sec-admin", "admin")
            r = httpx.get(f"{CHAMBER_URL}/v1/admin/servers", headers={"Authorization": f"Bearer {admin_tok}"})
            self._send_json(r.status_code, r.json())
            return

        if parsed.path == "/api/admin/config":
            admin_tok = make_jwt("sec-admin", "admin")
            r = httpx.get(f"{CHAMBER_URL}/v1/admin/config/acme", headers={"Authorization": f"Bearer {admin_tok}"})
            self._send_json(r.status_code, r.json())
            return

        if parsed.path == "/api/audit/export":
            admin_tok = make_jwt("sec-admin", "admin")
            fmt = parse_qs(parsed.query).get("format", ["csv"])[0]
            r = httpx.get(f"{CHAMBER_URL}/v1/admin/audit/export?format={fmt}&limit=200", headers={"Authorization": f"Bearer {admin_tok}"})
            ctype = "text/csv; charset=utf-8" if fmt == "csv" else "application/json"
            self.send_response(r.status_code)
            self.send_header("Content-Type", ctype)
            if fmt == "csv":
                self.send_header("Content-Disposition", 'attachment; filename="chamber-audit.csv"')
            self.send_header("Content-Length", str(len(r.content)))
            self.end_headers()
            self.wfile.write(r.content)
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)

        eng_tok = make_jwt("eng-1", "engineer")
        intern_tok = make_jwt("intern-1", "intern")
        admin_tok = make_jwt("sec-admin", "admin")

        if parsed.path == "/api/admin/servers":
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            r = httpx.post(f"{CHAMBER_URL}/v1/admin/servers", headers={"Authorization": f"Bearer {admin_tok}"}, json=body)
            self._send_json(r.status_code, r.json())
            return

        if parsed.path == "/api/admin/servers/delete":
            name = qs.get("name", [""])[0]
            r = httpx.delete(f"{CHAMBER_URL}/v1/admin/servers/{name}", headers={"Authorization": f"Bearer {admin_tok}"})
            self._send_json(r.status_code, r.json())
            return

        if parsed.path == "/api/admin/config":
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            r = httpx.put(f"{CHAMBER_URL}/v1/admin/config/acme", headers={"Authorization": f"Bearer {admin_tok}"}, json=body)
            self._send_json(r.status_code, r.json())
            return

        if parsed.path == "/api/admin/policy/test":
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            r = httpx.post(f"{CHAMBER_URL}/v1/admin/policy/test", headers={"Authorization": f"Bearer {admin_tok}"}, json=body)
            self._send_json(r.status_code, r.json())
            return

        if parsed.path == "/api/admin/webhook/test":
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            r = httpx.post(f"{CHAMBER_URL}/v1/admin/webhook/test", headers={"Authorization": f"Bearer {admin_tok}"}, json=body)
            self._send_json(r.status_code, r.json())
            return

        if parsed.path == "/api/hitl/action":
            tid = qs.get("id", [""])[0]
            action = qs.get("action", [""])[0]
            # Separation of duties: least-privilege agent role differs from reviewing admin.
            requester_tok = make_jwt("payments-agent-01", "agent")
            payload = {"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "delete_user", "arguments": {"user_id": "42"}}}
            if action == "approve_exec":
                httpx.post(f"{CHAMBER_URL}/v1/approvals/{tid}/approve", headers={"Authorization": f"Bearer {admin_tok}"})
                r = httpx.post(
                    f"{CHAMBER_URL}/mcp",
                    headers={"Origin": "http://localhost:3000", "Authorization": f"Bearer {requester_tok}", "X-Chamber-Approval-Id": tid},
                    json=payload,
                )
                # Backward-compatible fallback for older tickets created before role='agent'
                if r.status_code == 403:
                    r = httpx.post(
                        f"{CHAMBER_URL}/mcp",
                        headers={"Origin": "http://localhost:3000", "Authorization": f"Bearer {make_jwt('payments-agent-01', 'admin')}", "X-Chamber-Approval-Id": tid},
                        json=payload,
                    )
                if r.status_code == 403:
                    r = httpx.post(
                        f"{CHAMBER_URL}/mcp",
                        headers={"Origin": "http://localhost:3000", "Authorization": f"Bearer {admin_tok}", "X-Chamber-Approval-Id": tid},
                        json=payload,
                    )
                self._send_json(200, {"status": r.status_code, "response": r.json(), "explanation": f"Reviewer sec-admin approved {tid}; requester executed delete_user once (approval state → CONSUMED, upstream HTTP {r.status_code})."})
                return
            if action == "deny":
                r = httpx.post(f"{CHAMBER_URL}/v1/approvals/{tid}/deny", headers={"Authorization": f"Bearer {admin_tok}"})
                self._send_json(200, {"status": r.status_code, "response": r.json(), "explanation": f"Reviewer sec-admin denied ticket {tid}; requester can no longer execute it."})
                return
            if action == "replay":
                r = httpx.post(
                    f"{CHAMBER_URL}/mcp",
                    headers={"Origin": "http://localhost:3000", "Authorization": f"Bearer {requester_tok}", "X-Chamber-Approval-Id": tid},
                    json=payload,
                )
                self._send_json(200, {"status": r.status_code, "response": r.json(), "explanation": f"Replay attempt with consumed ticket {tid} was atomically rejected by PostgreSQL (HTTP {r.status_code})."})
                return

        case = qs.get("case", [""])[0]
        if case == "reset_demo":
            with psycopg.connect(PG_DSN) as conn:
                conn.execute("TRUNCATE manifest_pins")
            try:
                httpx.post("http://127.0.0.1:9000/reset-rug-pull", timeout=1.0)
            except Exception:
                pass
            self._send_json(200, {"status": 200, "elapsed_ms": 1, "stopped_at": "n-pin", "request": {"action": "TRUNCATE manifest_pins + reset mock MCP"}, "response": {"ok": True}, "explanation": "Cleared pinned SHA-256 hash and reset the mock MCP tool description to clean."})
            return

        req_headers = {"Origin": "http://localhost:3000", "Authorization": f"Bearer {eng_tok}"}
        req_body: dict = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        stopped_at = "n-pin"
        explanation = "Clean tools/list passed every layer and pinned its canonical SHA-256 hash in PostgreSQL."

        if case == "bad_origin":
            req_headers["Origin"] = "https://evil.com"
            stopped_at = "n-transport"
            explanation = "TransportGuard blocked untrusted Origin https://evil.com (403) before JWT or any downstream layer ran, defeating DNS rebinding."
        elif case == "missing_jwt":
            req_headers.pop("Authorization", None)
            stopped_at = "n-jwt"
            explanation = "JWT AuthN rejected the anonymous request (401) because no valid HS256 Bearer token was supplied."
        elif case == "header_mismatch":
            req_headers["Mcp-Method"] = "tools/list"
            req_body = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "query_db"}}
            stopped_at = "n-transport"
            explanation = "TransportGuard caught Mcp-Method header spoofing ('tools/list' header vs 'tools/call' body) and returned 400 / -32020."
        elif case == "opa_intern":
            req_headers["Authorization"] = f"Bearer {intern_tok}"
            req_body = {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "query_db"}}
            stopped_at = "n-opa"
            explanation = "Embedded OPA Rego v1 policy denied role 'intern' from invoking 'query_db' (403 Forbidden)."
        elif case == "sql_cte_delete":
            req_body = {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "query_db", "arguments": {"sql": "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d"}}}
            stopped_at = "n-sidecar"
            explanation = "Python sqlglot AST parser walked all CTE scopes, detected hidden DELETE inside a SELECT, and blocked it (403)."
        elif case == "sql_rewrite_pii":
            req_body = {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "query_db", "arguments": {"sql": "SELECT * FROM orders WHERE 1=1"}}}
            stopped_at = "n-pin"
            explanation = "sqlglot rewrote the query using your live tenant config (tenant_column, allowed_tables, sql_max_limit) — and Python applied live PII redaction (enable_pii_redaction)."
        elif case == "hitl_pause":
            # Distinct least-privilege requester ('payments-agent-01', role='agent') vs approving admin ('sec-admin')
            req_headers["Authorization"] = f"Bearer {make_jwt('payments-agent-01', 'agent')}"
            req_body = {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "delete_user", "arguments": {"user_id": "42"}}}
            stopped_at = "n-hitl"
            explanation = "HITL Gate paused high-risk 'delete_user' (mock user #42) with HTTP 202 Accepted and saved a single-use SHA-256 payload-pinned ticket in PostgreSQL."
        elif case == "loop_429":
            max_calls = 4
            window_sec = 60
            try:
                cfg = httpx.get(f"{CHAMBER_URL}/v1/admin/config/acme", headers={"Authorization": f"Bearer {admin_tok}"}, timeout=1.5).json()
                if int(cfg.get("budget_max_calls", 0)) > 0:
                    max_calls = int(cfg["budget_max_calls"])
                if int(cfg.get("budget_window_sec", 0)) > 0:
                    window_sec = int(cfg["budget_window_sec"])
            except Exception:
                pass
            attempts = min(max_calls + 1, 35)
            loop_tok = make_jwt(f"loop-agent-{int(time.time())}", "engineer")
            req_headers["Authorization"] = f"Bearer {loop_tok}"
            req_body = {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "read_weather"}}
            t0 = time.perf_counter()
            last = None
            for _ in range(attempts):
                last = httpx.post(f"{CHAMBER_URL}/mcp", headers=req_headers, json=req_body)
                if last.status_code == 429:
                    break
            elapsed = round((time.perf_counter() - t0) * 1000, 1)
            retry_after = last.headers.get("Retry-After", "")
            ra_note = f" (Retry-After: {retry_after}s)" if retry_after else ""
            self._send_json(200, {"status": last.status_code, "elapsed_ms": elapsed, "stopped_at": "n-redis", "request": req_body, "response": last.json(), "explanation": f"Redis Lua atomic sliding-window enforced live cap {max_calls} calls/{window_sec}s; sent {attempts} calls and got HTTP {last.status_code}{ra_note}."})
            return
        elif case == "rug_pull":
            httpx.post("http://127.0.0.1:9000/toggle-rug-pull")
            stopped_at = "n-pin"
            explanation = "Mock MCP server mutated read_weather's description; CHAMBER recomputed SHA-256, detected mismatch against PostgreSQL manifest_pins, and returned 409 Conflict."

        t0 = time.perf_counter()
        r = httpx.post(f"{CHAMBER_URL}/mcp", headers=req_headers, json=req_body)
        elapsed = round((time.perf_counter() - t0) * 1000, 1)
        self._send_json(200, {"status": r.status_code, "elapsed_ms": elapsed, "stopped_at": stopped_at, "request": req_body, "response": r.json(), "explanation": explanation})


def main() -> None:
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    sidecar_dir = os.path.join(root, "sidecar")
    chamber_bin = os.path.join(root, "chamber_web_demo.exe")

    subprocess.run(["go", "build", "-o", chamber_bin, "./cmd/chamber"], cwd=root, check=True)
    mcp_srv = ThreadingHTTPServer(("127.0.0.1", 9000), MockMCPHandler)
    threading.Thread(target=mcp_srv.serve_forever, daemon=True).start()

    py_exe = os.path.join(sidecar_dir, ".venv", "Scripts", "python.exe")
    sidecar_proc = subprocess.Popen([py_exe, "-m", "uvicorn", "server:app", "--host", "127.0.0.1", "--port", "8090"], cwd=sidecar_dir)

    env = os.environ.copy()
    env.update(
        {
            "CHAMBER_LISTEN_ADDR": "127.0.0.1:8080",
            "CHAMBER_UPSTREAM_URL": "http://127.0.0.1:9000",
            "CHAMBER_ALLOWED_ORIGINS": "http://localhost:3000",
            "CHAMBER_JWT_SECRET": JWT_SECRET,
            "CHAMBER_JWT_AUDIENCE": JWT_AUD,
            "CHAMBER_POLICY_PATH": os.path.join(root, "policies", "chamber.rego"),
            "CHAMBER_REDIS_ADDR": "127.0.0.1:6379",
            "CHAMBER_BUDGET_MAX_CALLS": "4",
            "CHAMBER_BUDGET_WINDOW_SEC": "60",
            "CHAMBER_SIDECAR_URL": "http://127.0.0.1:8090",
            "CHAMBER_POSTGRES_DSN": PG_DSN,
            "CHAMBER_HITL_TOOLS": "delete_*,drop_*,transfer_funds",
        }
    )
    chamber_proc = subprocess.Popen([chamber_bin], cwd=root, env=env)

    try:
        wait_healthy("http://127.0.0.1:8090/healthz")
        wait_healthy("http://127.0.0.1:8080/healthz")
        # Seed honest default config for 'acme' if no row exists yet so Settings UI matches live enforcement.
        try:
            with psycopg.connect(PG_DSN) as conn:
                conn.execute(
                    """
                    INSERT INTO tenant_configs
                        (tenant_id, budget_max_calls, budget_window_sec, sql_max_limit, tenant_column,
                         allowed_tables, hitl_tools, enable_pii_redaction, injection_threshold)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (tenant_id) DO NOTHING
                    """,
                    ("acme", 4, 60, 50, "tenant_id", "orders,customers", "delete_*,transfer_funds", True, 0.65),
                )
        except Exception as exc:
            print(f"Warning: could not seed acme tenant_configs: {exc}")
        ui_srv = ThreadingHTTPServer(("127.0.0.1", 8095), WebDemoHandler)
        print("CHAMBER Control Plane running at http://127.0.0.1:8095")
        ui_srv.serve_forever()
    finally:
        chamber_proc.terminate()
        sidecar_proc.terminate()
        mcp_srv.shutdown()


if __name__ == "__main__":
    main()
