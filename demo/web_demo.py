"""Interactive Web Visual Demo for CHAMBER (http://127.0.0.1:8095)."""

from __future__ import annotations

import json
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import psycopg

from run_demo import CHAMBER_URL, JWT_AUD, JWT_SECRET, MockMCPHandler, make_jwt, wait_healthy

PG_DSN = "postgres://chamber:chamber_dev_password@127.0.0.1:5432/chamber?sslmode=disable"

HTML_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>CHAMBER — Live Security Gateway Visualizer</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0b1020; color: #e2e8f0; margin: 0; padding: 20px; }
  h1 { margin: 0 0 6px; font-size: 22px; color: #38bdf8; }
  .sub { color: #94a3b8; font-size: 13px; margin-bottom: 18px; }
  .grid { display: grid; grid-template-columns: 340px 1fr; gap: 18px; }
  .card { background: #131b31; border: 1px solid #243154; border-radius: 10px; padding: 14px; }
  .card h2 { margin: 0 0 10px; font-size: 14px; text-transform: uppercase; letter-spacing: .05em; color: #7dd3fc; }
  button { width: 100%; text-align: left; background: #1e293b; color: #f8fafc; border: 1px solid #334155; border-radius: 8px; padding: 10px 12px; margin-bottom: 8px; cursor: pointer; font-size: 13px; }
  button:hover { background: #26354d; border-color: #38bdf8; }
  button.warn { border-left: 4px solid #f59e0b; }
  button.bad { border-left: 4px solid #ef4444; }
  button.good { border-left: 4px solid #22c55e; }
  .pipe { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
  .node { padding: 8px 10px; border-radius: 8px; background: #1e293b; border: 1px solid #334155; font-size: 12px; font-weight: 600; }
  .node.pass { background: #052e16; border-color: #22c55e; color: #86efac; }
  .node.block { background: #450a0a; border-color: #ef4444; color: #fca5a5; }
  .node.pause { background: #451a03; border-color: #f59e0b; color: #fde68a; }
  .split { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 14px; }
  pre { background: #090d1a; border: 1px solid #1e293b; border-radius: 8px; padding: 10px; overflow-x: auto; font-size: 12px; margin: 0; white-space: pre-wrap; word-break: break-word; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid #1e293b; }
  th { color: #94a3b8; }
  .pill { padding: 2px 7px; border-radius: 99px; font-size: 11px; font-weight: 700; }
  .ALLOW { background: #052e16; color: #86efac; }
  .BLOCK { background: #450a0a; color: #fca5a5; }
  .HITL_PAUSE { background: #451a03; color: #fde68a; }
  .approve-bar { background: #451a03; border: 1px solid #f59e0b; border-radius: 8px; padding: 10px; margin-bottom: 12px; display: none; }
  .approve-bar button { width: auto; display: inline-block; margin: 6px 8px 0 0; }
</style>
</head>
<body>
  <h1>CHAMBER — Live MCP Security Gateway Visualizer</h1>
  <div class="sub">Click any scenario on the left to watch real traffic hit Go (:8080) → OPA → Redis (:6379) → Python Sidecar (:8090) → PostgreSQL (:5432) → Mock MCP (:9000).</div>
  <div class="grid">
    <div class="card">
      <h2>1-Click Scenarios</h2>
      <button class="good" onclick="runCase('clean_list')">1. Clean tools/list (Pin SHA-256)</button>
      <button class="bad" onclick="runCase('bad_origin')">2. Evil Website Origin (DNS Rebind)</button>
      <button class="bad" onclick="runCase('opa_intern')">3. Intern Calling query_db (OPA RBAC)</button>
      <button class="bad" onclick="runCase('sql_cte_delete')">4. Trojan-Horse SQL (WITH...DELETE)</button>
      <button class="good" onclick="runCase('sql_rewrite_pii')">5. Safe SQL + Leaked AWS Key (Rewrite + Redact)</button>
      <button class="warn" onclick="runCase('hitl_pause')">6. High-Risk delete_user (Async HITL)</button>
      <button class="bad" onclick="runCase('loop_429')">7. Runaway Loop (5 Calls → Redis 429)</button>
      <button class="bad" onclick="runCase('rug_pull')">8. Server Rug Pull (Mutate → 409)</button>
      <button onclick="runCase('reset_pins')">Reset Demo Pin in Postgres</button>
    </div>
    <div>
      <div class="card" style="margin-bottom:14px;">
        <h2>Security Pipeline Trace</h2>
        <div class="pipe" id="pipeline">
          <div class="node" id="n-transport">1. TransportGuard</div>
          <div class="node" id="n-jwt">2. JWT AuthN</div>
          <div class="node" id="n-opa">3. OPA Policy</div>
          <div class="node" id="n-redis">4. Redis Breaker</div>
          <div class="node" id="n-hitl">5. HITL Gate</div>
          <div class="node" id="n-sidecar">6. Python SQL/ML/PII</div>
          <div class="node" id="n-pin">7. SHA-256 Pin</div>
        </div>
        <div class="approve-bar" id="hitlBar">
          <strong>HITL Ticket Paused:</strong> <span id="hitlId"></span>
          <br>
          <button class="good" onclick="approveHitl()">Approve as Admin &amp; Execute Once</button>
          <button class="bad" onclick="replayHitl()">Test Replay Attack (Should Block 403)</button>
        </div>
        <div class="split">
          <div><div style="font-size:12px;color:#94a3b8;margin-bottom:4px;">Request Sent to CHAMBER</div><pre id="reqBox">Click a scenario on the left...</pre></div>
          <div><div style="font-size:12px;color:#94a3b8;margin-bottom:4px;">CHAMBER Response (<span id="statusBadge">-</span>)</div><pre id="respBox">-</pre></div>
        </div>
      </div>
      <div class="card">
        <h2>Live PostgreSQL Audit Log (Latest 8 Rows)</h2>
        <table>
          <thead><tr><th>ID</th><th>Subject</th><th>Role</th><th>Decision</th><th>HTTP</th><th>Latency (ms)</th></tr></thead>
          <tbody id="auditBody"></tbody>
        </table>
      </div>
    </div>
  </div>
<script>
let lastHitlId = '';
function paintNodes(stage, status) {
  const order = ['n-transport','n-jwt','n-opa','n-redis','n-hitl','n-sidecar','n-pin'];
  order.forEach(id => document.getElementById(id).className = 'node');
  const idx = order.indexOf(stage);
  for (let i = 0; i < order.length; i++) {
    const el = document.getElementById(order[i]);
    if (i < idx) el.classList.add('pass');
    else if (i === idx) el.classList.add(status === 202 ? 'pause' : (status >= 400 ? 'block' : 'pass'));
  }
}
async function runCase(name) {
  const res = await fetch('/api/run?case=' + encodeURIComponent(name), {method:'POST'});
  const data = await res.json();
  document.getElementById('reqBox').textContent = JSON.stringify(data.request, null, 2);
  document.getElementById('respBox').textContent = JSON.stringify(data.response, null, 2);
  document.getElementById('statusBadge').textContent = 'HTTP ' + data.status;
  paintNodes(data.stopped_at, data.status);
  if (data.response && data.response.approval_id) {
    lastHitlId = data.response.approval_id;
    document.getElementById('hitlId').textContent = lastHitlId;
    document.getElementById('hitlBar').style.display = 'block';
  }
  await refreshAudit();
}
async function approveHitl() {
  const res = await fetch('/api/hitl_approve?id=' + encodeURIComponent(lastHitlId), {method:'POST'});
  const data = await res.json();
  document.getElementById('respBox').textContent = JSON.stringify(data.response, null, 2);
  document.getElementById('statusBadge').textContent = 'HTTP ' + data.status;
  paintNodes('n-pin', data.status);
  await refreshAudit();
}
async function replayHitl() {
  const res = await fetch('/api/hitl_replay?id=' + encodeURIComponent(lastHitlId), {method:'POST'});
  const data = await res.json();
  document.getElementById('respBox').textContent = JSON.stringify(data.response, null, 2);
  document.getElementById('statusBadge').textContent = 'HTTP ' + data.status;
  paintNodes('n-hitl', data.status);
  await refreshAudit();
}
async function refreshAudit() {
  const res = await fetch('/api/audit');
  const rows = await res.json();
  document.getElementById('auditBody').innerHTML = rows.map(r =>
    `<tr><td>${r.id}</td><td>${r.subject||'-'}</td><td>${r.role||'-'}</td><td><span class="pill ${r.decision}">${r.decision}</span></td><td>${r.status_code}</td><td>${r.latency_ms.toFixed(2)}</td></tr>`
  ).join('');
}
refreshAudit();
</script>
</body>
</html>
"""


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
        if self.path == "/":
            raw = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        if self.path == "/api/audit":
            with psycopg.connect(PG_DSN) as conn:
                rows = conn.execute(
                    "SELECT id, subject, role, decision, status_code, latency_ms FROM audit_logs ORDER BY id DESC LIMIT 8"
                ).fetchall()
            self._send_json(
                200,
                [
                    {"id": r[0], "subject": r[1], "role": r[2], "decision": r[3], "status_code": r[4], "latency_ms": r[5]}
                    for r in rows
                ],
            )
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        eng_tok = make_jwt("eng-1", "engineer")
        intern_tok = make_jwt("intern-1", "intern")
        admin_tok = make_jwt("sec-admin", "admin")

        if self.path.startswith("/api/hitl_approve?id="):
            tid = self.path.split("=", 1)[1]
            httpx.post(f"{CHAMBER_URL}/v1/approvals/{tid}/approve", headers={"Authorization": f"Bearer {admin_tok}"})
            payload = {"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "delete_user", "arguments": {"user_id": "42"}}}
            r = httpx.post(
                f"{CHAMBER_URL}/mcp",
                headers={"Origin": "http://localhost:3000", "Authorization": f"Bearer {admin_tok}", "X-Chamber-Approval-Id": tid},
                json=payload,
            )
            self._send_json(200, {"status": r.status_code, "response": r.json()})
            return

        if self.path.startswith("/api/hitl_replay?id="):
            tid = self.path.split("=", 1)[1]
            payload = {"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "delete_user", "arguments": {"user_id": "42"}}}
            r = httpx.post(
                f"{CHAMBER_URL}/mcp",
                headers={"Origin": "http://localhost:3000", "Authorization": f"Bearer {admin_tok}", "X-Chamber-Approval-Id": tid},
                json=payload,
            )
            self._send_json(200, {"status": r.status_code, "response": r.json()})
            return

        case = self.path.split("=", 1)[1] if "=" in self.path else ""
        if case == "reset_pins":
            with psycopg.connect(PG_DSN) as conn:
                conn.execute("TRUNCATE manifest_pins")
            self._send_json(200, {"status": 200, "stopped_at": "n-pin", "request": {"action": "TRUNCATE manifest_pins"}, "response": {"ok": True}})
            return

        req_headers = {"Origin": "http://localhost:3000", "Authorization": f"Bearer {eng_tok}"}
        req_body: dict = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        stopped_at = "n-pin"

        if case == "bad_origin":
            req_headers["Origin"] = "https://evil.com"
            stopped_at = "n-transport"
        elif case == "opa_intern":
            req_headers["Authorization"] = f"Bearer {intern_tok}"
            req_body = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "query_db"}}
            stopped_at = "n-opa"
        elif case == "sql_cte_delete":
            req_body = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "query_db", "arguments": {"sql": "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d"}}}
            stopped_at = "n-sidecar"
        elif case == "sql_rewrite_pii":
            req_body = {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "query_db", "arguments": {"sql": "SELECT * FROM orders WHERE 1=1"}}}
            stopped_at = "n-pin"
        elif case == "hitl_pause":
            req_headers["Authorization"] = f"Bearer {admin_tok}"
            req_body = {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "delete_user", "arguments": {"user_id": "42"}}}
            stopped_at = "n-hitl"
        elif case == "loop_429":
            loop_tok = make_jwt("visual-loop-agent", "engineer")
            req_headers["Authorization"] = f"Bearer {loop_tok}"
            req_body = {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "read_weather"}}
            last = None
            for _ in range(5):
                last = httpx.post(f"{CHAMBER_URL}/mcp", headers=req_headers, json=req_body)
            self._send_json(200, {"status": last.status_code, "stopped_at": "n-redis", "request": req_body, "response": last.json()})
            return
        elif case == "rug_pull":
            httpx.post("http://127.0.0.1:9000/toggle-rug-pull")
            stopped_at = "n-pin"

        r = httpx.post(f"{CHAMBER_URL}/mcp", headers=req_headers, json=req_body)
        self._send_json(200, {"status": r.status_code, "stopped_at": stopped_at, "request": req_body, "response": r.json()})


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
        ui_srv = ThreadingHTTPServer(("127.0.0.1", 8095), WebDemoHandler)
        print("CHAMBER Visual Demo running at http://127.0.0.1:8095")
        ui_srv.serve_forever()
    finally:
        chamber_proc.terminate()
        sidecar_proc.terminate()
        mcp_srv.shutdown()


if __name__ == "__main__":
    main()
