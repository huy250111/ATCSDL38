#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import threading
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List
from urllib.parse import urlparse

from detector.config import DetectorConfig
from detector.engine import AuditDetectionEngine
from detector.oracle_connector import load_audit_csv_text
from detector.simulator import Oracle23aiSimulator


class DemoState:
    """Trạng thái trực tiếp dùng chung cho Web Dashboard."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.config = DetectorConfig()
        self.engine = AuditDetectionEngine(self.config)
        self.reset(with_scenarios=True)

    def reset(self, with_scenarios: bool = True) -> Dict[str, Any]:
        with self._lock:
            self.sim = Oracle23aiSimulator()
            self._live_seq = 0
            if with_scenarios:
                self.sim.run_all_scenarios(include_extended=True)
            self.custom_rows: List[Dict[str, Any]] | None = None
            self.source_label = (
                "Oracle 23ai Simulator (14 kịch bản Bảng 4.1 + S10 Burst + S11 Web Pool)"
                if with_scenarios
                else "Phiên trống (chỉ chứa câu lệnh bạn tự chạy)"
            )
            return self._build_dashboard_unlocked()

    def current_raw_rows(self) -> List[Dict[str, Any]]:
        return self.custom_rows if self.custom_rows is not None else self.sim.audit_trail

    def _build_dashboard_unlocked(self) -> Dict[str, Any]:
        raw = self.current_raw_rows()
        analyzed = self.engine.analyze(raw)
        return {
            "source": self.source_label,
            "summary": analyzed["summary"],
            "events": [r.to_dict() for r in analyzed["results"]],
            "schema": self.sim.get_schema_snapshot(),
            "rules_meta": {
                "thresholds": {
                    "LOW": "0 - 24",
                    "MEDIUM": "25 - 49",
                    "HIGH": "50 - 79",
                    "CRITICAL": ">= 80",
                },
                "trusted_hosts": sorted(self.config.trusted_hosts),
                "trusted_clients": list(self.config.trusted_clients),
                "weights": self.config.weights,
            },
        }

    def get_dashboard_payload(self) -> Dict[str, Any]:
        with self._lock:
            return self._build_dashboard_unlocked()

    def execute_custom_sql(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self.custom_rows = None  # quay về simulator trực tiếp
            mode = payload.get("action_mode", "sql")
            user = str(payload.get("dbusername", "NV_DAOTAO01")).upper()
            os_user = str(payload.get("os_username", user.lower()))
            host = str(payload.get("userhost", "TRAINING-DEPT-PC"))
            client = str(payload.get("client_program", "SQL Developer"))
            client_id = str(payload.get("client_identifier", ""))
            time_mode = str(payload.get("time_mode", "day"))
            self._live_seq += 1
            raw_sessionid = str(payload.get("sessionid", "")).strip()
            sessionid = raw_sessionid or f"9{self._live_seq:04d}"

            now = datetime.now()
            ts = (
                now.replace(hour=2, minute=15, second=0, microsecond=0)
                if time_mode == "night"
                else now.replace(hour=10, minute=30, second=0, microsecond=0)
            )

            before_len = len(self.sim.audit_trail)
            rows_out = None
            if mode == "logon_fail_burst":
                for i in range(5):
                    self.sim.execute_logon(
                        dbusername=user,
                        password=f"BadPass{i}",
                        ts=ts.replace(second=i * 5),
                        sessionid=f"{sessionid}-{i}",
                        os_username=os_user,
                        userhost=host,
                        client_program=client,
                        scenario_id="LIVE",
                        scenario_desc=f"Live Brute-force lần {i+1}/5",
                    )
                rc = 1017
            elif mode == "query_burst":
                for i in range(10):
                    sv = f"SV000{(i % 6) + 1}"
                    rc, rows_out = self.sim.execute_sql(
                        dbusername=user,
                        sql_text=f"SELECT MASV, HOTEN, CCCD FROM lab_admin.SINHVIEN WHERE MASV = '{sv}'",
                        ts=ts.replace(second=min(55, i * 4)),
                        sessionid=sessionid,
                        os_username=os_user,
                        userhost=host,
                        client_program=client,
                        client_identifier=client_id,
                        scenario_id="LIVE",
                        scenario_desc=f"Live Query Burst #{i+1}/10",
                    )
            else:
                sql_text = str(payload.get("sql_text", "")).strip()
                if not sql_text:
                    raise ValueError("Vui lòng nhập câu lệnh SQL.")
                rc, rows_out = self.sim.execute_sql(
                    dbusername=user,
                    sql_text=sql_text,
                    ts=ts,
                    sessionid=sessionid,
                    os_username=os_user,
                    userhost=host,
                    client_program=client,
                    client_identifier=client_id,
                    scenario_id="LIVE",
                    scenario_desc="Truy vấn chạy trực tiếp từ Sandbox",
                )

            new_raw = self.sim.audit_trail[before_len:]
            new_entry_ids = {int(r["ENTRY_ID"]) for r in new_raw}
            dash = self._build_dashboard_unlocked()
            # Lọc đúng sự kiện vừa thực thi theo ENTRY_ID thay vì cắt [-10:] theo timestamp
            # (vì chế độ nửa đêm 02:15 sẽ bị sắp xếp ĐỨNG TRƯỚC các lệnh giờ hành chính 10:30).
            latest_events = [
                e
                for e in dash["events"]
                if new_entry_ids.intersection(e.get("merged_entry_ids") or [e.get("entry_id")])
            ]
            return {
                "return_code": rc,
                "query_rows": rows_out,
                "emitted_raw_audit": new_raw,
                "latest_live_results": latest_events,
                "dashboard": dash,
            }

    def import_csv(self, csv_text: str, filename: str = "uploaded.csv") -> Dict[str, Any]:
        with self._lock:
            rows = load_audit_csv_text(csv_text)
            if not rows:
                raise ValueError("Tệp CSV rỗng hoặc không đúng định dạng cột UNIFIED_AUDIT_TRAIL.")
            self.custom_rows = rows
            self.source_label = f"Tệp CSV nhập tay: {filename} ({len(rows)} dòng thô)"
            return self._build_dashboard_unlocked()


STATE = DemoState()


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ATCSDL Đề tài 38 — Phát hiện Người dùng Bất hợp pháp (Oracle 23ai + Python)</title>
  <style>
    :root {
      --bg: #0b1120;
      --surface: #111827;
      --surface-2: #1e293b;
      --border: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --crit: #ef4444;
      --high: #f97316;
      --med: #eab308;
      --low: #22c55e;
      --radius: 12px;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: 'Inter', 'Segoe UI', system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    header {
      background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
      border-bottom: 1px solid var(--border);
      padding: 18px 28px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 14px;
    }
    .brand h1 { margin: 0; font-size: 1.25rem; letter-spacing: 0.2px; }
    .brand p { margin: 3px 0 0; color: var(--muted); font-size: 0.85rem; }
    .header-actions { display: flex; gap: 10px; flex-wrap: wrap; }
    button, .btn {
      background: var(--surface-2);
      color: var(--text);
      border: 1px solid var(--border);
      padding: 8px 14px;
      border-radius: 8px;
      cursor: pointer;
      font-weight: 600;
      font-size: 0.85rem;
      transition: all 0.15s;
    }
    button:hover { border-color: var(--accent); color: var(--accent); }
    button.primary { background: #0284c7; border-color: #0284c7; color: #fff; }
    button.primary:hover { background: #0369a1; }
    button.danger { background: #991b1b; border-color: #dc2626; color: #fff; }

    .tabs {
      display: flex;
      gap: 6px;
      padding: 12px 28px 0;
      border-bottom: 1px solid var(--border);
      background: #0f172a;
      overflow-x: auto;
    }
    .tab-btn {
      background: transparent;
      border: none;
      border-bottom: 2px solid transparent;
      border-radius: 0;
      padding: 10px 16px;
      color: var(--muted);
    }
    .tab-btn.active {
      color: var(--accent);
      border-bottom-color: var(--accent);
    }
    main { padding: 22px 28px 60px; max-width: 1480px; margin: 0 auto; }
    .tab-panel { display: none; }
    .tab-panel.active { display: block; }

    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(195px, 1fr));
      gap: 14px;
      margin-bottom: 20px;
    }
    .kpi {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 16px;
    }
    .kpi .label { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.5px; }
    .kpi .val { font-size: 1.75rem; font-weight: 700; margin-top: 6px; }
    .kpi .sub { color: var(--muted); font-size: 0.78rem; margin-top: 4px; }

    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 18px;
      margin-bottom: 18px;
    }
    .card h2 { margin: 0 0 12px; font-size: 1.05rem; }

    .filters {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
      margin-bottom: 14px;
    }
    select, input[type="text"], textarea {
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 11px;
      font-size: 0.86rem;
      font-family: inherit;
    }
    textarea { width: 100%; font-family: 'JetBrains Mono', 'Fira Code', monospace; }

    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
    th, td {
      padding: 10px 10px;
      border-bottom: 1px solid #1f2937;
      text-align: left;
      vertical-align: top;
    }
    th { color: var(--muted); font-weight: 600; background: #0f172a; position: sticky; top: 0; }
    tbody tr { cursor: pointer; transition: background 0.12s; }
    tbody tr:hover { background: #1e293b; }
    tbody tr.selected { background: #172554; }

    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.74rem;
      font-weight: 700;
    }
    .sev-CRITICAL { background: rgba(239,68,68,.18); color: #fca5a5; border: 1px solid var(--crit); }
    .sev-HIGH     { background: rgba(249,115,22,.18); color: #fdba74; border: 1px solid var(--high); }
    .sev-MEDIUM   { background: rgba(234,179,8,.18); color: #fde047; border: 1px solid var(--med); }
    .sev-LOW      { background: rgba(34,197,94,.16); color: #86efac; border: 1px solid var(--low); }
    .tag-pill {
      display: inline-block;
      background: #1e293b;
      border: 1px solid #475569;
      padding: 1px 6px;
      border-radius: 6px;
      font-size: 0.73rem;
      margin: 1px 3px 1px 0;
      font-family: monospace;
    }
    .dedup-pill {
      background: rgba(56,189,248,.16);
      color: #7dd3fc;
      border: 1px solid #0284c7;
      padding: 2px 6px;
      border-radius: 6px;
      font-size: 0.72rem;
      white-space: nowrap;
    }

    .split {
      display: grid;
      grid-template-columns: 1.55fr 1fr;
      gap: 18px;
      align-items: start;
    }
    @media (max-width: 1080px) { .split { grid-template-columns: 1fr; } }

    .w5-item {
      border-left: 3px solid var(--accent);
      padding: 8px 12px;
      background: #0f172a;
      border-radius: 0 8px 8px 0;
      margin-bottom: 10px;
    }
    .w5-item .k { font-weight: 700; color: var(--accent); font-size: 0.8rem; text-transform: uppercase; }
    .w5-item .v { margin-top: 3px; font-size: 0.86rem; word-break: break-word; }
    code, pre {
      font-family: 'JetBrains Mono', 'Fira Code', monospace;
      background: #020617;
      border-radius: 6px;
    }
    pre { padding: 10px 12px; overflow-x: auto; font-size: 0.8rem; border: 1px solid #1e293b; }

    .preset-grid { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
    .form-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
      gap: 12px;
      margin-bottom: 12px;
    }
    .field label { display: block; font-size: 0.78rem; color: var(--muted); margin-bottom: 4px; }
    .field input, .field select { width: 100%; }
    .cm-box {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 10px;
      margin-top: 10px;
    }
    .cm-cell {
      background: #0f172a;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px;
      text-align: center;
    }
    .cm-cell .num { font-size: 1.35rem; font-weight: 700; }
    .cm-cell .lbl { font-size: 0.75rem; color: var(--muted); }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <h1>DB-IDS Demo — Phát hiện Người dùng Bất hợp pháp (Oracle 23ai + Python)</h1>
      <p id="sourceSubtitle">Đề tài 38 • Học phần An toàn Cơ sở dữ liệu (HVKTMM) • Đang tải dữ liệu...</p>
    </div>
    <div class="header-actions">
      <button onclick="resetDemo(true)">Chạy lại 16 kịch bản chuẩn</button>
      <button onclick="resetDemo(false)">Xóa log (Phiên trống)</button>
      <button class="primary" onclick="downloadJSON()">Xuất Báo cáo JSON</button>
    </div>
  </header>

  <nav class="tabs">
    <button class="tab-btn active" onclick="switchTab('overview', this)">1. Cảnh báo & Hồ sơ 5W</button>
    <button class="tab-btn" onclick="switchTab('sandbox', this)">2. Thực thi SQL Trực tiếp (Demo Live)</button>
    <button class="tab-btn" onclick="switchTab('csv', this)">3. Nhập CSV từ Oracle 23ai</button>
    <button class="tab-btn" onclick="switchTab('schema', this)">4. Lược đồ 8 Bảng & Luật G1–G7</button>
  </nav>

  <main>
    <!-- TAB 1 -->
    <section id="tab-overview" class="tab-panel active">
      <div class="kpi-grid" id="kpiGrid"></div>

      <div class="card" id="metricsCard"></div>

      <div class="split">
        <div class="card">
          <h2>Danh sách sự kiện sau khử trùng lặp (nhấp vào từng dòng để điều tra 5W)</h2>
          <div class="filters">
            <select id="filterSev" onchange="renderTable()">
              <option value="ALL">Tất cả mức độ</option>
              <option value="CRITICAL">CRITICAL (>=80đ)</option>
              <option value="HIGH">HIGH (50-79đ)</option>
              <option value="MEDIUM">MEDIUM (25-49đ)</option>
              <option value="LOW">LOW (0-24đ)</option>
            </select>
            <select id="filterUser" onchange="renderTable()">
              <option value="ALL">Tất cả tài khoản</option>
            </select>
            <label style="font-size:0.84rem; color:var(--muted);">
              <input type="checkbox" id="onlyAlerts" onchange="renderTable()" /> Chỉ hiện cảnh báo (>=25đ)
            </label>
            <label style="font-size:0.84rem; color:var(--muted);">
              <input type="checkbox" id="onlyDedup" onchange="renderTable()" /> Chỉ hiện cặp đã khử trùng Standard+FGA
            </label>
          </div>
          <div class="table-wrap" style="max-height: 580px; overflow-y: auto;">
            <table>
              <thead>
                <tr>
                  <th>Mã</th>
                  <th>Thời gian</th>
                  <th>Tài khoản</th>
                  <th>Hành động / Bảng</th>
                  <th>RC</th>
                  <th>Dedup</th>
                  <th>Điểm</th>
                  <th>Mức</th>
                </tr>
              </thead>
              <tbody id="eventsTbody"></tbody>
            </table>
          </div>
        </div>

        <div class="card" id="forensicsPanel">
          <h2>Hồ sơ điều tra pháp chứng 5W</h2>
          <p style="color:var(--muted);">Chọn một sự kiện ở bảng bên trái để xem chi tiết Who / What / Where / When / Why và phân rã điểm G1–G7.</p>
        </div>
      </div>
    </section>

    <!-- TAB 2 -->
    <section id="tab-sandbox" class="tab-panel">
      <div class="card">
        <h2>Chạy trực tiếp kịch bản tấn công / nghiệp vụ (SQLite 8 bảng + kiểm tra GRANT + FGA)</h2>
        <p style="color:var(--muted); margin-top:0; font-size:0.86rem;">
          Chọn kịch bản mẫu 1-click hoặc tự gõ câu lệnh SQL bất kỳ. Hệ thống sẽ thực thi thật, sinh cặp bản ghi Unified + FGA, khử trùng lặp và chấm điểm tức thì.
        </p>
        <div class="preset-grid">
          <button onclick="applyPreset('sv_normal')">N01: SV_AN xem hồ sơ mình</button>
          <button onclick="applyPreset('sv_dump')">S01: SV_AN vét toàn bộ SINHVIEN</button>
          <button onclick="applyPreset('nv_luong')">S02: NV_DAOTAO01 xem LUONG</button>
          <button onclick="applyPreset('nv_taut')">S03: WHERE 1=1 vét bảng</button>
          <button onclick="applyPreset('gv_hidden')">S04 Nâng cao: GV_BINH sửa SV0004 (ẩn MALOP!)</button>
          <button onclick="applyPreset('rogue')">S07: ROGUE-LAPTOP + Python đọc LUONG</button>
          <button onclick="applyPreset('pool')">S11: Web Pool APP_USER + CLIENT_IDENTIFIER</button>
          <button class="danger" onclick="runSpecial('logon_fail_burst')">S06: Bắn 5 lần Brute-force ORA-01017</button>
          <button class="danger" onclick="runSpecial('query_burst')">S10: Bắn 10 SELECT liên tiếp (QUERY_BURST)</button>
        </div>

        <div class="form-grid">
          <div class="field">
            <label>DBUSERNAME</label>
            <select id="sbUser">
              <option value="SV_AN">SV_AN (Sinh viên SV0001)</option>
              <option value="GV_BINH">GV_BINH (Giảng viên ATTT01)</option>
              <option value="NV_DAOTAO01" selected>NV_DAOTAO01 (Phòng Đào tạo)</option>
              <option value="LAB_ADMIN">LAB_ADMIN (Chủ lược đồ)</option>
              <option value="APP_USER">APP_USER (Web Pool)</option>
              <option value="SEC_AUDITOR">SEC_AUDITOR (Kiểm toán - SoD)</option>
            </select>
          </div>
          <div class="field">
            <label>OS_USERNAME</label>
            <input id="sbOsUser" type="text" value="nv_daotao" />
          </div>
          <div class="field">
            <label>USERHOST (Máy trạm)</label>
            <input id="sbHost" type="text" value="TRAINING-DEPT-PC" />
          </div>
          <div class="field">
            <label>CLIENT_PROGRAM_NAME</label>
            <input id="sbClient" type="text" value="SQL Developer" />
          </div>
          <div class="field">
            <label>CLIENT_IDENTIFIER (tùy chọn Web Pool)</label>
            <input id="sbClientId" type="text" placeholder="vd: web_user:le_minh" />
          </div>
          <div class="field">
            <label>Khung giờ</label>
            <select id="sbTime">
              <option value="day">Giờ hành chính (10:30)</option>
              <option value="night">Nửa đêm (02:15 - G7 +15đ)</option>
            </select>
          </div>
        </div>

        <div class="field" style="margin-bottom: 12px;">
          <label>Câu lệnh SQL thực thi trên FREEPDB1 (lược đồ LAB_ADMIN)</label>
          <textarea id="sbSql" rows="3">SELECT MAGV, HOTEN, MUCLUONG, PHUCAP FROM lab_admin.LUONG</textarea>
        </div>
        <button class="primary" onclick="runSandboxSql()">Thực thi & Phân tích Audit Log</button>

        <div id="sandboxResult" style="margin-top:16px;"></div>
      </div>
    </section>

    <!-- TAB 3 -->
    <section id="tab-csv" class="tab-panel">
      <div class="card">
        <h2>Nhập nhật ký UNIFIED_AUDIT_TRAIL xuất từ Oracle SQL Developer (.csv)</h2>
        <p style="color:var(--muted); font-size:0.86rem;">
          Hỗ trợ trực tiếp tệp CSV 17 hoặc 18 cột xuất từ script <code>oracle_sql/05_flush_and_export_audit.sql</code>.
        </p>
        <input type="file" id="csvFile" accept=".csv,text/csv" style="margin-bottom:10px;" />
        <br />
        <button class="primary" onclick="uploadCsv()">Phân tích tệp CSV</button>
        <div id="csvStatus" style="margin-top:10px; font-size:0.86rem;"></div>
      </div>
    </section>

    <!-- TAB 4 -->
    <section id="tab-schema" class="tab-panel">
      <div class="card">
        <h2>Cấu hình Trọng số 7 Nhóm Luật (G1–G7) & Danh sách Tin cậy (Whitelist)</h2>
        <div id="rulesContainer"></div>
      </div>
      <div class="card">
        <h2>Dữ liệu hiện tại trong 8 bảng lược đồ LAB_ADMIN</h2>
        <div id="schemaContainer"></div>
      </div>
    </section>
  </main>

  <script>
    let DATA = null;
    let selectedIdx = null;

    function switchTab(id, btn) {
      document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      document.getElementById('tab-' + id).classList.add('active');
      if (btn) btn.classList.add('active');
    }

    async function loadDashboard() {
      const res = await fetch('/api/dashboard');
      DATA = await res.json();
      renderAll();
    }

    async function resetDemo(withScenarios) {
      const res = await fetch('/api/reset', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({with_scenarios: withScenarios})
      });
      DATA = await res.json();
      selectedIdx = null;
      renderAll();
    }

    function esc(s) {
      return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }

    function renderAll() {
      const s = DATA.summary;
      document.getElementById('sourceSubtitle').textContent = 'Nguồn hiện tại: ' + DATA.source;
      const sc = s.severity_counts;
      document.getElementById('kpiGrid').innerHTML = `
        <div class="kpi"><div class="label">Log thô (UNIFIED_AUDIT_TRAIL)</div><div class="val">${s.raw_events}</div><div class="sub">Gồm cả Standard & FineGrainedAudit</div></div>
        <div class="kpi"><div class="label">Cặp trùng đã khử (≤ 2s)</div><div class="val" style="color:var(--accent)">${s.dedup_merged_pairs}</div><div class="sub">Chống cộng đôi điểm Unified + FGA</div></div>
        <div class="kpi"><div class="label">Sự kiện sau hợp nhất</div><div class="val">${s.analyzed_events}</div><div class="sub">Tổng cảnh báo (>=25đ): <b>${s.total_alerts}</b></div></div>
        <div class="kpi"><div class="label">CRITICAL / HIGH</div><div class="val" style="color:var(--crit)">${sc.CRITICAL} <span style="color:var(--high); font-size:1.2rem">/ ${sc.HIGH}</span></div><div class="sub">MEDIUM: ${sc.MEDIUM} • LOW (bình thường): ${sc.LOW}</div></div>
      `;

      const m = s.metrics;
      const mCard = document.getElementById('metricsCard');
      if (m.labeled_events > 0) {
        mCard.style.display = 'block';
        mCard.innerHTML = `
          <h2>Đánh giá định lượng (Ma trận nhầm lẫn trên ${m.labeled_events} sự kiện có nhãn đối chứng)</h2>
          <div class="cm-box">
            <div class="cm-cell"><div class="num" style="color:var(--low)">${m.tp}</div><div class="lbl">TP (Bắt đúng bất thường)</div></div>
            <div class="cm-cell"><div class="num" style="color:var(--crit)">${m.fp}</div><div class="lbl">FP (Báo động giả)</div></div>
            <div class="cm-cell"><div class="num" style="color:var(--accent)">${m.tn}</div><div class="lbl">TN (Nhận đúng bình thường)</div></div>
            <div class="cm-cell"><div class="num" style="color:var(--high)">${m.fn}</div><div class="lbl">FN (Bỏ sót tấn công)</div></div>
          </div>
          <div style="margin-top:12px; display:flex; flex-wrap:wrap; gap:18px; font-size:0.9rem;">
            <span><b>Precision:</b> ${(m.precision*100).toFixed(2)}%</span>
            <span><b>Recall:</b> ${(m.recall*100).toFixed(2)}%</span>
            <span><b>F1-Score:</b> ${(m.f1*100).toFixed(2)}%</span>
            <span><b>Accuracy:</b> ${(m.accuracy*100).toFixed(2)}%</span>
          </div>
        `;
      } else {
        mCard.style.display = 'none';
      }

      // Populate user filter
      const uSel = document.getElementById('filterUser');
      const curU = uSel.value;
      const users = [...new Set(DATA.events.map(e => e.dbusername))].sort();
      uSel.innerHTML = '<option value="ALL">Tất cả tài khoản</option>' + users.map(u => `<option value="${esc(u)}">${esc(u)}</option>`).join('');
      if (users.includes(curU)) uSel.value = curU;

      renderTable();
      renderRulesAndSchema();
    }

    function renderTable() {
      const sev = document.getElementById('filterSev').value;
      const usr = document.getElementById('filterUser').value;
      const onlyAlerts = document.getElementById('onlyAlerts').checked;
      const onlyDedup = document.getElementById('onlyDedup').checked;

      const filtered = DATA.events.map((e, i) => ({...e, _idx: i})).filter(e => {
        if (sev !== 'ALL' && e.severity !== sev) return false;
        if (usr !== 'ALL' && e.dbusername !== usr) return false;
        if (onlyAlerts && !e.is_alert) return false;
        if (onlyDedup && !e.was_deduped) return false;
        return true;
      });

      const tb = document.getElementById('eventsTbody');
      tb.innerHTML = filtered.map(e => `
        <tr data-idx="${e._idx}" class="${selectedIdx === e._idx ? 'selected' : ''}" onclick="selectEvent(${e._idx})">
          <td><b>${esc(e.scenario_id || '-')}</b></td>
          <td style="white-space:nowrap; font-family:monospace; font-size:0.78rem;">${esc(e.timestamp.replace('T',' '))}</td>
          <td><b>${esc(e.dbusername)}</b>${e.client_identifier ? `<br><span style="color:var(--accent);font-size:0.73rem;">↳ ${esc(e.client_identifier)}</span>` : ''}</td>
          <td>${esc(e.action_name)} <span style="color:var(--muted)">${esc(e.object_name || '')}</span></td>
          <td>${e.return_code === 0 ? '0' : `<span style="color:#fca5a5">${e.return_code}</span>`}</td>
          <td>${e.was_deduped ? `<span class="dedup-pill">Gộp ${e.merged_entry_ids.length}</span>` : '<span style="color:var(--muted)">1</span>'}</td>
          <td><b>${e.risk_score}đ</b></td>
          <td><span class="badge sev-${e.severity}">${e.severity}</span></td>
        </tr>
      `).join('');

      if (filtered.length > 0) {
        if (selectedIdx === null || !filtered.some(x => x._idx === selectedIdx)) {
          const defaultPick = filtered.find(x => x.severity === 'CRITICAL') || filtered[0];
          selectEvent(defaultPick._idx);
        } else {
          selectEvent(selectedIdx);
        }
      }
    }

    function selectEvent(idx) {
      selectedIdx = idx;
      const e = DATA.events[idx];
      if (!e) return;
      document.querySelectorAll('#eventsTbody tr').forEach(tr => {
        tr.classList.toggle('selected', Number(tr.dataset.idx) === idx);
      });
      const f = e.forensics_5w;
      const hitsHtml = e.hits.length
        ? e.hits.map(h => `<li><span class="tag-pill">${esc(h.group)} • ${esc(h.tag)} (+${h.points}đ)</span> ${esc(h.reason)}</li>`).join('')
        : '<li style="color:var(--low)">Không vi phạm quy tắc nào (Hành vi bình thường).</li>';

      document.getElementById('forensicsPanel').innerHTML = `
        <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:10px;">
          <h2 style="margin:0;">Hồ sơ 5W — ${esc(e.scenario_id || 'EVENT #' + e.event_id)}</h2>
          <span class="badge sev-${e.severity}">${e.severity} • ${e.risk_score} điểm</span>
        </div>
        ${e.scenario_desc ? `<p style="color:var(--muted); font-size:0.84rem; margin-top:0;">${esc(e.scenario_desc)}</p>` : ''}
        <div class="w5-item"><div class="k">Who (Ai thực hiện)</div><div class="v">${esc(f.who)}<br><span style="color:var(--muted); font-size:0.8rem;">Vai trò: ${esc(f.who_role)}</span></div></div>
        <div class="w5-item"><div class="k">What (Thao tác & Bằng chứng SQL)</div><div class="v">${esc(f.what)}<pre>${esc(f.sql_text)}</pre></div></div>
        <div class="w5-item"><div class="k">Where (Nguồn kết nối)</div><div class="v">${esc(f.where)}</div></div>
        <div class="w5-item"><div class="k">When (Thời điểm)</div><div class="v">${esc(f.when)}</div></div>
        <div class="w5-item"><div class="k">Audit Metadata & Khử trùng lặp</div><div class="v">AUDIT_TYPE: <b>${esc(e.audit_type)}</b> | ENTRY_ID: <code>${esc(e.merged_entry_ids.join(', '))}</code> | Policies: <code>${esc((e.unified_audit_policies || '-') + ' / ' + (e.fga_policy_name || '-'))}</code></div></div>
        <div class="w5-item"><div class="k">Why (Phân rã điểm rủi ro G1–G7)</div><div class="v"><ul style="margin:6px 0 0 18px; padding:0;">${hitsHtml}</ul></div></div>
        <div class="w5-item" style="border-left-color:var(--low);"><div class="k" style="color:var(--low);">Hướng xử lý / Khuyến nghị</div><div class="v"><ul style="margin:6px 0 0 18px; padding:0;">${f.recommendations.map(r => `<li>${esc(r)}</li>`).join('')}</ul></div></div>
      `;
    }

    function applyPreset(name) {
      const map = {
        sv_normal: {u:'SV_AN', os:'sv_an', h:'LAB-PC01', c:'SQL Developer', cid:'', t:'day', sql:"SELECT MASV, HOTEN, MALOP, EMAIL FROM lab_admin.SINHVIEN WHERE MASV = 'SV0001'"},
        sv_dump:   {u:'SV_AN', os:'sv_an', h:'LAB-PC01', c:'SQL Developer', cid:'', t:'day', sql:"SELECT * FROM lab_admin.SINHVIEN"},
        nv_luong:  {u:'NV_DAOTAO01', os:'nv_daotao', h:'TRAINING-DEPT-PC', c:'SQL Developer', cid:'', t:'day', sql:"SELECT MAGV, HOTEN, MUCLUONG, PHUCAP FROM lab_admin.LUONG"},
        nv_taut:   {u:'NV_DAOTAO01', os:'nv_daotao', h:'TRAINING-DEPT-PC', c:'SQL Developer', cid:'', t:'day', sql:"SELECT * FROM lab_admin.SINHVIEN WHERE 1=1"},
        gv_hidden: {u:'GV_BINH', os:'gv_binh', h:'LECTURER-PC01', c:'SQL Developer', cid:'', t:'day', sql:"UPDATE lab_admin.DIEM SET DIEMSO = 9.75 WHERE MASV = 'SV0004' AND MAMH = 'CSDL01'"},
        rogue:     {u:'NV_DAOTAO01', os:'attacker', h:'ROGUE-LAPTOP-99', c:'python-oracledb/thin', cid:'', t:'day', sql:"SELECT * FROM lab_admin.LUONG"},
        pool:      {u:'APP_USER', os:'www-data', h:'APP-SERVER-01', c:'WebPortal-Pool', cid:'web_user:nv_daotao_le_minh', t:'day', sql:"SELECT MAGV, MUCLUONG, PHUCAP FROM lab_admin.LUONG WHERE MAGV = 'GV01'"}
      };
      const p = map[name];
      document.getElementById('sbUser').value = p.u;
      document.getElementById('sbOsUser').value = p.os;
      document.getElementById('sbHost').value = p.h;
      document.getElementById('sbClient').value = p.c;
      document.getElementById('sbClientId').value = p.cid;
      document.getElementById('sbTime').value = p.t;
      document.getElementById('sbSql').value = p.sql;
    }

    async function runSandboxSql(actionMode = 'sql') {
      const body = {
        action_mode: actionMode,
        dbusername: document.getElementById('sbUser').value,
        os_username: document.getElementById('sbOsUser').value,
        userhost: document.getElementById('sbHost').value,
        client_program: document.getElementById('sbClient').value,
        client_identifier: document.getElementById('sbClientId').value,
        time_mode: document.getElementById('sbTime').value,
        sql_text: document.getElementById('sbSql').value,
      };
      const res = await fetch('/api/execute', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(body),
      });
      const out = await res.json();
      if (out.error) {
        document.getElementById('sandboxResult').innerHTML = `<div class="w5-item" style="border-left-color:var(--crit)">${esc(out.error)}</div>`;
        return;
      }
      DATA = out.dashboard;
      const latest = out.latest_live_results[out.latest_live_results.length - 1];
      if (latest && DATA && DATA.events) {
        const latestIdx = DATA.events.findIndex(e => e.entry_id === latest.entry_id);
        if (latestIdx >= 0) selectedIdx = latestIdx;
      }
      renderAll();
      document.getElementById('sandboxResult').innerHTML = `
        <div class="w5-item" style="border-left-color:${out.return_code === 0 ? 'var(--low)' : 'var(--crit)'}">
          <div class="k">1. Kết quả thực thi tầng Oracle (RETURN_CODE = ${out.return_code})</div>
          <div class="v">${out.return_code === 0 ? 'Oracle CHO PHÉP chạy (vượt qua kiểm tra GRANT!).' : 'Oracle TỪ CHỐI với mã ORA-' + String(out.return_code).padStart(5, '0') + '.'}
            ${out.query_rows ? `<pre>${esc(JSON.stringify(out.query_rows, null, 2))}</pre>` : ''}
          </div>
        </div>
        <div class="w5-item">
          <div class="k">2. Bản ghi thô sinh ra trong UNIFIED_AUDIT_TRAIL (${out.emitted_raw_audit.length} dòng)</div>
          <div class="v"><pre>${esc(JSON.stringify(out.emitted_raw_audit.map(r => ({ENTRY_ID: r.ENTRY_ID, TIMESTAMP: r.EVENT_TIMESTAMP, AUDIT_TYPE: r.AUDIT_TYPE, POLICIES: r.UNIFIED_AUDIT_POLICIES, FGA: r.FGA_POLICY_NAME, RC: r.RETURN_CODE})), null, 2))}</pre></div>
        </div>
        ${latest ? `
        <div class="w5-item" style="border-left-color:var(--high)">
          <div class="k">3. Kết quả chấm điểm & Khử trùng lặp Python — <span class="badge sev-${latest.severity}">${latest.severity} (${latest.risk_score}đ)</span></div>
          <div class="v"><b>Thời điểm:</b> ${esc(latest.forensics_5w.when)}<br><b>AUDIT_TYPE sau gộp:</b> ${esc(latest.audit_type)} | <b>Rule tags:</b> ${esc(latest.rule_tags.join(', ') || '(Không vi phạm)')}<br><b>Why:</b> ${esc(latest.forensics_5w.why)}</div>
        </div>` : ''}
      `;
    }

    function runSpecial(mode) {
      if (mode === 'logon_fail_burst') {
        document.getElementById('sbUser').value = 'NV_DAOTAO01';
        document.getElementById('sbHost').value = 'TRAINING-DEPT-PC';
        document.getElementById('sbClient').value = 'SQL Developer';
      }
      runSandboxSql(mode);
    }

    async function uploadCsv() {
      const f = document.getElementById('csvFile').files[0];
      if (!f) { alert('Hãy chọn tệp .csv trước!'); return; }
      const text = await f.text();
      const res = await fetch('/api/import_csv', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({filename: f.name, csv_text: text})
      });
      const out = await res.json();
      if (out.error) {
        document.getElementById('csvStatus').innerHTML = `<span style="color:var(--crit)">Lỗi: ${esc(out.error)}</span>`;
        return;
      }
      DATA = out;
      renderAll();
      document.getElementById('csvStatus').innerHTML = `<span style="color:var(--low)">Đã nhập và phân tích thành công tệp ${esc(f.name)}! Chuyển sang Tab 1 để xem kết quả.</span>`;
    }

    function renderRulesAndSchema() {
      const rm = DATA.rules_meta;
      document.getElementById('rulesContainer').innerHTML = `
        <p style="font-size:0.86rem; color:var(--muted);">
          <b>Trusted Hosts:</b> ${esc(rm.trusted_hosts.join(', '))}<br>
          <b>Trusted Clients:</b> ${esc(rm.trusted_clients.join(', '))}
        </p>
        <div style="display:flex; flex-wrap:wrap; gap:8px;">
          ${Object.entries(rm.weights).map(([k, v]) => `<span class="tag-pill">${esc(k)}: <b>+${v}đ</b></span>`).join('')}
        </div>
      `;

      const sc = DATA.schema;
      document.getElementById('schemaContainer').innerHTML = Object.entries(sc).map(([tbl, rows]) => `
        <h3 style="margin:14px 0 6px; font-size:0.92rem; color:var(--accent);">LAB_ADMIN.${esc(tbl)} (${rows.length} dòng)</h3>
        <div class="table-wrap">
          <table>
            <thead><tr>${rows[0] ? Object.keys(rows[0]).map(c => `<th>${esc(c)}</th>`).join('') : '<th>(Bảng trống)</th>'}</tr></thead>
            <tbody>${rows.map(r => `<tr>${Object.values(r).map(v => `<td>${esc(v)}</td>`).join('')}</tr>`).join('')}</tbody>
          </table>
        </div>
      `).join('');
    }

    function downloadJSON() {
      const blob = new Blob([JSON.stringify(DATA, null, 2)], {type: 'application/json'});
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'atcsdl_de38_detection_report.json';
      a.click();
    }

    async function initApp() {
      await loadDashboard();
      const params = new URLSearchParams(window.location.search);
      const tab = params.get('tab');
      const preset = params.get('preset');
      const pick = params.get('select');
      if (pick && DATA && DATA.events) {
        const idx = DATA.events.findIndex(e => e.scenario_id === pick);
        if (idx >= 0) selectEvent(idx);
      }
      if (tab === 'sandbox') {
        switchTab('sandbox', document.querySelectorAll('.tab-btn')[1]);
        if (preset) {
          applyPreset(preset);
          if (params.get('autorun') === '1') {
            await runSandboxSql();
          }
        }
      }
    }

    initApp();
  </script>
</body>
</html>
"""


class DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        # Giữ console gọn gàng khi demo
        return

    def _send_json(self, data: Dict[str, Any], status: int = HTTPStatus.OK) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, html: str) -> None:
        raw = html.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            self._send_html(HTML_PAGE)
        elif path == "/api/dashboard":
            self._send_json(STATE.get_dashboard_payload())
        else:
            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        try:
            body = self._read_json_body()
            if path == "/api/reset":
                self._send_json(STATE.reset(with_scenarios=bool(body.get("with_scenarios", True))))
            elif path == "/api/execute":
                self._send_json(STATE.execute_custom_sql(body))
            elif path == "/api/import_csv":
                self._send_json(
                    STATE.import_csv(str(body.get("csv_text", "")), str(body.get("filename", "upload.csv")))
                )
            else:
                self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)
        except Exception as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)


def main() -> None:
    parser = argparse.ArgumentParser(description="Web Dashboard Demo ATCSDL Đề tài 38")
    parser.add_argument("--host", default="127.0.0.1", help="Địa chỉ bind (mặc định: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Cổng HTTP (mặc định: 8080)")
    args = parser.parse_args()

    server = ThreadingHTTPServer((args.host, args.port), DashboardHandler)
    print(f"🚀 Web Dashboard ATCSDL Đề tài 38 đang chạy tại: http://{args.host}:{args.port}")
    print("   Nhấn Ctrl+C để dừng máy chủ.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nĐã dừng Web Dashboard.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
