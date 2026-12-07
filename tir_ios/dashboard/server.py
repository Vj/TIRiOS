"""Hardened Local HTTP Dashboard backed by SQLite for assessment orchestration, monitoring, and triage."""

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import re
import secrets
import threading
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

from tir_ios.core.configuration import AssessmentConfig
from tir_ios.core.models import VALID_LIFECYCLE_STATUSES
from tir_ios.core.orchestrator import AssessmentOrchestrator
from tir_ios.database.store import AssessmentDatabase
from tir_ios.reporting.exporters import ReportExporter
from tir_ios.reporting.pdf_generator import PDFReportGenerator


VALID_TRIAGE_STATUSES = set(VALID_LIFECYCLE_STATUSES) | {"Open", "False Positive", "Partially Fixed"}
VALID_TEST_STATUSES = {"Passed", "Failed", "Not applicable", "Not tested", "Inconclusive", "Blocked by environment", "Error"}
MAX_POST_BYTES = 1 * 1024 * 1024
ENGAGEMENT_ID_RE = re.compile(r"^[A-Za-z0-9._\-]{1,64}$")

DASHBOARD_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>TIRiOS v1.0.0 Assessment Dashboard</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; background: #f1f5f9; color: #0f172a; }
    header { background: #0f172a; color: #f8fafc; padding: 14px 24px; display: flex; justify-content: space-between; align-items: center; }
    header h1 { margin: 0; font-size: 16pt; }
    .container { max-width: 1220px; margin: 20px auto; padding: 0 16px; }
    .panel { background: #ffffff; border: 1px solid #cbd5e1; border-radius: 6px; padding: 16px; margin-bottom: 16px; }
    .kpis { display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin-bottom: 14px; }
    .kpi { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 5px; padding: 10px; text-align: center; }
    .kpi .num { font-size: 16pt; font-weight: 700; display: block; }
    .form-row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
    table { width: 100%; border-collapse: collapse; font-size: 9pt; }
    th, td { padding: 8px; border-bottom: 1px solid #e2e8f0; text-align: left; vertical-align: top; }
    th { background: #0f172a; color: #f8fafc; }
    select, input[type=text], button { padding: 5px 9px; font-size: 8.5pt; border: 1px solid #cbd5e1; border-radius: 4px; }
    button { background: #0284c7; color: #ffffff; border: none; cursor: pointer; }
    button:hover { background: #0369a1; }
    .badge { padding: 2px 6px; border-radius: 3px; color: #fff; font-weight: 700; font-size: 7.5pt; }
    .Critical { background: #dc2626; } .High { background: #ea580c; } .Medium { background: #d97706; } .Low { background: #2563eb; } .Info { background: #64748b; }
  </style>
</head>
<body>
  <header>
    <h1>TIRiOS v1.0.0 — Assessment &amp; Triage Dashboard</h1>
    <div>
      <select id="engSelect" onchange="loadEngagement(this.value)"></select>
      <button onclick="openReport('.html')">Full HTML</button>
      <button onclick="openReport('_executive.html')">Executive Summary</button>
      <button onclick="openReport('_evidence.html')">Evidence Appendix</button>
      <button onclick="openReport('.csv')">CSV</button>
    </div>
  </header>
  <div class="container">
    <div class="panel">
      <h3>Start New Assessment</h3>
      <div class="form-row">
        <input type="text" id="newEngId" placeholder="Engagement ID (e.g. ENG-001)" />
        <input type="text" id="newClient" placeholder="Client Name" />
        <input type="text" id="newIpa" placeholder="Path to .ipa or .app" size="32" />
        <select id="newProfile">
          <option value="quick">quick</option>
          <option value="standard" selected>standard</option>
          <option value="comprehensive">comprehensive</option>
          <option value="api-focused">api-focused</option>
          <option value="privacy-focused">privacy-focused</option>
        </select>
        <button onclick="startAssessment()">Start Assessment</button>
        <span id="runStatus"></span>
      </div>
    </div>
    <div class="panel">
      <div id="metaSummary">Loading engagements...</div>
      <div class="kpis" id="kpiBar"></div>
      <div id="coverageBar"></div>
    </div>
    <div class="panel">
      <h3>Findings Triage &amp; Validation</h3>
      <table>
        <thead>
          <tr><th>Rule</th><th>Severity</th><th>Title</th><th>Location</th><th>Validation / Retest</th><th>Action</th></tr>
        </thead>
        <tbody id="findingsBody"></tbody>
      </table>
    </div>
    <div class="panel">
      <h3>OWASP MASVS / MASTG Test Execution (Automated &amp; Guided/Manual)</h3>
      <table>
        <thead><tr><th>Test ID</th><th>Name</th><th>Mode</th><th>Status</th><th>Action</th></tr></thead>
        <tbody id="testsBody"></tbody>
      </table>
    </div>
  </div>
  <script>
    const CSRF_TOKEN = __TIRIOS_TOKEN_JSON__;
    let currentEngId = null;
    function esc(s) {
      const d = document.createElement('div');
      d.textContent = s == null ? '' : String(s);
      return d.innerHTML;
    }
    function authHeaders() {
      return {'Content-Type': 'application/json', 'X-TIRiOS-Token': CSRF_TOKEN};
    }
    async function init(selectId) {
      const res = await fetch('/api/engagements', {headers: {'X-TIRiOS-Token': CSRF_TOKEN}});
      const data = await res.json();
      const sel = document.getElementById('engSelect');
      sel.innerHTML = '';
      if (!data.engagements || !data.engagements.length) {
        document.getElementById('metaSummary').textContent = 'No engagements stored in database yet.';
        return;
      }
      data.engagements.forEach(e => {
        const opt = document.createElement('option');
        opt.value = e.engagement_id;
        opt.textContent = `${e.engagement_id} (${e.profile} - ${e.finding_count} findings)`;
        sel.appendChild(opt);
      });
      const targetId = selectId || data.engagements[0].engagement_id;
      sel.value = targetId;
      loadEngagement(targetId);
    }
    async function loadEngagement(id) {
      currentEngId = id;
      const res = await fetch('/api/engagements/' + encodeURIComponent(id), {headers: {'X-TIRiOS-Token': CSRF_TOKEN}});
      const rep = await res.json();
      const m = rep.metadata || {};
      document.getElementById('metaSummary').innerHTML =
        `<strong>${esc(m.app_name)}</strong> (<code>${esc(m.bundle_id)}</code> v${esc(m.bundle_version)}) | Client: ${esc(m.client_name)} | Profile: ${esc(m.profile)}`;

      const counts = {Critical:0, High:0, Medium:0, Low:0, Info:0};
      (rep.findings || []).forEach(f => { counts[f.severity] = (counts[f.severity] || 0) + 1; });
      document.getElementById('kpiBar').innerHTML = Object.entries(counts)
        .map(([k, v]) => `<div class="kpi"><span class="num">${v}</span><span class="lbl">${esc(k)}</span></div>`).join('');

      const tcs = rep.testcase_results || [];
      const execCount = tcs.filter(t => t.status === 'Passed' || t.status === 'Failed').length;
      const blockedCount = tcs.filter(t => t.status === 'Blocked by environment').length;
      const appCount = tcs.filter(t => t.status !== 'Not applicable').length;
      const pct = appCount ? ((execCount / appCount) * 100).toFixed(1) : '0.0';
      document.getElementById('coverageBar').innerHTML =
        `<strong>Execution Coverage:</strong> ${pct}% (${execCount}/${appCount} applicable executed, ${blockedCount} blocked)`;

      const statuses = ['Open', 'Confirmed', 'False Positive', 'Fixed', 'Partially Fixed', 'Reopened'];
      document.getElementById('findingsBody').innerHTML = (rep.findings || []).map(f => {
        const opts = statuses.map(s => `<option value="${s}" ${f.retest_status === s ? 'selected' : ''}>${s}</option>`).join('');
        return `<tr>
          <td><code>${esc(f.finding_id)}</code></td>
          <td><span class="badge ${esc(f.severity)}">${esc(f.severity)}</span></td>
          <td>${esc(f.title)}</td>
          <td><code>${esc(f.location)}</code></td>
          <td><select id="st_${esc(f.fingerprint)}">${opts}</select></td>
          <td><button onclick="saveTriage('${esc(f.fingerprint)}')">Save</button></td>
        </tr>`;
      }).join('');

      const tcStatuses = ['Passed', 'Failed', 'Not applicable', 'Not tested', 'Inconclusive', 'Blocked by environment'];
      document.getElementById('testsBody').innerHTML = tcs.map(t => {
        const opts = tcStatuses.map(s => `<option value="${s}" ${t.status === s ? 'selected' : ''}>${s}</option>`).join('');
        return `<tr>
          <td><code>${esc(t.testcase_id)}</code></td>
          <td>${esc(t.name)}</td>
          <td>${esc(t.mode)}</td>
          <td><select id="tc_${esc(t.testcase_id)}">${opts}</select></td>
          <td><button onclick="saveTestcase('${esc(t.testcase_id)}')">Update</button></td>
        </tr>`;
      }).join('');
    }
    async function saveTriage(fp) {
      const status = document.getElementById('st_' + fp).value;
      await fetch('/api/triage', {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({engagement_id: currentEngId, fingerprint: fp, status, notes: 'Updated via dashboard'})
      });
    }
    async function saveTestcase(tcId) {
      const status = document.getElementById('tc_' + tcId).value;
      await fetch('/api/testcases/update', {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({engagement_id: currentEngId, testcase_id: tcId, status, reason: 'Updated via dashboard'})
      });
      loadEngagement(currentEngId);
    }
    async function startAssessment() {
      const engId = document.getElementById('newEngId').value.trim() || 'ENG-WEB-1';
      const client = document.getElementById('newClient').value.trim() || 'Internal Security Assessment';
      const ipa = document.getElementById('newIpa').value.trim();
      const profile = document.getElementById('newProfile').value;
      const res = await fetch('/api/assessments/start', {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({engagement_id: engId, client_name: client, ipa_path: ipa, profile})
      });
      const data = await res.json();
      document.getElementById('runStatus').textContent = data.status || data.error;
      if (res.ok) pollStatus(engId);
    }
    async function pollStatus(engId) {
      const res = await fetch('/api/assessments/status/' + encodeURIComponent(engId), {headers: {'X-TIRiOS-Token': CSRF_TOKEN}});
      const data = await res.json();
      document.getElementById('runStatus').textContent = data.error ? `${data.status}: ${data.error}` : data.status;
      if (data.status === 'Running') setTimeout(() => pollStatus(engId), 800);
      else if (data.status === 'Completed') init(engId);
    }
    function openReport(suffix) {
      if (currentEngId) window.open('/api/report/' + encodeURIComponent(currentEngId) + suffix + '?token=' + encodeURIComponent(CSRF_TOKEN), '_blank');
    }
    init();
  </script>
</body>
</html>
"""


def _validate_target_path(raw_path: str, allowed_root: Optional[Path]) -> Optional[Path]:
    cleaned = raw_path.strip()
    if not cleaned:
        return None
    resolved = Path(cleaned).resolve()
    if allowed_root is not None and not resolved.is_relative_to(allowed_root.resolve()):
        raise PermissionError(f"Path '{resolved}' is outside permitted workspace root '{allowed_root}'.")
    return resolved


def create_dashboard_server(
    db_path: Path,
    host: str = "127.0.0.1",
    port: int = 8765,
    auth_token: Optional[str] = None,
    allowed_root: Optional[Path] = None,
) -> Tuple[ThreadingHTTPServer, int]:
    """Creates a hardened local HTTP dashboard server backed by AssessmentDatabase."""
    db_file = Path(db_path).resolve()
    db = AssessmentDatabase(db_file)
    token = auth_token or secrets.token_urlsafe(24)
    is_loopback = host in {"127.0.0.1", "localhost", "::1"}
    jobs: Dict[str, Dict[str, Any]] = {}
    jobs_lock = threading.Lock()
    rendered_dashboard = DASHBOARD_HTML_TEMPLATE.replace("__TIRIOS_TOKEN_JSON__", json.dumps(token))

    class DashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _write_security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'",
            )

        def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._write_security_headers()
            self.end_headers()
            self.wfile.write(body)

        def _send_text(self, code: int, content: str, content_type: str) -> None:
            body = content.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", f"{content_type}; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._write_security_headers()
            self.end_headers()
            self.wfile.write(body)

        def _check_token(self, require_always: bool = False) -> bool:
            if not require_always and is_loopback:
                return True
            hdr_tok = self.headers.get("X-TIRiOS-Token", "")
            bearer = self.headers.get("Authorization", "")
            if bearer.lower().startswith("bearer "):
                hdr_tok = bearer[7:].strip()
            query = parse_qs(urlparse(self.path).query)
            q_tok = query.get("token", [""])[0]
            candidate = hdr_tok or q_tok
            return bool(candidate) and secrets.compare_digest(candidate, token)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if not self._check_token(require_always=False):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Authentication token required."})
                return

            if path == "/":
                self._send_text(HTTPStatus.OK, rendered_dashboard, "text/html")
                return

            if path == "/api/engagements":
                self._send_json(HTTPStatus.OK, {"engagements": db.list_engagements()})
                return

            if path.startswith("/api/assessments/status/"):
                eng_id = unquote(path.removeprefix("/api/assessments/status/"))
                with jobs_lock:
                    job = jobs.get(eng_id)
                if not job:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"No active job for {eng_id}"})
                    return
                self._send_json(HTTPStatus.OK, dict(job))
                return

            if path.startswith("/api/engagements/"):
                eng_id = unquote(path.removeprefix("/api/engagements/"))
                try:
                    report = db.load_engagement_report(eng_id)
                    self._send_json(HTTPStatus.OK, report.to_dict())
                except Exception as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return

            if path.startswith("/api/report/"):
                tail = unquote(path.removeprefix("/api/report/"))
                try:
                    if tail.endswith("_executive.html"):
                        eng_id = tail.removesuffix("_executive.html")
                        report = db.load_engagement_report(eng_id)
                        self._send_text(HTTPStatus.OK, ReportExporter.render_executive_html(report), "text/html")
                        return
                    if tail.endswith("_evidence.html"):
                        eng_id = tail.removesuffix("_evidence.html")
                        report = db.load_engagement_report(eng_id)
                        self._send_text(HTTPStatus.OK, ReportExporter.render_evidence_appendix_html(report), "text/html")
                        return
                    if tail.endswith(".html"):
                        eng_id = tail.removesuffix(".html")
                        report = db.load_engagement_report(eng_id)
                        self._send_text(HTTPStatus.OK, PDFReportGenerator().render_html(report), "text/html")
                        return
                    if tail.endswith(".csv"):
                        eng_id = tail.removesuffix(".csv")
                        report = db.load_engagement_report(eng_id)
                        import csv

                        buf = io.StringIO()
                        fields = ["finding_id", "fingerprint", "severity", "cvss_score", "title", "location", "validation_status", "retest_status"]
                        writer = csv.DictWriter(buf, fieldnames=fields)
                        writer.writeheader()
                        for f in report.findings:
                            d = f.to_dict()
                            writer.writerow({k: d.get(k, "") for k in fields})
                        self._send_text(HTTPStatus.OK, buf.getvalue(), "text/csv")
                        return
                except Exception as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:
            if not self._check_token(require_always=True):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Missing or invalid X-TIRiOS-Token header."})
                return

            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length header."})
                return
            if length < 0 or length > MAX_POST_BYTES:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Request body exceeds maximum allowed size."})
                return

            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON: {exc}"})
                return

            if self.path == "/api/triage":
                try:
                    eng_id = str(data["engagement_id"])
                    fp = str(data["fingerprint"])
                    status = str(data["status"])
                    notes = str(data.get("notes", ""))
                    actor = str(data.get("actor", "dashboard_user"))
                    if status not in VALID_TRIAGE_STATUSES:
                        raise ValueError(f"Invalid status: {status}")
                    db.update_remediation_status(eng_id, fp, status, notes, actor=actor)
                    self._send_json(HTTPStatus.OK, {"updated": True, "engagement_id": eng_id, "fingerprint": fp, "status": status})
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            if self.path == "/api/testcases/update":
                try:
                    eng_id = str(data["engagement_id"])
                    tc_id = str(data["testcase_id"])
                    status = str(data["status"])
                    reason = str(data.get("reason", ""))
                    if status not in VALID_TEST_STATUSES:
                        raise ValueError(f"Invalid test status: {status}")
                    db.update_testcase_status(eng_id, tc_id, status, reason)
                    self._send_json(HTTPStatus.OK, {"updated": True, "engagement_id": eng_id, "testcase_id": tc_id, "status": status})
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            if self.path == "/api/assessments/start":
                try:
                    eng_id = str(data.get("engagement_id") or "").strip()
                    if not ENGAGEMENT_ID_RE.match(eng_id):
                        raise ValueError("engagement_id must be 1-64 alphanumeric/._- characters.")
                    ipa_p = _validate_target_path(str(data.get("ipa_path") or ""), allowed_root)
                    src_p = _validate_target_path(str(data.get("source_dir") or ""), allowed_root)
                    spec_p = _validate_target_path(str(data.get("api_spec_path") or ""), allowed_root)
                    if ipa_p and not ipa_p.is_file():
                        raise FileNotFoundError(f"IPA file not found: {ipa_p}")
                    if src_p and not src_p.is_dir():
                        raise FileNotFoundError(f"Source directory not found: {src_p}")
                    if spec_p and not spec_p.is_file():
                        raise FileNotFoundError(f"API spec not found: {spec_p}")
                    if not any([ipa_p, src_p, spec_p]):
                        raise ValueError("Provide an existing ipa_path, source_dir, or api_spec_path.")

                    cfg = AssessmentConfig(
                        engagement_id=eng_id,
                        client_name=str(data.get("client_name") or "Internal Security Assessment"),
                        profile=str(data.get("profile") or "standard"),
                        workspace_dir=db_file.parent,
                        db_path=db_file,
                        evidence_dir=db_file.parent / "evidence",
                    )
                    with jobs_lock:
                        jobs[eng_id] = {"engagement_id": eng_id, "status": "Running", "error": ""}

                    def _worker() -> None:
                        try:
                            AssessmentOrchestrator(cfg).run_assessment(
                                ipa_path=ipa_p,
                                source_dir=src_p,
                                api_spec_path=spec_p,
                            )
                            with jobs_lock:
                                jobs[eng_id]["status"] = "Completed"
                        except Exception as exc:
                            with jobs_lock:
                                jobs[eng_id]["status"] = "Failed"
                                jobs[eng_id]["error"] = str(exc)

                    threading.Thread(target=_worker, daemon=True).start()
                    self._send_json(HTTPStatus.ACCEPTED, {"engagement_id": eng_id, "status": "Running"})
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    server = ThreadingHTTPServer((host, port), DashboardHandler)
    setattr(server, "auth_token", token)
    actual_port = server.server_address[1]
    return server, actual_port


def run_dashboard(
    db_path: Path,
    host: str = "127.0.0.1",
    port: int = 8765,
    allowed_root: Optional[Path] = None,
) -> None:
    server, actual_port = create_dashboard_server(db_path, host=host, port=port, allowed_root=allowed_root)
    token = getattr(server, "auth_token", "")
    print(f"[+] TIRiOS Assessment Dashboard running at http://{host}:{actual_port} (Ctrl+C to stop)")
    print(f"[+] Session API Token: {token}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
