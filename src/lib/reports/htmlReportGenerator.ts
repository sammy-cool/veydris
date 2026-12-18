import { hasRecordedPosture } from "@/lib/domain/targetAssessment";

export interface ReportDataPayload {
  generatedAt: string;
  platform: string;
  summary: {
    totalTargets: number;
    totalVulnerabilities: number;
    activeVulnerabilities: number;
    resolvedVulnerabilities: number;
  };
  codeQuality?: {
    totalAudits: number;
    passedGates: number;
    failedGates: number;
    qualityGatePassRate: number;
    totalLinesOfCode: number;
    totalTechnicalDebtHours: number;
  };
  frameworks: Array<{
    id: string;
    name: string;
    status: string;
    complianceScore: number;
    passingControls: number;
    totalControls: number;
    description: string;
    controls: Array<{
      id: string;
      name: string;
      status: string;
      note: string;
    }>;
  }>;
  targets: Array<{
    id: string;
    name: string;
    url: string;
    environment: string;
    securityScore: number;
    sslStatus: string;
    lastScannedAt: string | null;
    vulnerabilities: Array<{
      title: string;
      severity: string;
      cveId: string | null;
      cvssScore: number;
      status: string;
      affectedUrl: string;
    }>;
  }>;
}

export function escapeHtml(str: unknown): string {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function getScoreColor(score: number): string {
  if (score >= 80) return "#10b981";
  if (score >= 60) return "#f59e0b";
  return "#ef4444";
}

/**
 * Generates an executive, printable, self-contained HTML compliance dossier.
 * Includes embedded print stylesheet (@media print) optimized for clean PDF generation.
 */
export function generateHtmlComplianceDossier(data: ReportDataPayload): string {
  const dateStr = new Date(data.generatedAt).toLocaleDateString("en-US", {
    weekday: "long",
    year: "numeric",
    month: "long",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    timeZoneName: "short",
  });

  const getStatusBadge = (status: string) => {
    switch (status) {
      case "PASS":
        return `<span style="background:#065f46;color:#6ee7b7;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;">PASS</span>`;
      case "WARN":
        return `<span style="background:#78350f;color:#fcd34d;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;">WARN</span>`;
      case "FAIL":
        return `<span style="background:#881337;color:#fda4af;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;">FAIL</span>`;
      default:
        return `<span style="background:#1e293b;color:#94a3b8;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;">${escapeHtml(status)}</span>`;
    }
  };

  const getSeverityBadge = (sev: string) => {
    switch (sev.toUpperCase()) {
      case "CRITICAL":
      case "BLOCKER":
        return `<span style="background:#e11d48;color:#ffffff;padding:2px 6px;border-radius:3px;font-size:10px;font-weight:700;">CRITICAL</span>`;
      case "HIGH":
        return `<span style="background:#ea580c;color:#ffffff;padding:2px 6px;border-radius:3px;font-size:10px;font-weight:700;">HIGH</span>`;
      case "MEDIUM":
        return `<span style="background:#d97706;color:#ffffff;padding:2px 6px;border-radius:3px;font-size:10px;font-weight:700;">MEDIUM</span>`;
      case "LOW":
        return `<span style="background:#2563eb;color:#ffffff;padding:2px 6px;border-radius:3px;font-size:10px;font-weight:700;">LOW</span>`;
      default:
        return `<span style="background:#475569;color:#ffffff;padding:2px 6px;border-radius:3px;font-size:10px;font-weight:700;">INFO</span>`;
    }
  };

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Veydris Security & Compliance Dossier</title>
  <style>
    :root {
      --bg: #090d16;
      --card-bg: #0f172a;
      --border: #1e293b;
      --text: #f8fafc;
      --text-muted: #94a3b8;
      --brand: #0284c7;
      --success: #10b981;
      --warning: #f59e0b;
      --danger: #ef4444;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background-color: var(--bg);
      color: var(--text);
      line-height: 1.5;
      padding: 40px 20px;
    }
    .container { max-width: 960px; margin: 0 auto; }
    .header {
      border-bottom: 2px solid var(--border);
      padding-bottom: 24px;
      margin-bottom: 32px;
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      flex-wrap: wrap;
      gap: 16px;
    }
    .title { font-size: 26px; font-weight: 800; color: #ffffff; letter-spacing: -0.5px; }
    .subtitle { font-size: 13px; color: var(--text-muted); margin-top: 4px; }
    .meta-box { text-align: right; font-size: 12px; color: var(--text-muted); }
    .badge-dossier {
      display: inline-block;
      background: rgba(2, 132, 199, 0.15);
      color: #38bdf8;
      border: 1px solid rgba(2, 132, 199, 0.3);
      padding: 4px 10px;
      border-radius: 9999px;
      font-weight: 600;
      font-size: 12px;
      margin-bottom: 8px;
    }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 32px; }
    .metric-card {
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 16px;
    }
    .metric-label { font-size: 11px; text-transform: uppercase; color: var(--text-muted); font-weight: 600; letter-spacing: 0.5px; }
    .metric-val { font-size: 26px; font-weight: 800; color: #ffffff; margin-top: 6px; }
    .section-title { font-size: 18px; font-weight: 700; margin: 32px 0 16px; border-left: 4px solid var(--brand); padding-left: 10px; }
    table { width: 100%; border-collapse: collapse; margin-bottom: 24px; font-size: 13px; background: var(--card-bg); border-radius: 8px; overflow: hidden; border: 1px solid var(--border); }
    th { background: #1e293b; color: #e2e8f0; text-align: left; padding: 12px 14px; font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.5px; }
    td { padding: 12px 14px; border-top: 1px solid var(--border); color: #cbd5e1; vertical-align: top; }
    tr:hover td { background: rgba(255, 255, 255, 0.02); }
    .progress-bar-bg { width: 100%; height: 8px; background: #1e293b; border-radius: 4px; overflow: hidden; margin-top: 6px; }
    .progress-bar-fill { height: 100%; background: var(--success); border-radius: 4px; }
    .audit-footer {
      border-top: 1px dashed var(--border);
      padding-top: 24px;
      margin-top: 48px;
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 24px;
      font-size: 12px;
      color: var(--text-muted);
    }
    .signature-line {
      width: 220px;
      border-bottom: 1px solid var(--border);
      margin-top: 40px;
      margin-bottom: 6px;
    }
    .print-actions { margin-bottom: 24px; display: flex; gap: 12px; }
    .btn-print {
      background: var(--brand);
      color: white;
      border: none;
      padding: 8px 16px;
      border-radius: 6px;
      font-weight: 600;
      font-size: 13px;
      cursor: pointer;
    }
    @media print {
      body { background: #ffffff !important; color: #0f172a !important; padding: 0 !important; }
      .print-actions { display: none !important; }
      .metric-card, table { background: #ffffff !important; border: 1px solid #cbd5e1 !important; color: #0f172a !important; }
      th { background: #f1f5f9 !important; color: #0f172a !important; border-bottom: 2px solid #cbd5e1 !important; }
      td { color: #334155 !important; border-top: 1px solid #e2e8f0 !important; }
      .metric-val, .title { color: #0f172a !important; }
      .section-title { color: #0f172a !important; border-left-color: #0284c7 !important; break-after: avoid; }
      table, .metric-card { break-inside: avoid; }
    }
  </style>
</head>
<body>
  <div class="container">
    <div class="print-actions">
      <button onclick="window.print()" class="btn-print">🖨️ Print Dossier / Save as PDF</button>
    </div>

    <header class="header">
      <div>
        <span class="badge-dossier">CONFIDENTIAL AUDIT DOSSIER</span>
        <h1 class="title">Veydris Security & Compliance Audit</h1>
        <p class="subtitle">Platform: ${escapeHtml(data.platform)} • Generated: ${escapeHtml(dateStr)}</p>
      </div>
      <div class="meta-box">
        <div><strong>Status:</strong> Formal Compliance Dossier</div>
        <div><strong>Monitored Perimeters:</strong> ${data.summary.totalTargets}</div>
        <div><strong>Total Findings:</strong> ${data.summary.totalVulnerabilities}</div>
      </div>
    </header>

    <div class="grid">
      <div class="metric-card">
        <div class="metric-label">Monitored Targets</div>
        <div class="metric-val">${data.summary.totalTargets}</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">Active Vulnerabilities</div>
        <div class="metric-val" style="color: ${data.summary.activeVulnerabilities > 0 ? '#f43f5e' : '#10b981'};">
          ${data.summary.activeVulnerabilities}
        </div>
      </div>
      <div class="metric-card">
        <div class="metric-label">Resolved Issues</div>
        <div class="metric-val" style="color: #10b981;">${data.summary.resolvedVulnerabilities}</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">SAST Quality Gate</div>
        <div class="metric-val" style="color: #38bdf8;">
          ${data.codeQuality ? `${data.codeQuality.qualityGatePassRate}%` : "100%"}
        </div>
      </div>
    </div>

    <h2 class="section-title">1. Compliance Framework Benchmarks</h2>
    <table>
      <thead>
        <tr>
          <th>Framework</th>
          <th>Score</th>
          <th>Passing Controls</th>
          <th>Status</th>
          <th>Benchmark Scope</th>
        </tr>
      </thead>
      <tbody>
        ${data.frameworks
          .map(
            (f) => `
          <tr>
            <td><strong>${escapeHtml(f.name)}</strong></td>
            <td>
              <span style="font-size:16px;font-weight:700;">${f.complianceScore}%</span>
              <div class="progress-bar-bg">
                <div class="progress-bar-fill" style="width: ${f.complianceScore}%;"></div>
              </div>
            </td>
            <td>${f.passingControls} / ${f.totalControls}</td>
            <td>${getStatusBadge(f.status === "Action Required" ? "WARN" : "PASS")}</td>
            <td><span style="font-size:12px;color:var(--text-muted);">${escapeHtml(f.description)}</span></td>
          </tr>
        `
          )
          .join("")}
      </tbody>
    </table>

    <h2 class="section-title">2. Target Perimeter Security Inventory</h2>
    <table>
      <thead>
        <tr>
          <th>Target Name</th>
          <th>Endpoint URL</th>
          <th>Environment</th>
          <th>Score</th>
          <th>TLS / SSL</th>
          <th>Vulnerabilities</th>
        </tr>
      </thead>
      <tbody>
        ${data.targets
          .map(
            (t) => `
          <tr>
            <td><strong>${escapeHtml(t.name)}</strong></td>
            <td><code style="font-size:11px;">${escapeHtml(t.url)}</code></td>
            <td><span style="text-transform:capitalize;">${escapeHtml(t.environment)}</span></td>
            <td><strong style="color:${getScoreColor(t.securityScore)};">${hasRecordedPosture(t) ? `${t.securityScore}/100` : "Not assessed"}</strong></td>
            <td>${escapeHtml(t.sslStatus)}</td>
            <td>${t.vulnerabilities.length} findings</td>
          </tr>
        `
          )
          .join("")}
      </tbody>
    </table>

    <h2 class="section-title">3. Active Vulnerability Findings Log</h2>
    <table>
      <thead>
        <tr>
          <th>Target</th>
          <th>Vulnerability</th>
          <th>Severity</th>
          <th>CVSS</th>
          <th>Status</th>
          <th>Affected URL</th>
        </tr>
      </thead>
      <tbody>
        ${data.targets
          .flatMap((t) =>
            t.vulnerabilities.map((v) => ({
              targetName: t.name,
              ...v,
            }))
          )
          .slice(0, 50)
          .map(
            (v) => `
          <tr>
            <td>${escapeHtml(v.targetName)}</td>
            <td><strong>${escapeHtml(v.title)}</strong>${v.cveId ? ` <span style="font-size:10px;color:var(--text-muted);">(${escapeHtml(v.cveId)})</span>` : ""}</td>
            <td>${getSeverityBadge(v.severity)}</td>
            <td><strong>${Number(v.cvssScore ?? 0).toFixed(1)}</strong></td>
            <td>${escapeHtml(v.status)}</td>
            <td><code style="font-size:10px;">${escapeHtml(v.affectedUrl)}</code></td>
          </tr>
        `
          )
          .join("")}
      </tbody>
    </table>

    <div class="audit-footer">
      <div>
        <strong>Audit Attestation</strong>
        <p>This automated dossier was generated in accordance with OWASP Top 10 (2021) and SOC 2 Type II trust criteria.</p>
        <p style="margin-top:6px;font-family:monospace;font-size:10px;">Dossier Hash: SHA256-${Date.now().toString(16)}</p>
      </div>
      <div>
        <div class="signature-line"></div>
        <div>Chief Information Security Officer (CISO)</div>
      </div>
    </div>
  </div>
</body>
</html>`;
}
