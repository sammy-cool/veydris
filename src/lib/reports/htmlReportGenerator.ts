import { hasRecordedPosture } from "@/lib/domain/targetAssessment";
import { reportTruncationLabel, type ReportScope, type ReportTruncation } from "./reportScope";

export interface ReportDataPayload {
  generatedAt: string;
  scope?: ReportScope;
  truncation?: ReportTruncation;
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
    qualityGatePassRate: number | null;
    totalLinesOfCode: number;
    totalTechnicalDebtHours: number;
  };
  frameworks: Array<{
    id: string;
    name: string;
    status: string;
    complianceScore: null;
    reviewRequiredCount: number;
    notAssessedCount: number;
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
    timeZone: "UTC",
  });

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
      <p>Use your browser's Print command to print or save as PDF.</p>
    </div>

    <header class="header">
      <div>
        <span class="badge-dossier">WORKSPACE RECORD REVIEW</span>
        <h1 class="title">Veydris Security &amp; Evidence Review</h1>
        <p class="subtitle">Platform: ${escapeHtml(data.platform)} • Generated: ${escapeHtml(dateStr)}</p>
      </div>
      <div class="meta-box">
        <div><strong>Status:</strong> Unverified recorded evidence</div>
        <div><strong>Returned targets:</strong> ${data.summary.totalTargets}</div>
        <div><strong>Returned findings:</strong> ${data.summary.totalVulnerabilities}</div>
        <div><strong>Scope:</strong> ${escapeHtml(data.scope?.targetId ?? (data.scope ? "Workspace" : "Not supplied"))}</div>
        <div>${escapeHtml(data.truncation ? reportTruncationLabel(data.truncation) : "Record limit status unavailable.")}</div>
      </div>
    </header>

    <div class="grid">
      <div class="metric-card">
        <div class="metric-label">Returned targets</div>
        <div class="metric-val">${data.summary.totalTargets}</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">Active finding records</div>
        <div class="metric-val" style="color: ${data.summary.activeVulnerabilities > 0 ? '#f43f5e' : '#10b981'};">
          ${data.summary.activeVulnerabilities}
        </div>
      </div>
      <div class="metric-card">
        <div class="metric-label">Marked resolved</div>
        <div class="metric-val" style="color: #10b981;">${data.summary.resolvedVulnerabilities}</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">Recorded gate pass rate</div>
        <div class="metric-val" style="color: #38bdf8;">
          ${data.codeQuality?.qualityGatePassRate == null ? "Not assessed" : `${data.codeQuality.qualityGatePassRate}%`}
        </div>
      </div>
    </div>

    <h2 class="section-title">1. Framework review associations</h2>
    <table>
      <thead>
        <tr>
          <th>Framework</th>
          <th>Review required</th>
          <th>Not assessed</th>
          <th>Status</th>
          <th>Mapping scope</th>
        </tr>
      </thead>
      <tbody>
        ${data.frameworks
          .map(
            (f) => `
          <tr>
            <td><strong>${escapeHtml(f.name)}</strong></td>
            <td>${f.reviewRequiredCount} / ${f.totalControls}</td>
            <td>${f.notAssessedCount}</td>
            <td>${escapeHtml(f.status)}</td>
            <td><span style="font-size:12px;color:var(--text-muted);">${escapeHtml(f.description)}</span></td>
          </tr>
        `
          )
          .join("")}
      </tbody>
    </table>

    <h2 class="section-title">2. Recorded target inventory</h2>
    <table>
      <thead>
        <tr>
          <th>Target Name</th>
          <th>Endpoint URL</th>
          <th>Environment</th>
          <th>Stored score (unverified)</th>
          <th>Stored TLS status</th>
          <th>Returned findings</th>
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

    <h2 class="section-title">3. Finding records (first 50 in export)</h2>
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
        <strong>Evidence limitations</strong>
        <p>Stored records may include manual, historical or imported findings. Their provenance and accuracy are not verified. This review is not an audit, certification, signature or attestation. Missing findings are not proof of effective controls. Export limits: 500 targets, 2,000 findings total within returned targets, 1,000 code analyses. This HTML lists at most 50 individual finding rows. Counts and associations describe returned records, not a transactional snapshot or complete assessment.</p>
      </div>
    </div>
  </div>
</body>
</html>`;
}
