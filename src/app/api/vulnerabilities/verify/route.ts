import { NextResponse } from "next/server";
import { findLatestCodeAnalysisByTarget } from "@/lib/repositories/codeAnalysisRepository";
import {
  findVulnerabilityWithTarget,
  resolveVulnerabilityAndRescore,
} from "@/lib/repositories/vulnerabilityRepository";
import { enforceRbac } from "@/lib/auth/rbac";
import { parseJsonBody } from "@/lib/api/apiResponse";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";
import { readBoundedText } from "@/lib/scanner/safeFetch";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import { resolveTxt } from "node:dns/promises";
import { randomBytes } from "node:crypto";

interface VerificationOutcome {
  isResolved: boolean;
  verificationNote: string;
  evidence: string;
}

interface VerifyVulnContext {
  id: string;
  targetId: string;
  title: string;
  description: string;
  cweId: string | null;
  affectedUrl: string;
  httpMethod: string | null;
  parameter: string | null;
  target: {
    name: string;
    url: string;
    sslStatus: string;
  };
}

interface SastIssueRecord {
  ruleId?: string;
  cweId?: string;
  title?: string;
}

async function verifyDnsFinding(vuln: VerifyVulnContext, titleLower: string): Promise<VerificationOutcome> {
  try {
    const hostname = new URL(vuln.target.url).hostname;
    const parts = hostname.split(".");
    const domain = parts.length > 2 ? parts.slice(-2).join(".") : hostname;

    if (titleLower.includes("dmarc")) {
      const dmarcHost = `_dmarc.${domain}`;
      const records = await resolveTxt(dmarcHost).catch(() => []);
      const flat = records.map((r) => r.join(""));
      const dmarc = flat.find((r) => r.toLowerCase().startsWith("v=dmarc1"));
      if (dmarc && !dmarc.toLowerCase().includes("p=none")) {
        return {
          isResolved: true,
          verificationNote: `DMARC policy verified active on ${dmarcHost}: ${dmarc}`,
          evidence: `DNS TXT query on ${dmarcHost}`,
        };
      }
      return {
        isResolved: false,
        verificationNote: dmarc ? `DMARC policy still in monitoring mode (${dmarc})` : `No DMARC record returned for ${dmarcHost}`,
        evidence: `DNS TXT query on ${dmarcHost}`,
      };
    }

    const records = await resolveTxt(domain).catch(() => []);
    const flat = records.map((r) => r.join(""));
    const spf = flat.find((r) => r.toLowerCase().startsWith("v=spf1"));
    if (spf && (spf.includes("-all") || spf.includes("~all"))) {
      return {
        isResolved: true,
        verificationNote: `SPF TXT record verified on ${domain}: ${spf}`,
        evidence: `DNS TXT query on ${domain}`,
      };
    }
    return {
      isResolved: false,
      verificationNote: `No valid SPF record found on apex domain ${domain}`,
      evidence: `DNS TXT query on ${domain}`,
    };
  } catch (dnsErr: unknown) {
    const msg = dnsErr instanceof Error ? dnsErr.message : String(dnsErr);
    return {
      isResolved: false,
      verificationNote: `DNS verification note: ${msg}`,
      evidence: "DNS query error",
    };
  }
}

async function verifySastFinding(
  vuln: VerifyVulnContext,
  titleLower: string,
  workspaceId?: string
): Promise<VerificationOutcome> {
  try {
    const latestAnalysis = await findLatestCodeAnalysisByTarget(vuln.targetId, workspaceId);

    const evidence = `SAST Code Verification on ${vuln.affectedUrl} against target ${vuln.target.name}`;

    if (!latestAnalysis) {
      return {
        isResolved: false,
        verificationNote: `SAST finding in '${vuln.affectedUrl}' requires running a fresh codebase scan in the Code Quality workspace to verify resolution.`,
        evidence,
      };
    }

    let issues: SastIssueRecord[] = [];
    try {
      const parsedIssues = JSON.parse(latestAnalysis.issuesJson || "[]");
      if (Array.isArray(parsedIssues)) {
        issues = parsedIssues as SastIssueRecord[];
      }
    } catch {
      // Ignore malformed stored JSON
    }

    const ruleMatch = vuln.description.match(/\[Sonar Rule:\s*([A-Za-z0-9_:-]+)\]/);
    const ruleId = ruleMatch ? ruleMatch[1].trim() : null;

    const stillPresent = issues.some(
      (i) =>
        (ruleId && i.ruleId === ruleId) ||
        (vuln.cweId && i.cweId === vuln.cweId) ||
        (i.title && i.title.toLowerCase() === titleLower)
    );

    if (!stillPresent) {
      return {
        isResolved: true,
        verificationNote: `SAST Code Remediation verified: ${ruleId || vuln.cweId || "Rule violation"} resolved in latest codebase audit.`,
        evidence,
      };
    }

    return {
      isResolved: false,
      verificationNote: `SAST violation still present in latest codebase audit (${latestAnalysis.fileName}, Quality Gate: ${latestAnalysis.qualityGate}).`,
      evidence,
    };
  } catch (sastErr: unknown) {
    const msg = sastErr instanceof Error ? sastErr.message : String(sastErr);
    return {
      isResolved: false,
      verificationNote: `SAST verification note: ${msg}`,
      evidence: "SAST error",
    };
  }
}

function verifyCspHeader(headers: Headers): { resolved: boolean; note: string } {
  const csp = headers.get("content-security-policy");
  const hasWeakDirective = Boolean(csp && /\bunsafe-eval\b/i.test(csp));
  const active = Boolean(csp && csp.length > 5 && !hasWeakDirective);
  let note = "HTTP response is still missing Content-Security-Policy header.";
  if (active) {
    note = `Content-Security-Policy header verified active (${csp?.slice(0, 45)}...)`;
  } else if (hasWeakDirective) {
    note = "Content-Security-Policy still permits unsafe-eval execution.";
  }
  return { resolved: active, note };
}

async function checkSecurityHeaders(headers: Headers, titleLower: string): Promise<{ resolved: boolean; note: string } | null> {
  if (titleLower.includes("content-security-policy") || titleLower.includes("csp")) {
    return verifyCspHeader(headers);
  }
  if (titleLower.includes("strict-transport-security") || titleLower.includes("hsts")) {
    const hsts = headers.get("strict-transport-security");
    const active = Boolean(hsts && hsts.includes("max-age"));
    return {
      resolved: active,
      note: active ? `Strict-Transport-Security header verified active (${hsts})` : "HTTP response is still missing Strict-Transport-Security header.",
    };
  }
  if (titleLower.includes("x-frame-options") || titleLower.includes("clickjacking")) {
    const xfo = headers.get("x-frame-options")?.toUpperCase();
    const active = xfo === "DENY" || xfo === "SAMEORIGIN";
    return {
      resolved: active,
      note: active ? `X-Frame-Options header verified: ${xfo}` : "Missing X-Frame-Options header in server response.",
    };
  }
  if (titleLower.includes("mime") || titleLower.includes("x-content-type-options")) {
    const xcto = headers.get("x-content-type-options")?.toLowerCase();
    const active = Boolean(xcto?.includes("nosniff"));
    return {
      resolved: active,
      note: active ? "X-Content-Type-Options: nosniff verified active." : "Missing X-Content-Type-Options: nosniff header.",
    };
  }
  return null;
}

async function checkExposureRemediation(res: Response, titleLower: string, cwe: string): Promise<{ resolved: boolean; note: string } | null> {
  if (!titleLower.includes(".git") && !titleLower.includes(".env") && cwe !== "CWE-538" && cwe !== "CWE-552") {
    return null;
  }
  if (res.status === 403 || res.status === 404) {
    return { resolved: true, note: `Public access to sensitive path successfully blocked (HTTP ${res.status}).` };
  }
  if (res.status === 200) {
    const body = await readBoundedText(res, 131_072);
    const hasSecret = body.includes("ref: refs/") || body.includes("DATABASE_URL") || body.includes("SECRET");
    if (hasSecret) {
      return { resolved: false, note: "Sensitive credentials still exposed at path (HTTP 200 with matching secret patterns)." };
    }
    return { resolved: true, note: "Path returned HTTP 200 without exposing sensitive repository or environment signatures." };
  }
  return { resolved: false, note: `Sensitive path returned unexpected HTTP ${res.status}.` };
}

async function checkActiveExploitRemediation(
  vuln: VerifyVulnContext,
  effectiveUrl: string,
  titleLower: string,
  cwe: string
): Promise<{ resolved: boolean; note: string } | null> {
  const paramKey = vuln.parameter?.trim() || "q";
  if (titleLower.includes("xss") || cwe === "CWE-79") {
    const canary = `<vyd-test-${randomBytes(3).toString("hex")}>`;
    const testUrl = new URL(effectiveUrl);
    testUrl.searchParams.set(paramKey, canary);
    const xssRes = await fetch(testUrl.toString(), {
      method: vuln.httpMethod || "GET",
      redirect: "manual",
      headers: { "User-Agent": "Veydris-Remediation-Verifier/1.0" },
      signal: AbortSignal.timeout(10_000),
    });
    const xssBody = await readBoundedText(xssRes, 256_000);
    const reflected = xssBody.includes(canary);
    return {
      resolved: !reflected,
      note: reflected ? "Unsanitized HTML canary tag still reflected directly in response body." : "HTML canary tag properly sanitized and not reflected in response.",
    };
  }

  if (titleLower.includes("sql") || cwe === "CWE-89") {
    const testUrl = new URL(effectiveUrl);
    testUrl.searchParams.set(paramKey, "' OR '1'='1");
    const sqlRes = await fetch(testUrl.toString(), {
      method: vuln.httpMethod || "GET",
      redirect: "manual",
      headers: { "User-Agent": "Veydris-Remediation-Verifier/1.0" },
      signal: AbortSignal.timeout(10_000),
    });
    const sqlBody = await readBoundedText(sqlRes, 256_000);
    const hasDbError = /SQL syntax|PostgreSQL|ORA-|sqlite3|SQLSTATE|mysqli/i.test(sqlBody);
    return {
      resolved: !hasDbError,
      note: hasDbError ? "Database syntax error pattern still triggered on injection canary payload." : "No database syntax error signatures disclosed on injection payload.",
    };
  }

  return null;
}

async function evaluateHttpResponseOutcome(
  vuln: VerifyVulnContext,
  res: Response,
  effectiveUrl: string,
  titleLower: string,
  cwe: string,
  evidence: string
): Promise<VerificationOutcome> {
  const headerResult = await checkSecurityHeaders(res.headers, titleLower);
  if (headerResult) {
    return { isResolved: headerResult.resolved, verificationNote: headerResult.note, evidence };
  }

  const exposureResult = await checkExposureRemediation(res, titleLower, cwe);
  if (exposureResult) {
    return { isResolved: exposureResult.resolved, verificationNote: exposureResult.note, evidence };
  }

  const exploitResult = await checkActiveExploitRemediation(vuln, effectiveUrl, titleLower, cwe);
  if (exploitResult) {
    return { isResolved: exploitResult.resolved, verificationNote: exploitResult.note, evidence };
  }

  if (titleLower.includes("cors") || cwe === "CWE-942") {
    const acao = res.headers.get("access-control-allow-origin");
    const isWildcard = acao === "*";
    let note = "Access-Control-Allow-Origin header is no longer wildcard '*'.";
    if (isWildcard) {
      note = "Access-Control-Allow-Origin is still set to wildcard '*'.";
    } else if (acao) {
      note = `CORS policy restricted to origin: ${acao}`;
    }
    return { isResolved: !isWildcard, verificationNote: note, evidence };
  }

  if (titleLower.includes("trace")) {
    const optRes = await fetch(effectiveUrl, {
      method: "OPTIONS",
      redirect: "manual",
      headers: { "User-Agent": "Veydris-Remediation-Verifier/1.0" },
      signal: AbortSignal.timeout(10_000),
    });
    const allow = optRes.headers.get("allow") || "";
    await optRes.body?.cancel().catch(() => {});
    const hasTrace = allow.toUpperCase().includes("TRACE");
    return {
      isResolved: !hasTrace,
      verificationNote: hasTrace ? `HTTP TRACE method is still enabled in Allow header: ${allow}` : "HTTP TRACE method successfully disabled on server.",
      evidence,
    };
  }

  return {
    isResolved: false,
    verificationNote: `Endpoint is reachable (HTTP ${res.status}), but automated network probe cannot verify remediation for '${vuln.title}'. Code-level verification required.`,
    evidence,
  };
}

async function verifyHttpFinding(vuln: VerifyVulnContext, titleLower: string, cwe: string, startTime: number): Promise<VerificationOutcome> {
  try {
    let effectiveUrl = vuln.affectedUrl.trim();
    if (effectiveUrl.startsWith("//")) {
      return {
        isResolved: false,
        verificationNote: "Verification blocked: Ambiguous protocol-relative URL rejected.",
        evidence: "Invalid protocol-relative target URL",
      };
    }
    if (effectiveUrl.startsWith("/")) {
      effectiveUrl = new URL(effectiveUrl, vuln.target.url).toString();
    }

    const ssrfCheck = await validateSsrfTarget(effectiveUrl);
    if (!ssrfCheck.valid) {
      return {
        isResolved: false,
        verificationNote: `Verification blocked by SSRF policy: ${ssrfCheck.error}`,
        evidence: "SSRF policy check blocked outbound probe",
      };
    }

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 4000);
    let res: Response | null = null;
    try {
      res = await fetch(effectiveUrl, {
        method: vuln.httpMethod || "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: { "User-Agent": "Veydris-Remediation-Verifier/1.0" },
      }).catch(() => null);
    } finally {
      clearTimeout(timeoutId);
    }

    if (!res) {
      return {
        isResolved: false,
        verificationNote: `Endpoint ${effectiveUrl} unreachable during live verification probe.`,
        evidence: `Probed: ${vuln.httpMethod || "GET"} ${effectiveUrl} -> Unreachable`,
      };
    }

    try {
      const evidence = `Probed: ${vuln.httpMethod || "GET"} ${effectiveUrl} -> HTTP ${res.status} (${Date.now() - startTime}ms)`;
      return await evaluateHttpResponseOutcome(vuln, res, effectiveUrl, titleLower, cwe, evidence);
    } finally {
      await res.body?.cancel().catch(() => {});
    }
  } catch (probeErr: unknown) {
    const msg = probeErr instanceof Error ? probeErr.message : String(probeErr);
    return {
      isResolved: false,
      verificationNote: `Endpoint probe error: ${msg}`,
      evidence: "Probe exception",
    };
  }
}

async function runVerificationDispatch(
  vuln: VerifyVulnContext,
  titleLower: string,
  cwe: string,
  startTime: number,
  workspaceId?: string
): Promise<VerificationOutcome> {
  if (vuln.affectedUrl.startsWith("dns://") || titleLower.includes("dmarc") || titleLower.includes("spf")) {
    return verifyDnsFinding(vuln, titleLower);
  }
  if (
    (vuln.httpMethod || "").toUpperCase() === "SBOM" ||
    /\b(?:package\.json|package-lock\.json|requirements\.txt|go\.mod)\b/i.test(vuln.affectedUrl)
  ) {
    return {
      isResolved: false,
      verificationNote: `Supply-chain dependency finding in '${vuln.affectedUrl}' requires re-auditing the upgraded manifest in SBOM & Supply Chain before marking resolved.`,
      evidence: `SBOM manifest verification (${vuln.affectedUrl})`,
    };
  }
  if (
    vuln.affectedUrl.includes("(line ") ||
    /\.(?:ts|js|jsx|tsx|py|go|java|sh|sql)\b/i.test(vuln.affectedUrl) ||
    vuln.description.includes("[Sonar Rule:") ||
    !vuln.affectedUrl.startsWith("http")
  ) {
    return verifySastFinding(vuln, titleLower, workspaceId);
  }
  return verifyHttpFinding(vuln, titleLower, cwe, startTime);
}

export async function POST(req: Request) {
  const startTime = Date.now();
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { id } = parsedBody.data;

    if (typeof id !== "string" || !id.trim()) {
      return NextResponse.json({ error: "Vulnerability id is required" }, { status: 400 });
    }

    const vuln = await findVulnerabilityWithTarget(id, rbac.auth.workspaceId);
    if (!vuln) {
      return NextResponse.json({ error: "Vulnerability not found" }, { status: 404 });
    }

    const titleLower = vuln.title.toLowerCase();
    const outcome = await runVerificationDispatch(vuln, titleLower, vuln.cweId || "", startTime, rbac.auth.workspaceId);
    const latencyMs = Date.now() - startTime;

    let newScore = vuln.target.securityScore;
    if (outcome.isResolved) {
      newScore = await resolveVulnerabilityAndRescore(
        vuln.id,
        vuln.targetId,
        vuln.target.sslStatus
      );
      await recordAuditEvent({
        workspaceId: rbac.auth.workspaceId,
        action: "VULNERABILITY_VERIFIED_RESOLVED",
        actor: rbac.auth.userEmail || rbac.auth.keyName || "Operator",
        targetId: vuln.targetId,
        severity: "INFO",
        details: { vulnerabilityId: vuln.id, title: vuln.title, newScore },
      }).catch(() => null);
    }

    return NextResponse.json({
      resolved: outcome.isResolved,
      latencyMs,
      message: outcome.verificationNote,
      evidence: outcome.evidence,
      vulnerabilityId: vuln.id,
      newStatus: outcome.isResolved ? "RESOLVED" : vuln.status,
      newSecurityScore: newScore,
    });
  } catch {
    return NextResponse.json(
      { error: "Failed to verify remediation" },
      { status: 500 }
    );
  }
}
