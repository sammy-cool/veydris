import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { calculateSecurityScore } from "@/lib/domain/calculator";
import { enforceRbac } from "@/lib/auth/rbac";
import { parseJsonBody } from "@/lib/api/apiResponse";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";
import { Severity, VulnerabilityStatus } from "@/types";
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

async function verifySastFinding(vuln: VerifyVulnContext, titleLower: string): Promise<VerificationOutcome> {
  try {
    const latestAnalysis = await prisma.codeAnalysis.findFirst({
      where: { targetId: vuln.targetId },
      orderBy: { analyzedAt: "desc" },
    });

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

async function checkSecurityHeaders(headers: Headers, titleLower: string): Promise<{ resolved: boolean; note: string } | null> {
  if (titleLower.includes("content-security-policy") || titleLower.includes("csp")) {
    const csp = headers.get("content-security-policy");
    const active = Boolean(csp && csp.length > 5);
    return {
      resolved: active,
      note: active ? `Content-Security-Policy header verified active (${csp?.slice(0, 45)}...)` : "HTTP response is still missing Content-Security-Policy header.",
    };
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
    const active = Boolean(xfo === "DENY" || xfo === "SAMEORIGIN");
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
    const body = await res.text();
    const hasSecret = body.includes("ref: refs/") || body.includes("DATABASE_URL") || body.includes("SECRET");
    if (hasSecret) {
      return { resolved: false, note: "Sensitive credentials still exposed at path (HTTP 200 with matching secret patterns)." };
    }
    return { resolved: true, note: "Path returned HTTP 200 without exposing sensitive repository or environment signatures." };
  }
  return { resolved: false, note: `Sensitive path returned unexpected HTTP ${res.status}.` };
}

async function checkActiveExploitRemediation(effectiveUrl: string, titleLower: string, cwe: string): Promise<{ resolved: boolean; note: string } | null> {
  if (titleLower.includes("xss") || cwe === "CWE-79") {
    const canary = `<vyd-test-${randomBytes(3).toString("hex")}>`;
    const testUrl = new URL(effectiveUrl);
    testUrl.searchParams.set("q", canary);
    const xssRes = await fetch(testUrl.toString(), {
      headers: { "User-Agent": "Veydris-Remediation-Verifier/1.0" },
      signal: AbortSignal.timeout(10_000),
    });
    const xssBody = await xssRes.text();
    const reflected = xssBody.includes(canary);
    return {
      resolved: !reflected,
      note: reflected ? "Unsanitized HTML canary tag still reflected directly in response body." : "HTML canary tag properly sanitized and not reflected in response.",
    };
  }

  if (titleLower.includes("sql") || cwe === "CWE-89") {
    const testUrl = new URL(effectiveUrl);
    testUrl.searchParams.set("q", "' OR '1'='1");
    const sqlRes = await fetch(testUrl.toString(), {
      headers: { "User-Agent": "Veydris-Remediation-Verifier/1.0" },
      signal: AbortSignal.timeout(10_000),
    });
    const sqlBody = await sqlRes.text();
    const hasDbError = /SQL syntax|PostgreSQL|ORA-|sqlite3|SQLSTATE|mysqli/i.test(sqlBody);
    return {
      resolved: !hasDbError,
      note: hasDbError ? "Database syntax error pattern still triggered on injection canary payload." : "No database syntax error signatures disclosed on injection payload.",
    };
  }

  return null;
}

async function verifyHttpFinding(vuln: VerifyVulnContext, titleLower: string, cwe: string, startTime: number): Promise<VerificationOutcome> {
  try {
    let effectiveUrl = vuln.affectedUrl;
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

    const res = await fetch(effectiveUrl, {
      method: vuln.httpMethod || "GET",
      signal: controller.signal,
      headers: { "User-Agent": "Veydris-Remediation-Verifier/1.0" },
    }).catch(() => null);

    clearTimeout(timeoutId);

    if (!res) {
      return {
        isResolved: false,
        verificationNote: `Endpoint ${effectiveUrl} unreachable during live verification probe.`,
        evidence: `Probed: ${vuln.httpMethod || "GET"} ${effectiveUrl} -> Unreachable`,
      };
    }

    const evidence = `Probed: ${vuln.httpMethod || "GET"} ${effectiveUrl} -> HTTP ${res.status} (${Date.now() - startTime}ms)`;

    // Check security headers
    const headerResult = await checkSecurityHeaders(res.headers, titleLower);
    if (headerResult) {
      return { isResolved: headerResult.resolved, verificationNote: headerResult.note, evidence };
    }

    // Check path exposure (.git, .env)
    const exposureResult = await checkExposureRemediation(res, titleLower, cwe);
    if (exposureResult) {
      return { isResolved: exposureResult.resolved, verificationNote: exposureResult.note, evidence };
    }

    // Check active exploit injection (XSS, SQL)
    const exploitResult = await checkActiveExploitRemediation(effectiveUrl, titleLower, cwe);
    if (exploitResult) {
      return { isResolved: exploitResult.resolved, verificationNote: exploitResult.note, evidence };
    }

    // Check CORS
    if (titleLower.includes("cors") || cwe === "CWE-942") {
      const acao = res.headers.get("access-control-allow-origin");
      const isWildcard = acao === "*";
      let note = "Access-Control-Allow-Origin is still set to wildcard '*'.";
      if (!isWildcard) {
        note = acao ? `CORS policy restricted to origin: ${acao}` : "Access-Control-Allow-Origin header is no longer wildcard '*'.";
      }
      return {
        isResolved: !isWildcard,
        verificationNote: note,
        evidence,
      };
    }

    // Check TRACE
    if (titleLower.includes("trace")) {
      const optRes = await fetch(effectiveUrl, {
        method: "OPTIONS",
        headers: { "User-Agent": "Veydris-Remediation-Verifier/1.0" },
        signal: AbortSignal.timeout(10_000),
      });
      const allow = optRes.headers.get("allow") || "";
      const hasTrace = allow.toUpperCase().includes("TRACE");
      return {
        isResolved: !hasTrace,
        verificationNote: hasTrace ? `HTTP TRACE method is still enabled in Allow header: ${allow}` : "HTTP TRACE method successfully disabled on server.",
        evidence,
      };
    }

    // Strict Fallback
    return {
      isResolved: false,
      verificationNote: `Endpoint is reachable (HTTP ${res.status}), but automated network probe cannot verify remediation for '${vuln.title}'. Code-level verification required.`,
      evidence,
    };
  } catch (probeErr: unknown) {
    const msg = probeErr instanceof Error ? probeErr.message : String(probeErr);
    return {
      isResolved: false,
      verificationNote: `Endpoint probe error: ${msg}`,
      evidence: "Probe exception",
    };
  }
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

    const vuln = await prisma.vulnerability.findUnique({
      where: { id },
      include: { target: true },
    });

    if (!vuln) {
      return NextResponse.json({ error: "Vulnerability not found" }, { status: 404 });
    }

    const titleLower = vuln.title.toLowerCase();
    const cwe = vuln.cweId || "";

    let outcome: VerificationOutcome;

    // 1. DNS Verification
    if (vuln.affectedUrl.startsWith("dns://") || titleLower.includes("dmarc") || titleLower.includes("spf")) {
      outcome = await verifyDnsFinding(vuln, titleLower);
    }
    // 2. SAST / Source Code Finding Verification
    else if (
      vuln.affectedUrl.includes("(line ") ||
      /\.(?:ts|js|jsx|tsx|py|go|java|sh|sql)\b/i.test(vuln.affectedUrl) ||
      vuln.description.includes("[Sonar Rule:") ||
      !vuln.affectedUrl.startsWith("http")
    ) {
      outcome = await verifySastFinding(vuln, titleLower);
    }
    // 3. HTTP / Endpoint Probes
    else {
      outcome = await verifyHttpFinding(vuln, titleLower, cwe, startTime);
    }

    const latencyMs = Date.now() - startTime;

    // If resolved, update database record and recalculate target security score atomically
    let newScore = vuln.target.securityScore;
    if (outcome.isResolved) {
      newScore = await prisma.$transaction(async (tx) => {
        await tx.vulnerability.update({
          where: { id: vuln.id },
          data: {
            status: "RESOLVED",
            resolvedAt: new Date(),
          },
        });

        const allTargetVulns = await tx.vulnerability.findMany({
          where: { targetId: vuln.targetId },
          select: { id: true, severity: true, status: true },
        });

        const computedScore = calculateSecurityScore(
          allTargetVulns.map((v) => ({
            severity: v.severity as Severity,
            status: (v.id === vuln.id ? "RESOLVED" : v.status) as VulnerabilityStatus,
          })),
          vuln.target.sslStatus
        );

        await tx.target.update({
          where: { id: vuln.targetId },
          data: { securityScore: computedScore },
        });

        return computedScore;
      });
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
