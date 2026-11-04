import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { calculateSecurityScore } from "@/lib/domain/calculator";
import { Severity, VulnerabilityStatus } from "@/types";
import { resolveTxt } from "node:dns/promises";

export async function POST(req: Request) {
  const startTime = Date.now();
  try {
    const body = await req.json();
    const { id } = body;

    if (!id) {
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
    let isResolved = false;
    let verificationNote = "";
    let evidence = "";

    // 1. DNS Verification (SPF / DMARC)
    if (vuln.affectedUrl.startsWith("dns://") || titleLower.includes("dmarc") || titleLower.includes("spf")) {
      try {
        const hostname = new URL(vuln.target.url).hostname;
        const parts = hostname.split(".");
        const domain = parts.length > 2 ? parts.slice(-2).join(".") : hostname;

        if (titleLower.includes("dmarc")) {
          const dmarcHost = `_dmarc.${domain}`;
          const records = await resolveTxt(dmarcHost).catch(() => []);
          const flat = records.map((r) => r.join(""));
          const dmarc = flat.find((r) => r.toLowerCase().startsWith("v=dmarc1"));
          if (dmarc && !dmarc.includes("p=none")) {
            isResolved = true;
            verificationNote = `DMARC policy verified active on ${dmarcHost}: ${dmarc}`;
          } else {
            isResolved = false;
            verificationNote = dmarc ? `DMARC policy still in monitoring mode (${dmarc})` : `No DMARC record returned for ${dmarcHost}`;
          }
        } else {
          // SPF
          const records = await resolveTxt(domain).catch(() => []);
          const flat = records.map((r) => r.join(""));
          const spf = flat.find((r) => r.toLowerCase().startsWith("v=spf1"));
          if (spf && (spf.includes("-all") || spf.includes("~all"))) {
            isResolved = true;
            verificationNote = `SPF TXT record verified on ${domain}: ${spf}`;
          } else {
            isResolved = false;
            verificationNote = `No valid SPF record found on apex domain ${domain}`;
          }
        }
      } catch (dnsErr: any) {
        verificationNote = `DNS verification note: ${dnsErr.message}`;
      }
    } else if (
      vuln.affectedUrl.includes("(line ") ||
      /\.(?:ts|js|jsx|tsx|py|go|java|sh|sql)\b/i.test(vuln.affectedUrl) ||
      vuln.description.includes("[Sonar Rule:") ||
      !vuln.affectedUrl.startsWith("http")
    ) {
      // 2. SAST / Source Code Finding Verification
      try {
        const latestAnalysis = await prisma.codeAnalysis.findFirst({
          where: { targetId: vuln.targetId },
          orderBy: { analyzedAt: "desc" },
        });

        if (latestAnalysis) {
          let issues: any[] = [];
          try {
            issues = JSON.parse(latestAnalysis.issuesJson || "[]");
          } catch {}

          const ruleMatch = vuln.description.match(/\[Sonar Rule:\s*([^\]]+)\]/);
          const ruleId = ruleMatch ? ruleMatch[1].trim() : null;

          const stillPresent = issues.some(
            (i: any) =>
              (ruleId && i.ruleId === ruleId) ||
              (vuln.cweId && i.cweId === vuln.cweId) ||
              (i.title && i.title.toLowerCase() === titleLower)
          );

          if (!stillPresent || latestAnalysis.qualityGate === "PASSED") {
            isResolved = true;
            verificationNote = `SAST Code Remediation verified: ${ruleId || vuln.cweId || "Rule violation"} resolved in latest codebase audit (Quality Gate: ${latestAnalysis.qualityGate}).`;
          } else {
            isResolved = false;
            verificationNote = `SAST violation still present in latest codebase audit (${latestAnalysis.fileName}, Quality Gate: ${latestAnalysis.qualityGate}).`;
          }
        } else {
          isResolved = false;
          verificationNote = `SAST finding in '${vuln.affectedUrl}' requires running a fresh codebase scan in the Code Quality workspace to verify resolution.`;
        }
        evidence = `SAST Code Verification on ${vuln.affectedUrl} against target ${vuln.target.name}`;
      } catch (sastErr: any) {
        verificationNote = `SAST verification note: ${sastErr.message}`;
      }
    } else {
      // 3. HTTP / Endpoint Probes
      try {
        let effectiveUrl = vuln.affectedUrl;
        if (effectiveUrl.startsWith("/")) {
          effectiveUrl = new URL(effectiveUrl, vuln.target.url).toString();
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
          return NextResponse.json({
            resolved: false,
            latencyMs: Date.now() - startTime,
            message: `Endpoint ${effectiveUrl} unreachable during live verification probe.`,
          });
        }

        const headers = res.headers;

        // Content-Security-Policy
        if (titleLower.includes("content-security-policy") || titleLower.includes("csp")) {
          const csp = headers.get("content-security-policy");
          if (csp && csp.length > 5) {
            isResolved = true;
            verificationNote = `Content-Security-Policy header verified active (${csp.slice(0, 45)}...)`;
          } else {
            isResolved = false;
            verificationNote = "HTTP response is still missing Content-Security-Policy header.";
          }
        }
        // Strict-Transport-Security (HSTS)
        else if (titleLower.includes("strict-transport-security") || titleLower.includes("hsts")) {
          const hsts = headers.get("strict-transport-security");
          if (hsts && hsts.includes("max-age")) {
            isResolved = true;
            verificationNote = `Strict-Transport-Security header verified active (${hsts})`;
          } else {
            isResolved = false;
            verificationNote = "HTTP response is still missing Strict-Transport-Security header.";
          }
        }
        // Anti-Clickjacking (X-Frame-Options)
        else if (titleLower.includes("x-frame-options") || titleLower.includes("clickjacking")) {
          const xfo = headers.get("x-frame-options");
          if (xfo && (xfo.toUpperCase() === "DENY" || xfo.toUpperCase() === "SAMEORIGIN")) {
            isResolved = true;
            verificationNote = `X-Frame-Options header verified: ${xfo}`;
          } else {
            isResolved = false;
            verificationNote = "Missing X-Frame-Options header in server response.";
          }
        }
        // MIME Sniffing (X-Content-Type-Options)
        else if (titleLower.includes("mime") || titleLower.includes("x-content-type-options")) {
          const xcto = headers.get("x-content-type-options");
          if (xcto && xcto.toLowerCase().includes("nosniff")) {
            isResolved = true;
            verificationNote = "X-Content-Type-Options: nosniff verified active.";
          } else {
            isResolved = false;
            verificationNote = "Missing X-Content-Type-Options: nosniff header.";
          }
        }
        // Sensitive Exposure (.git, .env)
        else if (titleLower.includes(".git") || titleLower.includes(".env") || cwe === "CWE-538" || cwe === "CWE-552") {
          if (res.status === 403 || res.status === 404) {
            isResolved = true;
            verificationNote = `Public access to sensitive path successfully blocked (HTTP ${res.status}).`;
          } else if (res.status === 200) {
            const body = await res.text();
            if (body.includes("ref: refs/") || body.includes("DATABASE_URL") || body.includes("SECRET")) {
              isResolved = false;
              verificationNote = `Sensitive credentials still exposed at path (HTTP 200 with matching secret patterns).`;
            } else {
              isResolved = true;
              verificationNote = `Path returned HTTP 200 without exposing sensitive repository or environment signatures.`;
            }
          }
        }
        // Reflected XSS
        else if (titleLower.includes("xss") || cwe === "CWE-79") {
          const canary = `<vyd-test-${Math.random().toString(36).substring(2, 6)}>`;
          const testUrl = new URL(effectiveUrl);
          testUrl.searchParams.set("q", canary);
          const xssRes = await fetch(testUrl.toString(), {
            headers: { "User-Agent": "Veydris-Remediation-Verifier/1.0" },
          });
          const xssBody = await xssRes.text();
          if (xssBody.includes(canary)) {
            isResolved = false;
            verificationNote = "Unsanitized HTML canary tag still reflected directly in response body.";
          } else {
            isResolved = true;
            verificationNote = "HTML canary tag properly sanitized and not reflected in response.";
          }
        }
        // SQL Injection Probe
        else if (titleLower.includes("sql") || cwe === "CWE-89") {
          const testUrl = new URL(effectiveUrl);
          testUrl.searchParams.set("q", "' OR '1'='1");
          const sqlRes = await fetch(testUrl.toString(), {
            headers: { "User-Agent": "Veydris-Remediation-Verifier/1.0" },
          });
          const sqlBody = await sqlRes.text();
          const hasDbError = /SQL syntax|PostgreSQL|ORA-|sqlite3|SQLSTATE|mysqli/i.test(sqlBody);
          if (hasDbError) {
            isResolved = false;
            verificationNote = "Database syntax error pattern still triggered on injection canary payload.";
          } else {
            isResolved = true;
            verificationNote = "No database syntax error signatures disclosed on injection payload.";
          }
        }
        // CORS Wildcard
        else if (titleLower.includes("cors") || cwe === "CWE-942") {
          const acao = headers.get("access-control-allow-origin");
          if (!acao || acao !== "*") {
            isResolved = true;
            verificationNote = acao
              ? `CORS policy restricted to origin: ${acao}`
              : "Access-Control-Allow-Origin header is no longer wildcard '*'.";
          } else {
            isResolved = false;
            verificationNote = "Access-Control-Allow-Origin is still set to wildcard '*'.";
          }
        }
        // Insecure HTTP TRACE Method
        else if (titleLower.includes("trace")) {
          const optRes = await fetch(effectiveUrl, {
            method: "OPTIONS",
            headers: { "User-Agent": "Veydris-Remediation-Verifier/1.0" },
          });
          const allow = optRes.headers.get("allow") || "";
          if (allow.toUpperCase().includes("TRACE")) {
            isResolved = false;
            verificationNote = `HTTP TRACE method is still enabled in Allow header: ${allow}`;
          } else {
            isResolved = true;
            verificationNote = "HTTP TRACE method successfully disabled on server.";
          }
        }
        // Strict Fallback: Never falsely report resolved on unknown findings
        else {
          isResolved = false;
          verificationNote = `Endpoint is reachable (HTTP ${res.status}), but automated network probe cannot verify remediation for '${vuln.title}'. Code-level verification required.`;
        }

        evidence = `Probed: ${vuln.httpMethod} ${effectiveUrl} -> HTTP ${res.status} (${Date.now() - startTime}ms)`;
      } catch (probeErr: any) {
        verificationNote = `Endpoint probe error: ${probeErr.message}`;
      }
    }

    const latencyMs = Date.now() - startTime;

    // If resolved, update database record and recalculate target security score
    let newScore = vuln.target.securityScore;
    if (isResolved) {
      await prisma.vulnerability.update({
        where: { id: vuln.id },
        data: {
          status: "RESOLVED",
          resolvedAt: new Date(),
        },
      });

      const allTargetVulns = await prisma.vulnerability.findMany({
        where: { targetId: vuln.targetId },
      });

      newScore = calculateSecurityScore(
        allTargetVulns.map((v) => ({
          severity: v.severity as Severity,
          status: (v.id === vuln.id ? "RESOLVED" : v.status) as VulnerabilityStatus,
        }))
      );

      await prisma.target.update({
        where: { id: vuln.targetId },
        data: { securityScore: newScore },
      });
    }

    return NextResponse.json({
      resolved: isResolved,
      latencyMs,
      message: verificationNote,
      evidence,
      vulnerabilityId: vuln.id,
      newStatus: isResolved ? "RESOLVED" : vuln.status,
      newSecurityScore: newScore,
    });
  } catch (error: any) {
    return NextResponse.json(
      { error: "Failed to verify remediation", details: error.message },
      { status: 500 }
    );
  }
}
