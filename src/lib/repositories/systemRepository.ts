import crypto from "node:crypto";
import type { Prisma } from "@prisma/client";
import { ensureSqlitePragmas, isTursoActive, prisma } from "@/lib/db/prisma";
import { AUTH_CONSTANTS } from "@/constants";

export interface BackupTargetInput {
  name: string;
  url: string;
  environment?: string;
  securityScore?: number;
  sslStatus?: string;
}

export interface BackupCustomRuleInput {
  id: string;
  name: string;
  description?: string;
  severity?: string;
  matchType?: string;
  targetHeader?: string | null;
  pattern: string;
  remediation?: string;
  enabled?: boolean;
}

export async function probeDatabaseLatencyMs(timeoutMs = 2500): Promise<number> {
  const startTime = Date.now();
  let timer: ReturnType<typeof setTimeout> | undefined;

  try {
    await Promise.race([
      (async () => {
        await ensureSqlitePragmas();
        await prisma.$queryRaw`SELECT 1 FROM "Workspace" LIMIT 1`;
      })(),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(new Error(`Database probe timed out after ${timeoutMs}ms`));
        }, timeoutMs);
      }),
    ]);
    return Date.now() - startTime;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export function getDatabaseDriverLabel(): string {
  return isTursoActive() ? "Turso (libSQL Cloud)" : "SQLite (WAL mode)";
}

export async function exportSystemBackupSnapshot(
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  const [
    targets,
    vulnerabilities,
    scanJobs,
    customRules,
    complianceAudits,
    auditLogs,
    webhookConfig,
  ] = await Promise.all([
    prisma.target.findMany({ where: { workspaceId }, take: 500 }),
    prisma.vulnerability.findMany({ where: { target: { workspaceId } }, take: 2000 }),
    prisma.scanJob.findMany({ where: { target: { workspaceId } }, take: 1000 }),
    prisma.customRule.findMany({ where: { workspaceId }, take: 500 }),
    prisma.complianceAudit.findMany({ where: { target: { workspaceId } }, take: 500 }),
    prisma.auditLog.findMany({ where: { workspaceId }, take: 500, orderBy: { timestamp: "desc" } }),
    prisma.webhookConfig.findFirst({ where: { workspaceId } }),
  ]);

  return {
    targets,
    vulnerabilities,
    scanJobs,
    customRules,
    complianceAudits,
    auditLogs,
    webhookConfig,
  };
}

async function restoreBackupTargets(
  tx: Prisma.TransactionClient,
  targets: BackupTargetInput[] | undefined,
  workspaceId: string
): Promise<number> {
  if (!Array.isArray(targets) || targets.length === 0) return 0;

  const existing = await tx.target.findMany({
    where: { workspaceId },
    select: { id: true, url: true },
  });
  const byUrl = new Map(existing.map((t) => [t.url, t.id]));
  const toCreate: Prisma.TargetCreateManyInput[] = [];
  const updates: Promise<unknown>[] = [];

  for (const t of targets) {
    const data = {
      name: t.name,
      environment: t.environment || "production",
      securityScore: t.securityScore ?? 100,
      sslStatus: t.sslStatus || "Valid",
    };
    const existingId = byUrl.get(t.url);
    if (existingId) {
      updates.push(tx.target.update({ where: { id: existingId }, data }));
    } else {
      toCreate.push({ ...data, workspaceId, url: t.url });
    }
  }

  if (toCreate.length > 0) await tx.target.createMany({ data: toCreate });
  if (updates.length > 0) await Promise.all(updates);
  return targets.length;
}

async function restoreBackupCustomRules(
  tx: Prisma.TransactionClient,
  customRules: BackupCustomRuleInput[] | undefined,
  workspaceId: string
): Promise<number> {
  if (!Array.isArray(customRules) || customRules.length === 0) return 0;

  const existing = await tx.customRule.findMany({
    where: { workspaceId },
    select: { id: true },
  });
  const ownedIds = new Set(existing.map((r) => r.id));
  const candidateIds = customRules.map((r) =>
    workspaceId === AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID || r.id.startsWith(`${workspaceId}_`)
      ? r.id
      : `${workspaceId}_${r.id}`
  );
  const globallyTaken = new Set(
    (
      await tx.customRule.findMany({
        where: { id: { in: candidateIds } },
        select: { id: true },
      })
    ).map((r) => r.id)
  );

  const toCreate: Prisma.CustomRuleCreateManyInput[] = [];
  const updates: Promise<unknown>[] = [];

  for (let i = 0; i < customRules.length; i++) {
    const r = customRules[i];
    let scopedId = candidateIds[i];
    const data = {
      name: r.name,
      description: r.description || "",
      severity: r.severity || "HIGH",
      matchType: r.matchType || "header_missing",
      targetHeader: r.targetHeader || null,
      pattern: r.pattern,
      remediation: r.remediation || "",
      enabled: r.enabled ?? true,
    };
    if (ownedIds.has(scopedId)) {
      updates.push(tx.customRule.update({ where: { id: scopedId }, data }));
    } else {
      if (globallyTaken.has(scopedId)) {
        scopedId = `${workspaceId}_rule_${crypto.randomBytes(4).toString("hex")}`;
      }
      toCreate.push({ ...data, id: scopedId, workspaceId });
    }
  }

  if (toCreate.length > 0) await tx.customRule.createMany({ data: toCreate });
  if (updates.length > 0) await Promise.all(updates);
  return customRules.length;
}

export async function restoreSystemBackupAtomic(
  targets?: BackupTargetInput[],
  customRules?: BackupCustomRuleInput[],
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
): Promise<{ restoredTargets: number; restoredRules: number }> {
  return prisma.$transaction(
    async (tx) => {
      const restoredTargets = await restoreBackupTargets(tx, targets, workspaceId);
      const restoredRules = await restoreBackupCustomRules(tx, customRules, workspaceId);
      return { restoredTargets, restoredRules };
    },
    { timeout: 15000 }
  );
}

export async function resetAndSeedDemoDatabaseAtomic(
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID,
  preserveKeyId?: string
): Promise<void> {
  await prisma.$transaction(async (tx) => {
    await tx.apiKey.deleteMany({
      where: preserveKeyId ? { workspaceId, id: { not: preserveKeyId } } : { workspaceId },
    });
    await tx.vulnerability.deleteMany({ where: { target: { workspaceId } } });
    await tx.scanJob.deleteMany({ where: { target: { workspaceId } } });
    await tx.complianceAudit.deleteMany({ where: { target: { workspaceId } } });
    await tx.target.deleteMany({ where: { workspaceId } });

    const prodApi = await tx.target.create({
      data: {
        workspaceId,
        name: "Core Gateway API",
        url: "https://api.veydris.io",
        environment: "production",
        securityScore: 88,
        sslStatus: "Valid",
        lastScannedAt: new Date(Date.now() - 1000 * 60 * 45),
      },
    });

    const stagingApp = await tx.target.create({
      data: {
        workspaceId,
        name: "Staging Dashboard & Web App",
        url: "https://staging.veydris.io",
        environment: "staging",
        securityScore: 72,
        sslStatus: "Valid",
        lastScannedAt: new Date(Date.now() - 1000 * 60 * 180),
      },
    });

    await tx.target.create({
      data: {
        workspaceId,
        name: "Auth & Identity Provider",
        url: "https://auth.veydris.io",
        environment: "production",
        securityScore: 95,
        sslStatus: "Valid",
        lastScannedAt: new Date(Date.now() - 1000 * 60 * 360),
      },
    });

    const scan1 = await tx.scanJob.create({
      data: {
        targetId: prodApi.id,
        profile: "OWASP_TOP_10",
        status: "COMPLETED",
        findingsCount: 3,
        durationSec: 38,
        startedAt: new Date(Date.now() - 1000 * 60 * 50),
        completedAt: new Date(Date.now() - 1000 * 60 * 45),
        logs: JSON.stringify([
          "[DAST Engine] Initialized target reachability probe",
          "[HeadersPlugin] Auditing security response headers",
          "[OwaspPlugin] Evaluated injection parameters and query endpoints",
          "[ExposurePlugin] Tested sensitive path disclosure",
          "[DAST Engine] Scan completed with 3 findings detected",
        ]),
      },
    });

    const scan2 = await tx.scanJob.create({
      data: {
        targetId: stagingApp.id,
        profile: "FULL_DAST",
        status: "COMPLETED",
        findingsCount: 4,
        durationSec: 74,
        startedAt: new Date(Date.now() - 1000 * 60 * 190),
        completedAt: new Date(Date.now() - 1000 * 60 * 180),
        logs: JSON.stringify([
          "[DAST Engine] Deep crawler traversed 42 dynamic routes",
          "[OwaspPlugin] Discovered potential SQL injection reflection in search parameter",
          "[ExposurePlugin] Sensitive path disclosure detected at /.git/HEAD",
          "[DAST Engine] Scan completed successfully",
        ]),
      },
    });

    await tx.vulnerability.createMany({
      data: [
        {
          targetId: stagingApp.id,
          scanJobId: scan2.id,
          title: "SQL Injection in Search Query Parameter (A03:2021-Injection)",
          severity: "CRITICAL",
          cveId: "CVE-2024-3850",
          cweId: "CWE-89",
          cvssScore: 9.4,
          status: "OPEN",
          affectedUrl: "https://staging.veydris.io/api/v1/search?q='",
          httpMethod: "GET",
          parameter: "q",
          description:
            "The 'q' search parameter directly interpolates unescaped user input into an SQL query string, allowing remote unauthenticated attackers to execute arbitrary database queries and exfiltrate customer credentials.",
          proofOfConcept:
            "GET /api/v1/search?q=' UNION SELECT id, username, password_hash FROM users-- HTTP/1.1\nHost: staging.veydris.io\n\nHTTP/1.1 500 Internal Server Error\nServer: nginx\nContent-Type: application/json\n\n{\"error\": \"Syntax error at or near 'UNION' in SELECT * FROM items WHERE query = '' UNION SELECT...\"}",
          remediation:
            "Enforce prepared parameterized queries with bounded SQL parameters:\n\n// Patch:\nconst results = await db.query('SELECT * FROM items WHERE title ILIKE $1', [`%${query}%`]);",
          detectedAt: new Date(Date.now() - 1000 * 60 * 180),
        },
        {
          targetId: stagingApp.id,
          scanJobId: scan2.id,
          title: "Exposed Git Repository Configuration (.git/HEAD)",
          severity: "CRITICAL",
          cveId: null,
          cweId: "CWE-538",
          cvssScore: 9.8,
          status: "OPEN",
          affectedUrl: "https://staging.veydris.io/.git/HEAD",
          httpMethod: "GET",
          parameter: null,
          description:
            "The .git repository directory is exposed via the web root, permitting attackers to reconstruct the entire source code repository, history, and embedded secret keys.",
          proofOfConcept:
            "GET /.git/HEAD HTTP/1.1\nHost: staging.veydris.io\n\nHTTP/1.1 200 OK\nContent-Type: text/plain\n\nref: refs/heads/main",
          remediation:
            "Configure web server deny directives for hidden dotfiles:\n\n# NGINX Configuration:\nlocation ~ /\\.git {\n  deny all;\n  return 404;\n}",
          detectedAt: new Date(Date.now() - 1000 * 60 * 180),
        },
        {
          targetId: prodApi.id,
          scanJobId: scan1.id,
          title: "Missing Content-Security-Policy (CSP) Header",
          severity: "HIGH",
          cveId: null,
          cweId: "CWE-1021",
          cvssScore: 7.2,
          status: "OPEN",
          affectedUrl: "https://api.veydris.io",
          httpMethod: "GET",
          parameter: null,
          description:
            "The web server does not supply a Content-Security-Policy header in HTTP responses, leaving the application vulnerable to cross-site scripting (XSS) and inline script execution.",
          proofOfConcept:
            "HEAD / HTTP/1.1\nHost: api.veydris.io\n\nHTTP/1.1 200 OK\nServer: cloudflare\nStrict-Transport-Security: max-age=31536000\n(Missing Content-Security-Policy)",
          remediation:
            "Configure a restrictive default CSP policy in your Next.js headers or edge proxy:\n\nContent-Security-Policy: default-src 'self'; script-src 'self' 'nonce-...'; object-src 'none';",
          detectedAt: new Date(Date.now() - 1000 * 60 * 45),
        },
        {
          targetId: prodApi.id,
          scanJobId: scan1.id,
          title: "Missing Strict-Transport-Security (HSTS) with includeSubDomains",
          severity: "MEDIUM",
          cveId: null,
          cweId: "CWE-319",
          cvssScore: 5.4,
          status: "OPEN",
          affectedUrl: "https://api.veydris.io",
          httpMethod: "GET",
          parameter: null,
          description:
            "The HSTS header does not specify the includeSubDomains directive, leaving secondary subdomains susceptible to man-in-the-middle downgrade attacks.",
          proofOfConcept:
            "Strict-Transport-Security: max-age=31536000\n(Missing includeSubDomains and preload)",
          remediation:
            "Update the HSTS header to: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
          detectedAt: new Date(Date.now() - 1000 * 60 * 45),
        },
        {
          targetId: prodApi.id,
          scanJobId: scan1.id,
          title: "Missing Anti-Clickjacking X-Frame-Options",
          severity: "LOW",
          cveId: null,
          cweId: "CWE-1021",
          cvssScore: 3.7,
          status: "RESOLVED",
          affectedUrl: "https://api.veydris.io",
          httpMethod: "GET",
          parameter: null,
          description:
            "X-Frame-Options was missing, allowing external sites to embed pages into malicious iframe overlays.",
          proofOfConcept: "Verified patched: X-Frame-Options: DENY returned on all responses.",
          remediation: "Add header: X-Frame-Options: DENY",
          detectedAt: new Date(Date.now() - 1000 * 60 * 1440),
          resolvedAt: new Date(Date.now() - 1000 * 60 * 50),
        },
      ],
    });

    await tx.complianceAudit.create({
      data: {
        targetId: prodApi.id,
        framework: "OWASP_TOP_10",
        scorePercentage: 80,
        passingControls: 8,
        totalControls: 10,
        checklistJson: JSON.stringify([
          { id: "A01", title: "Broken Access Control", status: "PASS", details: "Role-based verification enforced" },
          { id: "A02", title: "Cryptographic Failures", status: "PASS", details: "TLS 1.3 encryption active" },
          { id: "A03", title: "Injection", status: "WARN", details: "Parameterized queries enforced on production" },
          { id: "A04", title: "Insecure Design", status: "PASS", details: "Threat modeling verified" },
          { id: "A05", title: "Security Misconfiguration", status: "FAIL", details: "Missing Content-Security-Policy" },
          { id: "A06", title: "Vulnerable Components", status: "PASS", details: "Zero critical dependencies" },
          { id: "A07", title: "Identification & Authentication", status: "PASS", details: "Strong auth tokens active" },
          { id: "A08", title: "Software & Data Integrity", status: "PASS", details: "Signed release commits" },
          { id: "A09", title: "Security Logging & Monitoring", status: "PASS", details: "Audit events logged to SQLite" },
          { id: "A10", title: "Server-Side Request Forgery", status: "PASS", details: "Egress IP filtering enforced" },
        ]),
      },
    });

    const demoKeyHash1 = crypto.createHash("sha256").update(crypto.randomBytes(32)).digest("hex");
    const demoKeyHash2 = crypto.createHash("sha256").update(crypto.randomBytes(32)).digest("hex");
    await tx.apiKey.createMany({
      data: [
        {
          workspaceId,
          name: "CI/CD GitHub Action Runner",
          prefix: "vyd_live_9a7f...",
          keyHash: demoKeyHash1,
          role: "OPERATOR",
          lastUsedAt: new Date(Date.now() - 1000 * 60 * 10),
        },
        {
          workspaceId,
          name: "Production Kubernetes Ingress Probe",
          prefix: "vyd_live_4b2c...",
          keyHash: demoKeyHash2,
          role: "OPERATOR",
          lastUsedAt: new Date(Date.now() - 1000 * 60 * 60),
        },
      ],
    });
  });
}

export async function loadReportExportTargets(
  targetId?: string | null,
  workspaceId = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID
) {
  return prisma.target.findMany({
    where: {
      workspaceId,
      ...(targetId && targetId !== "ALL" ? { id: targetId } : {}),
    },
    take: 500,
    include: {
      vulnerabilities: {
        select: {
          id: true,
          targetId: true,
          title: true,
          description: true,
          severity: true,
          status: true,
          cvssScore: true,
          cweId: true,
          cveId: true,
          affectedUrl: true,
          httpMethod: true,
          proofOfConcept: true,
          remediation: true,
          detectedAt: true,
        },
        take: 2000,
      },
      complianceAudits: {
        select: {
          framework: true,
          scorePercentage: true,
          auditedAt: true,
        },
      },
    },
  });
}
