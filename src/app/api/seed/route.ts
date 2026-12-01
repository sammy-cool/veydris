import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { enforceRbac } from "@/lib/auth/rbac";
import { apiError } from "@/lib/api/apiResponse";
import { logger } from "@/lib/logger";
import { recordAuditEvent } from "@/lib/audit/auditLogger";

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    if (process.env.NODE_ENV === "production" && process.env.ALLOW_DB_RESEED !== "true") {
      return apiError("Database re-seed is disabled in production unless ALLOW_DB_RESEED=true.", 403);
    }

    // 1-6. Execute clean & seed sequence atomically inside a transaction
    await prisma.$transaction(async (tx) => {
      await tx.apiKey.deleteMany();
      await tx.vulnerability.deleteMany();
      await tx.scanJob.deleteMany();
      await tx.complianceAudit.deleteMany();
      await tx.target.deleteMany();

      // Target 1: Production API
      const prodApi = await tx.target.create({
        data: {
          name: "Core Gateway API",
          url: "https://api.veydris.io",
          environment: "production",
          securityScore: 88,
          sslStatus: "Valid",
          lastScannedAt: new Date(Date.now() - 1000 * 60 * 45),
        },
      });

      // Target 2: Staging Application
      const stagingApp = await tx.target.create({
        data: {
          name: "Staging Dashboard & Web App",
          url: "https://staging.veydris.io",
          environment: "staging",
          securityScore: 72,
          sslStatus: "Valid",
          lastScannedAt: new Date(Date.now() - 1000 * 60 * 180),
        },
      });

      // Target 3: Auth Gateway
      await tx.target.create({
        data: {
          name: "Auth & Identity Provider",
          url: "https://auth.veydris.io",
          environment: "production",
          securityScore: 95,
          sslStatus: "Valid",
          lastScannedAt: new Date(Date.now() - 1000 * 60 * 360),
        },
      });

      // 3. Scan Jobs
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

      // 4. Seed Vulnerabilities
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

      // 5. Compliance Audit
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

      // 6. Seed Default API Keys
      await tx.apiKey.createMany({
        data: [
          {
            name: "CI/CD GitHub Action Runner",
            prefix: "vyd_live_9a7f...",
            keyHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            lastUsedAt: new Date(Date.now() - 1000 * 60 * 10),
          },
          {
            name: "Production Kubernetes Ingress Probe",
            prefix: "vyd_live_4b2c...",
            keyHash: "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
            lastUsedAt: new Date(Date.now() - 1000 * 60 * 60),
          },
        ],
      });
    });

    await recordAuditEvent({
      actor: rbac.auth.userEmail || rbac.auth.keyName || "Admin",
      action: "DATABASE_RESEED_EXECUTED",
      severity: "CRITICAL",
      details: { targetsCount: 3, scansCount: 2, findingsCount: 5 },
    });

    return NextResponse.json({
      success: true,
      message: "Database successfully re-seeded with pristine default security targets and findings.",
      targetsCount: 3,
      scansCount: 2,
      findingsCount: 5,
    });
  } catch (error: unknown) {
    const msg = error instanceof Error ? error.message : String(error);
    logger.error("Database re-seeding error", { error });
    return apiError("Failed to re-seed database", 500, msg);
  }
}
