import { PrismaClient } from "@prisma/client";
import { PrismaLibSql } from "@prisma/adapter-libsql";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getDatabaseConnection, getTursoConfig } from "../src/lib/db/connection.mjs";

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const envFile = path.join(projectRoot, ".env");
if (fs.existsSync(envFile)) process.loadEnvFile(envFile);

const tursoUrl = getTursoConfig()?.url;

// A cloud database must never receive destructive local demo fixtures.
if (tursoUrl && (process.env.NODE_ENV !== "production" || process.argv.includes("--force-demo"))) {
  throw new Error("Cloud database seeding requires NODE_ENV=production and forbids --force-demo.");
}

const connection = getDatabaseConnection(process.env, projectRoot);
const prisma = new PrismaClient({
  adapter: new PrismaLibSql(connection.config, connection.options),
});

async function syncTursoSchemaIfNeeded() {
  if (!tursoUrl) return;
  const schemaSqlPath = path.join(projectRoot, "prisma/schema.sql");
  if (!fs.existsSync(schemaSqlPath)) return;

  const sql = fs.readFileSync(schemaSqlPath, "utf8");
  const statements = sql
    .split("\n")
    .filter((line) => !line.trim().startsWith("--"))
    .join("\n")
    .split(";")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  const tableStatements = statements.filter((s) => s.toUpperCase().startsWith("CREATE TABLE"));
  const indexStatements = statements.filter((s) => !s.toUpperCase().startsWith("CREATE TABLE"));

  for (const stmt of tableStatements) {
    await prisma.$executeRawUnsafe(stmt);
  }
  const tables = [
    "User",
    "Target",
    "ApiKey",
    "CustomRule",
    "WebhookConfig",
    "ScanSchedule",
    "CodeAnalysis",
    "AuditLog",
    "SonarConfig",
  ];
  const colsByTable = {};
  for (const table of tables) {
    const tableCols = await prisma.$queryRawUnsafe(`PRAGMA table_info("${table}");`);
    colsByTable[table] = new Set((tableCols || []).map((c) => c.name));
  }
  const colMigrations = [
    ["User", "workspaceId", 'ALTER TABLE "User" ADD COLUMN "workspaceId" TEXT NOT NULL DEFAULT \'ws_default\''],
    ["User", "disabled", 'ALTER TABLE "User" ADD COLUMN "disabled" BOOLEAN NOT NULL DEFAULT false'],
    ["User", "tokenVersion", 'ALTER TABLE "User" ADD COLUMN "tokenVersion" INTEGER NOT NULL DEFAULT 1'],
    ["User", "recoveryCodesHash", 'ALTER TABLE "User" ADD COLUMN "recoveryCodesHash" TEXT'],
    ["Target", "workspaceId", 'ALTER TABLE "Target" ADD COLUMN "workspaceId" TEXT NOT NULL DEFAULT \'ws_default\''],
    ["ApiKey", "workspaceId", 'ALTER TABLE "ApiKey" ADD COLUMN "workspaceId" TEXT NOT NULL DEFAULT \'ws_default\''],
    ["ApiKey", "role", 'ALTER TABLE "ApiKey" ADD COLUMN "role" TEXT NOT NULL DEFAULT \'OPERATOR\''],
    ["ApiKey", "expiresAt", 'ALTER TABLE "ApiKey" ADD COLUMN "expiresAt" DATETIME'],
    ["CustomRule", "workspaceId", 'ALTER TABLE "CustomRule" ADD COLUMN "workspaceId" TEXT NOT NULL DEFAULT \'ws_default\''],
    ["WebhookConfig", "workspaceId", 'ALTER TABLE "WebhookConfig" ADD COLUMN "workspaceId" TEXT NOT NULL DEFAULT \'ws_default\''],
    ["ScanSchedule", "workspaceId", 'ALTER TABLE "ScanSchedule" ADD COLUMN "workspaceId" TEXT NOT NULL DEFAULT \'ws_default\''],
    ["CodeAnalysis", "workspaceId", 'ALTER TABLE "CodeAnalysis" ADD COLUMN "workspaceId" TEXT NOT NULL DEFAULT \'ws_default\''],
    ["AuditLog", "workspaceId", 'ALTER TABLE "AuditLog" ADD COLUMN "workspaceId" TEXT NOT NULL DEFAULT \'ws_default\''],
    ["SonarConfig", "workspaceId", 'ALTER TABLE "SonarConfig" ADD COLUMN "workspaceId" TEXT NOT NULL DEFAULT \'ws_default\''],
  ];
  for (const [table, col, ddl] of colMigrations) {
    if (colsByTable[table] && !colsByTable[table].has(col)) {
      await prisma.$executeRawUnsafe(ddl);
    }
  }
  for (const stmt of indexStatements) {
    await prisma.$executeRawUnsafe(stmt);
  }
  console.log(`[Turso] Synchronized ${statements.length} idempotent schema DDL statements.`);
}

async function main() {
  console.log("Seeding Veydris security database...");

  // If Turso is configured, ensure DDL tables exist before querying (fail fast on sync errors)
  await syncTursoSchemaIfNeeded();

  // Ensure default workspace record always exists cleanly in both prod and dev
  await prisma.workspace.upsert({
    where: { id: "ws_default" },
    update: {},
    create: {
      id: "ws_default",
      name: "Default SecOps Workspace",
      slug: "default-secops",
      plan: "FREE",
    },
  });

  const isProduction = process.env.NODE_ENV === "production";
  const forceDemo = process.argv.includes("--force-demo");

  // Enterprise Security Directive: In production, never auto-seed dummy targets or default admin credentials
  if (isProduction && !forceDemo) {
    console.log("[Enterprise Security] NODE_ENV=production detected. Skipping automated dummy target & default credentials seeding.");
    console.log("[Enterprise Security] Production databases start in a clean Zero-Trust state. Super-Admin registers securely via /register.");
    return;
  }

  const existingCount = await prisma.target.count();
  if (existingCount > 0 && process.argv.includes("--if-empty")) {
    console.log(`Database already populated with ${existingCount} targets. Skipping auto-seed.`);
    return;
  }

  // Clean existing records
  await prisma.apiKey.deleteMany();
  await prisma.vulnerability.deleteMany();
  await prisma.scanJob.deleteMany();
  await prisma.complianceAudit.deleteMany();
  await prisma.target.deleteMany();

  // Target 1: Production API
  const prodApi = await prisma.target.create({
    data: {
      name: "Core Gateway API",
      url: "https://api.veydris.io",
      environment: "production",
      securityScore: 88,
      sslStatus: "Valid",
      lastScannedAt: new Date(Date.now() - 1000 * 60 * 45), // 45m ago
    },
  });

  // Target 2: Staging Application
  const stagingApp = await prisma.target.create({
    data: {
      name: "Staging Dashboard & Web App",
      url: "https://staging.veydris.io",
      environment: "staging",
      securityScore: 72,
      sslStatus: "Valid",
      lastScannedAt: new Date(Date.now() - 1000 * 60 * 180), // 3h ago
    },
  });

  // Target 3: Auth Gateway
  await prisma.target.create({
    data: {
      name: "Auth & Identity Provider",
      url: "https://auth.veydris.io",
      environment: "production",
      securityScore: 95,
      sslStatus: "Valid",
      lastScannedAt: new Date(Date.now() - 1000 * 60 * 360), // 6h ago
    },
  });

  // Seed Scan Jobs for Core Gateway
  const scan1 = await prisma.scanJob.create({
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

  const scan2 = await prisma.scanJob.create({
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

  // Seed Vulnerabilities
  await prisma.vulnerability.createMany({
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

  // Seed Compliance Audits
  await prisma.complianceAudit.create({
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

  // Seed Default API Keys (unguessable random key hashes for local demo metadata)
  const demoKeyHash1 = crypto.createHash("sha256").update(crypto.randomBytes(32)).digest("hex");
  const demoKeyHash2 = crypto.createHash("sha256").update(crypto.randomBytes(32)).digest("hex");
  await prisma.apiKey.createMany({
    data: [
      {
        name: "CI/CD GitHub Action Runner",
        prefix: "vyd_live_9a7f...",
        keyHash: demoKeyHash1,
        role: "OPERATOR",
        lastUsedAt: new Date(Date.now() - 1000 * 60 * 10),
      },
      {
        name: "Production Kubernetes Ingress Probe",
        prefix: "vyd_live_4b2c...",
        keyHash: demoKeyHash2,
        role: "OPERATOR",
        lastUsedAt: new Date(Date.now() - 1000 * 60 * 60),
      },
    ],
  });

  // Seed Default Admin Users
  const salt = crypto.randomBytes(16).toString("hex");
  const derivedKey = crypto.scryptSync("admin123", salt, 64);
  const passwordHash = `${salt}:${derivedKey.toString("hex")}`;

  await prisma.user.upsert({
    where: { email: "admin@veydris.io" },
    update: {},
    create: {
      email: "admin@veydris.io",
      name: "SecOps Admin",
      passwordHash,
      role: "ADMIN",
    },
  });

  await prisma.user.upsert({
    where: { email: "admin@veydris.local" },
    update: {},
    create: {
      email: "admin@veydris.local",
      name: "SecOps Admin",
      passwordHash,
      role: "ADMIN",
    },
  });

  console.log("Database seeded successfully with targets, users, scans, and vulnerabilities!");
}

main()
  .catch((e) => {
    console.error("Seeding error:", e);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
