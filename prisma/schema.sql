-- CreateTable (idempotent for Turso / SQLite schema sync)
CREATE TABLE IF NOT EXISTS "Workspace" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "name" TEXT NOT NULL,
    "slug" TEXT NOT NULL,
    "plan" TEXT NOT NULL DEFAULT 'FREE',
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL
);

-- CreateTable
CREATE TABLE IF NOT EXISTS "User" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "workspaceId" TEXT NOT NULL DEFAULT 'ws_default',
    "email" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "passwordHash" TEXT NOT NULL,
    "role" TEXT NOT NULL DEFAULT 'ADMIN',
    "totpSecret" TEXT,
    "totpEnabled" BOOLEAN NOT NULL DEFAULT false,
    "disabled" BOOLEAN NOT NULL DEFAULT false,
    "tokenVersion" INTEGER NOT NULL DEFAULT 1,
    "recoveryCodesHash" TEXT,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL
);

-- CreateTable
CREATE TABLE IF NOT EXISTS "Target" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "workspaceId" TEXT NOT NULL DEFAULT 'ws_default',
    "name" TEXT NOT NULL,
    "url" TEXT NOT NULL,
    "environment" TEXT NOT NULL DEFAULT 'production',
    "securityScore" INTEGER NOT NULL DEFAULT 100,
    "sslStatus" TEXT NOT NULL DEFAULT 'Valid',
    "lastScannedAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL
);

-- CreateTable
CREATE TABLE IF NOT EXISTS "TargetControlChallenge" (
    "targetId" TEXT NOT NULL PRIMARY KEY,
    "workspaceId" TEXT NOT NULL,
    "url" TEXT NOT NULL,
    "environment" TEXT NOT NULL,
    "hostname" TEXT NOT NULL,
    "nonce" TEXT NOT NULL,
    "issuedAt" DATETIME NOT NULL,
    "expiresAt" DATETIME NOT NULL,
    "observedAt" DATETIME,
    "revokedAt" DATETIME,
    CONSTRAINT "TargetControlChallenge_targetId_fkey" FOREIGN KEY ("targetId") REFERENCES "Target" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateTable
CREATE TABLE IF NOT EXISTS "TargetConsentRecord" (
    "targetId" TEXT NOT NULL PRIMARY KEY,
    "workspaceId" TEXT NOT NULL,
    "url" TEXT NOT NULL,
    "environment" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "ownerReference" TEXT NOT NULL,
    "approvalReference" TEXT NOT NULL,
    "submittedBy" TEXT NOT NULL,
    "submittedAt" DATETIME NOT NULL,
    "expiresAt" DATETIME NOT NULL,
    "reviewedBy" TEXT,
    "reviewedAt" DATETIME,
    "revokedAt" DATETIME,
    CONSTRAINT "TargetConsentRecord_targetId_fkey" FOREIGN KEY ("targetId") REFERENCES "Target" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateTable
CREATE TABLE IF NOT EXISTS "ScanJob" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "targetId" TEXT NOT NULL,
    "profile" TEXT NOT NULL DEFAULT 'OWASP_TOP_10',
    "status" TEXT NOT NULL DEFAULT 'QUEUED',
    "findingsCount" INTEGER NOT NULL DEFAULT 0,
    "durationSec" INTEGER NOT NULL DEFAULT 0,
    "logs" TEXT NOT NULL DEFAULT '[]',
    "startedAt" DATETIME,
    "completedAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "ScanJob_targetId_fkey" FOREIGN KEY ("targetId") REFERENCES "Target" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateTable
CREATE TABLE IF NOT EXISTS "Vulnerability" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "targetId" TEXT NOT NULL,
    "scanJobId" TEXT,
    "title" TEXT NOT NULL,
    "severity" TEXT NOT NULL DEFAULT 'MEDIUM',
    "cveId" TEXT,
    "cweId" TEXT,
    "cvssScore" REAL NOT NULL DEFAULT 5.0,
    "status" TEXT NOT NULL DEFAULT 'OPEN',
    "affectedUrl" TEXT NOT NULL,
    "httpMethod" TEXT NOT NULL DEFAULT 'GET',
    "parameter" TEXT,
    "description" TEXT NOT NULL,
    "proofOfConcept" TEXT,
    "remediation" TEXT,
    "detectedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "resolvedAt" DATETIME,
    CONSTRAINT "Vulnerability_targetId_fkey" FOREIGN KEY ("targetId") REFERENCES "Target" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "Vulnerability_scanJobId_fkey" FOREIGN KEY ("scanJobId") REFERENCES "ScanJob" ("id") ON DELETE SET NULL ON UPDATE CASCADE
);

-- CreateTable
CREATE TABLE IF NOT EXISTS "ComplianceAudit" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "targetId" TEXT NOT NULL,
    "framework" TEXT NOT NULL,
    "scorePercentage" INTEGER NOT NULL DEFAULT 0,
    "passingControls" INTEGER NOT NULL DEFAULT 0,
    "totalControls" INTEGER NOT NULL DEFAULT 10,
    "checklistJson" TEXT NOT NULL DEFAULT '[]',
    "auditedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "ComplianceAudit_targetId_fkey" FOREIGN KEY ("targetId") REFERENCES "Target" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateTable
CREATE TABLE IF NOT EXISTS "ApiKey" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "workspaceId" TEXT NOT NULL DEFAULT 'ws_default',
    "name" TEXT NOT NULL,
    "prefix" TEXT NOT NULL,
    "keyHash" TEXT NOT NULL,
    "role" TEXT NOT NULL DEFAULT 'OPERATOR',
    "expiresAt" DATETIME,
    "lastUsedAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- CreateTable
CREATE TABLE IF NOT EXISTS "RevokedSession" (
    "jti" TEXT NOT NULL PRIMARY KEY,
    "expiresAt" DATETIME NOT NULL,
    "revokedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- CreateTable
CREATE TABLE IF NOT EXISTS "PasswordResetToken" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "userId" TEXT NOT NULL,
    "tokenHash" TEXT NOT NULL,
    "purpose" TEXT NOT NULL DEFAULT 'RESET',
    "expiresAt" DATETIME NOT NULL,
    "usedAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "PasswordResetToken_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateTable
CREATE TABLE IF NOT EXISTS "CustomRule" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "workspaceId" TEXT NOT NULL DEFAULT 'ws_default',
    "name" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "severity" TEXT NOT NULL DEFAULT 'HIGH',
    "matchType" TEXT NOT NULL,
    "targetHeader" TEXT,
    "pattern" TEXT NOT NULL,
    "remediation" TEXT NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL
);

-- CreateTable
CREATE TABLE IF NOT EXISTS "TeamMember" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "name" TEXT NOT NULL,
    "email" TEXT NOT NULL,
    "role" TEXT NOT NULL DEFAULT 'Security Auditor',
    "roleBadge" TEXT NOT NULL DEFAULT 'bg-cyan-500/10 text-cyan-400 border-cyan-500/20',
    "status" TEXT NOT NULL DEFAULT 'Active',
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- CreateTable
CREATE TABLE IF NOT EXISTS "WebhookConfig" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "workspaceId" TEXT NOT NULL DEFAULT 'ws_default',
    "url" TEXT NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "notifyOnCritical" BOOLEAN NOT NULL DEFAULT true,
    "notifyOnHigh" BOOLEAN NOT NULL DEFAULT true,
    "lastDispatchedAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL
);

-- CreateTable
CREATE TABLE IF NOT EXISTS "ScanSchedule" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "workspaceId" TEXT NOT NULL DEFAULT 'ws_default',
    "frequency" TEXT NOT NULL DEFAULT 'daily',
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "lastRunAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL
);

-- CreateTable
CREATE TABLE IF NOT EXISTS "CodeAnalysis" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "workspaceId" TEXT NOT NULL DEFAULT 'ws_default',
    "targetId" TEXT,
    "fileName" TEXT NOT NULL DEFAULT 'source_snippet',
    "language" TEXT NOT NULL DEFAULT 'typescript',
    "linesOfCode" INTEGER NOT NULL DEFAULT 0,
    "cyclomaticComplexity" INTEGER NOT NULL DEFAULT 0,
    "cognitiveComplexity" INTEGER NOT NULL DEFAULT 0,
    "technicalDebtMin" INTEGER NOT NULL DEFAULT 0,
    "qualityGate" TEXT NOT NULL DEFAULT 'PASSED',
    "securityRating" TEXT NOT NULL DEFAULT 'A',
    "reliabilityRating" TEXT NOT NULL DEFAULT 'A',
    "maintainabilityRating" TEXT NOT NULL DEFAULT 'A',
    "hotspotsRating" TEXT NOT NULL DEFAULT 'A',
    "bugsCount" INTEGER NOT NULL DEFAULT 0,
    "vulnsCount" INTEGER NOT NULL DEFAULT 0,
    "smellsCount" INTEGER NOT NULL DEFAULT 0,
    "hotspotsCount" INTEGER NOT NULL DEFAULT 0,
    "issuesJson" TEXT NOT NULL DEFAULT '[]',
    "analyzedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "CodeAnalysis_targetId_fkey" FOREIGN KEY ("targetId") REFERENCES "Target" ("id") ON DELETE SET NULL ON UPDATE CASCADE
);

-- CreateTable
CREATE TABLE IF NOT EXISTS "AuditLog" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "workspaceId" TEXT NOT NULL DEFAULT 'ws_default',
    "actor" TEXT NOT NULL DEFAULT 'System',
    "action" TEXT NOT NULL,
    "targetId" TEXT,
    "targetName" TEXT,
    "severity" TEXT NOT NULL DEFAULT 'INFO',
    "details" TEXT NOT NULL,
    "timestamp" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- CreateTable
CREATE TABLE IF NOT EXISTS "RateLimitRecord" (
    "key" TEXT NOT NULL PRIMARY KEY,
    "count" INTEGER NOT NULL DEFAULT 1,
    "resetAt" DATETIME NOT NULL,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL
);

-- CreateTable
CREATE TABLE IF NOT EXISTS "SonarConfig" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "workspaceId" TEXT NOT NULL DEFAULT 'ws_default',
    "serverUrl" TEXT NOT NULL DEFAULT 'https://sonarcloud.io',
    "token" TEXT NOT NULL DEFAULT '',
    "organization" TEXT,
    "defaultGate" TEXT NOT NULL DEFAULT 'Sonar way',
    "autoSync" BOOLEAN NOT NULL DEFAULT false,
    "lastSyncedAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL
);

-- CreateIndex
CREATE UNIQUE INDEX IF NOT EXISTS "Workspace_slug_key" ON "Workspace"("slug");
CREATE UNIQUE INDEX IF NOT EXISTS "User_email_key" ON "User"("email");
CREATE INDEX IF NOT EXISTS "User_workspaceId_idx" ON "User"("workspaceId");
DROP INDEX IF EXISTS "Target_url_key";
CREATE UNIQUE INDEX IF NOT EXISTS "Target_workspaceId_url_key" ON "Target"("workspaceId", "url");
CREATE INDEX IF NOT EXISTS "Target_workspaceId_idx" ON "Target"("workspaceId");
CREATE INDEX IF NOT EXISTS "Target_workspaceId_lastScannedAt_idx" ON "Target"("workspaceId", "lastScannedAt");
CREATE UNIQUE INDEX IF NOT EXISTS "TeamMember_email_key" ON "TeamMember"("email");
CREATE UNIQUE INDEX IF NOT EXISTS "PasswordResetToken_tokenHash_key" ON "PasswordResetToken"("tokenHash");
CREATE INDEX IF NOT EXISTS "ApiKey_workspaceId_idx" ON "ApiKey"("workspaceId");
CREATE INDEX IF NOT EXISTS "ApiKey_keyHash_idx" ON "ApiKey"("keyHash");
CREATE INDEX IF NOT EXISTS "ApiKey_prefix_idx" ON "ApiKey"("prefix");
CREATE INDEX IF NOT EXISTS "RevokedSession_expiresAt_idx" ON "RevokedSession"("expiresAt");
CREATE INDEX IF NOT EXISTS "PasswordResetToken_userId_idx" ON "PasswordResetToken"("userId");
CREATE INDEX IF NOT EXISTS "PasswordResetToken_expiresAt_idx" ON "PasswordResetToken"("expiresAt");
CREATE INDEX IF NOT EXISTS "ScanJob_targetId_idx" ON "ScanJob"("targetId");
CREATE INDEX IF NOT EXISTS "ScanJob_targetId_createdAt_idx" ON "ScanJob"("targetId", "createdAt");
CREATE INDEX IF NOT EXISTS "ScanJob_status_idx" ON "ScanJob"("status");
CREATE INDEX IF NOT EXISTS "ScanJob_status_createdAt_idx" ON "ScanJob"("status", "createdAt");
CREATE INDEX IF NOT EXISTS "ScanJob_createdAt_idx" ON "ScanJob"("createdAt");
CREATE INDEX IF NOT EXISTS "Vulnerability_targetId_idx" ON "Vulnerability"("targetId");
CREATE INDEX IF NOT EXISTS "Vulnerability_scanJobId_idx" ON "Vulnerability"("scanJobId");
CREATE INDEX IF NOT EXISTS "Vulnerability_targetId_status_idx" ON "Vulnerability"("targetId", "status");
CREATE INDEX IF NOT EXISTS "Vulnerability_severity_idx" ON "Vulnerability"("severity");
CREATE INDEX IF NOT EXISTS "Vulnerability_cvssScore_idx" ON "Vulnerability"("cvssScore");
CREATE INDEX IF NOT EXISTS "Vulnerability_status_idx" ON "Vulnerability"("status");
CREATE INDEX IF NOT EXISTS "Vulnerability_detectedAt_idx" ON "Vulnerability"("detectedAt");
CREATE INDEX IF NOT EXISTS "ComplianceAudit_targetId_idx" ON "ComplianceAudit"("targetId");
CREATE INDEX IF NOT EXISTS "CustomRule_workspaceId_idx" ON "CustomRule"("workspaceId");
CREATE INDEX IF NOT EXISTS "CustomRule_enabled_idx" ON "CustomRule"("enabled");
DELETE FROM "WebhookConfig" WHERE "id" NOT IN (SELECT MIN("id") FROM "WebhookConfig" GROUP BY "workspaceId");
DROP INDEX IF EXISTS "WebhookConfig_workspaceId_idx";
CREATE UNIQUE INDEX IF NOT EXISTS "WebhookConfig_workspaceId_key" ON "WebhookConfig"("workspaceId");
CREATE INDEX IF NOT EXISTS "WebhookConfig_enabled_idx" ON "WebhookConfig"("enabled");
DELETE FROM "ScanSchedule" WHERE "id" NOT IN (SELECT MIN("id") FROM "ScanSchedule" GROUP BY "workspaceId");
DROP INDEX IF EXISTS "ScanSchedule_workspaceId_idx";
CREATE UNIQUE INDEX IF NOT EXISTS "ScanSchedule_workspaceId_key" ON "ScanSchedule"("workspaceId");
CREATE INDEX IF NOT EXISTS "ScanSchedule_enabled_idx" ON "ScanSchedule"("enabled");
CREATE INDEX IF NOT EXISTS "CodeAnalysis_workspaceId_idx" ON "CodeAnalysis"("workspaceId");
CREATE INDEX IF NOT EXISTS "CodeAnalysis_workspaceId_analyzedAt_idx" ON "CodeAnalysis"("workspaceId", "analyzedAt");
CREATE INDEX IF NOT EXISTS "CodeAnalysis_workspaceId_qualityGate_idx" ON "CodeAnalysis"("workspaceId", "qualityGate");
CREATE INDEX IF NOT EXISTS "CodeAnalysis_targetId_idx" ON "CodeAnalysis"("targetId");
CREATE INDEX IF NOT EXISTS "CodeAnalysis_targetId_analyzedAt_idx" ON "CodeAnalysis"("targetId", "analyzedAt");
CREATE INDEX IF NOT EXISTS "CodeAnalysis_analyzedAt_idx" ON "CodeAnalysis"("analyzedAt");
CREATE INDEX IF NOT EXISTS "CodeAnalysis_qualityGate_idx" ON "CodeAnalysis"("qualityGate");
CREATE INDEX IF NOT EXISTS "AuditLog_workspaceId_idx" ON "AuditLog"("workspaceId");
CREATE INDEX IF NOT EXISTS "AuditLog_workspaceId_timestamp_idx" ON "AuditLog"("workspaceId", "timestamp");
CREATE INDEX IF NOT EXISTS "AuditLog_timestamp_idx" ON "AuditLog"("timestamp");
CREATE INDEX IF NOT EXISTS "AuditLog_targetId_idx" ON "AuditLog"("targetId");
CREATE INDEX IF NOT EXISTS "AuditLog_severity_idx" ON "AuditLog"("severity");
CREATE INDEX IF NOT EXISTS "RateLimitRecord_resetAt_idx" ON "RateLimitRecord"("resetAt");
DELETE FROM "SonarConfig" WHERE "id" NOT IN (SELECT MIN("id") FROM "SonarConfig" GROUP BY "workspaceId");
DROP INDEX IF EXISTS "SonarConfig_workspaceId_idx";
CREATE UNIQUE INDEX IF NOT EXISTS "SonarConfig_workspaceId_key" ON "SonarConfig"("workspaceId");

CREATE INDEX IF NOT EXISTS "TargetControlChallenge_workspaceId_idx" ON "TargetControlChallenge"("workspaceId");

CREATE INDEX IF NOT EXISTS "TargetConsentRecord_workspaceId_idx" ON "TargetConsentRecord"("workspaceId");

CREATE TABLE IF NOT EXISTS "PageEvidenceRun" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "workspaceId" TEXT NOT NULL,
    "targetId" TEXT NOT NULL,
    "actorId" TEXT NOT NULL,
    "requestKey" TEXT NOT NULL,
    "fingerprint" TEXT NOT NULL,
    "origin" TEXT NOT NULL,
    "path" TEXT NOT NULL,
    "environment" TEXT NOT NULL,
    "evidence" TEXT NOT NULL,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "PageEvidenceRun_targetId_fkey" FOREIGN KEY ("targetId") REFERENCES "Target" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS "PageEvidenceRun_workspaceId_actorId_requestKey_key" ON "PageEvidenceRun"("workspaceId", "actorId", "requestKey");

CREATE INDEX IF NOT EXISTS "PageEvidenceRun_workspaceId_createdAt_id_idx" ON "PageEvidenceRun"("workspaceId", "createdAt", "id");

CREATE INDEX IF NOT EXISTS "PageEvidenceRun_targetId_path_environment_createdAt_id_idx" ON "PageEvidenceRun"("targetId", "path", "environment", "createdAt", "id");
