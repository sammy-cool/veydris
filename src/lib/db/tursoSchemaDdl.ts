/**
 * Pre-compiled idempotent DDL Schema for Turso (libSQL) automated provisioning.
 * Pure TypeScript constant - zero node:fs / node:path dependencies for safe webpack compilation.
 */
export const TURSO_SCHEMA_STATEMENTS: readonly string[] = [
  "CREATE TABLE IF NOT EXISTS \"User\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"email\" TEXT NOT NULL,\n    \"name\" TEXT NOT NULL,\n    \"passwordHash\" TEXT NOT NULL,\n    \"role\" TEXT NOT NULL DEFAULT 'ADMIN',\n    \"totpSecret\" TEXT,\n    \"totpEnabled\" BOOLEAN NOT NULL DEFAULT false,\n    \"disabled\" BOOLEAN NOT NULL DEFAULT false,\n    \"tokenVersion\" INTEGER NOT NULL DEFAULT 1,\n    \"recoveryCodesHash\" TEXT,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    \"updatedAt\" DATETIME NOT NULL\n)",
  "CREATE TABLE IF NOT EXISTS \"Target\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"name\" TEXT NOT NULL,\n    \"url\" TEXT NOT NULL,\n    \"environment\" TEXT NOT NULL DEFAULT 'production',\n    \"securityScore\" INTEGER NOT NULL DEFAULT 100,\n    \"sslStatus\" TEXT NOT NULL DEFAULT 'Valid',\n    \"lastScannedAt\" DATETIME,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    \"updatedAt\" DATETIME NOT NULL\n)",
  "CREATE TABLE IF NOT EXISTS \"ScanJob\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"targetId\" TEXT NOT NULL,\n    \"profile\" TEXT NOT NULL DEFAULT 'OWASP_TOP_10',\n    \"status\" TEXT NOT NULL DEFAULT 'QUEUED',\n    \"findingsCount\" INTEGER NOT NULL DEFAULT 0,\n    \"durationSec\" INTEGER NOT NULL DEFAULT 0,\n    \"logs\" TEXT NOT NULL DEFAULT '[]',\n    \"startedAt\" DATETIME,\n    \"completedAt\" DATETIME,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    CONSTRAINT \"ScanJob_targetId_fkey\" FOREIGN KEY (\"targetId\") REFERENCES \"Target\" (\"id\") ON DELETE CASCADE ON UPDATE CASCADE\n)",
  "CREATE TABLE IF NOT EXISTS \"Vulnerability\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"targetId\" TEXT NOT NULL,\n    \"scanJobId\" TEXT,\n    \"title\" TEXT NOT NULL,\n    \"severity\" TEXT NOT NULL DEFAULT 'MEDIUM',\n    \"cveId\" TEXT,\n    \"cweId\" TEXT,\n    \"cvssScore\" REAL NOT NULL DEFAULT 5.0,\n    \"status\" TEXT NOT NULL DEFAULT 'OPEN',\n    \"affectedUrl\" TEXT NOT NULL,\n    \"httpMethod\" TEXT NOT NULL DEFAULT 'GET',\n    \"parameter\" TEXT,\n    \"description\" TEXT NOT NULL,\n    \"proofOfConcept\" TEXT,\n    \"remediation\" TEXT,\n    \"detectedAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    \"resolvedAt\" DATETIME,\n    CONSTRAINT \"Vulnerability_targetId_fkey\" FOREIGN KEY (\"targetId\") REFERENCES \"Target\" (\"id\") ON DELETE CASCADE ON UPDATE CASCADE,\n    CONSTRAINT \"Vulnerability_scanJobId_fkey\" FOREIGN KEY (\"scanJobId\") REFERENCES \"ScanJob\" (\"id\") ON DELETE SET NULL ON UPDATE CASCADE\n)",
  "CREATE TABLE IF NOT EXISTS \"ComplianceAudit\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"targetId\" TEXT NOT NULL,\n    \"framework\" TEXT NOT NULL,\n    \"scorePercentage\" INTEGER NOT NULL DEFAULT 0,\n    \"passingControls\" INTEGER NOT NULL DEFAULT 0,\n    \"totalControls\" INTEGER NOT NULL DEFAULT 10,\n    \"checklistJson\" TEXT NOT NULL DEFAULT '[]',\n    \"auditedAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    CONSTRAINT \"ComplianceAudit_targetId_fkey\" FOREIGN KEY (\"targetId\") REFERENCES \"Target\" (\"id\") ON DELETE CASCADE ON UPDATE CASCADE\n)",
  "CREATE TABLE IF NOT EXISTS \"ApiKey\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"name\" TEXT NOT NULL,\n    \"prefix\" TEXT NOT NULL,\n    \"keyHash\" TEXT NOT NULL,\n    \"role\" TEXT NOT NULL DEFAULT 'OPERATOR',\n    \"expiresAt\" DATETIME,\n    \"lastUsedAt\" DATETIME,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP\n)",
  "CREATE TABLE IF NOT EXISTS \"RevokedSession\" (\n    \"jti\" TEXT NOT NULL PRIMARY KEY,\n    \"expiresAt\" DATETIME NOT NULL,\n    \"revokedAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP\n)",
  "CREATE TABLE IF NOT EXISTS \"PasswordResetToken\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"userId\" TEXT NOT NULL,\n    \"tokenHash\" TEXT NOT NULL,\n    \"purpose\" TEXT NOT NULL DEFAULT 'RESET',\n    \"expiresAt\" DATETIME NOT NULL,\n    \"usedAt\" DATETIME,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    CONSTRAINT \"PasswordResetToken_userId_fkey\" FOREIGN KEY (\"userId\") REFERENCES \"User\" (\"id\") ON DELETE CASCADE ON UPDATE CASCADE\n)",
  "CREATE TABLE IF NOT EXISTS \"CustomRule\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"name\" TEXT NOT NULL,\n    \"description\" TEXT NOT NULL,\n    \"severity\" TEXT NOT NULL DEFAULT 'HIGH',\n    \"matchType\" TEXT NOT NULL,\n    \"targetHeader\" TEXT,\n    \"pattern\" TEXT NOT NULL,\n    \"remediation\" TEXT NOT NULL,\n    \"enabled\" BOOLEAN NOT NULL DEFAULT true,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    \"updatedAt\" DATETIME NOT NULL\n)",
  "CREATE TABLE IF NOT EXISTS \"TeamMember\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"name\" TEXT NOT NULL,\n    \"email\" TEXT NOT NULL,\n    \"role\" TEXT NOT NULL DEFAULT 'Security Auditor',\n    \"roleBadge\" TEXT NOT NULL DEFAULT 'bg-cyan-500/10 text-cyan-400 border-cyan-500/20',\n    \"status\" TEXT NOT NULL DEFAULT 'Active',\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP\n)",
  "CREATE TABLE IF NOT EXISTS \"WebhookConfig\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"url\" TEXT NOT NULL,\n    \"enabled\" BOOLEAN NOT NULL DEFAULT true,\n    \"notifyOnCritical\" BOOLEAN NOT NULL DEFAULT true,\n    \"notifyOnHigh\" BOOLEAN NOT NULL DEFAULT true,\n    \"lastDispatchedAt\" DATETIME,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    \"updatedAt\" DATETIME NOT NULL\n)",
  "CREATE TABLE IF NOT EXISTS \"ScanSchedule\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"frequency\" TEXT NOT NULL DEFAULT 'daily',\n    \"enabled\" BOOLEAN NOT NULL DEFAULT true,\n    \"lastRunAt\" DATETIME,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    \"updatedAt\" DATETIME NOT NULL\n)",
  "CREATE TABLE IF NOT EXISTS \"CodeAnalysis\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"targetId\" TEXT,\n    \"fileName\" TEXT NOT NULL DEFAULT 'source_snippet',\n    \"language\" TEXT NOT NULL DEFAULT 'typescript',\n    \"linesOfCode\" INTEGER NOT NULL DEFAULT 0,\n    \"cyclomaticComplexity\" INTEGER NOT NULL DEFAULT 0,\n    \"cognitiveComplexity\" INTEGER NOT NULL DEFAULT 0,\n    \"technicalDebtMin\" INTEGER NOT NULL DEFAULT 0,\n    \"qualityGate\" TEXT NOT NULL DEFAULT 'PASSED',\n    \"securityRating\" TEXT NOT NULL DEFAULT 'A',\n    \"reliabilityRating\" TEXT NOT NULL DEFAULT 'A',\n    \"maintainabilityRating\" TEXT NOT NULL DEFAULT 'A',\n    \"hotspotsRating\" TEXT NOT NULL DEFAULT 'A',\n    \"bugsCount\" INTEGER NOT NULL DEFAULT 0,\n    \"vulnsCount\" INTEGER NOT NULL DEFAULT 0,\n    \"smellsCount\" INTEGER NOT NULL DEFAULT 0,\n    \"hotspotsCount\" INTEGER NOT NULL DEFAULT 0,\n    \"issuesJson\" TEXT NOT NULL DEFAULT '[]',\n    \"analyzedAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    CONSTRAINT \"CodeAnalysis_targetId_fkey\" FOREIGN KEY (\"targetId\") REFERENCES \"Target\" (\"id\") ON DELETE SET NULL ON UPDATE CASCADE\n)",
  "CREATE TABLE IF NOT EXISTS \"AuditLog\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"actor\" TEXT NOT NULL DEFAULT 'System',\n    \"action\" TEXT NOT NULL,\n    \"targetId\" TEXT,\n    \"targetName\" TEXT,\n    \"severity\" TEXT NOT NULL DEFAULT 'INFO',\n    \"details\" TEXT NOT NULL,\n    \"timestamp\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP\n)",
  "CREATE TABLE IF NOT EXISTS \"RateLimitRecord\" (\n    \"key\" TEXT NOT NULL PRIMARY KEY,\n    \"count\" INTEGER NOT NULL DEFAULT 1,\n    \"resetAt\" DATETIME NOT NULL,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    \"updatedAt\" DATETIME NOT NULL\n)",
  "CREATE TABLE IF NOT EXISTS \"SonarConfig\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"serverUrl\" TEXT NOT NULL DEFAULT 'https://sonarcloud.io',\n    \"token\" TEXT NOT NULL DEFAULT '',\n    \"organization\" TEXT,\n    \"defaultGate\" TEXT NOT NULL DEFAULT 'Sonar way',\n    \"autoSync\" BOOLEAN NOT NULL DEFAULT false,\n    \"lastSyncedAt\" DATETIME,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    \"updatedAt\" DATETIME NOT NULL\n)",
  "CREATE UNIQUE INDEX IF NOT EXISTS \"User_email_key\" ON \"User\"(\"email\")",
  "CREATE UNIQUE INDEX IF NOT EXISTS \"Target_url_key\" ON \"Target\"(\"url\")",
  "CREATE UNIQUE INDEX IF NOT EXISTS \"TeamMember_email_key\" ON \"TeamMember\"(\"email\")",
  "CREATE UNIQUE INDEX IF NOT EXISTS \"PasswordResetToken_tokenHash_key\" ON \"PasswordResetToken\"(\"tokenHash\")",
  "CREATE INDEX IF NOT EXISTS \"ApiKey_keyHash_idx\" ON \"ApiKey\"(\"keyHash\")",
  "CREATE INDEX IF NOT EXISTS \"ApiKey_prefix_idx\" ON \"ApiKey\"(\"prefix\")",
  "CREATE INDEX IF NOT EXISTS \"RevokedSession_expiresAt_idx\" ON \"RevokedSession\"(\"expiresAt\")",
  "CREATE INDEX IF NOT EXISTS \"PasswordResetToken_userId_idx\" ON \"PasswordResetToken\"(\"userId\")",
  "CREATE INDEX IF NOT EXISTS \"PasswordResetToken_expiresAt_idx\" ON \"PasswordResetToken\"(\"expiresAt\")",
  "CREATE INDEX IF NOT EXISTS \"ScanJob_targetId_idx\" ON \"ScanJob\"(\"targetId\")",
  "CREATE INDEX IF NOT EXISTS \"ScanJob_status_idx\" ON \"ScanJob\"(\"status\")",
  "CREATE INDEX IF NOT EXISTS \"ScanJob_createdAt_idx\" ON \"ScanJob\"(\"createdAt\")",
  "CREATE INDEX IF NOT EXISTS \"Vulnerability_targetId_idx\" ON \"Vulnerability\"(\"targetId\")",
  "CREATE INDEX IF NOT EXISTS \"Vulnerability_scanJobId_idx\" ON \"Vulnerability\"(\"scanJobId\")",
  "CREATE INDEX IF NOT EXISTS \"Vulnerability_targetId_status_idx\" ON \"Vulnerability\"(\"targetId\", \"status\")",
  "CREATE INDEX IF NOT EXISTS \"Vulnerability_severity_idx\" ON \"Vulnerability\"(\"severity\")",
  "CREATE INDEX IF NOT EXISTS \"Vulnerability_status_idx\" ON \"Vulnerability\"(\"status\")",
  "CREATE INDEX IF NOT EXISTS \"Vulnerability_detectedAt_idx\" ON \"Vulnerability\"(\"detectedAt\")",
  "CREATE INDEX IF NOT EXISTS \"ComplianceAudit_targetId_idx\" ON \"ComplianceAudit\"(\"targetId\")",
  "CREATE INDEX IF NOT EXISTS \"CustomRule_enabled_idx\" ON \"CustomRule\"(\"enabled\")",
  "CREATE INDEX IF NOT EXISTS \"WebhookConfig_enabled_idx\" ON \"WebhookConfig\"(\"enabled\")",
  "CREATE INDEX IF NOT EXISTS \"CodeAnalysis_targetId_idx\" ON \"CodeAnalysis\"(\"targetId\")",
  "CREATE INDEX IF NOT EXISTS \"CodeAnalysis_analyzedAt_idx\" ON \"CodeAnalysis\"(\"analyzedAt\")",
  "CREATE INDEX IF NOT EXISTS \"CodeAnalysis_qualityGate_idx\" ON \"CodeAnalysis\"(\"qualityGate\")",
  "CREATE INDEX IF NOT EXISTS \"AuditLog_timestamp_idx\" ON \"AuditLog\"(\"timestamp\")",
  "CREATE INDEX IF NOT EXISTS \"AuditLog_targetId_idx\" ON \"AuditLog\"(\"targetId\")",
  "CREATE INDEX IF NOT EXISTS \"AuditLog_severity_idx\" ON \"AuditLog\"(\"severity\")",
  "CREATE INDEX IF NOT EXISTS \"RateLimitRecord_resetAt_idx\" ON \"RateLimitRecord\"(\"resetAt\")"
] as const;

export const TURSO_COLUMN_MIGRATIONS: ReadonlyArray<{
  table: string;
  column: string;
  ddl: string;
}> = [
  {
    table: "User",
    column: "disabled",
    ddl: "ALTER TABLE \"User\" ADD COLUMN \"disabled\" BOOLEAN NOT NULL DEFAULT false",
  },
  {
    table: "User",
    column: "tokenVersion",
    ddl: "ALTER TABLE \"User\" ADD COLUMN \"tokenVersion\" INTEGER NOT NULL DEFAULT 1",
  },
  {
    table: "User",
    column: "recoveryCodesHash",
    ddl: "ALTER TABLE \"User\" ADD COLUMN \"recoveryCodesHash\" TEXT",
  },
  {
    table: "ApiKey",
    column: "role",
    ddl: "ALTER TABLE \"ApiKey\" ADD COLUMN \"role\" TEXT NOT NULL DEFAULT 'OPERATOR'",
  },
  {
    table: "ApiKey",
    column: "expiresAt",
    ddl: "ALTER TABLE \"ApiKey\" ADD COLUMN \"expiresAt\" DATETIME",
  },
] as const;
