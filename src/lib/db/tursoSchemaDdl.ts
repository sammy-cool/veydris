/**
 * Pre-compiled idempotent DDL Schema for Turso (libSQL) automated provisioning.
 * Pure TypeScript constant - zero node:fs / node:path dependencies for safe webpack compilation.
 */
export const TURSO_TABLE_STATEMENTS: readonly string[] = [
  "CREATE TABLE IF NOT EXISTS \"PageEvidenceRun\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"workspaceId\" TEXT NOT NULL,\n    \"targetId\" TEXT NOT NULL,\n    \"actorId\" TEXT NOT NULL,\n    \"requestKey\" TEXT NOT NULL,\n    \"fingerprint\" TEXT NOT NULL,\n    \"origin\" TEXT NOT NULL,\n    \"path\" TEXT NOT NULL,\n    \"environment\" TEXT NOT NULL,\n    \"evidence\" TEXT NOT NULL,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    CONSTRAINT \"PageEvidenceRun_targetId_fkey\" FOREIGN KEY (\"targetId\") REFERENCES \"Target\" (\"id\") ON DELETE CASCADE ON UPDATE CASCADE\n)",
  "CREATE TABLE IF NOT EXISTS \"Workspace\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"name\" TEXT NOT NULL,\n    \"slug\" TEXT NOT NULL,\n    \"plan\" TEXT NOT NULL DEFAULT 'FREE',\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    \"updatedAt\" DATETIME NOT NULL\n)",
  "CREATE TABLE IF NOT EXISTS \"User\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"workspaceId\" TEXT NOT NULL DEFAULT 'ws_default',\n    \"email\" TEXT NOT NULL,\n    \"name\" TEXT NOT NULL,\n    \"passwordHash\" TEXT NOT NULL,\n    \"role\" TEXT NOT NULL DEFAULT 'ADMIN',\n    \"totpSecret\" TEXT,\n    \"totpEnabled\" BOOLEAN NOT NULL DEFAULT false,\n    \"disabled\" BOOLEAN NOT NULL DEFAULT false,\n    \"tokenVersion\" INTEGER NOT NULL DEFAULT 1,\n    \"recoveryCodesHash\" TEXT,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    \"updatedAt\" DATETIME NOT NULL\n)",
  "CREATE TABLE IF NOT EXISTS \"Target\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"workspaceId\" TEXT NOT NULL DEFAULT 'ws_default',\n    \"name\" TEXT NOT NULL,\n    \"url\" TEXT NOT NULL,\n    \"environment\" TEXT NOT NULL DEFAULT 'production',\n    \"securityScore\" INTEGER NOT NULL DEFAULT 100,\n    \"sslStatus\" TEXT NOT NULL DEFAULT 'Valid',\n    \"lastScannedAt\" DATETIME,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    \"updatedAt\" DATETIME NOT NULL\n)",
  "CREATE TABLE IF NOT EXISTS \"TargetControlChallenge\" (\n    \"targetId\" TEXT NOT NULL PRIMARY KEY,\n    \"workspaceId\" TEXT NOT NULL,\n    \"url\" TEXT NOT NULL,\n    \"environment\" TEXT NOT NULL,\n    \"hostname\" TEXT NOT NULL,\n    \"nonce\" TEXT NOT NULL,\n    \"issuedAt\" DATETIME NOT NULL,\n    \"expiresAt\" DATETIME NOT NULL,\n    \"observedAt\" DATETIME,\n    \"revokedAt\" DATETIME,\n    CONSTRAINT \"TargetControlChallenge_targetId_fkey\" FOREIGN KEY (\"targetId\") REFERENCES \"Target\" (\"id\") ON DELETE CASCADE ON UPDATE CASCADE\n)",
  "CREATE TABLE IF NOT EXISTS \"TargetConsentRecord\" (\n    \"targetId\" TEXT NOT NULL PRIMARY KEY,\n    \"workspaceId\" TEXT NOT NULL,\n    \"url\" TEXT NOT NULL,\n    \"environment\" TEXT NOT NULL,\n    \"version\" TEXT NOT NULL,\n    \"ownerReference\" TEXT NOT NULL,\n    \"approvalReference\" TEXT NOT NULL,\n    \"submittedBy\" TEXT NOT NULL,\n    \"submittedAt\" DATETIME NOT NULL,\n    \"expiresAt\" DATETIME NOT NULL,\n    \"reviewedBy\" TEXT,\n    \"reviewedAt\" DATETIME,\n    \"revokedAt\" DATETIME,\n    CONSTRAINT \"TargetConsentRecord_targetId_fkey\" FOREIGN KEY (\"targetId\") REFERENCES \"Target\" (\"id\") ON DELETE CASCADE ON UPDATE CASCADE\n)",
  "CREATE TABLE IF NOT EXISTS \"ScanJob\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"targetId\" TEXT NOT NULL,\n    \"profile\" TEXT NOT NULL DEFAULT 'OWASP_TOP_10',\n    \"status\" TEXT NOT NULL DEFAULT 'QUEUED',\n    \"findingsCount\" INTEGER NOT NULL DEFAULT 0,\n    \"durationSec\" INTEGER NOT NULL DEFAULT 0,\n    \"logs\" TEXT NOT NULL DEFAULT '[]',\n    \"startedAt\" DATETIME,\n    \"completedAt\" DATETIME,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    CONSTRAINT \"ScanJob_targetId_fkey\" FOREIGN KEY (\"targetId\") REFERENCES \"Target\" (\"id\") ON DELETE CASCADE ON UPDATE CASCADE\n)",
  "CREATE TABLE IF NOT EXISTS \"Vulnerability\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"targetId\" TEXT NOT NULL,\n    \"scanJobId\" TEXT,\n    \"title\" TEXT NOT NULL,\n    \"severity\" TEXT NOT NULL DEFAULT 'MEDIUM',\n    \"cveId\" TEXT,\n    \"cweId\" TEXT,\n    \"cvssScore\" REAL NOT NULL DEFAULT 5.0,\n    \"status\" TEXT NOT NULL DEFAULT 'OPEN',\n    \"affectedUrl\" TEXT NOT NULL,\n    \"httpMethod\" TEXT NOT NULL DEFAULT 'GET',\n    \"parameter\" TEXT,\n    \"description\" TEXT NOT NULL,\n    \"proofOfConcept\" TEXT,\n    \"remediation\" TEXT,\n    \"detectedAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    \"resolvedAt\" DATETIME,\n    CONSTRAINT \"Vulnerability_targetId_fkey\" FOREIGN KEY (\"targetId\") REFERENCES \"Target\" (\"id\") ON DELETE CASCADE ON UPDATE CASCADE,\n    CONSTRAINT \"Vulnerability_scanJobId_fkey\" FOREIGN KEY (\"scanJobId\") REFERENCES \"ScanJob\" (\"id\") ON DELETE SET NULL ON UPDATE CASCADE\n)",
  "CREATE TABLE IF NOT EXISTS \"ComplianceAudit\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"targetId\" TEXT NOT NULL,\n    \"framework\" TEXT NOT NULL,\n    \"scorePercentage\" INTEGER NOT NULL DEFAULT 0,\n    \"passingControls\" INTEGER NOT NULL DEFAULT 0,\n    \"totalControls\" INTEGER NOT NULL DEFAULT 10,\n    \"checklistJson\" TEXT NOT NULL DEFAULT '[]',\n    \"auditedAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    CONSTRAINT \"ComplianceAudit_targetId_fkey\" FOREIGN KEY (\"targetId\") REFERENCES \"Target\" (\"id\") ON DELETE CASCADE ON UPDATE CASCADE\n)",
  "CREATE TABLE IF NOT EXISTS \"ApiKey\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"workspaceId\" TEXT NOT NULL DEFAULT 'ws_default',\n    \"name\" TEXT NOT NULL,\n    \"prefix\" TEXT NOT NULL,\n    \"keyHash\" TEXT NOT NULL,\n    \"role\" TEXT NOT NULL DEFAULT 'OPERATOR',\n    \"expiresAt\" DATETIME,\n    \"lastUsedAt\" DATETIME,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP\n)",
  "CREATE TABLE IF NOT EXISTS \"RevokedSession\" (\n    \"jti\" TEXT NOT NULL PRIMARY KEY,\n    \"expiresAt\" DATETIME NOT NULL,\n    \"revokedAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP\n)",
  "CREATE TABLE IF NOT EXISTS \"PasswordResetToken\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"userId\" TEXT NOT NULL,\n    \"tokenHash\" TEXT NOT NULL,\n    \"purpose\" TEXT NOT NULL DEFAULT 'RESET',\n    \"expiresAt\" DATETIME NOT NULL,\n    \"usedAt\" DATETIME,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    CONSTRAINT \"PasswordResetToken_userId_fkey\" FOREIGN KEY (\"userId\") REFERENCES \"User\" (\"id\") ON DELETE CASCADE ON UPDATE CASCADE\n)",
  "CREATE TABLE IF NOT EXISTS \"CustomRule\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"workspaceId\" TEXT NOT NULL DEFAULT 'ws_default',\n    \"name\" TEXT NOT NULL,\n    \"description\" TEXT NOT NULL,\n    \"severity\" TEXT NOT NULL DEFAULT 'HIGH',\n    \"matchType\" TEXT NOT NULL,\n    \"targetHeader\" TEXT,\n    \"pattern\" TEXT NOT NULL,\n    \"remediation\" TEXT NOT NULL,\n    \"enabled\" BOOLEAN NOT NULL DEFAULT true,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    \"updatedAt\" DATETIME NOT NULL\n)",
  "CREATE TABLE IF NOT EXISTS \"TeamMember\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"name\" TEXT NOT NULL,\n    \"email\" TEXT NOT NULL,\n    \"role\" TEXT NOT NULL DEFAULT 'Security Auditor',\n    \"roleBadge\" TEXT NOT NULL DEFAULT 'bg-cyan-500/10 text-cyan-400 border-cyan-500/20',\n    \"status\" TEXT NOT NULL DEFAULT 'Active',\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP\n)",
  "CREATE TABLE IF NOT EXISTS \"WebhookConfig\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"workspaceId\" TEXT NOT NULL DEFAULT 'ws_default',\n    \"url\" TEXT NOT NULL,\n    \"enabled\" BOOLEAN NOT NULL DEFAULT true,\n    \"notifyOnCritical\" BOOLEAN NOT NULL DEFAULT true,\n    \"notifyOnHigh\" BOOLEAN NOT NULL DEFAULT true,\n    \"lastDispatchedAt\" DATETIME,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    \"updatedAt\" DATETIME NOT NULL\n)",
  "CREATE TABLE IF NOT EXISTS \"ScanSchedule\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"workspaceId\" TEXT NOT NULL DEFAULT 'ws_default',\n    \"frequency\" TEXT NOT NULL DEFAULT 'daily',\n    \"enabled\" BOOLEAN NOT NULL DEFAULT true,\n    \"lastRunAt\" DATETIME,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    \"updatedAt\" DATETIME NOT NULL\n)",
  "CREATE TABLE IF NOT EXISTS \"CodeAnalysis\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"workspaceId\" TEXT NOT NULL DEFAULT 'ws_default',\n    \"targetId\" TEXT,\n    \"fileName\" TEXT NOT NULL DEFAULT 'source_snippet',\n    \"language\" TEXT NOT NULL DEFAULT 'typescript',\n    \"linesOfCode\" INTEGER NOT NULL DEFAULT 0,\n    \"cyclomaticComplexity\" INTEGER NOT NULL DEFAULT 0,\n    \"cognitiveComplexity\" INTEGER NOT NULL DEFAULT 0,\n    \"technicalDebtMin\" INTEGER NOT NULL DEFAULT 0,\n    \"qualityGate\" TEXT NOT NULL DEFAULT 'PASSED',\n    \"securityRating\" TEXT NOT NULL DEFAULT 'A',\n    \"reliabilityRating\" TEXT NOT NULL DEFAULT 'A',\n    \"maintainabilityRating\" TEXT NOT NULL DEFAULT 'A',\n    \"hotspotsRating\" TEXT NOT NULL DEFAULT 'A',\n    \"bugsCount\" INTEGER NOT NULL DEFAULT 0,\n    \"vulnsCount\" INTEGER NOT NULL DEFAULT 0,\n    \"smellsCount\" INTEGER NOT NULL DEFAULT 0,\n    \"hotspotsCount\" INTEGER NOT NULL DEFAULT 0,\n    \"issuesJson\" TEXT NOT NULL DEFAULT '[]',\n    \"analyzedAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    CONSTRAINT \"CodeAnalysis_targetId_fkey\" FOREIGN KEY (\"targetId\") REFERENCES \"Target\" (\"id\") ON DELETE SET NULL ON UPDATE CASCADE\n)",
  "CREATE TABLE IF NOT EXISTS \"AuditLog\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"workspaceId\" TEXT NOT NULL DEFAULT 'ws_default',\n    \"actor\" TEXT NOT NULL DEFAULT 'System',\n    \"action\" TEXT NOT NULL,\n    \"targetId\" TEXT,\n    \"targetName\" TEXT,\n    \"severity\" TEXT NOT NULL DEFAULT 'INFO',\n    \"details\" TEXT NOT NULL,\n    \"timestamp\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP\n)",
  "CREATE TABLE IF NOT EXISTS \"RateLimitRecord\" (\n    \"key\" TEXT NOT NULL PRIMARY KEY,\n    \"count\" INTEGER NOT NULL DEFAULT 1,\n    \"resetAt\" DATETIME NOT NULL,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    \"updatedAt\" DATETIME NOT NULL\n)",
  "CREATE TABLE IF NOT EXISTS \"SonarConfig\" (\n    \"id\" TEXT NOT NULL PRIMARY KEY,\n    \"workspaceId\" TEXT NOT NULL DEFAULT 'ws_default',\n    \"serverUrl\" TEXT NOT NULL DEFAULT 'https://sonarcloud.io',\n    \"token\" TEXT NOT NULL DEFAULT '',\n    \"organization\" TEXT,\n    \"defaultGate\" TEXT NOT NULL DEFAULT 'Sonar way',\n    \"autoSync\" BOOLEAN NOT NULL DEFAULT false,\n    \"lastSyncedAt\" DATETIME,\n    \"createdAt\" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,\n    \"updatedAt\" DATETIME NOT NULL\n)"
] as const;

export const TURSO_MIGRATED_TABLES: readonly string[] = [
  "User",
  "Target",
  "ApiKey",
  "CustomRule",
  "WebhookConfig",
  "ScanSchedule",
  "CodeAnalysis",
  "AuditLog",
  "SonarConfig",
] as const;

export const TURSO_COLUMN_MIGRATIONS: ReadonlyArray<{
  table: string;
  column: string;
  ddl: string;
}> = [
  {
    table: "User",
    column: "workspaceId",
    ddl: "ALTER TABLE \"User\" ADD COLUMN \"workspaceId\" TEXT NOT NULL DEFAULT 'ws_default'",
  },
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
    table: "Target",
    column: "workspaceId",
    ddl: "ALTER TABLE \"Target\" ADD COLUMN \"workspaceId\" TEXT NOT NULL DEFAULT 'ws_default'",
  },
  {
    table: "ApiKey",
    column: "workspaceId",
    ddl: "ALTER TABLE \"ApiKey\" ADD COLUMN \"workspaceId\" TEXT NOT NULL DEFAULT 'ws_default'",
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
  {
    table: "CustomRule",
    column: "workspaceId",
    ddl: "ALTER TABLE \"CustomRule\" ADD COLUMN \"workspaceId\" TEXT NOT NULL DEFAULT 'ws_default'",
  },
  {
    table: "WebhookConfig",
    column: "workspaceId",
    ddl: "ALTER TABLE \"WebhookConfig\" ADD COLUMN \"workspaceId\" TEXT NOT NULL DEFAULT 'ws_default'",
  },
  {
    table: "ScanSchedule",
    column: "workspaceId",
    ddl: "ALTER TABLE \"ScanSchedule\" ADD COLUMN \"workspaceId\" TEXT NOT NULL DEFAULT 'ws_default'",
  },
  {
    table: "CodeAnalysis",
    column: "workspaceId",
    ddl: "ALTER TABLE \"CodeAnalysis\" ADD COLUMN \"workspaceId\" TEXT NOT NULL DEFAULT 'ws_default'",
  },
  {
    table: "AuditLog",
    column: "workspaceId",
    ddl: "ALTER TABLE \"AuditLog\" ADD COLUMN \"workspaceId\" TEXT NOT NULL DEFAULT 'ws_default'",
  },
  {
    table: "SonarConfig",
    column: "workspaceId",
    ddl: "ALTER TABLE \"SonarConfig\" ADD COLUMN \"workspaceId\" TEXT NOT NULL DEFAULT 'ws_default'",
  },
] as const;

export const TURSO_INDEX_STATEMENTS: readonly string[] = [
  "CREATE UNIQUE INDEX IF NOT EXISTS \"PageEvidenceRun_workspaceId_actorId_requestKey_key\" ON \"PageEvidenceRun\"(\"workspaceId\", \"actorId\", \"requestKey\")",
  "CREATE INDEX IF NOT EXISTS \"PageEvidenceRun_workspaceId_createdAt_id_idx\" ON \"PageEvidenceRun\"(\"workspaceId\", \"createdAt\", \"id\")",
  "CREATE INDEX IF NOT EXISTS \"PageEvidenceRun_targetId_path_environment_createdAt_id_idx\" ON \"PageEvidenceRun\"(\"targetId\", \"path\", \"environment\", \"createdAt\", \"id\")",
  "CREATE INDEX IF NOT EXISTS \"TargetControlChallenge_workspaceId_idx\" ON \"TargetControlChallenge\"(\"workspaceId\")",
  "CREATE INDEX IF NOT EXISTS \"TargetConsentRecord_workspaceId_idx\" ON \"TargetConsentRecord\"(\"workspaceId\")",
  "CREATE UNIQUE INDEX IF NOT EXISTS \"Workspace_slug_key\" ON \"Workspace\"(\"slug\")",
  "CREATE UNIQUE INDEX IF NOT EXISTS \"User_email_key\" ON \"User\"(\"email\")",
  "CREATE INDEX IF NOT EXISTS \"User_workspaceId_idx\" ON \"User\"(\"workspaceId\")",
  "DROP INDEX IF EXISTS \"Target_url_key\"",
  "CREATE UNIQUE INDEX IF NOT EXISTS \"Target_workspaceId_url_key\" ON \"Target\"(\"workspaceId\", \"url\")",
  "CREATE INDEX IF NOT EXISTS \"Target_workspaceId_idx\" ON \"Target\"(\"workspaceId\")",
  "CREATE INDEX IF NOT EXISTS \"Target_workspaceId_lastScannedAt_idx\" ON \"Target\"(\"workspaceId\", \"lastScannedAt\")",
  "CREATE UNIQUE INDEX IF NOT EXISTS \"TeamMember_email_key\" ON \"TeamMember\"(\"email\")",
  "CREATE UNIQUE INDEX IF NOT EXISTS \"PasswordResetToken_tokenHash_key\" ON \"PasswordResetToken\"(\"tokenHash\")",
  "CREATE INDEX IF NOT EXISTS \"ApiKey_workspaceId_idx\" ON \"ApiKey\"(\"workspaceId\")",
  "CREATE INDEX IF NOT EXISTS \"ApiKey_keyHash_idx\" ON \"ApiKey\"(\"keyHash\")",
  "CREATE INDEX IF NOT EXISTS \"ApiKey_prefix_idx\" ON \"ApiKey\"(\"prefix\")",
  "CREATE INDEX IF NOT EXISTS \"RevokedSession_expiresAt_idx\" ON \"RevokedSession\"(\"expiresAt\")",
  "CREATE INDEX IF NOT EXISTS \"PasswordResetToken_userId_idx\" ON \"PasswordResetToken\"(\"userId\")",
  "CREATE INDEX IF NOT EXISTS \"PasswordResetToken_expiresAt_idx\" ON \"PasswordResetToken\"(\"expiresAt\")",
  "CREATE INDEX IF NOT EXISTS \"ScanJob_targetId_idx\" ON \"ScanJob\"(\"targetId\")",
  "CREATE INDEX IF NOT EXISTS \"ScanJob_targetId_createdAt_idx\" ON \"ScanJob\"(\"targetId\", \"createdAt\")",
  "CREATE INDEX IF NOT EXISTS \"ScanJob_status_idx\" ON \"ScanJob\"(\"status\")",
  "CREATE INDEX IF NOT EXISTS \"ScanJob_status_createdAt_idx\" ON \"ScanJob\"(\"status\", \"createdAt\")",
  "CREATE INDEX IF NOT EXISTS \"ScanJob_createdAt_idx\" ON \"ScanJob\"(\"createdAt\")",
  "CREATE INDEX IF NOT EXISTS \"Vulnerability_targetId_idx\" ON \"Vulnerability\"(\"targetId\")",
  "CREATE INDEX IF NOT EXISTS \"Vulnerability_scanJobId_idx\" ON \"Vulnerability\"(\"scanJobId\")",
  "CREATE INDEX IF NOT EXISTS \"Vulnerability_targetId_status_idx\" ON \"Vulnerability\"(\"targetId\", \"status\")",
  "CREATE INDEX IF NOT EXISTS \"Vulnerability_severity_idx\" ON \"Vulnerability\"(\"severity\")",
  "CREATE INDEX IF NOT EXISTS \"Vulnerability_cvssScore_idx\" ON \"Vulnerability\"(\"cvssScore\")",
  "CREATE INDEX IF NOT EXISTS \"Vulnerability_status_idx\" ON \"Vulnerability\"(\"status\")",
  "CREATE INDEX IF NOT EXISTS \"Vulnerability_detectedAt_idx\" ON \"Vulnerability\"(\"detectedAt\")",
  "CREATE INDEX IF NOT EXISTS \"ComplianceAudit_targetId_idx\" ON \"ComplianceAudit\"(\"targetId\")",
  "CREATE INDEX IF NOT EXISTS \"CustomRule_workspaceId_idx\" ON \"CustomRule\"(\"workspaceId\")",
  "CREATE INDEX IF NOT EXISTS \"CustomRule_enabled_idx\" ON \"CustomRule\"(\"enabled\")",
  "DELETE FROM \"WebhookConfig\" WHERE \"id\" NOT IN (SELECT MIN(\"id\") FROM \"WebhookConfig\" GROUP BY \"workspaceId\")",
  "DROP INDEX IF EXISTS \"WebhookConfig_workspaceId_idx\"",
  "CREATE UNIQUE INDEX IF NOT EXISTS \"WebhookConfig_workspaceId_key\" ON \"WebhookConfig\"(\"workspaceId\")",
  "CREATE INDEX IF NOT EXISTS \"WebhookConfig_enabled_idx\" ON \"WebhookConfig\"(\"enabled\")",
  "DELETE FROM \"ScanSchedule\" WHERE \"id\" NOT IN (SELECT MIN(\"id\") FROM \"ScanSchedule\" GROUP BY \"workspaceId\")",
  "DROP INDEX IF EXISTS \"ScanSchedule_workspaceId_idx\"",
  "CREATE UNIQUE INDEX IF NOT EXISTS \"ScanSchedule_workspaceId_key\" ON \"ScanSchedule\"(\"workspaceId\")",
  "CREATE INDEX IF NOT EXISTS \"ScanSchedule_enabled_idx\" ON \"ScanSchedule\"(\"enabled\")",
  "CREATE INDEX IF NOT EXISTS \"CodeAnalysis_workspaceId_idx\" ON \"CodeAnalysis\"(\"workspaceId\")",
  "CREATE INDEX IF NOT EXISTS \"CodeAnalysis_workspaceId_analyzedAt_idx\" ON \"CodeAnalysis\"(\"workspaceId\", \"analyzedAt\")",
  "CREATE INDEX IF NOT EXISTS \"CodeAnalysis_workspaceId_qualityGate_idx\" ON \"CodeAnalysis\"(\"workspaceId\", \"qualityGate\")",
  "CREATE INDEX IF NOT EXISTS \"CodeAnalysis_targetId_idx\" ON \"CodeAnalysis\"(\"targetId\")",
  "CREATE INDEX IF NOT EXISTS \"CodeAnalysis_targetId_analyzedAt_idx\" ON \"CodeAnalysis\"(\"targetId\", \"analyzedAt\")",
  "CREATE INDEX IF NOT EXISTS \"CodeAnalysis_analyzedAt_idx\" ON \"CodeAnalysis\"(\"analyzedAt\")",
  "CREATE INDEX IF NOT EXISTS \"CodeAnalysis_qualityGate_idx\" ON \"CodeAnalysis\"(\"qualityGate\")",
  "CREATE INDEX IF NOT EXISTS \"AuditLog_workspaceId_idx\" ON \"AuditLog\"(\"workspaceId\")",
  "CREATE INDEX IF NOT EXISTS \"AuditLog_workspaceId_timestamp_idx\" ON \"AuditLog\"(\"workspaceId\", \"timestamp\")",
  "CREATE INDEX IF NOT EXISTS \"AuditLog_timestamp_idx\" ON \"AuditLog\"(\"timestamp\")",
  "CREATE INDEX IF NOT EXISTS \"AuditLog_targetId_idx\" ON \"AuditLog\"(\"targetId\")",
  "CREATE INDEX IF NOT EXISTS \"AuditLog_severity_idx\" ON \"AuditLog\"(\"severity\")",
  "CREATE INDEX IF NOT EXISTS \"RateLimitRecord_resetAt_idx\" ON \"RateLimitRecord\"(\"resetAt\")",
  "DELETE FROM \"SonarConfig\" WHERE \"id\" NOT IN (SELECT MIN(\"id\") FROM \"SonarConfig\" GROUP BY \"workspaceId\")",
  "DROP INDEX IF EXISTS \"SonarConfig_workspaceId_idx\"",
  "CREATE UNIQUE INDEX IF NOT EXISTS \"SonarConfig_workspaceId_key\" ON \"SonarConfig\"(\"workspaceId\")"
] as const;

export const TURSO_SCHEMA_STATEMENTS: readonly string[] = [
  ...TURSO_TABLE_STATEMENTS,
  ...TURSO_INDEX_STATEMENTS,
];
