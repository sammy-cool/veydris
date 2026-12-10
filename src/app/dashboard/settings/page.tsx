"use client";

import React, { useState, useEffect, useRef } from "react";
import {
  Key,
  Webhook,
  Users,
  Copy,
  Check,
  Plus,
  Trash2,
  CheckCircle2,
  Lock,
  RotateCcw,
  Database,
  Download,
  AlertTriangle,
  GitBranch,
  Calendar,
  Code2,
  Sliders,
  ShieldCheck,
  Upload,
  LogOut,
  Link2,
} from "lucide-react";
import { TopHeader } from "@/components/layout/TopHeader";
import { BRAND } from "@/config/brand";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { Modal } from "@/components/ui/Modal";
import { CustomSecurityRule } from "@/lib/scanner/customRulesDefaults";
import { copyTextToClipboard } from "@/lib/utils";
import { isAdminRole, isOperatorOrAdmin, ROLE_CAPABILITIES } from "@/config/rbac";
import { useCurrentUser } from "@/hooks/useCurrentUser";

type RbacRole = "ADMIN" | "OPERATOR" | "AUDITOR";

interface TeamMember {
  id: string;
  name: string;
  email: string;
  role: RbacRole;
  roleBadge: string;
  status: "Active" | "Suspended";
  disabled?: boolean;
  totpEnabled?: boolean;
  isCurrentUser?: boolean;
}

interface ApiKeyItem {
  id: string;
  name: string;
  prefix: string;
  role?: RbacRole;
  expiresAt?: string | null;
  isExpired?: boolean;
  createdAt: string;
  lastUsed: string;
}

function getCronScheduleString(scanSchedule: string): string {
  if (scanSchedule === "6h") return "0 */6 * * *";
  if (scanSchedule === "weekly") return "0 0 * * 0";
  return "0 0 * * *"; // daily
}

function getCiPlatformFileName(platform: string): string {
  if (platform === "github") return ".github/workflows/veydris-dast-gate.yml";
  if (platform === "gitlab") return ".gitlab-ci.yml";
  return "Autonomous Bash / Terminal cURL";
}

function buildCiSnippet(
  selectedCiPlatform: "github" | "gitlab" | "curl",
  ciProfile: string,
  ciFailOn: "CRITICAL" | "HIGH",
  instanceUrl = BRAND.productionUrl
): string {
  if (selectedCiPlatform === "github") {
    const errorCheck =
      ciFailOn === "HIGH"
        ? 'if [ "${CRITICALS}" -gt 0 ] || [ "${HIGHS}" -gt 0 ]; then\n            echo "::error::Veydris Security Gate Failed! Discovered ${CRITICALS} critical and ${HIGHS} high vulnerabilities."\n            exit 1\n          fi'
        : 'if [ "${CRITICALS}" -gt 0 ]; then\n            echo "::error::Veydris Security Gate Failed! Discovered ${CRITICALS} critical vulnerabilities."\n            exit 1\n          fi';

    return `# .github/workflows/veydris-dast-gate.yml
name: Veydris Continuous DAST Security Gate

on:
  pull_request:
    branches: [main, master, staging]
  workflow_dispatch:

jobs:
  dast-security-audit:
    name: Autonomous DAST Gate
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Code
        uses: actions/checkout@v4

      - name: Execute Veydris Security Audit
        env:
          VEYDRIS_ENDPOINT: "${instanceUrl}"
          VEYDRIS_TOKEN: "\${{ secrets.VEYDRIS_API_KEY }}"
          TARGET_URL: "${BRAND.productionUrl}"
        run: |
          echo "Initiating autonomous Veydris security audit against \${TARGET_URL}..."
          SCAN_RES=$(curl -s -X POST "\${VEYDRIS_ENDPOINT}/api/scans?wait=true" \\
            -H "Content-Type: application/json" \\
            -H "Authorization: Bearer \${VEYDRIS_TOKEN}" \\
            -d "{\\"targetUrl\\": \\"\${TARGET_URL}\\", \\"profile\\": \\"${ciProfile}\\"}")

          echo "Audit result: \${SCAN_RES}"
          SCORE=$(echo "\${SCAN_RES}" | jq -r '.newSecurityScore // 100')
          CRITICALS=$(echo "\${SCAN_RES}" | jq '[.findings[] | select(.severity == "CRITICAL")] | length')
          HIGHS=$(echo "\${SCAN_RES}" | jq '[.findings[] | select(.severity == "HIGH")] | length')

          echo "Calculated Posture Score: \${SCORE}/100 (Criticals: \${CRITICALS}, Highs: \${HIGHS})"

          ${errorCheck}
          echo "Security Gate Passed: Target meets required posture standards."
`;
  }
  if (selectedCiPlatform === "gitlab") {
    const gitlabCheck =
      ciFailOn === "HIGH"
        ? 'if [ "$CRITICALS" -gt 0 ] || [ "$HIGHS" -gt 0 ]; then\n        echo "Veydris Gate: Failing pipeline due to $CRITICALS critical and $HIGHS high findings."\n        exit 1\n      fi'
        : 'if [ "$CRITICALS" -gt 0 ]; then\n        echo "Veydris Gate: Failing pipeline due to $CRITICALS critical vulnerability findings."\n        exit 1\n      fi';

    return `# .gitlab-ci.yml
stages:
  - security-audit

veydris-dast-gate:
  stage: security-audit
  image: alpine:latest
  before_script:
    - apk add --no-cache curl jq
  script:
    - |
      SCAN_RES=$(curl -s -X POST "${instanceUrl}/api/scans?wait=true" \\
        -H "Content-Type: application/json" \\
        -H "Authorization: Bearer $VEYDRIS_TOKEN" \\
        -d "{\\"targetUrl\\": \\"$TARGET_URL\\", \\"profile\\": \\"${ciProfile}\\"}")
      CRITICALS=$(echo "$SCAN_RES" | jq '[.findings[] | select(.severity == "CRITICAL")] | length')
      HIGHS=$(echo "$SCAN_RES" | jq '[.findings[] | select(.severity == "HIGH")] | length')
      ${gitlabCheck}
  only:
    - merge_requests
`;
  }
  return `# Headless cURL CLI One-Liner (Local / CI Runner)
curl -s -X POST "${instanceUrl}/api/scans?wait=true" \\
  -H "Authorization: Bearer <VEYDRIS_API_KEY>" \\
  -H "Content-Type: application/json" \\
  -d '{"targetUrl": "${BRAND.productionUrl}", "profile": "${ciProfile}", "mockMode": false}' \\
  | jq '{status: .status, score: .newSecurityScore, findings: .findingsCount}'
`;
}

function buildCronSnippet(scanSchedule: string, instanceUrl = BRAND.productionUrl): string {
  const cronTime = getCronScheduleString(scanSchedule);

  return `# Crontab Configuration (Run via crontab -e on Linux / Docker Host)
# Autonomous Veydris Security Audit (${scanSchedule} schedule)
${cronTime} curl -s -X POST "${instanceUrl}/api/scans" -H "Authorization: Bearer <VEYDRIS_API_KEY>" -H "Content-Type: application/json" -d '{"targetUrl":"${BRAND.productionUrl}","profile":"FULL_DAST"}' > /dev/null 2>&1
`;
}

interface TwoFactorCardProps {
  currentUserEmail: string;
  mfaStatus: "ACTIVE" | "INACTIVE";
  totpSecret: string | null;
  totpUri: string | null;
  totpCode: string;
  setTotpCode: (code: string) => void;
  currentPasswordFor2fa: string;
  setCurrentPasswordFor2fa: (pwd: string) => void;
  enrolling2fa: boolean;
  verifying2fa: boolean;
  copiedTotpSecret: boolean;
  setCopiedTotpSecret: (copied: boolean) => void;
  handleGenerate2fa: () => void;
  handleVerify2fa: (e: React.FormEvent) => void;
  mfaMessage: string | null;
  recoveryCodes: string[] | null;
  remainingRecoveryCodes: number | null;
  revokingAllSessions: boolean;
  handleRevokeAllOwnSessions: () => void;
}

function TwoFactorAuthCard({
  currentUserEmail,
  mfaStatus,
  totpSecret,
  totpUri,
  totpCode,
  setTotpCode,
  currentPasswordFor2fa,
  setCurrentPasswordFor2fa,
  enrolling2fa,
  verifying2fa,
  copiedTotpSecret,
  setCopiedTotpSecret,
  handleGenerate2fa,
  handleVerify2fa,
  mfaMessage,
  recoveryCodes,
  remainingRecoveryCodes,
  revokingAllSessions,
  handleRevokeAllOwnSessions,
}: TwoFactorCardProps) {
  const isSuccessMessage = mfaMessage?.includes("activated") || mfaMessage?.includes("success");

  return (
    <Card className="border-brand-500/20">
      <CardHeader>
        <div>
          <CardTitle className="flex items-center gap-2">
            <Lock className="w-4 h-4 text-brand-400" />
            Two-Factor Authentication (2FA / RFC 6238 TOTP)
          </CardTitle>
          <p className="text-xs text-slate-400 mt-0.5">
            Strengthen console access with hardware or software-based time-based one-time passwords (Google Authenticator, Authy, 1Password).
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant={mfaStatus === "ACTIVE" ? "success" : "default"}>
            {mfaStatus === "ACTIVE" ? "2FA Enforced" : "Not Enrolled"}
          </Badge>
          {typeof remainingRecoveryCodes === "number" && mfaStatus === "ACTIVE" && (
            <span className="text-[11px] font-mono text-slate-400">
              {remainingRecoveryCodes} backup codes left
            </span>
          )}
          <Button
            size="sm"
            variant="outline"
            type="button"
            onClick={handleRevokeAllOwnSessions}
            disabled={revokingAllSessions}
            className="gap-1.5 text-xs"
          >
            <LogOut className="w-3.5 h-3.5 text-rose-400" />
            <span>{revokingAllSessions ? "Revoking..." : "Sign Out All Devices"}</span>
          </Button>
        </div>
      </CardHeader>
      <CardContent className="p-5 space-y-4">
        {!totpSecret ? (
          <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 p-4 rounded-lg bg-navy-950 border border-navy-800">
            <div className="space-y-1">
              <div className="text-xs font-semibold text-white flex items-center gap-2">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                Protect Operator Account ({currentUserEmail})
              </div>
              <p className="text-xs text-slate-400 max-w-lg">
                Generate an RFC 6238 compliant cryptographic seed to pair your authenticator app with this SecOps profile.
              </p>
            </div>
            <Button
              size="sm"
              variant="primary"
              onClick={handleGenerate2fa}
              disabled={enrolling2fa}
              className="whitespace-nowrap gap-1.5"
            >
              <Key className="w-3.5 h-3.5" />
              <span>{enrolling2fa ? "Generating..." : "Enroll 2FA Authenticator"}</span>
            </Button>
          </div>
        ) : (
          <div className="space-y-4 p-4 rounded-lg bg-navy-950 border border-brand-500/30">
            <div className="space-y-1">
              <span className="text-xs font-semibold text-white uppercase tracking-wider">Step 1: Save Seed Key in Authenticator</span>
              <div className="flex items-center gap-2 bg-navy-900 p-2.5 rounded border border-navy-800 font-mono text-xs text-amber-300">
                <span className="flex-1 break-all select-all">{totpSecret}</span>
                <button
                  type="button"
                  onClick={() => {
                    void copyTextToClipboard(totpSecret);
                    setCopiedTotpSecret(true);
                    setTimeout(() => setCopiedTotpSecret(false), 2000);
                  }}
                  className="px-2 py-1 rounded bg-navy-800 hover:bg-navy-700 text-slate-300 hover:text-white flex items-center gap-1 text-[11px]"
                >
                  {copiedTotpSecret ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                  <span>{copiedTotpSecret ? "Copied" : "Copy"}</span>
                </button>
              </div>
              {totpUri && (
                <div className="text-[11px] font-mono text-slate-400 truncate pt-1">
                  URI: <span className="text-slate-300">{totpUri}</span>
                </div>
              )}
            </div>

            <form onSubmit={handleVerify2fa} className="space-y-3 pt-2 border-t border-navy-800">
              <span className="text-xs font-semibold text-white uppercase tracking-wider">Step 2: Enter 6-Digit Code from App</span>
              {mfaStatus === "ACTIVE" && (
                <div>
                  <label htmlFor="mfa-rotate-password" className="text-[11px] text-slate-400 block mb-1">
                    Current Account Password (required to rotate an active 2FA secret)
                  </label>
                  <input
                    id="mfa-rotate-password"
                    type="password"
                    required
                    value={currentPasswordFor2fa}
                    onChange={(e) => setCurrentPasswordFor2fa(e.target.value)}
                    placeholder="Enter current password"
                    className="w-full sm:w-72 h-9 px-3 rounded-lg bg-navy-900 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500"
                  />
                </div>
              )}
              <div className="flex flex-wrap items-center gap-3">
                <input
                  type="text"
                  aria-label="6-digit authenticator verification code"
                  maxLength={6}
                  pattern="[0-9]{6}"
                  required
                  placeholder="123456"
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value)}
                  className="w-36 h-9 px-3 rounded-lg bg-navy-900 border border-navy-800 text-center font-mono text-sm tracking-widest text-white focus:outline-none focus:border-brand-500"
                />
                <Button
                  size="sm"
                  variant="primary"
                  type="submit"
                  disabled={verifying2fa || totpCode.trim().length !== 6}
                  className="whitespace-nowrap"
                >
                  {verifying2fa ? "Verifying..." : "Verify & Activate 2FA"}
                </Button>
              </div>
            </form>
          </div>
        )}

        {mfaMessage && (
          <div
            className={`p-3 rounded-lg text-xs flex items-center gap-2 ${
              isSuccessMessage
                ? "bg-emerald-950/40 text-emerald-300 border border-emerald-500/30"
                : "bg-red-950/40 text-red-300 border border-red-500/30"
            }`}
          >
            {isSuccessMessage ? (
              <CheckCircle2 className="w-4 h-4 flex-shrink-0 text-emerald-400" />
            ) : (
              <AlertTriangle className="w-4 h-4 flex-shrink-0 text-red-400" />
            )}
            <span>{mfaMessage}</span>
          </div>
        )}

        {recoveryCodes && recoveryCodes.length > 0 && (
          <div className="p-4 rounded-xl bg-amber-950/30 border border-amber-500/30 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-bold text-amber-300">
                Single-Use 2FA Backup Recovery Codes (Shown Once)
              </span>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => void copyTextToClipboard(recoveryCodes.join("\n"))}
                  className="h-7 text-[11px] gap-1"
                >
                  <Copy className="w-3 h-3" />
                  <span>Copy Codes</span>
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    const blob = new Blob([recoveryCodes.join("\n")], { type: "text/plain;charset=utf-8" });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement("a");
                    a.href = url;
                    a.download = "veydris-2fa-recovery-codes.txt";
                    document.body.appendChild(a);
                    a.click();
                    document.body.removeChild(a);
                    URL.revokeObjectURL(url);
                  }}
                  className="h-7 text-[11px] gap-1"
                >
                  <Download className="w-3 h-3" />
                  <span>Download .txt</span>
                </Button>
              </div>
            </div>
            <p className="text-[11px] text-slate-300">
              Store these 8 codes safely offline. If you lose your authenticator app, enter any unused code on the login 2FA prompt.
            </p>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1">
              {recoveryCodes.map((code) => (
                <code
                  key={code}
                  className="px-2.5 py-1.5 rounded bg-navy-950 border border-navy-800 text-xs font-mono text-amber-200 text-center select-all"
                >
                  {code}
                </code>
              ))}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function renderApiKeyRows(
  isKeysLoading: boolean,
  apiKeys: ApiKeyItem[],
  handleDeleteKey: (id: string) => void,
  handleCopy: (id: string, text: string) => void,
  copiedKey: string | null
) {
  if (isKeysLoading) {
    return (
      <tr>
        <td colSpan={7} className="py-6 text-center text-slate-500">
          Loading API tokens from database...
        </td>
      </tr>
    );
  }
  if (apiKeys.length === 0) {
    return (
      <tr>
        <td colSpan={7} className="py-6 text-center text-slate-500">
          No active API keys found. Click &quot;Generate API Key&quot; to issue a scoped token.
        </td>
      </tr>
    );
  }
  return apiKeys.map((key) => {
    const expiryLabel = key.expiresAt
      ? new Date(key.expiresAt).toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" })
      : "Never";
    return (
      <tr key={key.id} className="hover:bg-navy-850/50 transition-colors">
        <td className="py-3.5 px-5 font-semibold text-white">{key.name}</td>
        <td className="py-3.5 px-5">
          <Badge variant={key.role === "ADMIN" ? "CRITICAL" : "INFO"}>{key.role || "OPERATOR"}</Badge>
        </td>
        <td className="py-3.5 px-5 font-mono text-slate-400">{key.prefix}</td>
        <td className="py-3.5 px-5 text-slate-400">{key.createdAt}</td>
        <td className="py-3.5 px-5 text-slate-400">
          <span className={key.isExpired ? "text-rose-400 font-semibold" : "text-slate-400"}>
            {key.isExpired ? `Expired (${expiryLabel})` : expiryLabel}
          </span>
        </td>
        <td className="py-3.5 px-5 text-slate-400">{key.lastUsed}</td>
        <td className="py-3.5 px-5 text-right">
          <div className="inline-flex items-center justify-end gap-1.5">
            <button
              type="button"
              onClick={() => handleCopy(key.id, key.prefix)}
              aria-label={`Copy key prefix for ${key.name}`}
              className="text-slate-400 hover:text-white min-h-[44px] min-w-[44px] sm:min-h-0 sm:min-w-0 sm:p-1.5 flex items-center justify-center rounded hover:bg-navy-800 transition-colors"
              title="Copy Prefix"
            >
              {copiedKey === key.id ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            </button>
            <button
              type="button"
              onClick={() => handleDeleteKey(key.id)}
              aria-label={`Revoke token ${key.name}`}
              className="text-slate-400 hover:text-red-400 min-h-[44px] min-w-[44px] sm:min-h-0 sm:min-w-0 sm:p-1.5 flex items-center justify-center rounded hover:bg-navy-800 transition-colors"
              title="Revoke Token"
            >
              <Trash2 className="w-3.5 h-3.5" />
            </button>
          </div>
        </td>
      </tr>
    );
  });
}

function renderTeamMemberRows(
  isTeamLoading: boolean,
  teamMembers: TeamMember[],
  isAdmin: boolean,
  handleUserAction: (userId: string, action: "update_role" | "toggle_disabled" | "revoke_sessions" | "create_reset_link", role?: string) => void,
  handleRemoveTeamMember: (id: string) => void
) {
  if (isTeamLoading) {
    return (
      <tr>
        <td colSpan={4} className="py-6 text-center text-slate-500">
          Loading workspace users from database...
        </td>
      </tr>
    );
  }
  if (teamMembers.length === 0) {
    return (
      <tr>
        <td colSpan={4} className="py-6 text-center text-slate-500">
          No registered workspace accounts found. Click &quot;Invite Member&quot; to provision an RBAC user.
        </td>
      </tr>
    );
  }
  return teamMembers.map((member) => (
    <tr key={member.id} className="hover:bg-navy-850/50">
      <td className="py-3.5 px-5">
        <div className="font-semibold text-white flex items-center gap-2">
          <span>{member.name}</span>
          {member.isCurrentUser && (
            <span className="text-[10px] px-1.5 py-0.5 rounded bg-brand-500/10 text-brand-300 border border-brand-500/20">
              You
            </span>
          )}
        </div>
        <div className="text-[11px] text-slate-400">{member.email}</div>
      </td>
      <td className="py-3.5 px-5">
        {isAdmin ? (
          <select
            aria-label={`Role for ${member.email}`}
            value={member.role}
            disabled={member.isCurrentUser}
            onChange={(e) => handleUserAction(member.id, "update_role", e.target.value)}
            className="h-8 px-2 rounded bg-navy-950 border border-navy-800 text-[11px] font-mono text-white disabled:opacity-60 focus:outline-none focus:border-brand-500"
          >
            <option value="AUDITOR">AUDITOR</option>
            <option value="OPERATOR">OPERATOR</option>
            <option value="ADMIN">ADMIN</option>
          </select>
        ) : (
          <span className={`px-2 py-0.5 rounded text-[10px] font-semibold font-mono border ${member.roleBadge}`}>
            {member.role}
          </span>
        )}
      </td>
      <td className="py-3.5 px-5">
        <div className="flex items-center gap-1.5">
          <Badge variant={member.disabled ? "CRITICAL" : "success"}>{member.status}</Badge>
          {member.totpEnabled && <Badge variant="INFO">2FA</Badge>}
        </div>
      </td>
      <td className="py-3.5 px-5 text-right">
        {isAdmin ? (
          <div className="inline-flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => handleUserAction(member.id, "create_reset_link")}
              aria-label={`Issue password reset link for ${member.email}`}
              className="text-slate-400 hover:text-brand-300 min-h-[44px] min-w-[44px] sm:min-h-0 sm:min-w-0 sm:p-1 flex items-center justify-center rounded hover:bg-navy-800 transition-colors"
              title="Issue 15m Password Reset Link"
            >
              <Link2 className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => handleUserAction(member.id, "revoke_sessions")}
              aria-label={`Revoke sessions for ${member.email}`}
              className="text-slate-400 hover:text-amber-300 min-h-[44px] min-w-[44px] sm:min-h-0 sm:min-w-0 sm:p-1 flex items-center justify-center rounded hover:bg-navy-800 transition-colors"
              title="Revoke All Active Sessions"
            >
              <RotateCcw className="w-3.5 h-3.5" />
            </button>
            {!member.isCurrentUser && (
              <>
                <button
                  type="button"
                  onClick={() => handleUserAction(member.id, "toggle_disabled")}
                  className="text-slate-400 hover:text-amber-400 min-h-[44px] sm:min-h-0 px-1.5 py-0.5 text-[10px] rounded hover:bg-navy-800 transition-colors font-mono"
                  title={member.disabled ? "Reactivate User" : "Suspend User"}
                >
                  {member.disabled ? "Activate" : "Suspend"}
                </button>
                <button
                  type="button"
                  onClick={() => handleRemoveTeamMember(member.id)}
                  aria-label={`Delete user ${member.email}`}
                  className="text-slate-400 hover:text-red-400 min-h-[44px] min-w-[44px] sm:min-h-0 sm:min-w-0 sm:p-1 flex items-center justify-center rounded hover:bg-navy-800 transition-colors"
                  title="Delete User"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </>
            )}
          </div>
        ) : (
          <span className="text-[10px] text-slate-500 font-mono">Read-only</span>
        )}
      </td>
    </tr>
  ));
}

function renderCustomRuleRows(
  isRulesLoading: boolean,
  customRules: CustomSecurityRule[],
  isAdmin: boolean,
  handleToggleRule: (id: string) => void,
  handleDeleteRule: (id: string) => void
) {
  if (isRulesLoading) {
    return (
      <tr>
        <td colSpan={5} className="py-6 text-center text-slate-500">
          Loading enterprise rules...
        </td>
      </tr>
    );
  }
  if (customRules.length === 0) {
    return (
      <tr>
        <td colSpan={5} className="py-6 text-center text-slate-500">
          No custom rules configured. Click &quot;Create Rule&quot; to define an audit check.
        </td>
      </tr>
    );
  }
  return customRules.map((rule) => (
    <tr key={rule.id} className="hover:bg-navy-850/50 transition-colors">
      <td className="py-3.5 px-5">
        <button
          type="button"
          disabled={!isAdmin}
          onClick={() => handleToggleRule(rule.id)}
          className={`px-2 py-0.5 rounded text-[10px] font-semibold transition-colors ${
            rule.enabled
              ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/30"
              : "bg-navy-950 text-slate-500 border border-navy-800"
          } ${!isAdmin ? "opacity-70 cursor-not-allowed" : ""}`}
        >
          {rule.enabled ? "Active" : "Disabled"}
        </button>
      </td>
      <td className="py-3.5 px-5 max-w-xs">
        <div className="font-semibold text-white">{rule.name}</div>
        <div className="text-[11px] text-slate-400 truncate mt-0.5">{rule.description}</div>
      </td>
      <td className="py-3.5 px-5">
        <Badge variant={rule.severity}>{rule.severity}</Badge>
      </td>
      <td className="py-3.5 px-5 font-mono text-[11px] text-slate-300">
        <span className="px-1.5 py-0.5 rounded bg-navy-950 border border-navy-800 text-brand-300 mr-1.5">
          {rule.matchType}
        </span>
        {rule.targetHeader && <span className="text-amber-300">{rule.targetHeader}: </span>}
        {rule.pattern && <span className="text-slate-400">&quot;{rule.pattern}&quot;</span>}
      </td>
      <td className="py-3.5 px-5 text-right">
        {isAdmin ? (
          <button
            type="button"
            onClick={() => handleDeleteRule(rule.id)}
            aria-label={`Delete rule ${rule.name}`}
            className="text-slate-500 hover:text-red-400 min-h-[44px] min-w-[44px] sm:min-h-0 sm:min-w-0 sm:p-1.5 inline-flex items-center justify-center rounded hover:bg-navy-800 transition-colors"
            title="Delete Rule"
          >
            <Trash2 className="w-3.5 h-3.5" />
          </button>
        ) : (
          <span className="text-[10px] text-slate-500 font-mono">Read-only</span>
        )}
      </td>
    </tr>
  ));
}

export default function SettingsPage() {
  const sessionUser = useCurrentUser();
  const isAdmin = isAdminRole(sessionUser.role);
  const canOperate = isOperatorOrAdmin(sessionUser.role);
  const roleSpec = ROLE_CAPABILITIES[sessionUser.role];
  const [instanceOrigin, setInstanceOrigin] = useState<string>(BRAND.productionUrl);

  useEffect(() => {
    if (typeof window !== "undefined") {
      setInstanceOrigin(window.location.origin);
    }
  }, []);

  // 2FA / MFA Enrollment State
  const [currentUserEmail, setCurrentUserEmail] = useState<string>(BRAND.defaultAdminEmail);
  const [totpSecret, setTotpSecret] = useState<string | null>(null);
  const [totpUri, setTotpUri] = useState<string | null>(null);
  const [totpCode, setTotpCode] = useState("");
  const [currentPasswordFor2fa, setCurrentPasswordFor2fa] = useState("");
  const [settingsError, setSettingsError] = useState<string | null>(null);
  const [inviteModalError, setInviteModalError] = useState<string | null>(null);
  const [ruleModalError, setRuleModalError] = useState<string | null>(null);
  const [keyPendingDelete, setKeyPendingDelete] = useState<string | null>(null);
  const [confirmReseedOpen, setConfirmReseedOpen] = useState(false);
  const [mfaStatus, setMfaStatus] = useState<"ACTIVE" | "INACTIVE">("INACTIVE");
  const [mfaMessage, setMfaMessage] = useState<string | null>(null);
  const [enrolling2fa, setEnrolling2fa] = useState(false);
  const [verifying2fa, setVerifying2fa] = useState(false);
  const [copiedTotpSecret, setCopiedTotpSecret] = useState(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [remainingRecoveryCodes, setRemainingRecoveryCodes] = useState<number | null>(null);
  const [revokingAllSessions, setRevokingAllSessions] = useState(false);

  // Backup Restore State
  const [restoring, setRestoring] = useState(false);
  const [restoreResult, setRestoreResult] = useState<string | null>(null);

  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [testingWebhook, setTestingWebhook] = useState(false);
  const [webhookResult, setWebhookResult] = useState<{ success: boolean; message: string } | null>(null);
  const [seeding, setSeeding] = useState(false);
  const [seedResult, setSeedResult] = useState<string | null>(null);

  const [teamMembers, setTeamMembers] = useState<TeamMember[]>([]);
  const [isTeamLoading, setIsTeamLoading] = useState(true);
  const [isInviteModalOpen, setIsInviteModalOpen] = useState(false);
  const [inviteName, setInviteName] = useState("");
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<RbacRole>("AUDITOR");
  const [teamActionNotice, setTeamActionNotice] = useState<{
    label: string;
    link?: string;
    shareMessage?: string;
  } | null>(null);

  const [apiKeys, setApiKeys] = useState<ApiKeyItem[]>([]);
  const [isKeysLoading, setIsKeysLoading] = useState(true);
  const [newKeyRole, setNewKeyRole] = useState<RbacRole>("OPERATOR");
  const [newKeyExpiresDays, setNewKeyExpiresDays] = useState<string>("90");

  const [orgName, setOrgName] = useState(`${BRAND.name} Security Operations`);
  const [primaryDomain, setPrimaryDomain] = useState<string>(BRAND.productionHost);
  const [isSavedOrg, setIsSavedOrg] = useState(false);

  const [webhookUrl, setWebhookUrl] = useState("");
  const [webhookEnabled, setWebhookEnabled] = useState(true);
  const [savingWebhook, setSavingWebhook] = useState(false);
  const timersRef = useRef<Set<ReturnType<typeof setTimeout>>>(new Set());
  const scheduleResetTimer = (cb: () => void, ms: number) => {
    const id = setTimeout(() => {
      timersRef.current.delete(id);
      cb();
    }, ms);
    timersRef.current.add(id);
  };
  const [newlyGeneratedToken, setNewlyGeneratedToken] = useState<{ name: string; token: string } | null>(null);
  const [copiedNewToken, setCopiedNewToken] = useState(false);

  // CI/CD Gate State
  const [selectedCiPlatform, setSelectedCiPlatform] = useState<"github" | "gitlab" | "curl">("github");
  const [ciProfile, setCiProfile] = useState<string>("OWASP_TOP_10");
  const [ciFailOn, setCiFailOn] = useState<"CRITICAL" | "HIGH">("CRITICAL");
  const [copiedCiSnippet, setCopiedCiSnippet] = useState(false);

  // Scheduled Audit State
  const [scanSchedule, setScanSchedule] = useState("manual");
  const [scheduleSaved, setScheduleSaved] = useState(false);
  const [copiedCron, setCopiedCron] = useState(false);

  // SonarQube & SonarCloud Integration State
  const [sonarServerUrl, setSonarServerUrl] = useState("https://sonarcloud.io");
  const [sonarToken, setSonarToken] = useState("");
  const [sonarOrg, setSonarOrg] = useState("");
  const [sonarGate, setSonarGate] = useState("Sonar way");
  const [sonarAutoSync, setSonarAutoSync] = useState(false);
  const [sonarTesting, setSonarTesting] = useState(false);
  const [sonarTestResult, setSonarTestResult] = useState<{ success: boolean; message: string } | null>(null);
  const [sonarSaving, setSonarSaving] = useState(false);
  const [sonarSaveSuccess, setSonarSaveSuccess] = useState(false);

  const fetchSonarConfig = async (signal?: AbortSignal) => {
    try {
      const res = await fetch("/api/settings/sonar", { signal });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setSettingsError(data?.error || `Failed to load Sonar configuration (HTTP ${res.status}).`);
        return;
      }
      if (data?.config) {
        setSonarServerUrl(data.config.serverUrl || "https://sonarcloud.io");
        setSonarOrg(data.config.organization || "");
        setSonarGate(data.config.defaultGate || "Sonar way");
        setSonarAutoSync(Boolean(data.config.autoSync));
      }
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      setSettingsError("Network error loading Sonar configuration.");
    }
  };

  const handleTestSonar = async () => {
    setSonarTesting(true);
    setSonarTestResult(null);
    try {
      const res = await fetch("/api/settings/sonar", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ serverUrl: sonarServerUrl, token: sonarToken }),
      });
      const data = await res.json().catch(() => null);
      if (res.ok && data?.success) {
        setSonarTestResult({
          success: true,
          message: `Connected successfully! (Server: ${data.serverVersion || "Online"}, Status: ${data.status || "UP"})`,
        });
      } else {
        setSonarTestResult({
          success: false,
          message: data?.error || `Connection test failed (HTTP ${res.status}).`,
        });
      }
    } catch (err: unknown) {
      setSonarTestResult({ success: false, message: err instanceof Error ? err.message : "Network error" });
    } finally {
      setSonarTesting(false);
    }
  };

  const handleSaveSonar = async () => {
    setSonarSaving(true);
    setSettingsError(null);
    try {
      const res = await fetch("/api/settings/sonar", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          serverUrl: sonarServerUrl,
          token: sonarToken,
          organization: sonarOrg,
          defaultGate: sonarGate,
          autoSync: sonarAutoSync,
        }),
      });
      if (!res.ok) {
        const errData = await res.json().catch(() => null);
        setSettingsError(errData?.error || `Failed to save Sonar config (HTTP ${res.status}).`);
        return;
      }
      setSonarSaveSuccess(true);
      setTimeout(() => setSonarSaveSuccess(false), 2500);
    } catch {
      setSettingsError("Network error while saving Sonar configuration.");
    } finally {
      setSonarSaving(false);
    }
  };

  // Custom Enterprise Rules Engine State
  const [customRules, setCustomRules] = useState<CustomSecurityRule[]>([]);
  const [isRulesLoading, setIsRulesLoading] = useState(false);
  const [isRuleModalOpen, setIsRuleModalOpen] = useState(false);
  const [newRuleName, setNewRuleName] = useState("");
  const [newRuleDesc, setNewRuleDesc] = useState("");
  const [newRuleSeverity, setNewRuleSeverity] = useState<"CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO">("HIGH");
  const [newRuleMatchType, setNewRuleMatchType] = useState<
    "header_missing" | "header_contains" | "header_not_contains" | "body_contains" | "status_code_equals"
  >("header_missing");
  const [newRuleHeader, setNewRuleHeader] = useState("");
  const [newRulePattern, setNewRulePattern] = useState("");
  const [newRuleRemediation, setNewRuleRemediation] = useState("");

  const fetchRules = async (signal?: AbortSignal) => {
    try {
      setIsRulesLoading(true);
      const res = await fetch("/api/settings/rules", { signal });
      if (res.status === 401) {
        window.location.assign("/login");
        return;
      }
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setSettingsError(data?.error || `Failed to fetch custom security rules (HTTP ${res.status}).`);
        return;
      }
      if (data?.rules && Array.isArray(data.rules)) {
        setCustomRules(data.rules);
      }
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      setSettingsError("Network error while fetching custom security rules.");
    } finally {
      if (!signal?.aborted) setIsRulesLoading(false);
    }
  };

  const handleToggleRule = async (ruleId: string) => {
    const prevRules = customRules;
    setSettingsError(null);
    try {
      setCustomRules((prev) =>
        prev.map((r) => (r.id === ruleId ? { ...r, enabled: !r.enabled } : r))
      );
      const res = await fetch("/api/settings/rules", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "toggle", ruleId }),
      });
      if (!res.ok) {
        const errData = await res.json().catch(() => null);
        setCustomRules(prevRules);
        setSettingsError(errData?.error || `Failed to toggle custom rule (HTTP ${res.status}).`);
      }
    } catch {
      setCustomRules(prevRules);
      setSettingsError("Network error while toggling custom rule.");
    }
  };

  const handleDeleteRule = async (ruleId: string) => {
    const prevRules = customRules;
    setSettingsError(null);
    try {
      setCustomRules((prev) => prev.filter((r) => r.id !== ruleId));
      const res = await fetch("/api/settings/rules", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "delete", ruleId }),
      });
      if (!res.ok) {
        const errData = await res.json().catch(() => null);
        setCustomRules(prevRules);
        setSettingsError(errData?.error || `Failed to delete custom rule (HTTP ${res.status}).`);
      }
    } catch {
      setCustomRules(prevRules);
      setSettingsError("Network error while deleting custom rule.");
    }
  };

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    setRuleModalError(null);
    try {
      const res = await fetch("/api/settings/rules", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "create",
          rule: {
            name: newRuleName,
            description: newRuleDesc,
            severity: newRuleSeverity,
            matchType: newRuleMatchType,
            targetHeader: newRuleHeader,
            pattern: newRulePattern,
            remediation: newRuleRemediation,
          },
        }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setRuleModalError(data?.error || `Failed to create custom rule (HTTP ${res.status}).`);
        return;
      }
      if (data?.rules) {
        setCustomRules(data.rules);
      }
      setIsRuleModalOpen(false);
      setNewRuleName("");
      setNewRuleDesc("");
      setNewRuleHeader("");
      setNewRulePattern("");
      setNewRuleRemediation("");
    } catch {
      setRuleModalError("Network error while creating custom rule.");
    }
  };

  const fetchKeys = async (signal?: AbortSignal) => {
    try {
      setIsKeysLoading(true);
      const res = await fetch("/api/keys", { signal });
      if (res.status === 401) {
        window.location.assign("/login");
        return;
      }
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setSettingsError(data?.error || `Failed to load API keys (HTTP ${res.status}).`);
        return;
      }
      setApiKeys(Array.isArray(data) ? data : []);
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      setSettingsError("Network error while loading API keys.");
    } finally {
      if (!signal?.aborted) setIsKeysLoading(false);
    }
  };

  const fetchTeam = async (signal?: AbortSignal) => {
    try {
      setIsTeamLoading(true);
      const res = await fetch("/api/settings/team", { signal });
      if (res.status === 401) {
        window.location.assign("/login");
        return;
      }
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setSettingsError(data?.error || `Failed to load workspace members (HTTP ${res.status}).`);
        setTeamMembers([]);
        return;
      }
      setTeamMembers(Array.isArray(data) ? data : []);
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      setSettingsError("Network error while loading workspace members.");
      setTeamMembers([]);
    } finally {
      if (!signal?.aborted) setIsTeamLoading(false);
    }
  };

  const fetchSchedule = async (signal?: AbortSignal) => {
    try {
      const res = await fetch("/api/settings/schedule", { signal });
      if (res.status === 401) {
        window.location.assign("/login");
        return;
      }
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setSettingsError(data?.error || `Failed to load scan schedule (HTTP ${res.status}).`);
        return;
      }
      if (data?.frequency) {
        setScanSchedule(data.frequency);
      }
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      setSettingsError("Network error while loading scan schedule.");
    }
  };

  const fetchWebhook = async (signal?: AbortSignal) => {
    try {
      const res = await fetch("/api/settings/webhook", { signal });
      if (res.status === 401) {
        window.location.assign("/login");
        return;
      }
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setSettingsError(data?.error || `Failed to load webhook settings (HTTP ${res.status}).`);
        return;
      }
      if (typeof data?.url === "string") {
        setWebhookUrl(data.url);
      }
      if (typeof data?.enabled === "boolean") {
        setWebhookEnabled(data.enabled);
      }
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      setSettingsError("Network error while loading webhook settings.");
    }
  };

  useEffect(() => {
    const controller = new AbortController();
    fetchRules(controller.signal);
    fetchTeam(controller.signal);
    fetchSchedule(controller.signal);
    const savedOrg = localStorage.getItem("veydris_org_name");
    const savedDomain = localStorage.getItem("veydris_org_domain");
    if (savedOrg) setOrgName(savedOrg);
    if (savedDomain) setPrimaryDomain(savedDomain);
    const timers = timersRef.current;
    return () => {
      controller.abort();
      timers.forEach((id) => clearTimeout(id));
      timers.clear();
    };
  }, []);

  useEffect(() => {
    if (!sessionUser.loaded) return;
    const controller = new AbortController();
    setCurrentUserEmail(sessionUser.email);
    if (sessionUser.workspaceName) {
      setOrgName(sessionUser.workspaceName);
    }
    if (isAdminRole(sessionUser.role)) {
      fetchKeys(controller.signal);
      fetchWebhook(controller.signal);
      fetchSonarConfig(controller.signal);
    } else {
      setIsKeysLoading(false);
    }
    fetch(`/api/auth/2fa?status=true&email=${encodeURIComponent(sessionUser.email)}`, {
      signal: controller.signal,
    })
      .then((r) => (r.ok ? r.json().catch(() => null) : null))
      .then((statusData) => {
        if (statusData?.totpEnabled) {
          setMfaStatus("ACTIVE");
          setRemainingRecoveryCodes(statusData.remainingRecoveryCodes ?? 0);
        }
      })
      .catch(() => null);
    return () => controller.abort();
  }, [sessionUser.loaded, sessionUser.email, sessionUser.role, sessionUser.workspaceName]);

  const handleSaveSchedule = async (freq: string) => {
    const prevSchedule = scanSchedule;
    setScanSchedule(freq);
    setSettingsError(null);
    try {
      const res = await fetch("/api/settings/schedule", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ frequency: freq, enabled: freq !== "manual" }),
      });
      if (!res.ok) {
        const errData = await res.json().catch(() => null);
        setScanSchedule(prevSchedule);
        setSettingsError(errData?.error || `Failed to save scan schedule (HTTP ${res.status}).`);
        return;
      }
      setScheduleSaved(true);
      setTimeout(() => setScheduleSaved(false), 2000);
    } catch {
      setScanSchedule(prevSchedule);
      setSettingsError("Network error while saving scan schedule.");
    }
  };

  const getCiSnippet = () => buildCiSnippet(selectedCiPlatform, ciProfile, ciFailOn, instanceOrigin);
  const getCronSnippet = () => buildCronSnippet(scanSchedule, instanceOrigin);

  const handleAddTeamMember = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!inviteName.trim() || !inviteEmail.trim()) return;
    setInviteModalError(null);

    try {
      const res = await fetch("/api/settings/team", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: inviteName.trim(),
          email: inviteEmail.trim(),
          role: inviteRole,
        }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setInviteModalError(data?.error || "Failed to provision user.");
        return;
      }
      if (data?.members) {
        setTeamMembers(data.members);
      }
      if (data?.inviteUrl) {
        const fullLink = `${instanceOrigin}${data.inviteUrl}`;
        const spec = ROLE_CAPABILITIES[inviteRole];
        setTeamActionNotice({
          label: `User created (${inviteRole}). Share this 24-hour one-time activation link:`,
          link: fullLink,
          shareMessage: `You have been invited to ${BRAND.name} SecOps Console as ${spec.role} (${spec.title}).\nCapabilities: ${spec.summary}\nActivate your account & set password (valid 24h): ${fullLink}`,
        });
      }
      setInviteName("");
      setInviteEmail("");
      setInviteModalError(null);
      setIsInviteModalOpen(false);
    } catch {
      setInviteModalError("Network error while provisioning user.");
    }
  };

  const handleUserAction = async (
    userId: string,
    action: "update_role" | "toggle_disabled" | "revoke_sessions" | "create_reset_link",
    role?: string
  ) => {
    try {
      const res = await fetch("/api/settings/team", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ userId, action, ...(role ? { role } : {}) }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setTeamActionNotice({ label: data?.error || `Action denied (HTTP ${res.status}).` });
        return;
      }
      if (data?.members) {
        setTeamMembers(data.members);
      }
      if (data?.resetUrl) {
        setTeamActionNotice({
          label: `15-minute single-use password reset link for ${data.email}:`,
          link: `${instanceOrigin}${data.resetUrl}`,
        });
      } else if (action === "revoke_sessions") {
        setTeamActionNotice({ label: "All active sessions revoked for user." });
      }
    } catch {
      setTeamActionNotice({ label: "Network error while updating workspace user." });
    }
  };

  const handleRemoveTeamMember = async (id: string) => {
    try {
      const res = await fetch(`/api/settings/team?id=${encodeURIComponent(id)}`, { method: "DELETE" });
      const data = await res.json().catch(() => null);
      if (res.ok && data?.members) {
        setTeamMembers(data.members);
      } else if (!res.ok) {
        setTeamActionNotice({ label: data?.error || `Cannot remove user (HTTP ${res.status}).` });
      }
    } catch {
      setTeamActionNotice({ label: "Network error while removing workspace user." });
    }
  };

  const handleSaveOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isAdmin) return;
    setSettingsError(null);
    try {
      const res = await fetch("/api/settings/team", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "update_workspace", workspaceName: orgName }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setSettingsError(data?.error || `Failed to save workspace profile (HTTP ${res.status}).`);
        return;
      }
      localStorage.setItem("veydris_org_name", orgName.trim());
      localStorage.setItem("veydris_org_domain", primaryDomain);
      window.dispatchEvent(new Event("veydris:session-updated"));
      setIsSavedOrg(true);
      setTimeout(() => setIsSavedOrg(false), 2500);
    } catch {
      setSettingsError("Network error while saving workspace profile.");
    }
  };

  const handleCopy = (id: string, text: string) => {
    void copyTextToClipboard(text);
    setCopiedKey(id);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const handleCopyNewToken = (token: string) => {
    void copyTextToClipboard(token);
    setCopiedNewToken(true);
    setTimeout(() => setCopiedNewToken(false), 2500);
  };

  const handleCreateKey = async () => {
    setSettingsError(null);
    try {
      const expiresInDays = newKeyExpiresDays === "never" ? null : Number.parseInt(newKeyExpiresDays, 10);
      const res = await fetch("/api/keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: `CI/CD ${newKeyRole} Token`,
          role: newKeyRole,
          expiresInDays,
        }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setSettingsError(data?.error || `Failed to create API token (HTTP ${res.status}).`);
        return;
      }
      if (data?.token) {
        setNewlyGeneratedToken({ name: data.name, token: data.token });
      }
      await fetchKeys();
    } catch {
      setSettingsError("Network error while creating API token.");
    }
  };

  const handleDeleteKey = async (id: string) => {
    setKeyPendingDelete(id);
  };

  const confirmDeleteKey = async () => {
    if (!keyPendingDelete) return;
    setSettingsError(null);
    try {
      const res = await fetch(`/api/keys?id=${encodeURIComponent(keyPendingDelete)}`, { method: "DELETE" });
      if (!res.ok) {
        const data = await res.json().catch(() => null);
        setSettingsError(data?.error || `Failed to revoke API key (HTTP ${res.status}).`);
        return;
      }
      setKeyPendingDelete(null);
      await fetchKeys();
    } catch {
      setSettingsError("Network error revoking API key.");
    }
  };

  const handleGenerate2fa = async () => {
    setEnrolling2fa(true);
    setMfaMessage(null);
    try {
      const email = currentUserEmail || BRAND.defaultAdminEmail;
      const res = await fetch(`/api/auth/2fa?email=${encodeURIComponent(email)}`);
      const data = await res.json().catch(() => null);
      if (res.ok && data?.secret) {
        setTotpSecret(data.secret);
        setTotpUri(data.otpauthUri);
      } else {
        setMfaMessage(data?.error || `Failed to generate 2FA credentials (HTTP ${res.status}).`);
      }
    } catch (err: unknown) {
      setMfaMessage(err instanceof Error ? err.message : "Network error generating 2FA credentials");
    } finally {
      setEnrolling2fa(false);
    }
  };

  const handleVerify2fa = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!totpSecret || !totpCode.trim()) return;
    setVerifying2fa(true);
    setMfaMessage(null);
    try {
      const email = currentUserEmail || BRAND.defaultAdminEmail;
      const res = await fetch("/api/auth/2fa", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email,
          secret: totpSecret,
          token: totpCode.trim(),
          ...(mfaStatus === "ACTIVE" && currentPasswordFor2fa ? { currentPassword: currentPasswordFor2fa } : {}),
        }),
      });
      const data = await res.json().catch(() => null);
      if (res.ok && data?.success) {
        setMfaStatus("ACTIVE");
        setMfaMessage(data.message || "Two-Factor Authentication successfully activated!");
        setTotpSecret(null);
        setTotpUri(null);
        setTotpCode("");
        setCurrentPasswordFor2fa("");
        if (Array.isArray(data.recoveryCodes)) {
          setRecoveryCodes(data.recoveryCodes);
          setRemainingRecoveryCodes(data.recoveryCodes.length);
        }
      } else {
        setMfaMessage(data?.error || "Invalid 2FA verification code.");
      }
    } catch (err: unknown) {
      setMfaMessage(err instanceof Error ? err.message : "Failed to verify 2FA code.");
    } finally {
      setVerifying2fa(false);
    }
  };

  const handleRevokeAllOwnSessions = async () => {
    setRevokingAllSessions(true);
    setSettingsError(null);
    try {
      const res = await fetch("/api/auth/session?all=true", { method: "DELETE" });
      if (!res.ok) {
        const errData = await res.json().catch(() => null);
        setSettingsError(errData?.error || `Failed to revoke sessions (HTTP ${res.status}).`);
        return;
      }
      localStorage.removeItem("veydris_user");
      window.location.assign("/login");
    } catch {
      setSettingsError("Network error revoking sessions.");
    } finally {
      setRevokingAllSessions(false);
    }
  };

  const handleRestoreFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setRestoring(true);
    setRestoreResult(null);
    try {
      const text = await file.text();
      const backupJson = JSON.parse(text);
      const res = await fetch("/api/backup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "restore", ...backupJson }),
      });
      const data = await res.json().catch(() => null);
      if (res.ok && data?.success) {
        setRestoreResult(data.message || "Database successfully restored from backup snapshot.");
        await fetchKeys();
        await fetchRules();
      } else {
        const errMsg = data?.error || `Failed to restore backup (HTTP ${res.status}).`;
        setRestoreResult(`Error: ${errMsg}`);
      }
    } catch (err: unknown) {
      setRestoreResult(`Error: ${err instanceof Error ? err.message : "Failed to parse backup JSON file."}`);
    } finally {
      setRestoring(false);
      e.target.value = "";
    }
  };

  const handleSaveWebhook = async (enabledOverride?: boolean) => {
    const nextEnabled = typeof enabledOverride === "boolean" ? enabledOverride : webhookEnabled;
    setSavingWebhook(true);
    setWebhookResult(null);
    try {
      const res = await fetch("/api/settings/webhook", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: webhookUrl, enabled: nextEnabled }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setWebhookResult({
          success: false,
          message: data?.error || `Failed to update webhook settings (HTTP ${res.status}).`,
        });
        return;
      }
      setWebhookEnabled(nextEnabled);
      setWebhookResult({
        success: true,
        message: nextEnabled
          ? "Webhook endpoint saved and alerting enabled."
          : "Webhook notifications paused (disabled).",
      });
      scheduleResetTimer(() => setWebhookResult(null), 5000);
    } catch (err: unknown) {
      setWebhookResult({
        success: false,
        message: `Network error: ${err instanceof Error ? err.message : "Unknown error"}`,
      });
    } finally {
      setSavingWebhook(false);
    }
  };

  const handleTestWebhook = async () => {
    setTestingWebhook(true);
    setWebhookResult(null);
    try {
      const saveRes = await fetch("/api/settings/webhook", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: webhookUrl, enabled: true }),
      });
      if (!saveRes.ok) {
        const saveErr = await saveRes.json().catch(() => null);
        setWebhookResult({
          success: false,
          message: saveErr?.error || `Failed to save webhook (HTTP ${saveRes.status}).`,
        });
        return;
      }
      setWebhookEnabled(true);

      const res = await fetch("/api/webhook/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: webhookUrl }),
      });
      const data = await res.json().catch(() => null);
      setWebhookResult({
        success: Boolean(res.ok && data?.success),
        message:
          data?.message ||
          data?.error ||
          (res.ok ? "Webhook test complete" : `Webhook test failed (HTTP ${res.status}).`),
      });
    } catch (err: unknown) {
      setWebhookResult({
        success: false,
        message: `Network error: ${err instanceof Error ? err.message : "Unknown error"}`,
      });
    } finally {
      setTestingWebhook(false);
      scheduleResetTimer(() => setWebhookResult(null), 6000);
    }
  };

  const handleReseed = async () => {
    setConfirmReseedOpen(false);
    setSeeding(true);
    setSeedResult(null);
    try {
      const res = await fetch("/api/seed", { method: "POST" });
      const data = await res.json().catch(() => null);
      if (res.ok && data?.success) {
        setSeedResult(`Database successfully restored! (Targets: ${data.targetsCount}, Scans: ${data.scansCount}, Findings: ${data.findingsCount})`);
      } else {
        const errMsg = data?.error || `Failed to reset database (HTTP ${res.status}).`;
        setSeedResult(`Error: ${errMsg}`);
      }
    } catch (err: unknown) {
      setSeedResult(`Error: ${err instanceof Error ? err.message : "Unknown error"}`);
    } finally {
      setSeeding(false);
    }
  };

  return (
    <div className="flex flex-col min-h-screen">
      <TopHeader
        title="Settings & Workspace Integrations"
        description="Manage API access tokens, alerting webhooks, and team role permissions"
        glossaryKey="devsecops"
      />

      <div className="p-4 sm:p-6 space-y-6 max-w-5xl">
        {settingsError && (
          <div role="alert" className="p-3.5 rounded-xl bg-rose-950/40 border border-rose-500/30 text-xs text-rose-300 flex items-center justify-between gap-2">
            <span>{settingsError}</span>
            <Button size="sm" variant="outline" onClick={() => setSettingsError(null)} className="shrink-0">
              Dismiss
            </Button>
          </div>
        )}
        {/* Live Session RBAC Banner */}
        <Card className="border-brand-500/20 bg-navy-900/80">
          <CardContent className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs font-semibold text-white">Your Active Session Access:</span>
                <span className={`px-2 py-0.5 rounded font-mono text-[10px] font-bold border ${roleSpec.badgeClasses}`}>
                  {sessionUser.role}
                </span>
                <span className="text-xs text-slate-300">({sessionUser.email})</span>
              </div>
              <p className="text-xs text-slate-400">
                {roleSpec.title} &mdash; {roleSpec.summary}
              </p>
            </div>
            {!isAdmin && (
              <Badge variant="INFO">Admin Settings Locked</Badge>
            )}
          </CardContent>
        </Card>

        {/* Workspace Profile */}
        <Card>
          <CardHeader>
            <div>
              <CardTitle>
                {sessionUser.workspaceName || "Security Workspace"} &amp; Governance
              </CardTitle>
              <p className="text-xs text-slate-400 mt-0.5">
                Core organization parameters &bull; Workspace Plan:{" "}
                <span className="font-mono font-semibold text-brand-300">
                  {sessionUser.plan || "FREE"}
                </span>
              </p>
            </div>
            <Badge variant="success">Multi-Tenant SaaS (0 CC Free Tier)</Badge>
          </CardHeader>
          <CardContent className="p-5 space-y-4">
            <form onSubmit={handleSaveOrg} className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label htmlFor="settings-org-name" className="text-xs font-medium text-slate-300">
                    Workspace / Organization Name
                  </label>
                  <input
                    id="settings-org-name"
                    type="text"
                    disabled={!isAdmin}
                    value={orgName}
                    onChange={(e) => setOrgName(e.target.value)}
                    className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500 disabled:opacity-60"
                  />
                </div>
                <div className="space-y-1.5">
                  <label htmlFor="settings-primary-domain" className="text-xs font-medium text-slate-300">
                    Primary Domain (Report Header)
                  </label>
                  <input
                    id="settings-primary-domain"
                    type="text"
                    disabled={!isAdmin}
                    value={primaryDomain}
                    onChange={(e) => setPrimaryDomain(e.target.value)}
                    className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500 disabled:opacity-60"
                  />
                </div>
              </div>
              <div className="flex items-center justify-between pt-1">
                <Button
                  size="sm"
                  variant="secondary"
                  type="submit"
                  disabled={!isAdmin}
                  title={!isAdmin ? "ADMIN role required to modify workspace settings" : undefined}
                >
                  Save Organization Settings
                </Button>
                {isSavedOrg && (
                  <span className="text-xs text-emerald-400 flex items-center gap-1">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    Organization profile updated!
                  </span>
                )}
              </div>
            </form>
          </CardContent>
        </Card>

        {/* Two-Factor Authentication (2FA / TOTP) & Credentials */}
        <TwoFactorAuthCard
          currentUserEmail={currentUserEmail}
          mfaStatus={mfaStatus}
          totpSecret={totpSecret}
          totpUri={totpUri}
          totpCode={totpCode}
          setTotpCode={setTotpCode}
          currentPasswordFor2fa={currentPasswordFor2fa}
          setCurrentPasswordFor2fa={setCurrentPasswordFor2fa}
          enrolling2fa={enrolling2fa}
          verifying2fa={verifying2fa}
          copiedTotpSecret={copiedTotpSecret}
          setCopiedTotpSecret={setCopiedTotpSecret}
          handleGenerate2fa={handleGenerate2fa}
          handleVerify2fa={handleVerify2fa}
          mfaMessage={mfaMessage}
          recoveryCodes={recoveryCodes}
          remainingRecoveryCodes={remainingRecoveryCodes}
          revokingAllSessions={revokingAllSessions}
          handleRevokeAllOwnSessions={handleRevokeAllOwnSessions}
        />

        {/* API Tokens (ADMIN Only) */}
        {isAdmin && (
        <Card>
          <CardHeader className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <CardTitle className="flex items-center gap-2">
                <Key className="w-4 h-4 text-brand-400" />
                API Access Tokens (Scoped &amp; Expiring)
              </CardTitle>
              <p className="text-xs text-slate-400 mt-0.5">
                Issue least-privilege Bearer tokens for GitHub Actions, GitLab CI, or headless auditors.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label="API Key Role Scope"
                value={newKeyRole}
                onChange={(e) => setNewKeyRole(e.target.value as RbacRole)}
                className="h-9 px-2.5 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500"
              >
                <option value="AUDITOR">AUDITOR (Read-Only)</option>
                <option value="OPERATOR">OPERATOR (Scans)</option>
                <option value="ADMIN">ADMIN (Full)</option>
              </select>
              <select
                aria-label="API Key Expiration"
                value={newKeyExpiresDays}
                onChange={(e) => setNewKeyExpiresDays(e.target.value)}
                className="h-9 px-2.5 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500"
              >
                <option value="30">30 Days</option>
                <option value="90">90 Days</option>
                <option value="365">1 Year</option>
                <option value="never">No Expiry</option>
              </select>
              <Button size="sm" variant="primary" onClick={handleCreateKey} className="gap-1.5">
                <Plus className="w-4 h-4" />
                <span>Generate API Key</span>
              </Button>
            </div>
          </CardHeader>
          {newlyGeneratedToken && (
            <div className="mx-5 mb-4 p-4 rounded-xl bg-emerald-950/40 border border-emerald-500/30 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold text-emerald-400 flex items-center gap-1.5">
                  <CheckCircle2 className="w-4 h-4" />
                  New API Token Generated: {newlyGeneratedToken.name}
                </span>
                <button
                  type="button"
                  onClick={() => setNewlyGeneratedToken(null)}
                  className="text-slate-400 hover:text-white text-xs font-mono"
                >
                  Dismiss
                </button>
              </div>
              <p className="text-[11px] text-slate-300">
                Copy this secret token now. For security purposes, this secret will <strong>never be shown again</strong>.
              </p>
              <div className="flex items-center gap-2 pt-1">
                <code className="flex-1 min-w-0 px-3 py-2 rounded-lg bg-navy-950 border border-navy-800 text-xs font-mono text-emerald-300 truncate select-all">
                  {newlyGeneratedToken.token}
                </code>
                <Button
                  size="sm"
                  variant="primary"
                  onClick={() => handleCopyNewToken(newlyGeneratedToken.token)}
                  className="gap-1.5 h-8 text-xs shrink-0"
                >
                  {copiedNewToken ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-300" />
                      <span>Copied!</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      <span>Copy Token</span>
                    </>
                  )}
                </Button>
              </div>
            </div>
          )}
          <CardContent className="p-0 overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-300">
              <thead className="bg-navy-950 text-slate-400 border-b border-navy-800 uppercase tracking-wider text-[10px]">
                <tr>
                  <th className="py-3 px-5">Token Identifier</th>
                  <th className="py-3 px-5">Scope</th>
                  <th className="py-3 px-5">Key Prefix</th>
                  <th className="py-3 px-5">Created</th>
                  <th className="py-3 px-5">Expires</th>
                  <th className="py-3 px-5">Last Used</th>
                  <th className="py-3 px-5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                {renderApiKeyRows(isKeysLoading, apiKeys, handleDeleteKey, handleCopy, copiedKey)}
              </tbody>
            </table>
          </CardContent>
        </Card>
        )}

        {/* CI/CD Pipeline Security Gate Automation */}
        <Card className="border-brand-500/20">
          <CardHeader>
            <div>
              <CardTitle className="flex items-center gap-2">
                <GitBranch className="w-4 h-4 text-brand-400" />
                CI/CD Security Quality Gate Automation
              </CardTitle>
              <p className="text-xs text-slate-400 mt-0.5">
                Block PR merges and build pipelines automatically if new vulnerabilities exceed your threshold.
              </p>
            </div>
            <Badge variant="primary">Shift-Left DevSecOps</Badge>
          </CardHeader>
          <CardContent className="p-5 space-y-4">
            {/* Parameters Selector */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="space-y-1">
                <label className="text-xs font-medium text-slate-300">CI/CD Platform</label>
                <div className="flex flex-wrap gap-1 rounded-lg bg-navy-950 p-1 border border-navy-800">
                  <button
                    type="button"
                    onClick={() => setSelectedCiPlatform("github")}
                    className={`flex-1 min-w-[90px] py-1.5 px-2 min-h-[44px] sm:min-h-0 text-xs font-medium rounded transition-colors ${
                      selectedCiPlatform === "github" ? "bg-brand-600 text-white font-semibold" : "text-slate-400 hover:text-white"
                    }`}
                  >
                    GitHub Actions
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedCiPlatform("gitlab")}
                    className={`flex-1 min-w-[80px] py-1.5 px-2 min-h-[44px] sm:min-h-0 text-xs font-medium rounded transition-colors ${
                      selectedCiPlatform === "gitlab" ? "bg-brand-600 text-white font-semibold" : "text-slate-400 hover:text-white"
                    }`}
                  >
                    GitLab CI
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedCiPlatform("curl")}
                    className={`flex-1 min-w-[75px] py-1.5 px-2 min-h-[44px] sm:min-h-0 text-xs font-medium rounded transition-colors ${
                      selectedCiPlatform === "curl" ? "bg-brand-600 text-white font-semibold" : "text-slate-400 hover:text-white"
                    }`}
                  >
                    cURL CLI
                  </button>
                </div>
              </div>

              <div className="space-y-1">
                <label htmlFor="ci-scan-profile" className="text-xs font-medium text-slate-300">Scan Profile</label>
                <select
                  id="ci-scan-profile"
                  value={ciProfile}
                  onChange={(e) => setCiProfile(e.target.value)}
                  className="w-full min-h-[44px] sm:min-h-0 sm:h-9 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-slate-300 focus:outline-none focus:border-brand-500"
                >
                  <option value="FAST_RECON">Fast Perimeter Recon</option>
                  <option value="OWASP_TOP_10">OWASP Top 10 Core Audit</option>
                  <option value="FULL_DAST">Full Comprehensive DAST</option>
                  <option value="SSL_AUDIT">TLS / SSL Security Audit</option>
                </select>
              </div>

              <div className="space-y-1">
                <label htmlFor="ci-fail-on" className="text-xs font-medium text-slate-300">Fail Pipeline On</label>
                <select
                  id="ci-fail-on"
                  value={ciFailOn}
                  onChange={(e) => setCiFailOn(e.target.value as "CRITICAL" | "HIGH")}
                  className="w-full min-h-[44px] sm:min-h-0 sm:h-9 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-slate-300 focus:outline-none focus:border-brand-500"
                >
                  <option value="CRITICAL">Critical Severity Findings Only</option>
                  <option value="HIGH">Critical OR High Severity Findings</option>
                </select>
              </div>
            </div>

            {/* Code Snippet Box */}
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-300 font-mono break-all min-w-0">
                  {getCiPlatformFileName(selectedCiPlatform)}
                </span>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    void copyTextToClipboard(getCiSnippet());
                    setCopiedCiSnippet(true);
                    setTimeout(() => setCopiedCiSnippet(false), 2000);
                  }}
                  className="h-7 text-xs gap-1.5"
                >
                  {copiedCiSnippet ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedCiSnippet ? "Copied!" : "Copy Workflow YAML"}</span>
                </Button>
              </div>
              <pre className="p-4 rounded-lg bg-navy-950 border border-navy-800 text-xs font-mono text-slate-300 overflow-x-auto whitespace-pre leading-relaxed max-h-56">
                {getCiSnippet()}
              </pre>
            </div>
          </CardContent>
        </Card>

        {/* Webhooks & Alerts (ADMIN Only matching backend RBAC) */}
        {isAdmin && (
          <WebhookSettingsCard
            webhookUrl={webhookUrl}
            webhookEnabled={webhookEnabled}
            savingWebhook={savingWebhook}
            testingWebhook={testingWebhook}
            webhookResult={webhookResult}
            onUrlChange={setWebhookUrl}
            onToggleEnabled={() => handleSaveWebhook(!webhookEnabled)}
            onSave={() => handleSaveWebhook()}
            onTest={handleTestWebhook}
          />
        )}

        {/* Scheduled Headless Continuous Audits */}
        <Card>
          <CardHeader>
            <div>
              <CardTitle className="flex items-center gap-2">
                <Calendar className="w-4 h-4 text-emerald-400" />
                Scheduled Continuous Auditing &amp; Cron Engine
              </CardTitle>
              <p className="text-xs text-slate-400 mt-0.5">
                Automatically trigger autonomous vulnerability re-probes without manual intervention.
              </p>
            </div>
            {scheduleSaved && (
              <Badge variant="success">Schedule Saved!</Badge>
            )}
          </CardHeader>
          <CardContent className="p-5 space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">Automated Audit Frequency</label>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                  {[
                    { key: "manual", label: "Manual Only" },
                    { key: "6h", label: "Every 6 Hours" },
                    { key: "daily", label: "Daily (00:00)" },
                    { key: "weekly", label: "Weekly (Sun)" },
                  ].map((freq) => (
                    <button
                      key={freq.key}
                      type="button"
                      disabled={!canOperate}
                      onClick={() => handleSaveSchedule(freq.key)}
                      className={`py-2 px-2.5 rounded-lg text-xs font-medium border text-center transition-all ${
                        scanSchedule === freq.key
                          ? "bg-brand-600 border-brand-500 text-white font-semibold shadow-sm"
                          : "bg-navy-950 border-navy-800 text-slate-400 hover:text-white"
                      } ${!canOperate ? "opacity-60 cursor-not-allowed" : ""}`}
                    >
                      {freq.label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label className="text-xs font-medium text-slate-300">Linux / Docker Crontab One-Liner</label>
                  <button
                    type="button"
                    onClick={() => {
                      void copyTextToClipboard(getCronSnippet());
                      setCopiedCron(true);
                      setTimeout(() => setCopiedCron(false), 2000);
                    }}
                    className="text-[11px] text-brand-400 hover:text-brand-300 flex items-center gap-1"
                  >
                    {copiedCron ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                    <span>{copiedCron ? "Copied Crontab!" : "Copy Crontab"}</span>
                  </button>
                </div>
                <pre className="p-2.5 rounded-lg bg-navy-950 border border-navy-800 text-[11px] font-mono text-emerald-300 overflow-x-auto whitespace-pre leading-relaxed">
                  {getCronSnippet()}
                </pre>
              </div>
            </div>
          </CardContent>
        </Card>

        {/* Team Members & Roles */}
        <Card>
          <CardHeader>
            <div>
              <CardTitle className="flex items-center gap-2">
                <Users className="w-4 h-4 text-blue-400" />
                SecOps Team Members &amp; RBAC
              </CardTitle>
              <p className="text-xs text-slate-400 mt-0.5">
                {sessionUser.publicRegistrationEnabled
                  ? "Public signup gives new developers their own isolated workspace. Invite colleagues here to collaborate inside THIS workspace as ADMIN, OPERATOR, or AUDITOR."
                  : "Invite-only perimeter: Admin provisions teammate accounts inside this workspace via 24h onboarding links."}
              </p>
            </div>
            {isAdmin && (
              <Button
                size="sm"
                variant="outline"
                onClick={() => setIsInviteModalOpen(true)}
                className="gap-1.5 text-xs"
              >
                <Plus className="w-3.5 h-3.5 text-brand-400" />
                Invite Member
              </Button>
            )}
          </CardHeader>
          {teamActionNotice && (
            <div className="mx-5 mb-4 p-3.5 rounded-xl bg-brand-950/40 border border-brand-500/30 space-y-2 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="text-brand-200 font-medium">{teamActionNotice.label}</span>
                <button
                  type="button"
                  onClick={() => setTeamActionNotice(null)}
                  className="text-slate-400 hover:text-white font-mono text-[11px]"
                >
                  Dismiss
                </button>
              </div>
              {teamActionNotice.link && (
                <div className="flex flex-wrap items-center gap-2">
                  <code className="flex-1 min-w-[200px] px-2.5 py-1.5 rounded bg-navy-950 border border-navy-800 font-mono text-[11px] text-emerald-300 truncate select-all">
                    {teamActionNotice.link}
                  </code>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => void copyTextToClipboard(teamActionNotice.link || "")}
                    className="h-7 text-[11px] shrink-0 gap-1"
                  >
                    <Copy className="w-3 h-3" />
                    <span>Copy Link</span>
                  </Button>
                  {teamActionNotice.shareMessage && (
                    <Button
                      type="button"
                      size="sm"
                      variant="primary"
                      onClick={() => void copyTextToClipboard(teamActionNotice.shareMessage || "")}
                      className="h-7 text-[11px] shrink-0 gap-1"
                    >
                      <Copy className="w-3 h-3" />
                      <span>Copy Invite Message</span>
                    </Button>
                  )}
                </div>
              )}
            </div>
          )}
          <CardContent className="p-0 overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-300">
              <thead className="bg-navy-950 text-slate-400 border-b border-navy-800 uppercase tracking-wider text-[10px]">
                <tr>
                  <th className="py-3 px-5">Name &amp; Email</th>
                  <th className="py-3 px-5">RBAC Role</th>
                  <th className="py-3 px-5">Status</th>
                  <th className="py-3 px-5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                {renderTeamMemberRows(
                  isTeamLoading,
                  teamMembers,
                  isAdmin,
                  handleUserAction,
                  handleRemoveTeamMember
                )}
              </tbody>
            </table>
          </CardContent>
        </Card>

        {/* Invite Team Member Modal */}
        <Modal
          isOpen={isInviteModalOpen}
          onClose={() => {
            setIsInviteModalOpen(false);
            setInviteModalError(null);
          }}
          title="Provision RBAC User Account"
          description="Create a real authenticated user account and generate a 24-hour single-use password activation link."
        >
          <form onSubmit={handleAddTeamMember} className="space-y-4">
            {inviteModalError && (
              <div role="alert" className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
                {inviteModalError}
              </div>
            )}
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Full Name</label>
              <input
                type="text"
                required
                value={inviteName}
                onChange={(e) => setInviteName(e.target.value)}
                placeholder="e.g. Rachel Adams"
                className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Email Address</label>
              <input
                type="email"
                required
                value={inviteEmail}
                onChange={(e) => setInviteEmail(e.target.value)}
                placeholder="secops@yourcompany.com"
                className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Role &amp; Permission Level</label>
              <select
                value={inviteRole}
                onChange={(e) => setInviteRole(e.target.value as RbacRole)}
                className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500"
              >
                <option value="AUDITOR">AUDITOR (Read-only Dashboards &amp; Reports)</option>
                <option value="OPERATOR">OPERATOR (Targets, Scans &amp; Triage)</option>
                <option value="ADMIN">ADMIN (Full Workspace &amp; User Control)</option>
              </select>
            </div>

            <div className="pt-2 flex items-center justify-end gap-2">
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => setIsInviteModalOpen(false)}
              >
                Cancel
              </Button>
              <Button type="submit" variant="primary" size="sm">
                Add Team Member
              </Button>
            </div>
          </form>
        </Modal>

        {/* Custom Enterprise Security Rules Engine */}
        <Card>
          <CardHeader className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <CardTitle className="flex items-center gap-2">
                <Sliders className="w-4 h-4 text-brand-400" />
                Custom Enterprise Security Rules (No-Code Rule Builder)
              </CardTitle>
              <p className="text-xs text-slate-400 mt-0.5">
                Define bespoke compliance checks, mandated headers, and data leakage matchers evaluated during all automated DAST scans.
              </p>
            </div>
            {isAdmin && (
              <Button
                size="sm"
                variant="primary"
                onClick={() => setIsRuleModalOpen(true)}
                className="gap-1.5"
              >
                <Plus className="w-4 h-4" />
                <span>Create Rule</span>
              </Button>
            )}
          </CardHeader>
          <CardContent className="p-0 overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-300">
              <thead className="bg-navy-950 text-slate-400 border-b border-navy-800 uppercase tracking-wider text-[10px]">
                <tr>
                  <th className="py-3 px-5">Status</th>
                  <th className="py-3 px-5">Rule Name &amp; Description</th>
                  <th className="py-3 px-5">Severity</th>
                  <th className="py-3 px-5">Evaluation Matcher</th>
                  <th className="py-3 px-5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                {renderCustomRuleRows(isRulesLoading, customRules, isAdmin, handleToggleRule, handleDeleteRule)}
              </tbody>
            </table>
          </CardContent>
        </Card>

        {/* Create Rule Modal */}
        <Modal
          isOpen={isRuleModalOpen}
          onClose={() => {
            setIsRuleModalOpen(false);
            setRuleModalError(null);
          }}
          title="Create Custom Security Rule"
          description="Build a no-code security policy rule evaluated across all monitored targets during scans."
        >
          <form onSubmit={handleCreateRule} className="space-y-4">
            {ruleModalError && (
              <div role="alert" className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
                {ruleModalError}
              </div>
            )}
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Rule Name</label>
              <input
                type="text"
                required
                value={newRuleName}
                onChange={(e) => setNewRuleName(e.target.value)}
                placeholder="e.g., Mandatory X-Enterprise-Tenant-ID Header"
                className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Description &amp; Policy Objective</label>
              <textarea
                rows={2}
                value={newRuleDesc}
                onChange={(e) => setNewRuleDesc(e.target.value)}
                placeholder="Explain the security rationale or compliance standard requirement..."
                className="w-full p-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 resize-none"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">Severity</label>
                <select
                  value={newRuleSeverity}
                  onChange={(e) => setNewRuleSeverity(e.target.value as "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO")}
                  className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500"
                >
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="LOW">LOW</option>
                  <option value="INFO">INFO</option>
                </select>
              </div>

              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">Condition / Matcher</label>
                <select
                  value={newRuleMatchType}
                  onChange={(e) => setNewRuleMatchType(e.target.value as "header_missing" | "header_contains" | "header_not_contains" | "body_contains" | "status_code_equals")}
                  className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500"
                >
                  <option value="header_missing">Header is Missing</option>
                  <option value="header_contains">Header Contains Value</option>
                  <option value="header_not_contains">Header Missing Value</option>
                  <option value="body_contains">Response Body Contains Pattern</option>
                  <option value="status_code_equals">HTTP Status Code Equals</option>
                </select>
              </div>
            </div>

            {newRuleMatchType.startsWith("header_") && (
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">Target Header Name</label>
                <input
                  type="text"
                  required
                  value={newRuleHeader}
                  onChange={(e) => setNewRuleHeader(e.target.value)}
                  placeholder="e.g., x-frame-options or permissions-policy"
                  className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 font-mono"
                />
              </div>
            )}

            {newRuleMatchType !== "header_missing" && (
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">Match Pattern / Value / Status</label>
                <input
                  type="text"
                  required
                  value={newRulePattern}
                  onChange={(e) => setNewRulePattern(e.target.value)}
                  placeholder={newRuleMatchType === "status_code_equals" ? "e.g., 500" : "e.g., wildcard * or staging-secret"}
                  className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 font-mono"
                />
              </div>
            )}

            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Remediation Guidance</label>
              <textarea
                rows={2}
                value={newRuleRemediation}
                onChange={(e) => setNewRuleRemediation(e.target.value)}
                placeholder="Recommended developer fix action..."
                className="w-full p-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 resize-none"
              />
            </div>

            <div className="pt-2 flex items-center justify-end gap-2">
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => setIsRuleModalOpen(false)}
              >
                Cancel
              </Button>
              <Button type="submit" variant="primary" size="sm">
                Save &amp; Activate Rule
              </Button>
            </div>
          </form>
        </Modal>

        {/* SonarQube & SonarCloud Server Integration (ADMIN Only) */}
        {isAdmin && (
        <Card>
          <CardHeader className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <CardTitle className="flex items-center gap-2">
                <Code2 className="w-4 h-4 text-brand-400" />
                SonarQube &amp; SonarCloud Server Integration
              </CardTitle>
              <p className="text-xs text-slate-400 mt-0.5">
                Connect your central SonarQube instance or SonarCloud organization to synchronize Quality Gate ratings, code smells, and SAST vulnerabilities.
              </p>
            </div>
            <Badge variant="primary">Clean as You Code</Badge>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">Sonar Server URL</label>
                <input
                  type="text"
                  value={sonarServerUrl}
                  onChange={(e) => setSonarServerUrl(e.target.value)}
                  placeholder="https://sonarcloud.io or http://localhost:9000"
                  className="w-full h-9 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 font-mono"
                />
              </div>

              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">User / Analysis Token</label>
                <input
                  type="password"
                  value={sonarToken}
                  onChange={(e) => setSonarToken(e.target.value)}
                  placeholder="squ_... or sqp_... (leaves unchanged if blank)"
                  className="w-full h-9 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 font-mono"
                />
              </div>

              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">Organization Key (SonarCloud)</label>
                <input
                  type="text"
                  value={sonarOrg}
                  onChange={(e) => setSonarOrg(e.target.value)}
                  placeholder="e.g. veydris-secops"
                  className="w-full h-9 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500"
                />
              </div>

              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">Default Quality Gate Profile</label>
                <input
                  type="text"
                  value={sonarGate}
                  onChange={(e) => setSonarGate(e.target.value)}
                  placeholder="Sonar way"
                  className="w-full h-9 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500"
                />
              </div>
            </div>

            <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer pt-1">
              <input
                type="checkbox"
                checked={sonarAutoSync}
                onChange={(e) => setSonarAutoSync(e.target.checked)}
                className="rounded bg-navy-950 border-navy-700 text-brand-500 focus:ring-brand-500"
              />
              <span>Automatically sync SonarQube Quality Gate metrics when scans complete</span>
            </label>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
              <div className="flex items-center gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={sonarTesting}
                  onClick={handleTestSonar}
                  className="gap-1.5"
                >
                  {sonarTesting ? (
                    <>
                      <RotateCcw className="w-3.5 h-3.5 animate-spin" />
                      Testing Connection...
                    </>
                  ) : (
                    "Test Connection"
                  )}
                </Button>

                {sonarSaveSuccess && (
                  <span className="text-xs text-emerald-400 flex items-center gap-1">
                    <CheckCircle2 className="w-3.5 h-3.5" /> Sonar settings saved!
                  </span>
                )}
              </div>

              <Button
                size="sm"
                variant="primary"
                disabled={sonarSaving}
                onClick={handleSaveSonar}
              >
                {sonarSaving ? "Saving..." : "Save Sonar Configuration"}
              </Button>
            </div>

            {sonarTestResult && (
              <div
                className={`p-3 rounded-lg text-xs flex items-center gap-2 ${
                  sonarTestResult.success
                    ? "bg-emerald-950/40 text-emerald-300 border border-emerald-500/30"
                    : "bg-red-950/40 text-red-300 border border-red-500/30"
                }`}
              >
                {sonarTestResult.success ? (
                  <CheckCircle2 className="w-4 h-4 flex-shrink-0 text-emerald-400" />
                ) : (
                  <AlertTriangle className="w-4 h-4 flex-shrink-0 text-red-400" />
                )}
                <span>{sonarTestResult.message}</span>
              </div>
            )}
          </CardContent>
        </Card>
        )}

        {/* Database & Demo Telemetry Operations (ADMIN Only) */}
        {isAdmin && (
          <DatabaseMaintenanceCard
            restoring={restoring}
            restoreResult={restoreResult}
            seeding={seeding}
            seedResult={seedResult}
            onRestoreFile={handleRestoreFile}
            onOpenConfirmReseed={() => setConfirmReseedOpen(true)}
          />
        )}

        <Modal
          isOpen={Boolean(keyPendingDelete)}
          onClose={() => setKeyPendingDelete(null)}
          title="Revoke API Access Token"
          description="Any CI/CD workflows or automated scripts using this key will immediately stop authenticating."
        >
          <div className="space-y-4">
            <p className="text-xs text-slate-300 leading-relaxed">
              Are you sure you want to permanently revoke this API token?
            </p>
            <div className="flex items-center justify-end gap-2">
              <Button variant="ghost" size="sm" onClick={() => setKeyPendingDelete(null)}>
                Cancel
              </Button>
              <Button variant="danger" size="sm" onClick={confirmDeleteKey}>
                Revoke Token
              </Button>
            </div>
          </div>
        </Modal>

        <Modal
          isOpen={confirmReseedOpen}
          onClose={() => setConfirmReseedOpen(false)}
          title="Reset & Re-seed Telemetry Database"
          description="Cleans existing scan history and restores baseline demonstration records in SQLite."
        >
          <div className="space-y-4">
            <p className="text-xs text-slate-300 leading-relaxed">
              Are you sure you want to reset and re-seed the database with baseline telemetry?
            </p>
            <div className="flex items-center justify-end gap-2">
              <Button variant="ghost" size="sm" onClick={() => setConfirmReseedOpen(false)}>
                Cancel
              </Button>
              <Button variant="danger" size="sm" isLoading={seeding} onClick={handleReseed}>
                Confirm Re-seed
              </Button>
            </div>
          </div>
        </Modal>
      </div>
    </div>
  );
}

function WebhookSettingsCard({
  webhookUrl,
  webhookEnabled,
  savingWebhook,
  testingWebhook,
  webhookResult,
  onUrlChange,
  onToggleEnabled,
  onSave,
  onTest,
}: {
  webhookUrl: string;
  webhookEnabled: boolean;
  savingWebhook: boolean;
  testingWebhook: boolean;
  webhookResult: { success: boolean; message: string } | null;
  onUrlChange: (url: string) => void;
  onToggleEnabled: () => void;
  onSave: () => void;
  onTest: () => void;
}) {
  return (
    <Card>
      <CardHeader className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <CardTitle className="flex items-center gap-2">
            <Webhook className="w-4 h-4 text-amber-400" />
            Alerting &amp; Notification Webhooks
          </CardTitle>
          <p className="text-xs text-slate-400 mt-0.5">
            Automatically dispatch payloads when CRITICAL or HIGH vulnerabilities are detected.
          </p>
        </div>
        <Button
          size="sm"
          variant={webhookEnabled ? "outline" : "ghost"}
          disabled={savingWebhook}
          onClick={onToggleEnabled}
          className="text-xs"
        >
          {webhookEnabled ? "Alerts Active (Pause)" : "Alerts Paused (Enable)"}
        </Button>
      </CardHeader>
      <CardContent className="p-5 space-y-4">
        <div className="space-y-1.5">
          <label htmlFor="settings-webhook-url" className="text-xs font-medium text-slate-300">Slack / Discord / Webhook Endpoint</label>
          <div className="flex flex-col sm:flex-row gap-2">
            <input
              id="settings-webhook-url"
              type="url"
              value={webhookUrl}
              onChange={(e) => onUrlChange(e.target.value)}
              placeholder="https://hooks.slack.com/services/..."
              className="flex-1 min-w-0 h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500 font-mono"
            />
            <Button
              size="sm"
              variant="primary"
              disabled={savingWebhook || testingWebhook}
              onClick={onSave}
              className="whitespace-nowrap min-h-[40px]"
            >
              {savingWebhook ? "Saving..." : "Save Webhook"}
            </Button>
            <Button
              size="sm"
              variant="secondary"
              disabled={testingWebhook || savingWebhook}
              onClick={onTest}
              className="whitespace-nowrap min-h-[40px]"
            >
              {testingWebhook ? "Pinging..." : "Send Test Ping"}
            </Button>
          </div>
          {webhookResult && (
            <div
              className={`text-xs flex items-center gap-1.5 pt-1.5 p-2 rounded ${
                webhookResult.success
                  ? "text-emerald-300 bg-emerald-950/30 border border-emerald-500/20"
                  : "text-amber-300 bg-amber-950/30 border border-amber-500/20"
              }`}
            >
              {webhookResult.success ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0" />
              ) : (
                <AlertTriangle className="w-4 h-4 text-amber-400 flex-shrink-0" />
              )}
              <span>{webhookResult.message}</span>
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}

function DatabaseMaintenanceCard({
  restoring,
  restoreResult,
  seeding,
  seedResult,
  onRestoreFile,
  onOpenConfirmReseed,
}: {
  restoring: boolean;
  restoreResult: string | null;
  seeding: boolean;
  seedResult: string | null;
  onRestoreFile: (e: React.ChangeEvent<HTMLInputElement>) => Promise<void>;
  onOpenConfirmReseed: () => void;
}) {
  return (
    <Card className="border-navy-700 bg-navy-900/90">
      <CardHeader>
        <div>
          <CardTitle className="flex items-center gap-2 text-white">
            <Database className="w-4 h-4 text-brand-400" />
            Workspace Database Telemetry &amp; Maintenance
          </CardTitle>
          <p className="text-xs text-slate-400 mt-0.5">
            Manage persistent SQLite / Turso workspace state, backups, and telemetry retention.
          </p>
        </div>
        <Badge variant="warning">Zero CC / Persistent DB</Badge>
      </CardHeader>
      <CardContent className="p-5 space-y-4">
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 p-4 rounded-lg bg-navy-950 border border-navy-800">
          <div className="space-y-1">
            <div className="text-xs font-semibold text-white flex items-center gap-2">
              <Download className="w-3.5 h-3.5 text-emerald-400" />
              Disaster Recovery &amp; Database Backup Snapshot
            </div>
            <p className="text-xs text-slate-400 max-w-lg">
              Exports a non-blocking JSON disaster recovery snapshot of all targets, vulnerabilities, custom rules, audit trails, and configurations with cryptographic SHA-256 verification checksum.
            </p>
          </div>
          <Button
            size="sm"
            variant="outline"
            onClick={() => {
              window.location.href = "/api/backup";
            }}
            className="whitespace-nowrap gap-1.5"
          >
            <Download className="w-3.5 h-3.5 text-emerald-400" />
            Download Backup (.json)
          </Button>
        </div>

        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 p-4 rounded-lg bg-navy-950 border border-navy-800">
          <div className="space-y-1">
            <div className="text-xs font-semibold text-white flex items-center gap-2">
              <Upload className="w-3.5 h-3.5 text-cyan-400" />
              <span>Restore Database Backup</span>
            </div>
            <p className="text-xs text-slate-400 max-w-lg">
              Upload a previously exported Veydris JSON backup snapshot to restore targets and custom rules with cryptographic verification.
            </p>
          </div>
          <label className="inline-flex items-center justify-center min-h-[44px] sm:min-h-0 sm:h-8 px-3 text-xs font-medium rounded-lg border border-navy-700 bg-navy-900 text-slate-200 hover:text-white hover:bg-navy-800 cursor-pointer transition-colors whitespace-nowrap gap-1.5 focus-within:ring-2 focus-within:ring-brand-500">
            <Upload className={`w-3.5 h-3.5 text-cyan-400 ${restoring ? "animate-spin" : ""}`} />
            <span>{restoring ? "Restoring..." : "Upload & Restore"}</span>
            <input
              type="file"
              aria-label="Upload JSON backup snapshot"
              accept=".json,application/json"
              className="sr-only"
              disabled={restoring}
              onChange={onRestoreFile}
            />
          </label>
        </div>

        {restoreResult && (
          <div
            className={`p-3 rounded-lg text-xs flex items-center gap-2 ${
              restoreResult.startsWith("Error")
                ? "bg-red-950/40 text-red-300 border border-red-500/30"
                : "bg-emerald-950/40 text-emerald-300 border border-emerald-500/30"
            }`}
          >
            {restoreResult.startsWith("Error") ? (
              <AlertTriangle className="w-4 h-4 flex-shrink-0 text-red-400" />
            ) : (
              <CheckCircle2 className="w-4 h-4 flex-shrink-0 text-emerald-400" />
            )}
            <span>{restoreResult}</span>
          </div>
        )}

        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 p-4 rounded-lg bg-navy-950 border border-navy-800">
          <div className="space-y-1">
            <div className="text-xs font-semibold text-white flex items-center gap-2">
              <RotateCcw className="w-3.5 h-3.5 text-brand-400" />
              Reset &amp; Re-seed Baseline Telemetry
            </div>
            <p className="text-xs text-slate-400 max-w-lg">
              Cleans current workspace scan records and reloads OWASP Top 10 findings, production targets, and compliance scorecards into persistent database storage.
            </p>
          </div>
          <Button
            size="sm"
            variant="secondary"
            disabled={seeding}
            onClick={onOpenConfirmReseed}
            className="whitespace-nowrap"
          >
            <RotateCcw className={`w-3.5 h-3.5 mr-1.5 ${seeding ? "animate-spin" : ""}`} />
            {seeding ? "Re-seeding..." : "Re-seed Demo Data"}
          </Button>
        </div>

        {seedResult && (
          <div
            className={`p-3 rounded-lg text-xs flex items-center gap-2 ${
              seedResult.startsWith("Error")
                ? "bg-red-950/40 text-red-300 border border-red-500/30"
                : "bg-emerald-950/40 text-emerald-300 border border-emerald-500/30"
            }`}
          >
            {seedResult.startsWith("Error") ? (
              <AlertTriangle className="w-4 h-4 flex-shrink-0 text-red-400" />
            ) : (
              <CheckCircle2 className="w-4 h-4 flex-shrink-0 text-emerald-400" />
            )}
            <span>{seedResult}</span>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
