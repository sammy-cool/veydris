/**
 * Centralized Single Source of Truth for RBAC Role Capabilities & Presentation Metadata.
 */
export type RbacRole = "ADMIN" | "OPERATOR" | "AUDITOR";

export interface RoleCapabilitySpec {
  role: RbacRole;
  title: string;
  summary: string;
  permissions: readonly string[];
  badgeClasses: string;
}

export const ROLE_CAPABILITIES: Record<RbacRole, RoleCapabilitySpec> = {
  ADMIN: {
    role: "ADMIN",
    title: "Workspace Administrator",
    summary: "Manage workspace users, API keys, inventory and security settings",
    permissions: [
      "Provision & manage RBAC users and roles",
      "Issue, scope & revoke API keys",
      "Run simulations, manage inventory and triage recorded findings",
      "Review authorization references, integration preferences and record exports",
    ],
    badgeClasses: "bg-brand-500/15 text-brand-300 border-brand-500/30",
  },
  OPERATOR: {
    role: "OPERATOR",
    title: "Security Operator",
    summary: "Register assets, inspect code and performance evidence, and triage findings",
    permissions: [
      "Register authorized asset metadata",
      "Run sample simulations and local code analysis; inspect performance evidence",
      "Record finding dispositions and review remediation examples",
      "View dashboards, compliance & export reports",
    ],
    badgeClasses: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  },
  AUDITOR: {
    role: "AUDITOR",
    title: "Security Auditor (Read-Only)",
    summary: "Read-only access to posture dashboards, vulnerability logs, compliance & exports",
    permissions: [
      "View Security Overview & Attack Surface Topology",
      "Inspect finding records, simulation history & audit logs",
      "View Compliance Review (SOC 2, ISO, PCI, HIPAA)",
      "Export CSV, SARIF & HTML Compliance Dossiers",
    ],
    badgeClasses: "bg-cyan-500/15 text-cyan-300 border-cyan-500/30",
  },
};

export function normalizeRbacRole(raw?: string | null): RbacRole {
  const upper = raw?.toUpperCase();
  if (upper === "ADMIN" || upper === "OPERATOR" || upper === "AUDITOR") {
    return upper;
  }
  return "AUDITOR";
}

export function isAdminRole(role?: string | null): boolean {
  return normalizeRbacRole(role) === "ADMIN";
}

export function isOperatorOrAdmin(role?: string | null): boolean {
  const normalized = normalizeRbacRole(role);
  return normalized === "ADMIN" || normalized === "OPERATOR";
}
