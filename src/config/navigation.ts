import React from "react";
import {
  ClipboardCheck,
  LayoutDashboard,
  ShieldAlert,
  Globe,
  Radio,
  Code2,
  PackageCheck,
  Zap,
  Award,
  FileText,
  Terminal,
  Settings,
} from "lucide-react";

export interface DashboardNavItem {
  id: string;
  name: string;
  commandLabel: string;
  href: string;
  keywords: string;
  icon: React.ComponentType<{ className?: string }>;
}

/**
 * Single source of truth for dashboard sidebar and command palette navigation.
 */
export const DASHBOARD_NAV_ITEMS: readonly DashboardNavItem[] = [
  {
    id: "nav-overview",
    name: "Overview",
    commandLabel: "Overview (Recorded Evidence)",
    href: "/dashboard",
    keywords: "home dashboard records posture",
    icon: LayoutDashboard,
  },
  {
    id: "nav-page-checks",
    name: "Page checks",
    commandLabel: "Check a page and compare results",
    href: "/dashboard/page-checks",
    keywords: "website page title recheck traffic evidence",
    icon: ClipboardCheck,
  },
  {
    id: "nav-vulns",
    name: "Vulnerabilities",
    commandLabel: "Vulnerabilities Backlog",
    href: "/dashboard/vulnerabilities",
    keywords: "cwe cve kev triage findings",
    icon: ShieldAlert,
  },
  {
    id: "nav-targets",
    name: "Targets",
    commandLabel: "Target Inventory & Authorization",
    href: "/dashboard/targets",
    keywords: "domains assets inventory authorization",
    icon: Globe,
  },
  {
    id: "nav-scans",
    name: "Scans",
    commandLabel: "Scan Records & Simulations",
    href: "/dashboard/scans",
    keywords: "dast spider nuclei oast",
    icon: Radio,
  },
  {
    id: "nav-sast",
    name: "Code Quality & SAST",
    commandLabel: "Code Quality, SAST & Secrets",
    href: "/dashboard/code-analysis",
    keywords: "ast dockerfile sonar secrets",
    icon: Code2,
  },
  {
    id: "nav-sbom",
    name: "SBOM & Supply Chain",
    commandLabel: "SBOM & Supply Chain Evidence",
    href: "/dashboard/supply-chain",
    keywords: "cyclonedx npm pypi go mod kev",
    icon: PackageCheck,
  },
  {
    id: "nav-review",
    name: "Release Review",
    commandLabel: "Review an application release",
    href: "/dashboard/review",
    keywords: "workspace release review application commit",
    icon: ClipboardCheck,
  },
  {
    id: "nav-stress",
    name: "Launch & Speed Checks",
    commandLabel: "Check page speed before launch",
    href: "/dashboard/stress-test",
    keywords: "traffic simulation bottleneck launch readiness k6 prometheus performance sre",
    icon: Zap,
  },
  {
    id: "nav-compliance",
    name: "Compliance & Audits",
    commandLabel: "Compliance & Evidence Review",
    href: "/dashboard/compliance",
    keywords: "owasp soc2 iso27001 pci hipaa",
    icon: Award,
  },
  {
    id: "nav-reports",
    name: "Reports",
    commandLabel: "Security Reports & SARIF",
    href: "/dashboard/reports",
    keywords: "sarif csv html pdf export",
    icon: FileText,
  },
  {
    id: "nav-api",
    name: "API Reference",
    commandLabel: "API Reference",
    href: "/dashboard/api-docs",
    keywords: "rest curl bearer endpoints",
    icon: Terminal,
  },
  {
    id: "nav-settings",
    name: "Settings",
    commandLabel: "Settings, RBAC, 2FA & Rules",
    href: "/dashboard/settings",
    keywords: "totp keys webhooks team",
    icon: Settings,
  },
] as const;
