"use client";

import React, { useState } from "react";
import Link from "next/link";
import {
  Zap,
  Lock,
  Terminal,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  FileCheck,
  Copy,
  Check,
  GitBranch,
} from "lucide-react";
import { Navbar } from "@/components/layout/Navbar";
import { copyTextToClipboard } from "@/lib/utils";
import { ThreatShield3D, HeroTabId } from "@/components/landing/ThreatShield3D";
import { HeroControlPlane } from "@/components/landing/HeroControlPlane";
import { getButtonClassName } from "@/components/ui/Button";
import { Badge } from "@/components/ui/Badge";
import { Card, CardContent } from "@/components/ui/Card";
import { InfoTooltip } from "@/components/ui/InfoTooltip";
import { WidgetErrorBoundary } from "@/components/ui/WidgetErrorBoundary";
import { BRAND } from "@/config/brand";
import { APP_META } from "@/constants";

export default function LandingPage() {
  const [activeFaq, setActiveFaq] = useState<number | null>(null);
  const [activeHeroTab, setActiveHeroTab] = useState<HeroTabId>("dast");
  const [copiedDocker, setCopiedDocker] = useState(false);
  const [copiedCurl, setCopiedCurl] = useState(false);
  const [hostUrl, setHostUrl] = useState<string>(BRAND.productionUrl);

  const dockerCommand = `docker run -d -p 3000:3000 ${BRAND.dockerImage}`;

  const handleCopyDocker = async () => {
    const ok = await copyTextToClipboard(dockerCommand);
    if (!ok) return;
    setCopiedDocker(true);
    setTimeout(() => setCopiedDocker(false), 2000);
  };

  React.useEffect(() => {
    if (typeof window !== "undefined") {
      setHostUrl(window.location.origin);
    }
  }, []);

  const handleCopyCurl = async () => {
    const ok = await copyTextToClipboard(
      `curl -X POST ${hostUrl}/api/scans \\\n  -H "Authorization: Bearer <API_KEY>" \\\n  -H "Content-Type: application/json" \\\n  -d '{"targetUrl": "${BRAND.productionUrl}", "profile": "OWASP_TOP_10"}'`
    );
    if (!ok) return;
    setCopiedCurl(true);
    setTimeout(() => setCopiedCurl(false), 2000);
  };

  const faqs = [
    {
      q: `Is ${BRAND.name} really 100% free with no credit card required?`,
      a: `Yes. ${BRAND.name} is designed to be completely free and open-source. The scanner runs directly in your environment with TypeScript and SQLite WAL or Turso libSQL storage, requiring zero paid APIs or credit cards.`,
    },
    {
      q: `What types of security scans does ${BRAND.name} execute?`,
      a: `${BRAND.name} performs automated DAST audits including HTTP Security Headers (HSTS, CSP, X-Frame-Options), CORS wildcard misconfigurations, sensitive file exposures (.git, .env, backups), and OWASP Top 10 heuristics (SQL injection, reflected XSS, SSRF).`,
    },
    {
      q: `Can I integrate ${BRAND.name} into our CI/CD deployment pipelines?`,
      a: `Absolutely. ${BRAND.name} features a RESTful API and CLI webhook endpoints. You can trigger automated security regression audits on every pull request or deployment.`,
    },
    {
      q: `How does ${BRAND.name} verify vulnerability findings?`,
      a: "Every finding comes with raw HTTP request and response proof-of-concept evidence, CVSS v3.1 base metrics, and actionable code patch recommendations to eliminate false positives.",
    },
  ];

  return (
    <div className="min-h-screen bg-navy-950 flex flex-col">
      <Navbar />

      <main className="flex-1">
      {/* Hero Section */}
      <section className="relative pt-24 pb-14 md:pt-28 md:pb-20 overflow-hidden">
        {/* Architectural Cyber Grid Backdrop */}
        <div
          aria-hidden="true"
          className="absolute inset-0 pointer-events-none opacity-35 [mask-image:radial-gradient(ellipse_at_center,black_45%,transparent_80%)]"
          style={{
            backgroundImage:
              "linear-gradient(to right, rgba(51, 65, 85, 0.35) 1px, transparent 1px), linear-gradient(to bottom, rgba(51, 65, 85, 0.35) 1px, transparent 1px)",
            backgroundSize: "48px 48px",
          }}
        />
        {/* Dual Ambient Indigo & Cyan Glows */}
        <div className="absolute top-20 left-1/4 w-[520px] h-[300px] bg-brand-600/20 blur-[130px] pointer-events-none rounded-full" />
        <div className="absolute top-16 right-1/4 w-[420px] h-[280px] bg-cyan-500/15 blur-[130px] pointer-events-none rounded-full" />

        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 relative z-10">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
            {/* Left: Positioning, CTAs & Copyable Quickstart */}
            <div className="lg:col-span-7 text-center lg:text-left space-y-5 min-w-0">
              <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-brand-500/10 border border-brand-500/20 text-brand-400 text-xs font-medium max-w-full">
                <span className="w-2 h-2 rounded-full bg-brand-500 animate-pulse shrink-0" />
                <span className="truncate">{BRAND.name} v{APP_META.version} • Autonomous AppSec &amp; DevSecOps • 100% Free</span>
                <InfoTooltip glossaryKey="devsecops" />
              </div>

              <h1 className="text-3xl sm:text-4xl lg:text-[2.75rem] xl:text-5xl font-extrabold text-white tracking-tight leading-[1.14]">
                Unified AppSec, Code SAST
                <span className="block bg-gradient-to-r from-sky-400 via-blue-400 to-indigo-400 bg-clip-text text-transparent">
                  &amp; Attack Surface Defense
                </span>
              </h1>

              <p className="text-sm sm:text-base text-slate-300 leading-relaxed max-w-xl mx-auto lg:mx-0">
                Automate DAST, AST SAST, Secret Detection, CycloneDX SBOM + CISA KEV, WAF Virtual Patching, and Breach &amp; Attack Simulation in one self-hosted console.
              </p>

              {/* Clickable Claim Explainers (i) for Public Users & Teams */}
              <div className="flex flex-wrap items-center justify-center lg:justify-start gap-2 text-[11px] text-slate-300">
                <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-navy-900/90 border border-navy-800">
                  <span>DAST</span>
                  <InfoTooltip glossaryKey="dast" />
                </span>
                <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-navy-900/90 border border-navy-800">
                  <span>AST SAST</span>
                  <InfoTooltip glossaryKey="sast" />
                </span>
                <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-navy-900/90 border border-navy-800">
                  <span>SBOM</span>
                  <InfoTooltip glossaryKey="sbom" />
                </span>
                <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-navy-900/90 border border-navy-800">
                  <span>Attack Surface</span>
                  <InfoTooltip glossaryKey="asm" />
                </span>
                <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-navy-900/90 border border-navy-800">
                  <span>Next.js 15</span>
                  <InfoTooltip glossaryKey="nextjs" />
                </span>
              </div>

              <div className="flex flex-col sm:flex-row items-center justify-center lg:justify-start gap-3 pt-1">
                <Link
                  href="/register"
                  className={getButtonClassName({
                    size: "lg",
                    variant: "primary",
                    className: "w-full sm:w-auto min-h-[44px] shadow-lg shadow-brand-500/25",
                  })}
                >
                  Create Free Workspace
                  <ArrowRight className="w-4 h-4 ml-2" />
                </Link>
                <Link
                  href="/dashboard"
                  prefetch={false}
                  className={getButtonClassName({
                    size: "lg",
                    variant: "outline",
                    className: "w-full sm:w-auto min-h-[44px]",
                  })}
                >
                  Open Console
                </Link>
                <a
                  href={BRAND.githubRepoUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className={getButtonClassName({
                    size: "lg",
                    variant: "ghost",
                    className: "w-full sm:w-auto min-h-[44px] gap-2",
                  })}
                >
                  <GitBranch className="w-4 h-4" />
                  <span>GitHub</span>
                </a>
              </div>

              {/* 1-Click Copyable Docker Quickstart Pill */}
              <div className="w-full sm:w-auto max-w-full inline-flex items-center gap-2 bg-navy-900/90 border border-navy-800 rounded-xl pl-3 pr-1 py-1 text-left min-w-0">
                <span className="text-brand-400 font-mono text-xs shrink-0">$</span>
                <code className="text-[11px] sm:text-xs font-mono text-slate-300 overflow-x-auto whitespace-nowrap flex-1 min-w-0">
                  {dockerCommand}
                </code>
                <button
                  type="button"
                  onClick={handleCopyDocker}
                  aria-label="Copy Docker quickstart command"
                  className="min-h-[44px] min-w-[44px] rounded-lg bg-navy-800/80 hover:bg-navy-700 text-slate-200 flex items-center justify-center transition-colors shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-400"
                >
                  {copiedDocker ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                </button>
              </div>
            </div>

            {/* Right: Interactive 3D Threat Shield Canvas */}
            <div className="lg:col-span-5 min-w-0">
              <WidgetErrorBoundary title="3D Threat Shield">
                <ThreatShield3D activeTab={activeHeroTab} onSelectTab={setActiveHeroTab} />
              </WidgetErrorBoundary>
            </div>
          </div>

          {/* Interactive 3-Tab Control Plane Preview */}
          <HeroControlPlane activeTab={activeHeroTab} onSelectTab={setActiveHeroTab} />
        </div>
      </section>

      {/* Trust & Stats Metrics Section */}
      <section className="py-12 border-y border-navy-800 bg-navy-900/40">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="grid grid-cols-2 md:grid-cols-4 gap-8 text-center">
            <div className="space-y-1">
              <div className="text-3xl sm:text-4xl font-extrabold text-white">100%</div>
              <div className="text-xs sm:text-sm text-slate-400 font-medium">Free & Open Source</div>
            </div>
            <div className="space-y-1">
              <div className="text-3xl sm:text-4xl font-extrabold text-brand-400">&lt; 45s</div>
              <div className="text-xs sm:text-sm text-slate-400 font-medium">Average Scan Latency</div>
            </div>
            <div className="space-y-1">
              <div className="text-3xl sm:text-4xl font-extrabold text-white inline-flex items-center gap-1.5">
                <span>OWASP Top 10</span>
                <InfoTooltip glossaryKey="cvss" />
              </div>
              <div className="text-xs sm:text-sm text-slate-400 font-medium">Full Coverage Heuristics</div>
            </div>
            <div className="space-y-1">
              <div className="text-3xl sm:text-4xl font-extrabold text-emerald-400 inline-flex items-center gap-1.5">
                <span>0 CC</span>
                <InfoTooltip glossaryKey="zeroCc" />
              </div>
              <div className="text-xs sm:text-sm text-slate-400 font-medium">No Credit Card Required</div>
            </div>
          </div>
        </div>
      </section>

      {/* Platform Features Grid */}
      <section id="features" className="py-20 md:py-28 relative">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="text-center max-w-2xl mx-auto space-y-4 mb-16">
            <Badge variant="INFO">Enterprise Security Standards</Badge>
            <h2 className="text-3xl sm:text-4xl font-bold text-white tracking-tight inline-flex flex-wrap items-center justify-center gap-2">
              <span>Engineered for DevSecOps &amp; Security Engineers</span>
              <InfoTooltip glossaryKey="devsecops" />
            </h2>
            <p className="text-slate-400 text-sm sm:text-base">
              A comprehensive toolkit to discover, evaluate, and remediate web vulnerabilities before attackers exploit them.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <Card className="hover:border-navy-700 transition-all">
              <CardContent className="p-6 space-y-4">
                <div className="w-10 h-10 rounded-lg bg-brand-500/10 border border-brand-500/20 flex items-center justify-center text-brand-400">
                  <Zap className="w-5 h-5" />
                </div>
                <h3 className="text-lg font-semibold text-white inline-flex items-center gap-1.5">
                  <span>Automated DAST Probing</span>
                  <InfoTooltip glossaryKey="dast" />
                </h3>
                <p className="text-sm text-slate-400 leading-relaxed">
                  Deep inspection for missing HSTS, CSP, insecure CORS wildcard reflection, and Clickjacking headers on every deployment.
                </p>
              </CardContent>
            </Card>

            <Card className="hover:border-navy-700 transition-all">
              <CardContent className="p-6 space-y-4">
                <div className="w-10 h-10 rounded-lg bg-amber-500/10 border border-amber-500/20 flex items-center justify-center text-amber-400">
                  <Lock className="w-5 h-5" />
                </div>
                <h3 className="text-lg font-semibold text-white inline-flex items-center gap-1.5">
                  <span>Sensitive Secret Exposure</span>
                  <InfoTooltip glossaryKey="sast" />
                </h3>
                <p className="text-sm text-slate-400 leading-relaxed">
                  Proactively detects exposed <code className="text-amber-400">.env</code> files, <code className="text-amber-400">.git/HEAD</code> repositories, and database backup dumps left on web servers.
                </p>
              </CardContent>
            </Card>

            <Card className="hover:border-navy-700 transition-all">
              <CardContent className="p-6 space-y-4">
                <div className="w-10 h-10 rounded-lg bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400">
                  <FileCheck className="w-5 h-5" />
                </div>
                <h3 className="text-lg font-semibold text-white inline-flex items-center gap-1.5">
                  <span>Compliance Readiness</span>
                  <InfoTooltip glossaryKey="compliance" />
                </h3>
                <p className="text-sm text-slate-400 leading-relaxed">
                  Instant mapping to OWASP Top 10 (2021), SOC 2 Type II, ISO 27001, PCI-DSS v4.0, and HIPAA readiness scorecards with Print-to-PDF, SARIF, JSON, and CSV exports.
                </p>
              </CardContent>
            </Card>
          </div>
        </div>
      </section>

      {/* Developer Terminal Showcase */}
      <section id="engine" className="py-16 bg-navy-900/50 border-y border-navy-800">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-10 items-center">
            <div className="space-y-6">
              <Badge variant="MEDIUM">API-First Scanning Architecture</Badge>
              <h2 className="text-3xl font-bold text-white tracking-tight leading-snug">
                Integrate Continuous DAST Directly Into Your CI/CD Pipelines
              </h2>
              <p className="text-sm text-slate-300 leading-relaxed">
                Trigger security scans on pull request merge or deploy webhooks. Receive structured JSON payloads with severity ratings, CVSS scores, and verifiable HTTP proof-of-concept evidence.
              </p>
              <div className="space-y-3">
                <div className="flex items-center gap-3 text-sm text-slate-300">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  <span>RESTful API endpoints for headless scan execution</span>
                </div>
                <div className="flex items-center gap-3 text-sm text-slate-300">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  <span>Zero external rate limits or credit card meters</span>
                </div>
                <div className="flex items-center gap-3 text-sm text-slate-300">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  <span>Configurable scan profiles (Fast Recon, OWASP Top 10, Full DAST, SSL Audit)</span>
                </div>
              </div>
            </div>

            {/* Terminal Card */}
            <div className="min-w-0 rounded-xl bg-navy-950 border border-navy-800 p-4 sm:p-5 shadow-2xl font-mono text-xs">
              <div className="flex items-center justify-between pb-3 border-b border-navy-800 text-slate-400">
                <span className="flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5 text-brand-400" />
                  bash - curl scan trigger
                </span>
                <button
                  type="button"
                  onClick={handleCopyCurl}
                  className="flex items-center gap-1 text-[11px] text-slate-400 hover:text-white px-2 py-0.5 min-h-[44px] sm:min-h-0 rounded bg-navy-900 border border-navy-800 transition-colors"
                >
                  {copiedCurl ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3 text-slate-400" />}
                  <span>{copiedCurl ? "Copied" : "Copy cURL"}</span>
                </button>
              </div>
              <pre className="pt-4 text-slate-300 overflow-x-auto leading-relaxed">
                <span className="text-brand-400">$</span> curl -X POST {hostUrl}/api/scans \<br />
                {"  "}-H <span className="text-emerald-400">&quot;Authorization: Bearer &lt;API_KEY&gt;&quot;</span> \<br />
                {"  "}-H <span className="text-emerald-400">&quot;Content-Type: application/json&quot;</span> \<br />
                {"  "}-d <span className="text-amber-400">&#39;&#123;&quot;targetUrl&quot;: &quot;{BRAND.productionUrl}&quot;, &quot;profile&quot;: &quot;OWASP_TOP_10&quot;&#125;&#39;</span><br /><br />
                <span className="text-slate-500">&#47;&#47; Response received in 220ms:</span><br />
                <span className="text-slate-100">&#123;</span><br />
                {"  "}<span className="text-blue-400">&quot;status&quot;</span>: <span className="text-emerald-400">&quot;COMPLETED&quot;</span>,<br />
                {"  "}<span className="text-blue-400">&quot;securityScore&quot;</span>: 94,<br />
                {"  "}<span className="text-blue-400">&quot;findingsCount&quot;</span>: 2,<br />
                {"  "}<span className="text-blue-400">&quot;findings&quot;</span>: [<br />
                {"    "}&#123; <span className="text-blue-400">&quot;title&quot;</span>: <span className="text-amber-400">&quot;Missing Content-Security-Policy&quot;</span>, <span className="text-blue-400">&quot;severity&quot;</span>: <span className="text-orange-400">&quot;HIGH&quot;</span> &#125;<br />
                {"  "}]<br />
                <span className="text-slate-100">&#125;</span>
              </pre>
            </div>
          </div>
        </div>
      </section>

      {/* Pricing Comparison */}
      <section id="pricing" className="py-20 md:py-28">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="text-center max-w-2xl mx-auto space-y-4 mb-16">
            <Badge variant="success">100% Free & Transparent</Badge>
            <h2 className="text-3xl sm:text-4xl font-bold text-white tracking-tight">
              Predictable, Zero-Cost Security Tooling
            </h2>
            <p className="text-slate-400 text-sm sm:text-base">
              No credit card, no artificial usage tiers, and no hidden subscriptions.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6 items-stretch">
            {/* Community Free */}
            <Card className="flex flex-col justify-between">
              <CardContent className="p-6 space-y-6">
                <div>
                  <h3 className="text-lg font-bold text-white">Community Edition</h3>
                  <p className="text-xs text-slate-400 mt-1">For independent security researchers and developers.</p>
                  <div className="mt-4 text-3xl font-extrabold text-white">
                    $0 <span className="text-xs text-slate-400 font-normal">/ forever free</span>
                  </div>
                </div>
                <div className="space-y-3 text-xs text-slate-300">
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Unlimited manual scans</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    <span>OWASP Top 10 heuristics engine</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Persistent SQLite WAL / Turso libSQL storage</span>
                  </div>
                </div>
                <Link
                  href="/dashboard"
                  prefetch={false}
                  className={getButtonClassName({ variant: "secondary", className: "w-full" })}
                >
                  Deploy Community
                </Link>
              </CardContent>
            </Card>

            {/* Pro Tier (Featured) */}
            <Card className="border-brand-500/50 shadow-xl shadow-brand-500/10 flex flex-col justify-between relative">
              <div className="absolute -top-3 left-1/2 -translate-x-1/2 px-3 py-0.5 rounded-full bg-brand-600 text-white text-[10px] font-bold uppercase tracking-wider">
                Recommended
              </div>
              <CardContent className="p-6 space-y-6">
                <div>
                  <h3 className="text-lg font-bold text-white">Professional SecOps</h3>
                  <p className="text-xs text-slate-400 mt-1">For high-velocity DevOps and continuous CI/CD security.</p>
                  <div className="mt-4 text-3xl font-extrabold text-white">
                    $0 <span className="text-xs text-slate-400 font-normal">/ open source</span>
                  </div>
                </div>
                <div className="space-y-3 text-xs text-slate-300">
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Automated continuous background monitoring</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Deep HTTP Proof of Concept evidence</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    <span>SOC 2, ISO 27001, PCI-DSS &amp; HIPAA readiness exports</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Unlimited monitored targets</span>
                  </div>
                </div>
                <Link
                  href="/dashboard"
                  prefetch={false}
                  className={getButtonClassName({ variant: "primary", className: "w-full" })}
                >
                  Launch Pro Workspace
                </Link>
              </CardContent>
            </Card>

            {/* Enterprise Tier */}
            <Card className="flex flex-col justify-between">
              <CardContent className="p-6 space-y-6">
                <div>
                  <h3 className="text-lg font-bold text-white">Enterprise Self-Hosted</h3>
                  <p className="text-xs text-slate-400 mt-1">For organizations requiring strict data sovereignty.</p>
                  <div className="mt-4 text-3xl font-extrabold text-white">
                    Self-Host <span className="text-xs text-slate-400 font-normal">/ unlimited nodes</span>
                  </div>
                </div>
                <div className="space-y-3 text-xs text-slate-300">
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Multi-tenant team role permissions</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    <span>SQLite WAL &amp; Turso libSQL persistent storage</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Custom security plugin extensions</span>
                  </div>
                </div>
                <Link
                  href="/dashboard"
                  prefetch={false}
                  className={getButtonClassName({ variant: "secondary", className: "w-full" })}
                >
                  Start Self-Hosting
                </Link>
              </CardContent>
            </Card>
          </div>
        </div>
      </section>

      {/* FAQ Section */}
      <section id="faq" className="py-16 bg-navy-900/30 border-t border-navy-800">
        <div className="max-w-3xl mx-auto px-4 sm:px-6 lg:px-8 space-y-8">
          <div className="text-center space-y-2">
            <h2 className="text-2xl sm:text-3xl font-bold text-white">Frequently Asked Questions</h2>
            <p className="text-xs sm:text-sm text-slate-400">Everything you need to know about the {BRAND.name} architecture.</p>
          </div>

          <div className="space-y-3">
            {faqs.map((faq, idx) => (
              <div
                key={idx}
                className="rounded-lg bg-navy-900 border border-navy-800 overflow-hidden transition-colors"
              >
                <button
                  type="button"
                  aria-expanded={activeFaq === idx}
                  onClick={() => setActiveFaq(activeFaq === idx ? null : idx)}
                  className="w-full p-4 min-h-[44px] text-left flex items-center justify-between text-sm font-medium text-white hover:bg-navy-850"
                >
                  <span>{faq.q}</span>
                  <ChevronDown
                    className={`w-4 h-4 text-slate-400 transition-transform ${
                      activeFaq === idx ? "rotate-180 text-brand-400" : ""
                    }`}
                  />
                </button>
                {activeFaq === idx && (
                  <div className="p-4 pt-0 text-xs text-slate-300 leading-relaxed border-t border-navy-850 bg-navy-950/40">
                    {faq.a}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Blue CTA Banner */}
      <section className="py-14 bg-gradient-to-r from-brand-700 via-brand-600 to-indigo-700">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 text-center space-y-4">
          <h2 className="text-2xl sm:text-3xl font-extrabold text-white">
            Secure Your Web Attack Surface Today
          </h2>
          <p className="text-sm text-blue-100 max-w-xl mx-auto">
            Zero setup fees, zero credit card requirements, and instant vulnerability discovery.
          </p>
          <div className="pt-2">
            <Link
              href="/dashboard"
              prefetch={false}
              className={getButtonClassName({
                size: "lg",
                className: "bg-white text-brand-700 hover:bg-blue-50 font-bold shadow-xl",
              })}
            >
              Open {BRAND.name} Security Console
              <ArrowRight className="w-4 h-4 ml-2" />
            </Link>
          </div>
        </div>
      </section>
      </main>

      {/* Footer */}
      <footer className="py-12 bg-navy-950 border-t border-navy-800 text-xs text-slate-400">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 space-y-6">
          <div className="flex flex-col sm:flex-row items-center justify-between gap-6">
            <div className="flex items-center gap-3">
              <div className="w-7 h-7 rounded bg-brand-600 flex items-center justify-center text-white font-bold text-sm">
                {BRAND.shortMark}
              </div>
              <span className="text-white font-semibold">{BRAND.name} Security Platform</span>
            </div>
            <div className="flex flex-wrap justify-center items-center gap-4 sm:gap-6">
              <Link href="/dashboard" prefetch={false} className="min-h-[44px] inline-flex items-center hover:text-white transition-colors">
                Console
              </Link>
              <Link href="/dashboard/vulnerabilities" prefetch={false} className="min-h-[44px] inline-flex items-center hover:text-white transition-colors">
                Vulnerabilities
              </Link>
              <Link href="/dashboard/targets" prefetch={false} className="min-h-[44px] inline-flex items-center hover:text-white transition-colors">
                Targets
              </Link>
              <Link href="/dashboard/compliance" prefetch={false} className="min-h-[44px] inline-flex items-center hover:text-white transition-colors">
                Compliance
              </Link>
              <a href="/.well-known/security.txt" className="min-h-[44px] inline-flex items-center hover:text-white transition-colors">
                security.txt
              </a>
            </div>
            <p>© {new Date().getFullYear()} {BRAND.name}. Open-source under MIT License.</p>
          </div>
          <p className="text-[11px] text-slate-500 text-center sm:text-left border-t border-navy-900 pt-4">
            Responsible Use Policy: Execute {BRAND.name} DAST, OAST, and BAS checks strictly against domains, APIs, and repositories you own or hold explicit written authorization to assess.
          </p>
        </div>
      </footer>
    </div>
  );
}
