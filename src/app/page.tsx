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
  const [copiedClone, setCopiedClone] = useState(false);
  const [copiedCurl, setCopiedCurl] = useState(false);
  const [hostUrl, setHostUrl] = useState<string>(BRAND.productionUrl);

  const cloneCommand = `git clone ${BRAND.githubRepoUrl}.git`;
  const setupUrl = `${BRAND.githubRepoUrl}#quickstart-local-development`;

  const handleCopyClone = async () => {
    const ok = await copyTextToClipboard(cloneCommand);
    if (!ok) return;
    setCopiedClone(true);
    setTimeout(() => setCopiedClone(false), 2000);
  };

  React.useEffect(() => {
    if (typeof window !== "undefined") {
      setHostUrl(window.location.origin);
    }
  }, []);

  const handleCopyCurl = async () => {
    const ok = await copyTextToClipboard(
      `curl -X POST ${hostUrl}/api/scans \\\n  -H "Authorization: Bearer <API_KEY>" \\\n  -H "Content-Type: application/json" \\\n  -d '{"targetUrl": "https://your-authorized-app.example", "profile": "OWASP_TOP_10"}'`
    );
    if (!ok) return;
    setCopiedCurl(true);
    setTimeout(() => setCopiedCurl(false), 2000);
  };

  const faqs = [
    {
      q: `What does it cost to use ${BRAND.name}?`,
      a: `${BRAND.name} is MIT-licensed open-source software with no software subscription. You can run it locally with SQLite. Hosting, remote storage, and optional external services have their own costs and limits.`,
    },
    {
      q: `What types of security scans does ${BRAND.name} execute?`,
      a: `${BRAND.name} performs automated DAST audits including HTTP Security Headers (HSTS, CSP, X-Frame-Options), CORS wildcard misconfigurations, sensitive file exposures (.git, .env, backups), and OWASP Top 10 heuristics (SQL injection, reflected XSS, SSRF).`,
    },
    {
      q: `Can I integrate ${BRAND.name} into our CI/CD deployment pipelines?`,
      a: `Yes. Call the REST API or CLI from your CI jobs. The scan API accepts background jobs; check their status and findings before deciding whether a deployment should proceed. An accepted job is not a passed security check.`,
    },
    {
      q: `How does ${BRAND.name} verify vulnerability findings?`,
      a: "Findings include supporting observations and remediation guidance where the check provides them. Some checks are heuristic and can produce false positives or miss issues. Review the evidence, test proposed changes, and run the scan again after a fix.",
    },
  ];

  return (
    <div className="min-h-screen bg-navy-950 flex flex-col">
      <a href="#main-content" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded-lg focus:bg-navy-900 focus:px-4 focus:py-3 focus:text-white">
        Skip to main content
      </a>
      <Navbar />

      <main id="main-content" tabIndex={-1} className="flex-1">
      {/* Hero Section */}
      <section className="relative pt-24 pb-14 md:pt-32 md:pb-20 overflow-hidden">
        {/* Architectural Cyber Grid Backdrop */}
        <div
          aria-hidden="true"
          className="absolute inset-0 pointer-events-none opacity-15 [mask-image:radial-gradient(ellipse_at_center,black_45%,transparent_80%)]"
          style={{
            backgroundImage:
              "linear-gradient(to right, rgba(51, 65, 85, 0.35) 1px, transparent 1px), linear-gradient(to bottom, rgba(51, 65, 85, 0.35) 1px, transparent 1px)",
            backgroundSize: "48px 48px",
          }}
        />

        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 relative z-10">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
            {/* Left: Positioning, CTAs & Copyable Quickstart */}
            <div className="lg:col-span-6 text-left space-y-5 min-w-0">
              <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-brand-500/10 border border-brand-500/20 text-brand-400 text-xs font-medium max-w-full">
                <span className="w-2 h-2 rounded-full bg-brand-500 animate-pulse shrink-0" />
                <span className="truncate">{BRAND.name} v{APP_META.version} • Self-hosted application security • MIT licensed</span>
                <InfoTooltip glossaryKey="devsecops" />
              </div>

              <h1 className="text-4xl sm:text-5xl lg:text-[2.75rem] xl:text-6xl font-semibold text-white tracking-tight leading-[1.1]">
                Unified AppSec, Code SAST
                <span className="block text-brand-300">
                  &amp; Attack Surface Defense
                </span>
              </h1>

              <p className="text-base text-slate-300 leading-relaxed max-w-xl">
                Scan authorized web apps, review code and dependencies, and manage security findings from one workspace.
              </p>

              {/* Clickable Claim Explainers (i) for Public Users & Teams */}
              <div className="flex flex-wrap items-center justify-start gap-2 text-xs text-slate-300">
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
              </div>

              <div className="flex flex-col sm:flex-row sm:flex-wrap items-center justify-start gap-3 pt-1">
                <Link
                  href="/register"
                  className={getButtonClassName({
                    size: "lg",
                    variant: "primary",
                    className: "w-full sm:w-auto min-h-[44px]",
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

              {/* Source checkout and complete setup guide */}
              <div className="w-full sm:w-auto max-w-full inline-flex items-center gap-2 bg-navy-900/90 border border-navy-800 rounded-xl pl-3 pr-1 py-1 text-left min-w-0">
                <span className="text-brand-400 font-mono text-xs shrink-0">$</span>
                <code className="text-[11px] sm:text-xs font-mono text-slate-300 overflow-x-auto whitespace-nowrap flex-1 min-w-0">
                  {cloneCommand}
                </code>
                <button
                  type="button"
                  onClick={handleCopyClone}
                  aria-label={copiedClone ? "Repository clone command copied" : "Copy repository clone command"}
                  className="min-h-[44px] min-w-[44px] rounded-lg bg-navy-800/80 hover:bg-navy-700 text-slate-200 flex items-center justify-center transition-colors shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-400"
                >
                  {copiedClone ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                </button>
              </div>
              <p className="text-xs text-slate-400">
                <a href={setupUrl} className="text-brand-300 underline underline-offset-4 hover:text-white">
                  Follow the setup guide
                </a>{" "}
                to configure your database and start the console.
              </p>
            </div>

            {/* Right: Security illustration and capability controls */}
            <div className="lg:col-span-6 min-w-0">
              <WidgetErrorBoundary title="Security capabilities">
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
              <div className="text-3xl sm:text-4xl font-extrabold text-white">MIT</div>
              <div className="text-xs sm:text-sm text-slate-400 font-medium">Open Source License</div>
            </div>
            <div className="space-y-1">
              <div className="text-3xl sm:text-4xl font-extrabold text-brand-400">DAST</div>
              <div className="text-xs sm:text-sm text-slate-400 font-medium">Automated Web Audits</div>
            </div>
            <div className="space-y-1">
              <div className="text-3xl sm:text-4xl font-extrabold text-white inline-flex items-center gap-1.5">
                <span>OWASP</span>
                <InfoTooltip glossaryKey="dast" />
              </div>
              <div className="text-xs sm:text-sm text-slate-400 font-medium">Selected Vulnerability Heuristics</div>
            </div>
            <div className="space-y-1">
              <div className="text-3xl sm:text-4xl font-extrabold text-emerald-400 inline-flex items-center gap-1.5">
                <span>Self-hosted</span>
                <InfoTooltip glossaryKey="zeroCc" />
              </div>
              <div className="text-xs sm:text-sm text-slate-400 font-medium">Choose Your Infrastructure</div>
            </div>
          </div>
        </div>
      </section>

      {/* Platform Features Grid */}
      <section id="features" className="py-20 md:py-28 relative">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="text-center max-w-2xl mx-auto space-y-4 mb-16">
            <Badge variant="INFO">Security & Compliance Tooling</Badge>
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
                  Map findings to selected framework controls and export reports for review. Readiness scorecards support an audit; they do not establish compliance or certification.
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
                Call the scan API from a CI job, then check the job status and review its findings. Use the result to inform your own deployment gate.
              </p>
              <div className="space-y-3">
                <div className="flex items-center gap-3 text-sm text-slate-300">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  <span>RESTful API endpoints for headless scan execution</span>
                </div>
                <div className="flex items-center gap-3 text-sm text-slate-300">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  <span>Bounded concurrency and request limits protect the scanner</span>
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
                {"  "}-d <span className="text-amber-400">&#39;&#123;&quot;targetUrl&quot;: &quot;https://your-authorized-app.example&quot;, &quot;profile&quot;: &quot;OWASP_TOP_10&quot;&#125;&#39;</span><br /><br />
                <span className="text-slate-500">&#47;&#47; HTTP 202: example queued job (excerpt)</span><br />
                <span className="text-slate-100">&#123;</span><br />
                {"  "}<span className="text-blue-400">&quot;id&quot;</span>: <span className="text-emerald-400">&quot;&lt;scan-id&gt;&quot;</span>,<br />
                {"  "}<span className="text-blue-400">&quot;status&quot;</span>: <span className="text-amber-400">&quot;QUEUED&quot;</span>,<br />
                {"  "}<span className="text-blue-400">&quot;queuePosition&quot;</span>: 1<br />
                <span className="text-slate-100">&#125;</span>
              </pre>
              <p className="pt-4 text-slate-400 leading-relaxed">
                Replace the example URL with an authorized target. Jobs may be QUEUED or RUNNING when accepted.
                Check GET /api/scans with the same API key and match the returned job ID before using the result.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Ways to use the same open-source product */}
      <section id="pricing" className="py-20 md:py-28">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="text-center max-w-2xl mx-auto space-y-4 mb-16">
            <Badge variant="success">One Open-Source Product</Badge>
            <h2 className="text-3xl sm:text-4xl font-bold text-white tracking-tight">
              Run Veydris Your Way
            </h2>
            <p className="text-slate-400 text-sm sm:text-base">
              The same MIT-licensed codebase for individual projects and teams. Hosting, storage, and external services have their own costs and limits.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6 items-stretch">
            {/* Individual projects */}
            <Card className="flex flex-col justify-between">
              <CardContent className="p-6 space-y-6">
                <div>
                  <h3 className="text-lg font-bold text-white">Individual Projects</h3>
                  <p className="text-xs text-slate-400 mt-1">For independent security researchers and developers.</p>
                  <div className="mt-4 text-3xl font-extrabold text-white">
                    $0 <span className="text-xs text-slate-400 font-normal">software license fee</span>
                  </div>
                </div>
                <div className="space-y-3 text-xs text-slate-300">
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Manual scans with configurable profiles</span>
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
                  href="/register"
                  prefetch={false}
                  className={getButtonClassName({ variant: "secondary", className: "w-full" })}
                >
                  Create Workspace
                </Link>
              </CardContent>
            </Card>

            {/* Team workflows */}
            <Card className="border-brand-500/50 shadow-xl shadow-brand-500/10 flex flex-col justify-between relative">
              <div className="absolute -top-3 left-1/2 -translate-x-1/2 px-3 py-0.5 rounded-full bg-brand-600 text-white text-[10px] font-bold uppercase tracking-wider">
                Team Workflows
              </div>
              <CardContent className="p-6 space-y-6">
                <div>
                  <h3 className="text-lg font-bold text-white">Security Teams</h3>
                  <p className="text-xs text-slate-400 mt-1">For high-velocity DevOps and continuous CI/CD security.</p>
                  <div className="mt-4 text-3xl font-extrabold text-white">
                    $0 <span className="text-xs text-slate-400 font-normal">software license fee</span>
                  </div>
                </div>
                <div className="space-y-3 text-xs text-slate-300">
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Scheduled scans while your instance is running</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Finding evidence and remediation guidance</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Control mappings and report exports</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Workspace roles and shared target inventory</span>
                  </div>
                </div>
                <Link
                  href="/dashboard"
                  prefetch={false}
                  className={getButtonClassName({ variant: "primary", className: "w-full" })}
                >
                  Open Team Console
                </Link>
              </CardContent>
            </Card>

            {/* Self-hosting */}
            <Card className="flex flex-col justify-between">
              <CardContent className="p-6 space-y-6">
                <div>
                  <h3 className="text-lg font-bold text-white">Your Infrastructure</h3>
                  <p className="text-xs text-slate-400 mt-1">For organizations requiring strict data sovereignty.</p>
                  <div className="mt-4 text-3xl font-extrabold text-white">
                    Self-Host <span className="text-xs text-slate-400 font-normal">on your own instance</span>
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
                <a
                  href={`${BRAND.githubRepoUrl}#hosted-deployment-render--turso`}
                  className={getButtonClassName({ variant: "secondary", className: "w-full" })}
                >
                  Read Deployment Guide
                </a>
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
      <section className="py-14 bg-brand-700 border-t border-brand-500/30">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 text-center space-y-4">
          <h2 className="text-2xl sm:text-3xl font-extrabold text-white">
            Secure Your Web Attack Surface Today
          </h2>
          <p className="text-sm text-blue-100 max-w-xl mx-auto">
            Add an authorized target, run a scan, and review the evidence with your team.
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
          <p className="text-xs text-slate-400 text-center sm:text-left border-t border-navy-900 pt-4">
            Responsible Use Policy: Execute {BRAND.name} DAST, OAST, and BAS checks strictly against domains, APIs, and repositories you own or hold explicit written authorization to assess.
          </p>
        </div>
      </footer>
    </div>
  );
}
