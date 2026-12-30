"use client";

import React, { useRef, useState } from "react";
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
import { PUBLIC_PAGES } from "@/config/discovery";
import { PUBLIC_POSITIONING } from "@/config/public-capabilities";

export default function LandingPage() {
  const [activeHeroTab, setActiveHeroTab] = useState<HeroTabId>("dast");
  const [copiedClone, setCopiedClone] = useState(false);
  const [copiedCurl, setCopiedCurl] = useState(false);
  const [hostUrl, setHostUrl] = useState<string>(BRAND.productionUrl);
  const copyTimers = useRef<Partial<Record<"clone" | "curl", ReturnType<typeof setTimeout>>>>({});
  const mounted = useRef(false);

  const cloneCommand = `git clone ${BRAND.githubRepoUrl}.git`;
  const setupUrl = `${BRAND.githubRepoUrl}#quickstart-local-development`;

  const copyCommand = async (command: string, kind: "clone" | "curl") => {
    const ok = await copyTextToClipboard(command);
    if (!ok || !mounted.current) return;
    const setCopied = kind === "clone" ? setCopiedClone : setCopiedCurl;
    clearTimeout(copyTimers.current[kind]);
    setCopied(true);
    copyTimers.current[kind] = setTimeout(() => setCopied(false), 2000);
  };

  React.useEffect(() => {
    mounted.current = true;
    const timers = copyTimers.current;
    if (typeof window !== "undefined") {
      setHostUrl(window.location.origin);
    }
    return () => {
      mounted.current = false;
      clearTimeout(timers.clone);
      clearTimeout(timers.curl);
    };
  }, []);

  const handleCopyCurl = async () => {
    await copyCommand(
      `curl -X POST ${hostUrl}/api/scans?wait=false \\\n  -H "Authorization: Bearer <API_KEY>" \\\n  -H "Content-Type: application/json" \\\n  -d '{"targetUrl": "https://your-authorized-app.example", "profile": "OWASP_TOP_10", "mockMode": true}'`,
      "curl"
    );
  };

  const faqs = [
    {
      q: `What does it cost to use ${BRAND.name}?`,
      a: `${BRAND.name} is MIT-licensed open-source software with no software subscription. You can run it locally with SQLite. Hosting, remote storage, and optional external services have their own costs and limits.`,
    },
    {
      q: `What types of security scans does ${BRAND.name} execute?`,
      a: `${BRAND.name} supports sample-only DAST workflows. Live network audits are paused pending target authorization and network isolation.`,
    },
    {
      q: `Can I integrate ${BRAND.name} into our CI/CD deployment pipelines?`,
      a: `Use supported REST APIs or the local code-analysis CLI. The scan API accepts simulations only; these are not release gates. Review local analysis results and independent test evidence before deployment.`,
    },
    {
      q: `How does ${BRAND.name} verify vulnerability findings?`,
      a: "Rule matches and recorded findings require human review. A marked-resolved status is not verified remediation. Test proposed changes independently against the relevant source revision or environment.",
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
                <span className="w-2 h-2 rounded-full bg-brand-500 shrink-0" />
                <span className="truncate">{BRAND.name} v{APP_META.version} • Self-hosted application security • MIT licensed</span>
                <InfoTooltip glossaryKey="devsecops" />
              </div>

              <h1 className="text-4xl sm:text-5xl lg:text-[2.75rem] xl:text-6xl font-semibold text-white tracking-tight leading-[1.1]">
                {PUBLIC_POSITIONING.title}
              </h1>

              <p className="text-base text-slate-300 leading-relaxed max-w-xl">
                {PUBLIC_POSITIONING.description}
              </p>

              {/* Clickable Claim Explainers (i) for Public Users & Teams */}
              <div className="flex flex-wrap items-center justify-start gap-2 text-xs text-slate-300">
                <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-navy-900/90 border border-navy-800">
                  <span>DAST samples</span>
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
                  <span>Asset inventory</span>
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
                  Create Workspace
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
                  onClick={() => void copyCommand(cloneCommand, "clone")}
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
              <div className="text-xs sm:text-sm text-slate-400 font-medium">Sample Security Workflows</div>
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
      <section id="features" className="py-20 md:py-28 relative scroll-mt-20">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="text-center max-w-2xl mx-auto space-y-4 mb-16">
            <Badge variant="INFO">Security & Compliance Tooling</Badge>
            <h2 className="text-3xl sm:text-4xl font-bold text-white tracking-tight inline-flex flex-wrap items-center justify-center gap-2">
              <span>Engineered for DevSecOps &amp; Security Engineers</span>
              <InfoTooltip glossaryKey="devsecops" />
            </h2>
            <p className="text-slate-400 text-sm sm:text-base">
              Review supplied code, dependencies, asset records and measured release evidence in one workspace.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <Card className="hover:border-navy-700 transition-all">
              <CardContent className="p-6 space-y-4">
                <div className="w-10 h-10 rounded-lg bg-brand-500/10 border border-brand-500/20 flex items-center justify-center text-brand-400">
                  <Zap className="w-5 h-5" />
                </div>
                <h3 className="text-lg font-semibold text-white inline-flex items-center gap-1.5">
                  <span>Sample DAST workflows</span>
                  <InfoTooltip glossaryKey="dast" />
                </h3>
                <p className="text-sm text-slate-400 leading-relaxed">
                  Explore sample header and CORS findings without contacting the target. Live assessment is paused.
                </p>
              </CardContent>
            </Card>

            <Card className="hover:border-navy-700 transition-all">
              <CardContent className="p-6 space-y-4">
                <div className="w-10 h-10 rounded-lg bg-amber-500/10 border border-amber-500/20 flex items-center justify-center text-amber-400">
                  <Lock className="w-5 h-5" />
                </div>
                <h3 className="text-lg font-semibold text-white inline-flex items-center gap-1.5">
                  <span>Source and secret review</span>
                  <InfoTooltip glossaryKey="sast" />
                </h3>
                <p className="text-sm text-slate-400 leading-relaxed">
                  Inspect supplied source for potential security issues and secrets. Rule matches require review; live web exposure detection is paused.
                </p>
              </CardContent>
            </Card>

            <Card className="hover:border-navy-700 transition-all">
              <CardContent className="p-6 space-y-4">
                <div className="w-10 h-10 rounded-lg bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400">
                  <FileCheck className="w-5 h-5" />
                </div>
                <h3 className="text-lg font-semibold text-white inline-flex items-center gap-1.5">
                  <span>Compliance Review</span>
                  <InfoTooltip glossaryKey="compliance" />
                </h3>
                <p className="text-sm text-slate-400 leading-relaxed">
                  Map findings to selected framework controls and export reports for review. Review associations identify topics for investigation; they do not establish compliance or certification.
                </p>
              </CardContent>
            </Card>
          </div>
        </div>
      </section>

      <section className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 pb-12">
        <div className="rounded-xl border border-navy-700 bg-navy-900 p-6 flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="space-y-2">
            <h2 className="text-xl font-semibold text-white">Launch readiness and performance evidence</h2>
            <p className="text-sm text-slate-300 max-w-2xl">Estimate demand, compare supplied k6 results and recorded Prometheus measurements, and export a scoped engineering review. Veydris does not generate active test traffic.</p>
          </div>
          <Link href={PUBLIC_PAGES.performance.path} className={getButtonClassName({ variant: "outline", className: "min-h-[44px] shrink-0" })}>Read performance guide <ArrowRight aria-hidden="true" className="w-4 h-4 ml-2" /></Link>
        </div>
      </section>
      {/* Developer Terminal Showcase */}
      <section id="engine" className="py-16 bg-navy-900/50 border-y border-navy-800 scroll-mt-20">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-10 items-center">
            <div className="space-y-6">
              <Badge variant="MEDIUM">API-First Scanning Architecture</Badge>
              <h2 className="text-3xl font-bold text-white tracking-tight leading-snug">
                Explore the Scan API Without Probing a Target
              </h2>
              <p className="text-sm text-slate-300 leading-relaxed">
                Run an explicitly labelled simulation and check the job status. Live DAST and generated CI security gates are paused; sample results must never be used as release evidence.
              </p>
              <div className="space-y-3">
                <div className="flex items-center gap-3 text-sm text-slate-300">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  <span>RESTful API endpoints for sample simulations</span>
                </div>
                <div className="flex items-center gap-3 text-sm text-slate-300">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  <span>Bounded concurrency and request limits for simulation jobs</span>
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
                <span className="text-brand-400">$</span> curl -X POST {hostUrl}/api/scans?wait=false \<br />
                {"  "}-H <span className="text-emerald-400">&quot;Authorization: Bearer &lt;API_KEY&gt;&quot;</span> \<br />
                {"  "}-H <span className="text-emerald-400">&quot;Content-Type: application/json&quot;</span> \<br />
                {"  "}-d <span className="text-amber-400">&#39;&#123;&quot;targetUrl&quot;: &quot;https://your-authorized-app.example&quot;, &quot;profile&quot;: &quot;OWASP_TOP_10&quot;, &quot;mockMode&quot;: true&#125;&#39;</span><br /><br />
                <span className="text-slate-500">&#47;&#47; HTTP 202: example queued job (excerpt)</span><br />
                <span className="text-slate-100">&#123;</span><br />
                {"  "}<span className="text-blue-400">&quot;id&quot;</span>: <span className="text-emerald-400">&quot;&lt;scan-id&gt;&quot;</span>,<br />
                {"  "}<span className="text-blue-400">&quot;status&quot;</span>: <span className="text-amber-400">&quot;QUEUED&quot;</span>,<br />
                {"  "}<span className="text-blue-400">&quot;queuePosition&quot;</span>: 1<br />
                <span className="text-slate-100">&#125;</span>
              </pre>
              <p className="pt-4 text-slate-400 leading-relaxed">
                The example creates a sample-only job. Accepted jobs initially report QUEUED; completed simulations report SIMULATED.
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
                    <span>Sample simulations with configurable profiles</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Selected local code analysis rules</span>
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
                  <p className="text-xs text-slate-400 mt-1">For shared review, finding triage and engineering evidence.</p>
                  <div className="mt-4 text-3xl font-extrabold text-white">
                    $0 <span className="text-xs text-slate-400 font-normal">software license fee</span>
                  </div>
                </div>
                <div className="space-y-3 text-xs text-slate-300">
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Sample simulations; automatic schedules paused</span>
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
                  <p className="text-xs text-slate-400 mt-1">For teams choosing their own deployment and storage.</p>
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
                    <span>Source available for inspection and modification</span>
                  </div>
                </div>
                <Link
                  href="/docs/self-hosting"
                  className={getButtonClassName({ variant: "secondary", className: "w-full" })}
                >
                  Read Deployment Guide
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
            <p className="text-xs sm:text-sm text-slate-400">Practical answers about current capabilities and limitations.</p>
          </div>

          <div className="space-y-3">
            {faqs.map((faq) => (
              <details key={faq.q} className="group rounded-lg bg-navy-900 border border-navy-800">
                <summary className="p-4 min-h-[44px] cursor-pointer list-none flex items-center justify-between gap-3 text-sm font-medium text-white">
                  <span>{faq.q}</span>
                  <ChevronDown aria-hidden="true" className="w-4 h-4 shrink-0 text-slate-400 group-open:rotate-180" />
                </summary>
                <p className="px-4 pb-4 text-sm text-slate-300 leading-relaxed">{faq.a}</p>
              </details>
            ))}
          </div>
        </div>
      </section>

      {/* Blue CTA Banner */}
      <section className="py-14 bg-brand-700 border-t border-brand-500/30">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 text-center space-y-4">
          <h2 className="text-2xl sm:text-3xl font-extrabold text-white">
            Start with evidence you can review
          </h2>
          <p className="text-sm text-blue-100 max-w-xl mx-auto">
            Register assets, inspect supplied source and review measured performance evidence with your team.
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
              <Link href="/docs" className="min-h-[44px] inline-flex items-center hover:text-white transition-colors">
                Documentation
              </Link>
              <Link href="/docs/security-scanning" className="min-h-[44px] inline-flex items-center hover:text-white transition-colors">
                Scanning guide
              </Link>
              <Link href="/docs/self-hosting" className="min-h-[44px] inline-flex items-center hover:text-white transition-colors">
                Self-hosting guide
              </Link>
              <a href="/.well-known/security.txt" className="min-h-[44px] inline-flex items-center hover:text-white transition-colors">
                security.txt
              </a>
            </div>
            <p>© {new Date().getFullYear()} {BRAND.name}. Open-source under MIT License.</p>
          </div>
          <p className="text-xs text-slate-400 text-center sm:text-left border-t border-navy-900 pt-4">
            Responsible use: review only assets and source you are authorized to assess. Live network scanning, scheduled execution and active traffic tests are paused.
          </p>
        </div>
      </footer>
    </div>
  );
}
