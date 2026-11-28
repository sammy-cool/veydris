import { NextResponse } from "next/server";
import { BRAND } from "@/config/brand";
import { APP_META } from "@/constants";

export async function GET() {
  const openApiSpec = {
    openapi: APP_META.apiSpecVersion,
    info: {
      title: `${BRAND.name} Security & ASM API`,
      version: APP_META.version,
      description:
        "Autonomous DevSecOps intelligence, continuous dynamic security testing (DAST), AST-based SAST, FIRST CVSS v3.1 scoring, and real-time threat orchestration REST API.",
      contact: {
        name: `${BRAND.name} Security Engineering`,
        url: BRAND.githubRepoUrl,
      },
      license: {
        name: "MIT",
        url: "https://opensource.org/licenses/MIT",
      },
    },
    servers: [
      {
        url: "/",
        description: "Local / Live Veydris Instance",
      },
    ],
    paths: {
      "/api/health": {
        get: {
          summary: "System Health & Engine Telemetry",
          description: "Returns health status, database latency, active engines, and process memory stats.",
          tags: ["System"],
          responses: {
            "200": {
              description: "System is healthy",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/HealthStatus" },
                },
              },
            },
            "503": { description: "Database or engine failure" },
          },
        },
      },
      "/api/badge": {
        get: {
          summary: "Live SVG Security Posture Badge",
          description: "Public Shields.io-style SVG badge reflecting live fleet or target security posture score, grade, and DEFCON level.",
          tags: ["System"],
          responses: {
            "200": {
              description: "SVG posture badge image",
              content: {
                "image/svg+xml": {
                  schema: { type: "string" },
                },
              },
            },
          },
        },
      },
      "/api/targets": {
        get: {
          summary: "List Monitored Targets",
          description: "Retrieves all attack surface targets with security scores and vulnerability counts.",
          tags: ["Attack Surface Management"],
          responses: {
            "200": {
              description: "List of monitored targets",
              content: {
                "application/json": {
                  schema: {
                    type: "array",
                    items: { $ref: "#/components/schemas/Target" },
                  },
                },
              },
            },
          },
        },
        post: {
          summary: "Register New Target",
          description: "Adds a new host or web application to the continuous scanning perimeter.",
          tags: ["Attack Surface Management"],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["name", "url"],
                  properties: {
                    name: { type: "string", example: "Production Payment API" },
                    url: { type: "string", example: "https://api.payments.example.com" },
                    environment: { type: "string", example: "PRODUCTION" },
                  },
                },
              },
            },
          },
          responses: {
            "201": { description: "Target successfully registered" },
            "400": { description: "Invalid URL or missing fields" },
          },
        },
      },
      "/api/scans": {
        get: {
          summary: "List Recent Scan Jobs",
          description: "Retrieves historical and active DAST scanning jobs.",
          tags: ["DAST Scanner"],
          responses: {
            "200": { description: "Array of scan jobs" },
          },
        },
        post: {
          summary: "Trigger DAST Scan",
          description: "Dispatches the dynamic crawler, Nuclei YAML engine, OWASP probes, and TLS inspectors against a target.",
          tags: ["DAST Scanner"],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["targetId"],
                  properties: {
                    targetId: { type: "string" },
                    profile: { type: "string", example: "OWASP_TOP_10" },
                  },
                },
              },
            },
          },
          responses: {
            "201": { description: "Synchronous scan execution completed" },
            "202": { description: "Scan job queued or running asynchronously in background with queue position" },
            "401": { description: "Unauthorized: Valid session or API bearer token required" },
            "429": { description: "Rate limit exceeded" },
          },
        },
      },
      "/api/code-analysis": {
        post: {
          summary: "AST-Based SAST Analysis",
          description: "Traverses real TypeScript / JavaScript syntax tree (ts.createSourceFile) to detect security vulnerabilities and code smells with zero regex false positives.",
          tags: ["SAST & Code Quality"],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["code"],
                  properties: {
                    code: { type: "string", example: "element.innerHTML = userInput;" },
                    fileName: { type: "string", example: "src/render.ts" },
                  },
                },
              },
            },
          },
          responses: {
            "201": { description: "Quality gate status, AST findings, and saved analysis record" },
          },
        },
      },
      "/api/stress-test": {
        post: {
          summary: "Launch Multi-Threaded Stress Test",
          description: "Executes concurrent HTTP sockets across Node worker threads and computes accurate P50/P90/P95 latencies.",
          tags: ["Traffic & Reliability"],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["targetUrl"],
                  properties: {
                    targetUrl: { type: "string", example: "https://api.example.com/health" },
                    concurrency: { type: "integer", example: 50 },
                    durationSec: { type: "integer", example: 10 },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Latency percentiles, error rates, and throughput metrics" },
          },
        },
      },
      "/api/reports": {
        get: {
          summary: "Export Executive & Compliance Reports",
          description: "Generates real-time compliance dossiers in JSON, CSV, print-ready HTML, or standard OASIS SARIF v2.1.0 across OWASP Top 10, SOC 2, ISO 27001, PCI-DSS v4.0, and HIPAA Security Rule (45 CFR §164.312).",
          tags: ["Compliance & Reports"],
          parameters: [
            {
              name: "format",
              in: "query",
              required: false,
              schema: { type: "string", enum: ["json", "csv", "html", "sarif"], default: "json" },
              description: "Report export format",
            },
            {
              name: "targetId",
              in: "query",
              required: false,
              schema: { type: "string", default: "ALL" },
              description: "Scope report to a specific target ID",
            },
          ],
          responses: {
            "200": { description: "Compliance report stream in requested format" },
          },
        },
      },
      "/api/github/pr-check": {
        post: {
          summary: "GitHub PR SAST Review Webhook",
          description: "Inspects pull request changed files, checks quality gates, and outputs formatted Markdown review tables.",
          tags: ["DevSecOps CI/CD"],
          responses: {
            "200": { description: "PR review status, blocker counts, and markdown table" },
          },
        },
      },
      "/api/remediation/hotfix": {
        post: {
          summary: "Generate Git Hotfix Patch",
          description: "Creates unified .patch diffs and hotfix branch metadata for discovered vulnerabilities.",
          tags: ["Remediation"],
          responses: {
            "200": { description: "Unified git diff and branch remediation instructions" },
          },
        },
      },
      "/api/remediation/waf": {
        post: {
          summary: "Generate Virtual Patch (WAF Rules)",
          description: "Synthesizes Nginx, ModSecurity (OWASP CRS), and Cloudflare WAF rules from vulnerability findings or target backlogs.",
          tags: ["Remediation"],
          responses: {
            "200": { description: "Generated WAF rule bundle or downloadable ruleset file" },
            "401": { description: "Unauthorized" },
          },
        },
      },
      "/api/supply-chain": {
        get: {
          summary: "Audit Workspace Dependencies & Export CycloneDX v1.5 SBOM",
          description: "Audits package.json and package-lock.json against CVE advisories and returns OWASP A06 status + CycloneDX 1.5 JSON SBOM.",
          tags: ["Supply Chain"],
          responses: {
            "200": { description: "Supply chain audit summary, components, CVEs, and CycloneDX SBOM" },
            "401": { description: "Unauthorized" },
          },
        },
        post: {
          summary: "Audit Custom Manifest JSON (OWASP A06)",
          description: "Audits a custom package.json/lockfile payload with optional live OSV.dev lookup.",
          tags: ["Supply Chain"],
          responses: {
            "200": { description: "Custom supply chain audit result and CycloneDX v1.5 SBOM" },
            "401": { description: "Unauthorized" },
            "403": { description: "Forbidden (requires ADMIN or OPERATOR)" },
          },
        },
      },
      "/api/remediation/github-pr": {
        post: {
          summary: "Dispatch Automated GitHub Remediation Pull Request",
          description: "Synthesizes code fix diffs and creates an automated remediation PR against the target GitHub repository (or executes dry-run simulation).",
          tags: ["Remediation"],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["repo"],
                  properties: {
                    repo: { type: "string", example: "owner/repository", description: "GitHub repository in 'owner/repo' format" },
                    baseBranch: { type: "string", default: "main", description: "Target base branch" },
                    branchName: { type: "string", description: "Optional remediation branch name" },
                    commitMessage: { type: "string", description: "Optional commit message" },
                    filePath: { type: "string", default: "src/security.ts", description: "Target file path for remediation commit" },
                    remediatedContent: { type: "string", description: "Patched file content to commit" },
                    prTitle: { type: "string", description: "Pull request title" },
                    prBody: { type: "string", description: "Pull request body markdown" },
                    githubToken: { type: "string", description: "Optional GitHub personal access token with repo scope" },
                    dryRun: { type: "boolean", default: false, description: "Whether to simulate branch and PR creation without writing to GitHub" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Pull request dispatch result with branch, PR URL or simulation metadata" },
            "400": { description: "Missing required parameters" },
            "404": { description: "Vulnerability not found" },
          },
        },
      },
      "/api/events": {
        get: {
          summary: "Real-Time System Event Bus (SSE)",
          description: "Subscribes to live Server-Sent Events stream for instant scan logs, alerts, and audit notifications.",
          tags: ["System"],
          responses: {
            "200": {
              description: "SSE stream (text/event-stream)",
            },
          },
        },
      },
    },
    components: {
      schemas: {
        HealthStatus: {
          type: "object",
          properties: {
            status: { type: "string", example: "healthy" },
            uptimeSec: { type: "integer", example: 124 },
            version: { type: "string", example: APP_META.version },
            database: {
              type: "object",
              properties: {
                status: { type: "string", example: "connected" },
                driver: { type: "string", example: "SQLite (WAL mode)" },
                latencyMs: { type: "integer", example: 1 },
              },
            },
            engines: {
              type: "object",
              properties: {
                dastScanner: { type: "string", example: "active" },
                webSpider: { type: "string", example: "active" },
                astSastAnalyzer: { type: "string", example: "active" },
                nucleiRuleEngine: { type: "string", example: "active" },
                cvss31Calculator: { type: "string", example: "active" },
                stressWorkerPool: { type: "string", example: "active" },
              },
            },
          },
        },
        Target: {
          type: "object",
          properties: {
            id: { type: "string" },
            name: { type: "string" },
            url: { type: "string" },
            environment: { type: "string" },
            securityScore: { type: "integer", example: 88 },
            sslStatus: { type: "string", example: "Valid" },
          },
        },
      },
    },
  };

  return NextResponse.json(openApiSpec, {
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "public, max-age=3600",
    },
  });
}
