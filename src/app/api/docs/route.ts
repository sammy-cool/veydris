import { NextResponse } from "next/server";
import { z } from "zod";
import { BRAND } from "@/config/brand";
import { APP_META, AUTH_CONSTANTS, SCANNER_CONSTANTS } from "@/constants";
import { pageEvidenceSchema, singlePagePath } from "@/lib/website-check/pageEvidence";

const pageEvidenceRef = { $ref: "#/components/schemas/PageEvidence" };
const nullObservation = { type: "null" };
const htmlOnlyChecks = {
  title: nullObservation, language: nullObservation, viewport: nullObservation,
  headingCount: nullObservation, canonical: nullObservation, robotsNoindex: nullObservation,
};
const runId = { type: "string", pattern: "^[A-Za-z0-9]{20,40}$" };
const pageRunFields = {
  id: runId,
  origin: { type: "string", format: "uri" },
  path: { type: "string", pattern: singlePagePath.source, maxLength: 129 },
  environment: { type: "string", description: "Target environment recorded at import. The observation itself came from a local file." },
  createdAt: { type: "string", format: "date-time", description: "Workspace save time, distinct from the observation time in evidence." },
};
const pageRunSummary = { type: "object", required: Object.keys(pageRunFields), properties: pageRunFields };
const pageRun = {
  type: "object", required: [...pageRunSummary.required, "targetId", "evidence"],
  properties: { ...pageRunFields, targetId: { type: "string" }, evidence: pageEvidenceRef },
};
const privateCache = {
  "Cache-Control": { schema: { type: "string", const: "private, no-store" } },
};
const pageImportResult = {
  headers: privateCache,
  content: { "application/json": { schema: { type: "object", required: ["id"], properties: { id: runId } } } },
};
const pageErrorContent = {
  "application/json": { schema: {
    type: "object", required: ["error"], properties: { error: { type: "string" } },
  } },
};

function pageError(description: string) {
  return { description, headers: privateCache, content: pageErrorContent };
}

const analysisFields = { report: { type: "object" }, scope: { type: "object" } };
const analysisResponses = {
  "200": {
    description: "Unsaved practice preview. The response omits id, savedAt and the evidence fingerprint.",
    content: { "application/json": { schema: {
      type: "object", additionalProperties: false, required: ["previewOnly", "report", "scope"],
      properties: { ...analysisFields, previewOnly: { type: "boolean", const: true } },
    } } },
  },
  "201": {
    description: "Saved analysis with a fingerprint of the supplied files.",
    content: { "application/json": { schema: {
      type: "object", required: ["id", "savedAt", "report", "scope", "evidence"],
      properties: { ...analysisFields, id: { type: "string" }, savedAt: { type: "string", format: "date-time" },
        evidence: { type: "object", required: ["sha256"], properties: { sha256: { type: "string" } } },
      },
    } } },
  },
};

export async function GET() {
  const openApiSpec = {
    openapi: APP_META.apiSpecVersion,
    info: {
      title: `${BRAND.name} Developer API`,
      version: APP_META.version,
      description:
        "Save local page check evidence, manage workspace inventory and findings, and review supplied source files and manifests. Hosted scanning is paused.",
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
        head: {
          summary: "Instance liveness",
          tags: ["System"],
          responses: { "200": { description: "Empty body. X-Veydris-Db-Status is reconnecting when the database probe fails." } },
        },
        get: {
          summary: "System health and database readiness",
          description: "Reports database readiness and configured engine availability. Process memory stats require administrator authorization. Default GET returns 200 even when degraded; strict=true returns 503 on database failure.",
          tags: ["System"],
          parameters: [{ name: "strict", in: "query", schema: { type: "boolean", default: false } }],
          responses: {
            "200": {
              description: "Service responding; inspect status and database status for readiness",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/HealthStatus" },
                },
              },
            },
            "503": { description: "Database readiness failure when strict=true" },
          },
        },
      },
      "/api/docs": {
        get: {
          summary: "OpenAPI 3.1.0 JSON Specification",
          description: "Serves the OpenAPI 3.1.0 document for the operations listed here.",
          tags: ["System"],
          responses: { "200": { description: "OpenAPI specification document" } },
        },
      },
      "/api/badge": {
        get: {
          summary: "Recorded posture badge",
          description: "SVG status for recorded inventory. The badge distinguishes empty, incomplete, unverified and unavailable records.",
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
      "/api/page-checks": {
        get: {
          summary: "Read private page check history",
          description: "ADMIN, OPERATOR and AUDITOR can read their workspace history using a session or scoped API key. Recent lists up to 25 runs, newest save first. With a run ID, earlier is the preceding saved report for the same target, origin, environment and path, or null. Without a run ID, selected and earlier are both null.",
          tags: ["Release Review"],
          security: [{ cookieAuth: [] }, { bearerAuth: [] }],
          parameters: [{ name: "run", in: "query", description: "Supply at most one run ID.", schema: runId }],
          responses: {
            "200": {
              description: "Private workspace history with optional run details.",
              headers: privateCache,
              content: { "application/json": { schema: {
                type: "object",
                required: ["recent", "selected", "earlier"],
                properties: {
                  recent: { type: "array", maxItems: 25, items: pageRunSummary },
                  selected: { anyOf: [pageRun, { type: "null" }] },
                  earlier: { anyOf: [pageRun, { type: "null" }] },
                },
              } } },
            },
            "400": pageError("Invalid run identifier"),
            "401": pageError("Authentication required"),
            "403": pageError("Workspace role rejected"),
            "404": pageError("Run unavailable in this workspace"),
            "500": pageError("Page checks could not be loaded"),
          },
        },
        post: {
          summary: "Save owner-collected page evidence",
          description: "Requires an ADMIN or OPERATOR browser session and a same-origin request. If Sec-Fetch-Site is present it must be same-origin or none. The URL is a workspace identity. The server stores the supplied local evidence without fetching the URL or verifying its provenance.",
          tags: ["Release Review"],
          security: [{ cookieAuth: [] }],
          parameters: [
            { name: "Origin", in: "header", required: true, schema: { type: "string", format: "uri" },
              description: "Origin of this Veydris instance, including its scheme and non-default port if any." },
            { name: "Idempotency-Key", in: "header", required: true, schema: { type: "string", format: "uuid" },
              description: "Use the same UUID when retrying the same import. Keys are scoped to the workspace and user." },
          ],
          requestBody: { required: true, description: "JSON object up to 16,384 bytes. An exact retry of a previously accepted v1 report can use its original evidence with the same key.", content: { "application/json": { schema: {
            type: "object", required: ["url", "evidence"], additionalProperties: false,
            properties: {
              url: { type: "string", format: "uri", maxLength: 2048, pattern: "^https://",
                description: "HTTPS URL with a public-style hostname and the exact measured path. Omit credentials, non-default ports, query strings and fragments." },
              evidence: { $ref: "#/components/schemas/PageEvidenceImport" },
            },
          } } } },
          responses: {
            "200": { description: "Existing run ID for a replay of the same import", ...pageImportResult },
            "201": { description: "Saved run ID", ...pageImportResult },
            "400": pageError("Invalid JSON, evidence, idempotency key or URL"),
            "401": pageError("Authentication required"),
            "403": pageError("Same-origin operator or administrator session required"),
            "408": pageError("JSON request timed out or was cancelled during intake"),
            "409": pageError("Import key was already used for different evidence"),
            "413": pageError("Submission exceeds the request limit"),
            "429": {
              ...pageError("Workspace import temporarily limited. The limit is 30 requests per minute."),
              headers: {
                ...privateCache,
                "Retry-After": { description: "Seconds before retrying.", schema: { type: "integer" } },
              },
            },
            "500": pageError("Page evidence could not be saved. Retry the same import."),
          },
        },
      },
      "/api/targets": {
        get: {
          summary: "List workspace targets",
          description: "Returns one page of registered targets. Request format=paginated for page totals in the response body.",
          parameters: [
            { name: "page", in: "query", schema: { type: "integer", minimum: 1, default: 1 } },
            { name: "limit", in: "query", schema: { type: "integer", minimum: 1, maximum: 250, default: 100 } },
            { name: "format", in: "query", schema: { type: "string", enum: ["paginated"] } },
          ],
          tags: ["Attack Surface Management"],
          responses: {
            "200": {
              description: "List of monitored targets",
              content: {
                "application/json": {
                  schema: {
                    oneOf: [
                      { type: "array", items: { $ref: "#/components/schemas/Target" } },
                      { type: "object", required: ["items", "page", "limit", "total", "totalPages"], properties: {
                        items: { type: "array", items: { $ref: "#/components/schemas/Target" } },
                        page: { type: "integer" }, limit: { type: "integer" },
                        total: { type: "integer" }, totalPages: { type: "integer" },
                      } },
                    ],
                  },
                },
              },
            },
          },
        },
        post: {
          summary: "Register New Target",
          description: "Registers inventory metadata without DNS or network probes. Unassessed targets have a compatibility score of 0, not a measured score.",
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
            "409": { description: "Duplicate target URL in workspace" },
          },
        },
        patch: {
          summary: "Target Health Refresh (Paused)",
          description: "Direct health refresh is paused pending target authorization and network isolation.",
          tags: ["Attack Surface Management"],
          responses: { "409": { description: "Health refresh paused" }, "404": { description: "Target not found" } },
        },
        delete: {
          summary: "Delete Monitored Target",
          description: "Removes a target and associated findings/scans by ?id=.",
          tags: ["Attack Surface Management"],
          parameters: [{ name: "id", in: "query", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "Target deleted" }, "404": { description: "Target not found" } },
        },
      },
      "/api/targets/control": {
        get: {
          summary: "Read a target DNS control challenge",
          description: "Current persisted administrator session only. Historical DNS control evidence is not an execution grant.",
          tags: ["Attack Surface Management"],
          security: [{ cookieAuth: [] }],
          parameters: [{ name: "targetId", in: "query", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "Current challenge state or NOT_ISSUED; private/no-store" }, "403": { description: "Administrator session required" }, "404": { description: "Target not found" } },
        },
        post: {
          summary: "Issue, check or revoke a target DNS control challenge",
          description: "Same-origin administrator session only. DNS checks default off and require an exact deployment allowlist entry. No execution authorization is granted.",
          tags: ["Attack Surface Management"],
          security: [{ cookieAuth: [] }],
          parameters: [
            { name: "targetId", in: "query", required: true, schema: { type: "string" } },
            { name: "action", in: "query", required: true, schema: { type: "string", enum: ["issue", "check", "revoke"] } },
          ],
          responses: { "200": { description: "Observation or revocation recorded" }, "201": { description: "Challenge issued" }, "400": { description: "Invalid input" }, "403": { description: "Session or origin rejected" }, "404": { description: "Target not found" }, "409": { description: "Challenge unavailable, stale, not observed or DNS check disabled" }, "429": { description: "Rate limit" }, "503": { description: "DNS observation unavailable" } },
        },
      },
      "/api/targets/consent": {
        get: {
          summary: "Read target consent reference review",
          description: "Current persisted administrator session only. Returns a versioned human attestation, not ownership, consent verification or execution permission.",
          tags: ["Attack Surface Management"],
          security: [{ cookieAuth: [] }],
          parameters: [{ name: "targetId", in: "query", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "Current reference record or NOT_RECORDED; private/no-store" }, "403": { description: "Administrator session required" }, "404": { description: "Target not found" } },
        },
        post: {
          summary: "Submit, independently review or revoke consent references",
          description: "Same-origin persisted admin only. Echo current expectedUrl and expectedEnvironment for every action. Submit with expectedVersion (null for a new record), non-secret owner/approval references, UTC expiry date and explicit confirmed=true. Review requires a different admin, current version and confirmed=true. Revoke requires current version. No action grants execution.",
          tags: ["Attack Surface Management"],
          security: [{ cookieAuth: [] }],
          parameters: [{ name: "targetId", in: "query", required: true, schema: { type: "string" } }],
          requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["action", "expectedVersion", "expectedUrl", "expectedEnvironment"], properties: { expectedUrl: { type: "string", maxLength: 2048 }, expectedEnvironment: { type: "string", maxLength: 80 }, action: { type: "string", enum: ["submit", "review", "revoke"] }, expectedVersion: { type: ["string", "null"] }, ownerReference: { type: "string", maxLength: 120 }, approvalReference: { type: "string", maxLength: 120 }, expiresOnUtc: { type: "string", format: "date" }, confirmed: { type: "boolean" } } } } } },
          responses: { "200": { description: "Reference action recorded" }, "400": { description: "Invalid input" }, "403": { description: "Session or origin rejected" }, "404": { description: "Target not found" }, "408": { description: "Body deadline" }, "409": { description: "Stale version, scope, expiry or self-review" }, "413": { description: "Body exceeds 4 KiB" }, "415": { description: "Expected JSON" }, "429": { description: "Rate limit" } },
        },
      },
      "/api/scans": {
        get: {
          summary: "List Recent Scan Jobs",
          description: "Lists recorded jobs, which may include historical scans and sample simulations. Live network scanning is paused.",
          tags: ["DAST Scanner"],
          responses: {
            "200": { description: "Array of scan jobs" },
          },
        },
        post: {
          summary: "Run sample-only scan simulation",
          description: "Requires explicit mockMode: true. Live network execution is paused before target lookup or job creation.",
          tags: ["DAST Scanner"],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    targetId: { type: "string", description: "Existing workspace target ID (provide targetId or targetUrl)" },
                    targetUrl: { type: "string", example: "https://api.example.com", description: "Target URL to scan (auto-registers target if omitted targetId)" },
                    profile: { type: "string", enum: [...SCANNER_CONSTANTS.SCAN_PROFILES], example: "OWASP_TOP_10" },
                    wait: { type: "boolean", default: false, description: "Wait synchronously for completion (or pass ?wait=true)" },
                    mockMode: { type: "boolean", default: false, description: "Required true while live scans are paused. Terminal status SIMULATED; sampleFindings are separate from findings. No posture or vulnerability updates or scan webhook." },
                  },
                },
              },
            },
          },
          responses: {
            "201": { description: "Synchronous simulation completed" },
            "403": { description: "Live scan paused or insufficient permission" },
            "202": { description: "Scan accepted for asynchronous execution; QUEUED is the admission snapshot, not proof of execution" },
            "401": { description: "Unauthorized: Valid session or API bearer token required" },
            "429": { description: "Rate limit exceeded" },
          },
        },
      },
      "/api/review/github-commit": {
        post: {
          summary: "Check an allowlisted public GitHub commit and its check runs",
          description: "Checks repository and SHA identity and reads up to ten GitHub check runs without credentials. Requires a current same-origin workspace session, a registered application, and an operator-configured repository. Returns observed check runs or an explicit unavailable state. Deployment and release approval are outside its scope.",
          tags: ["Release Review"],
          security: [{ cookieAuth: [] }],
          requestBody: { required: true, content: { "application/json": { schema: {
            type: "object", required: ["targetId", "commitUrl"], additionalProperties: false,
            properties: { targetId: { type: "string", maxLength: 128 }, commitUrl: { type: "string", maxLength: 260 } },
          } } } },
          responses: {
            "200": { description: "Matched public commit with basis, repository, sha, checkedAt, and checks." },
            "400": { description: "Invalid input" }, "401": { description: "Sign-in required" },
            "403": { description: "Session, origin or repository rejected" }, "404": { description: "Application or public commit unavailable" },
            "429": { description: "Rate limit reached" }, "502": { description: "GitHub response rejected" },
            "503": { description: "Lookup unavailable" },
          },
        },
      },
      "/api/code-analysis": {
        get: {
          summary: "List SAST Audit History",
          description: "Returns up to 20 recent workspace analysis records, bounded issue metadata, scope and truncation. Historical snippets are not returned.",
          tags: ["SAST & Code Quality"],
          responses: { "200": { description: "List of workspace SAST audits" } },
        },
        post: {
          summary: "AST-Based SAST Analysis",
          description: "Runs local AST and heuristic rules against caller-supplied source. Saved reports include an input fingerprint, not repository identity, verified security or release approval.",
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
          responses: analysisResponses,
        },
        delete: {
          summary: "Delete SAST Audit Record",
          description: "Removes a saved SAST analysis record by ?id=.",
          tags: ["SAST & Code Quality"],
          parameters: [{ name: "id", in: "query", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "Analysis deleted" }, "404": { description: "Record not found" } },
        },
      },
      "/api/stress-test": {
        post: {
          summary: "Generate Offline Traffic Model",
          description: "Produces illustrative traffic-model metrics. Does not contact the target; active execution is unavailable. Use supplied observations in the launch readiness planner for evidence-based evaluation.",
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
            "200": { description: "Modelled latency, error and throughput values (evidenceMode: MODELLED)" },
            "403": { description: "Active traffic execution unavailable or insufficient permissions" },
          },
        },
      },
      "/api/reports": {
        get: {
          summary: "Export Executive & Compliance Reports",
          description: "Exports bounded stored records and selected review associations in JSON, CSV and HTML; SARIF exports unverified finding records without fabricated source lines. Limits: 500 targets, 2,000 findings total within returned targets, 1,000 code analyses. Scope and truncation metadata identify returned records; compliance scores remain null. OWASP 2021 and PCI DSS v4.0 mappings are legacy.",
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
          summary: "Caller-supplied PR SAST review",
          description: "Inspects caller-supplied files (up to 4 MiB JSON), applies local heuristic security rules and outputs Markdown. Does not verify repository, revision, completeness, SonarQube status or merge approval.",
          tags: ["DevSecOps CI/CD"],
          responses: {
            "200": { description: "Local rule status, unverified repository context, and Markdown" },
            "408": { description: "Request body deadline exceeded" },
            "413": { description: "Request exceeds byte or file limits" },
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
          description: "Inspects server manifests using the limited offline matrix; live lookup is rejected on GET. No matches do not establish compliance.",
          tags: ["Supply Chain"],
          responses: {
            "200": { description: "Supply chain audit summary, components, CVEs, and CycloneDX SBOM" },
            "401": { description: "Unauthorized" },
          },
        },
        post: {
          summary: "Audit Custom Manifest JSON (OWASP A06)",
          description: "Inspects caller-supplied manifests. Explicit live OSV lookup sends package names and versions to OSV.dev and returns separate bounded advisory references without inferred CVSS or fixed versions.",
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
          summary: "Create a GitHub remediation pull request from reviewed file content",
          description: "Returns credential-free dry-run instructions by default. Explicit live draft PR writes require a persisted same-origin administrator, deployment workspace/repository approval, scoped credential and matching reviewed base commit and file blob SHAs. No fix or merge approval is verified.",
          tags: ["Remediation"],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["repo", "filePath", "remediatedContent"],
                  properties: {
                    repo: { type: "string", example: "owner/repository", description: "GitHub repository in 'owner/repo' format" },
                    baseBranch: { type: "string", default: "main", description: "Target base branch" },
                    branchName: { type: "string", description: "Optional remediation branch name" },
                    commitMessage: { type: "string", description: "Optional commit message" },
                    filePath: { type: "string", minLength: 1, maxLength: 500, description: "Explicit relative repository file path; traversal and control characters are rejected" },
                    remediatedContent: { type: "string", minLength: 1, description: "Complete reviewed replacement file content, not a diff fragment. Maximum 500,000 UTF-8 bytes." },
                    prTitle: { type: "string", description: "Pull request title" },
                    prBody: { type: "string", description: "Pull request body markdown" },
                    githubToken: { type: "string", description: "Repository-scoped credential for explicitly approved live draft writes; omitted for dry run" },
                    expectedBaseSha: { type: "string", pattern: "^[0-9a-f]{40}$", description: "Reviewed base commit; required for live writes" },
                    expectedFileSha: { type: "string", pattern: "^[0-9a-f]{40}$", description: "Reviewed existing file blob; required for live writes" },
                    dryRun: { type: "boolean", default: true, description: "Credential-free preview; explicit false requests a live draft PR" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Draft PR or preview result, operation stage and replacement SHA-256" },
            "400": { description: "Missing or invalid repository, file path, replacement content, or dryRun value" },
            "401": { description: "Unauthorized" },
            "403": { description: "Forbidden (requires ADMIN or OPERATOR)" },
            "409": { description: "Operation rejected before external writes" },
            "413": { description: "Replacement content exceeds the byte limit" },
            "502": { description: "External write requested; inspect GitHub and stage before retrying" },
          },
        },
      },
      "/api/events": {
        get: {
          summary: "Real-Time System Event Bus (SSE)",
          description: "Subscribes to workspace-scoped Server-Sent Events for scan progress, alerts, and audit notifications. The original principal is revalidated before events and idle heartbeats. Slow consumers or authorization failures close the stream; reconnect and fetch current state.",
          tags: ["System"],
          responses: {
            "200": { description: "SSE stream (text/event-stream)" },
            "401": { description: "Unauthorized" },
          },
        },
      },
      "/api/auth/session": {
        get: { summary: "Inspect Active Auth Session", description: "Validates active signed session cookie and live workspace membership.", tags: ["Authentication & RBAC"], responses: { "200": { description: "Authenticated session details" }, "401": { description: "Unauthenticated" } } },
        post: { summary: "Sign In or Register Account", description: "Creates a signed HttpOnly session (or provisions an isolated workspace when public registration is enabled).", tags: ["Authentication & RBAC"], responses: { "200": { description: "Session issued" }, "401": { description: "Invalid credentials" }, "429": { description: "Rate limited" } } },
        delete: { summary: "Logout / Revoke Session", description: "Revokes current session JTI or all active devices via ?all=true.", tags: ["Authentication & RBAC"], responses: { "200": { description: "Session revoked" } } },
      },
      "/api/auth/2fa": {
        get: { summary: "Check 2FA Status or Provision TOTP Secret", description: "Checks TOTP enrollment (?status=true) or generates a new RFC 6238 secret URI.", tags: ["Authentication & RBAC"], responses: { "200": { description: "2FA status or provisioning URI" }, "401": { description: "Unauthorized" } } },
        post: { summary: "Activate or Rotate TOTP 2FA", description: "Verifies a 6-digit TOTP code and returns single-use backup recovery codes.", tags: ["Authentication & RBAC"], responses: { "200": { description: "2FA activated" }, "401": { description: "Invalid token" } } },
      },
      "/api/auth/recovery": {
        get: { summary: "Validate Password Reset / Invite Token", description: "Checks whether a one-time recovery token is valid before password entry.", tags: ["Authentication & RBAC"], responses: { "200": { description: "Token metadata" }, "404": { description: "Invalid or expired token" } } },
        post: { summary: "Complete Password Reset or Team Invite", description: "Redeems a single-use recovery token, updates password, and issues a fresh session.", tags: ["Authentication & RBAC"], responses: { "200": { description: "Password updated and signed in" }, "400": { description: "Invalid password or token" } } },
      },
      "/api/targets/subdomains": {
        get: { summary: "Subdomain discovery (paused)", description: "No DNS or HTTP discovery is performed.", tags: ["Attack Surface Management"], responses: { "409": { description: "Discovery paused" } } },
        post: { summary: "Subdomain discovery (paused)", description: "No target lookup or external discovery is performed.", tags: ["Attack Surface Management"], responses: { "409": { description: "Discovery paused" } } },
      },
      "/api/scans/stream": {
        post: { summary: "Streaming sample scan simulation (SSE)", description: "Requires explicit mockMode: true. Streams sample observations; live network execution is paused.", tags: ["DAST Scanner"], responses: { "200": { description: "SSE scan progress and completion stream" }, "403": { description: "Live scan paused or insufficient RBAC role" } } },
      },
      "/api/vulnerabilities": {
        get: { summary: "List & Export Vulnerabilities", description: "Paginated vulnerability backlog filtering by severity, status, targetId, and search ?q=, or CSV export via ?format=csv.", tags: ["Vulnerability Management"], responses: { "200": { description: "Paginated vulnerabilities JSON or RFC 4180 CSV" } } },
        post: { summary: "Create Manual Vulnerability Finding", description: "Records a finding on a workspace target and recalculates posture score.", tags: ["Vulnerability Management"], responses: { "201": { description: "Vulnerability created" } } },
        patch: { summary: "Update Triage Status or Bulk Status", description: "Records manual OPEN, IN_REVIEW, RESOLVED, or FALSE_POSITIVE triage with an atomic audit entry for changes. No remediation verification is performed.", tags: ["Vulnerability Management"], responses: { "200": { description: "Recorded status updated; remediation not verified" } } },
        delete: { summary: "Delete Vulnerability Finding", description: "Permanently deletes a finding (ADMIN only) and recalculates target posture.", tags: ["Vulnerability Management"], responses: { "200": { description: "Finding deleted" } } },
      },
      "/api/vulnerabilities/verify": {
        post: { summary: "Remediation Verification (Paused)", description: "Checks finding scope and returns NOT_VERIFIED; performs no probes, analysis inference or finding updates.", tags: ["Vulnerability Management"], responses: { "409": { description: "Automatic verification paused" }, "404": { description: "Finding not found" } } },
      },
      "/api/compliance": {
        get: { summary: "Evaluate Compliance Frameworks", description: "Maps up to 5000 stored workspace findings to selected review topics. REVIEW_REQUIRED indicates a matching active record; NOT_ASSESSED indicates no matching record. Readiness is null; no control assessment is performed.", tags: ["Compliance & Reports"], responses: { "200": { description: "Selected control review associations" } } },
      },
      "/api/stats": {
        get: { summary: "Executive Posture Telemetry", description: "Aggregates target counts, open severities, posture timeline trends, recent scans, and code quality KPIs.", tags: ["System"], responses: { "200": { description: "Dashboard metrics snapshot" } } },
      },
      "/api/audit-logs": {
        get: { summary: "Read Workspace Audit Records", description: "Returns chronological workspace security and RBAC audit events (ADMIN & AUDITOR).", tags: ["System"], responses: { "200": { description: "Audit log records" } } },
      },
      "/api/code-analysis/batch": {
        post: { summary: "Batch Multi-File SAST & Dockerfile Audit", description: "Inspects up to 50 caller-supplied files within a 4 MiB JSON body in one pass using TypeScript AST, Python/Go/Java, secrets, and Dockerfile rules.", tags: ["SAST & Code Quality"], responses: analysisResponses },
      },
      "/api/sonar/sync": {
        post: { summary: "External Sonar synchronization (paused)", description: "No external connection or analysis write.", tags: ["SAST & Code Quality"], responses: { "409": { description: "Integration paused" } } },
      },
      "/api/sonar/webhook": {
        post: { summary: "Sonar webhook ingestion (paused)", description: "Rejects all deliveries without reading or persisting the payload.", tags: ["DevSecOps CI/CD"], responses: { "409": { description: "Integration paused" } } },
      },
      "/api/keys": {
        get: { summary: "List Workspace API Keys", description: "Lists scoped API keys with role, prefix, and expiration metadata (ADMIN).", tags: ["Settings & Administration"], responses: { "200": { description: "API keys list" } } },
        post: { summary: "Provision Scoped API Key", description: "Administrator session only. Generates a random SHA-256 hashed Bearer key scoped to ADMIN, OPERATOR, or AUDITOR.", tags: ["Settings & Administration"], responses: { "201": { description: "Plaintext token returned once" } } },
        delete: { summary: "Revoke API Key", description: "Administrator session only. Deletes a workspace API key by ?id=.", tags: ["Settings & Administration"], responses: { "200": { description: "Key deleted" } } },
      },
      "/api/settings/rules": {
        get: { summary: "List Custom DAST Policy Rules", description: "Lists workspace custom header, body, regex, and status match rules.", tags: ["Settings & Administration"], responses: { "200": { description: "Custom rules array" } } },
        post: { summary: "Create, Toggle, or Delete Custom Rule", description: "Mutates custom scanner policies (ADMIN).", tags: ["Settings & Administration"], responses: { "200": { description: "Updated custom rules" } } },
      },
      "/api/settings/schedule": {
        get: { summary: "Get Continuous Scan Schedule", description: "Returns saved workspace preference and effective paused execution state.", tags: ["Settings & Administration"], responses: { "200": { description: "Schedule configuration" } } },
        post: { summary: "Disable Schedule", description: "Saves a disabled schedule. Automatic enablement and immediate triggers return 409 while execution is paused.", tags: ["Settings & Administration"], responses: { "200": { description: "Saved disabled schedule" }, "409": { description: "Scheduled execution paused" } } },
      },
      "/api/settings/team": {
        get: { summary: "List Workspace Team Members", description: "Returns workspace members, roles, suspension status, and 2FA enrollment.", tags: ["Settings & Administration"], responses: { "200": { description: "Members array" } } },
        post: { summary: "Invite Workspace Member", description: "Administrator session only. Provisions a teammate and generates a single-use onboarding link.", tags: ["Settings & Administration"], responses: { "201": { description: "Member invited" } } },
        patch: { summary: "Update Role, Status, Workspace Name, or Reset Link", description: "Administrator session only. Manages RBAC roles, suspensions, token revocation, and reset links.", tags: ["Settings & Administration"], responses: { "200": { description: "Updated members" } } },
        delete: { summary: "Remove Workspace Member", description: "Administrator session only. Deletes a non-self member by ?id=, protecting the last active administrator.", tags: ["Settings & Administration"], responses: { "200": { description: "Member deleted" } } },
      },
      "/api/settings/webhook": {
        get: { summary: "Get Alert Webhook Configuration", description: "Returns redacted saved preferences and effective paused state (ADMIN).", tags: ["Settings & Administration"], responses: { "200": { description: "Webhook config" } } },
        post: { summary: "Save Alert Webhook Configuration", description: "Stores HTTPS endpoint metadata and preferences without DNS or delivery (ADMIN).", tags: ["Settings & Administration"], responses: { "200": { description: "Webhook config saved" } } },
      },
      "/api/settings/sonar": {
        get: { summary: "Get saved Sonar configuration state", description: "Returns presence and saved auto-sync preference without URL or token (ADMIN).", tags: ["Settings & Administration"], responses: { "200": { description: "Redacted configuration state" } } },
        post: { summary: "Sonar configuration changes (paused)", description: "Preserves existing configuration (ADMIN).", tags: ["Settings & Administration"], responses: { "409": { description: "Integration paused" } } },
        put: { summary: "Sonar connectivity test (paused)", description: "No connection test is performed (ADMIN).", tags: ["Settings & Administration"], responses: { "409": { description: "Integration paused" } } },
      },
      "/api/webhook/test": {
        post: { summary: "Test Alert Webhook (Paused)", description: "No network delivery or settings mutation (ADMIN).", tags: ["Settings & Administration"], responses: { "409": { description: "Delivery paused" } } },
      },
      "/api/backup": {
        get: { summary: "Export Workspace Records", description: "Bounded JSON snapshot of stored records with an unkeyed SHA-256 checksum, not a complete database backup or signature (ADMIN).", tags: ["Settings & Administration"], responses: { "200": { description: "Record snapshot" }, "413": { description: "Snapshot too large" } } },
        post: { summary: "Inspect Record Snapshot", description: "Read-only schema v2 envelope, checksum and record-section count inspection. No authenticity or recovery guarantee (ADMIN).", tags: ["Settings & Administration"], responses: { "200": { description: "Snapshot inspected; no records changed" }, "400": { description: "Invalid snapshot" }, "408": { description: "Read deadline exceeded" }, "409": { description: "Restore paused" }, "413": { description: "Snapshot too large" } } },
      },
      "/api/seed": {
        post: { summary: "Workspace Demo Reset (Paused)", description: "Destructive workspace reset is unavailable in every environment (ADMIN).", tags: ["System"], responses: { "409": { description: "Reset paused; records preserved" }, "403": { description: "Forbidden" } } },
      },
      "/api/oast/callback": {
        get: { summary: "Out-of-Band SSRF Canary Collector", description: "Records blind SSRF HTTP interaction tokens for DAST verification.", tags: ["DAST Scanner"], responses: { "200": { description: "Interaction recorded" }, "400": { description: "Invalid token" } } },
        post: { summary: "Out-of-Band SSRF Canary Collector (POST)", description: "Accepts blind SSRF HTTP POST callbacks for DAST verification.", tags: ["DAST Scanner"], responses: { "200": { description: "Interaction recorded" }, "400": { description: "Invalid token" } } },
      },
    },
    components: {
      securitySchemes: {
        bearerAuth: {
          type: "http",
          scheme: "bearer",
          description: "Workspace API Key (prefix `vyd_...`) generated in Settings -> CI/CD API Keys.",
        },
        cookieAuth: {
          type: "apiKey",
          in: "cookie",
          name: AUTH_CONSTANTS.SESSION_COOKIE_NAME,
          description: "HMAC-SHA256 signed HttpOnly browser session cookie.",
        },
      },
      schemas: {
        PageEvidence: {
          ...z.toJSONSchema(pageEvidenceSchema, { io: "input" }),
          description: "Versioned JSON emitted by scripts/check-page.mjs. Null marks an observation that was not measured.",
          if: { properties: { kind: { const: "html" } } },
          then: { properties: { status: { const: 200 }, bytes: { type: "integer" } } },
          else: { properties: { checks: { properties: htmlOnlyChecks } } },
        },
        PageEvidenceImport: {
          description: "Collector invariants enforced on new imports. Previously saved reports can still be read with the PageEvidence schema.",
          allOf: [
            pageEvidenceRef,
            {
              if: { properties: { kind: { const: "unavailable" } } },
              then: { properties: {
                status: nullObservation, bytes: nullObservation, revision: nullObservation,
                checks: { additionalProperties: nullObservation },
              } },
              else: { properties: { status: { type: "integer" } } },
            },
            {
              if: { properties: { kind: { const: "html" } } },
              then: { properties: { bytes: { minimum: 1 } } },
            },
          ],
        },
        HealthStatus: {
          type: "object",
          properties: {
            status: { type: "string", example: "healthy" },
            uptimeSec: { type: "integer", example: 124 },
            version: { type: "string", example: APP_META.version },
            buildRevision: { type: ["string", "null"], description: "Build-time commit SHA, or null when no valid revision was supplied." },
            database: {
              type: "object",
              properties: {
                status: { type: "string", example: "connected" },
                driver: { type: "string", example: "SQLite (WAL mode) | Turso (libSQL Cloud)" },
                latencyMs: { type: "integer", example: 1 },
              },
            },
            engineStatusBasis: { type: "string", example: "configuration_not_probe" },
            engines: {
              type: "object",
              properties: {
                dastScanner: { type: "string", example: "paused" },
                webSpider: { type: "string", example: "paused" },
                astSastAnalyzer: { type: "string", example: "not_probed" },
                nucleiRuleEngine: { type: "string", example: "not_probed" },
                cvss31Calculator: { type: "string", example: "not_probed" },
                stressWorkerPool: { type: "string", example: "model_only" },
                totp2fa: { type: "string", example: "not_probed" },
                auditTrail: { type: "string", example: "not_probed" },
                sseEventBus: { type: "string", example: "not_probed" },
                hotfixPatchGenerator: { type: "string", example: "not_probed" },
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
            securityScore: { type: "integer", example: 88, description: "Compatibility value 0 when sslStatus is Unassessed; not a measured score in that case." },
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
