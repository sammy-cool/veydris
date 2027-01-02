# Veydris Enterprise Architecture & Infrastructure Specification

**Veydris | Open-source website release checks**

**Check your site. Verify the fix.**

---

## 1. Executive Summary & Design Principles

The homepage preview checks the Veydris instance’s own public pages in the browser. For a developer’s site, `scripts/check-page.mjs` collects loopback HTTP and HTML observations. A workspace member with import access saves the report through `/api/page-checks` using the matching HTTPS page address. SQLite or libSQL stores the observation as local evidence, and **Page checks** compares title evidence for repeat runs of the same page. The bounded loopback traffic runner produces a separate file that the browser reads locally.

Hosted checks against user-supplied sites, active traffic generation, and live network scanning are paused. The hosted scan API accepts sample-only DAST simulations. The specialized security diagrams and wireframes below include historical designs and illustrative outputs.

The architecture follows these design goals.
- **100% Free Open-Source Software (Zero CC / Zero Paid APIs)**: Completely self-contained with no external cloud API dependencies.
- **Clean Architecture & Domain-Driven Design (DDD)**: Strict decoupling between the pure domain core (`Target`, `ScanJob`, `Vulnerability`, `ComplianceAudit`, `CVSSCalculator`), application use-case orchestrators, infrastructure adapters, and presentation layer.
- **Centralized Single Source of Truth**: All configurations, schemas, system constants, stores, and rate-limiting sliding windows reside in centralized packages.
- **Fail-Safe & Defensive Engineering**: Zero unhandled exceptions. All external network I/O, regex operations, and file parses are wrapped with timeout bounds, defensive null checks, and circuit-breaker patterns.

---

## 2. C4 Architectural Model

### 2.1 System Context Diagram (Level 1)
```mermaid
flowchart TD
    Visitor["Site Visitor"]
    Dev["Developer"]
    Preview["Veydris Homepage Preview"]
    Local["Developer's Local Build"]
    PageCheck["Local Page Check"]
    Traffic["Bounded Local Traffic Runner"]
    Workspace["Veydris Workspace Page Checks"]

    Visitor -->|"Check the current Veydris site"| Preview
    Dev --> PageCheck
    Dev --> Traffic
    PageCheck -->|"Collect page evidence over loopback"| Local
    Traffic -->|"Check a read-only fixture over loopback"| Local
    Dev -->|"Import page reports and compare repeat checks"| Workspace
    Dev -->|"Review matching traffic evidence in the browser"| Workspace
```

### 2.2 Historical Security Container Diagram (Level 2)
```mermaid
flowchart TD
    subgraph ClientLayer ["Client Browser Layer"]
        UI["Next.js 15 Responsive UI\n(App Router + Tailwind CSS)"]
        SSEListener["EventSource SSE Receiver\n(Realtime Telemetry)"]
    end

    subgraph ServerLayer ["Veydris Server Runtime (Node.js 24 LTS)"]
        NextServer["Next.js HTTP API & Server Engine"]
        EventBus["In-Process EventBus\n(Realtime Scan & Alert Broadcasts)"]
        ScannerOrch["Scan Orchestrator\n(DAST & Spider Engine)"]
        AstAnalyzer["SAST Engine\n(TypeScript Compiler AST Traversal)"]
        CyberThreatEngine["Cyber Threat & BAS Simulation Engine\n(SQLi, XSS, Brute Force, MITRE ATT&CK)"]
        StressEngine["Multi-Threaded Chaos Engine\n(Node worker_threads Pool)"]
        RateLimiter["Persistent Rate Limiter\n(SQLite Sliding Window)"]
        OastManager["OAST Canary Token Engine\n(Out-of-Band Callback Verifier)"]
        PRBot["Automated GitHub PR Bot\n(Unified Git Patch Synthesizer)"]
    end

    subgraph PersistenceLayer ["Enterprise Persistence (Dual-Mode)"]
        TursoCloud["Turso libSQL Cloud\n(libsql:// - Persistent Edge Cloud)"]
        SQLite["SQLite 3 (WAL Mode)\n(Local / Offline Embedded Fallback)"]
    end

    UI -->|"REST API Requests"| NextServer
    SSEListener -->|"SSE Stream (/api/events)"| NextServer
    NextServer --> RateLimiter
    NextServer --> EventBus
    NextServer --> ScannerOrch
    NextServer --> AstAnalyzer
    NextServer --> StressEngine
    NextServer --> PRBot
    ScannerOrch --> OastManager
    ScannerOrch --> TursoCloud
    ScannerOrch -.-> SQLite
    AstAnalyzer --> TursoCloud
    AstAnalyzer -.-> SQLite
    RateLimiter --> TursoCloud
    RateLimiter -.-> SQLite
    StressEngine --> TursoCloud
    StressEngine -.-> SQLite
```

### 2.3 Historical Component Diagram: Security Engines (Level 3)
```mermaid
flowchart LR
    subgraph DASTSuite ["Dynamic Application Security Testing (DAST)"]
        Spider["Web Spider & DOM Extractor"]
        Nuclei["Nuclei YAML Engine"]
        Owasp["OWASP Top 10 Prober"]
        Tls["TLS Inspector & Certificate Health"]
        SsrfOast["SSRF Out-of-Band Canary"]
        CorsPoc["CORS Reflection & PoC Generator"]
    end

    subgraph SASTSuite ["Static Application Security Testing (SAST)"]
        TsAST["TS Compiler AST Parser"]
        PrototypePollution["S6105 / CWE-1321\nPrototype Pollution"]
        PathTraversal["S2083 / CWE-22\nPath Traversal"]
        ZipSlip["S6096 / CWE-29\nZip Slip"]
        SqlInj["SQL Concatenation Check"]
        UnsafeCode["eval / Function Execution"]
    end

    subgraph StressSuite ["SRE Chaos & Traffic Engine"]
        L7Vectors["Advanced L7 Vectors\n(Cache-Bust / Slowloris / HTTP/2)"]
        BurnRate["Google SRE Error Budget\n(Burn Rate & Financial Risk)"]
        CanaryAB["Canary A/B Regression\n(Run A vs Run B Benchmark)"]
        GeoMesh["Multi-Region Geo Latency\n(US / EU / AP / Global)"]
        Telemetry["High-Frequency Telemetry\n(Second-by-Second NDJSON Stream)"]
    end

    subgraph ComplianceSuite ["Compliance, Remediation & Supply Chain"]
        AttackGraph["Target Inventory\n(Stored Record Associations)"]
        RemediationStudio["Interactive Remediation Studio\n(Git Diff & GitHub PR Bot)"]
        WafVirtualPatch["Virtual Patching Engine\n(Nginx / ModSecurity / Cloudflare WAF)"]
        SbomEngine["SBOM & Supply Chain (OWASP A06)\n(CycloneDX v1.5 + OSV.dev)"]
        OWASP10["OWASP Top 10"]
        SOC2["SOC 2 Trust Services"]
        ISO27001["ISO/IEC 27001:2022"]
        PCIDSS["PCI-DSS v4.0"]
        HIPAA["HIPAA 45 CFR §164.312"]
    end

    Spider --> DASTSuite
    Nuclei --> DASTSuite
    Owasp --> DASTSuite
    Tls --> DASTSuite
    SsrfOast --> DASTSuite
    CorsPoc --> DASTSuite

    TsAST --> PrototypePollution
    TsAST --> PathTraversal
    TsAST --> ZipSlip
    TsAST --> SqlInj
    TsAST --> UnsafeCode

    L7Vectors --> StressSuite
    BurnRate --> StressSuite
    CanaryAB --> StressSuite
    GeoMesh --> StressSuite
    Telemetry --> StressSuite
```

---

## 3. Historical Security Interface Wireframes

### 3.1 Primary Navigation & Attack Surface Command Center
```text
+----------------------------------------------------------------------------------------------------+
| [V] VEYDRIS  |  Targets  |  Scans  |  Vulnerabilities  |  Code Analysis  |  Compliance  |  [Admin v]   |
+----------------------------------------------------------------------------------------------------+
|  SYSTEM TELEMETRY: 4 Monitored Targets  |  Avg Risk Score: 68.4  |  Active Workers: 4  |  DB: WAL OK |
+----------------------------------------------------------------------------------------------------+
|  TARGET METRICS MATRIX                                                                             |
|  +-------------------------+  +-------------------------+  +-------------------------------------+ |
|  | Target: api.internal.org|  | Target: checkout.web.app|  | Target: auth.sso.net                | |
|  | Risk Score: 88 (CRITICAL|  | Risk Score: 42 (MEDIUM) |  | Risk Score: 12 (LOW)                | |
|  | Vulns: 1 Critical, 2 Med|  | Vulns: 0 Crit, 1 Medium |  | Vulns: 0 Crit, 0 Med, 1 Info        | |
|  | [Trigger DAST Scan]     |  | [Trigger DAST Scan]     |  | [Trigger DAST Scan]                 | |
|  +-------------------------+  +-------------------------+  +-------------------------------------+ |
+----------------------------------------------------------------------------------------------------+
|  REALTIME DAST / SAST EXECUTION LOGS (SSE Channel: /api/events)                                     |
|  [19:07:22] [DAST] Initiating recursive crawler against api.internal.org (depth: 3)               |
|  [19:07:23] [DAST] SSRF OAST canary token generated: 9c8b417e-f4a2. Probe dispatched.             |
|  [19:07:24] [SAST] AST traversal discovered CWE-1321 (Prototype Pollution) in lib/configMerge.ts  |
|  [19:07:25] [AUTO-REMEDIATION] Hotfix patch synthesized. Ready for PR dispatch.                    |
+----------------------------------------------------------------------------------------------------+
```

### 3.2 SAST Code Analysis & Interactive Gutter Triage
```text
+----------------------------------------------------------------------------------------------------+
|  SOURCE CODE SAST TRIAGE  |  Target File: src/api/upload.ts  |  AST Severity: HIGH (CWE-22)        |
+----------------------------------------------------------------------------------------------------+
| Line | Code View                                                    | SAST AST Annotation Marker   |
|------|--------------------------------------------------------------|------------------------------|
| 14   | const extractZip = async (fileBuffer: Buffer) => {           |                              |
| 15   |   const zip = new AdmZip(fileBuffer);                        |                              |
| 16   |   zip.getEntries().forEach((entry) => {                      |                              |
| 17 ! |     const outPath = path.join(destDir, entry.entryName);     | [*] Zip Slip S6096 / CWE-29  |
| 18 ! |     fs.writeFileSync(outPath, entry.getData());              |     Missing path.normalize & |
| 19   |   });                                                        |     destDir prefix boundary  |
| 20   | };                                                           |                              |
+----------------------------------------------------------------------------------------------------+
|  ACTION BAR: [ Generate Unified Diff (.patch) ]   [ Dispatch GitHub Remediation PR ]               |
+----------------------------------------------------------------------------------------------------+
```

### 3.3 Virtual Patching Studio (WAF Rule Export)
```text
+----------------------------------------------------------------------------------------------------+
|  INTERACTIVE REMEDIATION STUDIO  |  [ Code Patch & PR ]  |  [* Virtual Patch (WAF) ]   [Close X]   |
+----------------------------------------------------------------------------------------------------+
|  PLATFORM:  [ * Nginx ]   [ ModSecurity (CRS) ]   [ Cloudflare WAF ]      [ Copy ]  [ Download ]   |
|  Rule Category: SQL Injection Virtual Patch (CWE-89)                    Rule ID #954812            |
+----------------------------------------------------------------------------------------------------+
|  location ^~ /api/users {                                                                          |
|    if ($query_string ~* "(union(\\s|%20)+select|sleep\\(|benchmark\\(|or(\\s|%20)+1=1)") {        |
|      return 403;                                                                                   |
|    }                                                                                               |
|    proxy_pass http://app_upstream;                                                                 |
|  }                                                                                                 |
+----------------------------------------------------------------------------------------------------+
```

### 3.4 SBOM & Supply Chain Security Dashboard (OWASP A06)
```text
+----------------------------------------------------------------------------------------------------+
|  SBOM & SUPPLY CHAIN SECURITY (OWASP A06)     [Audit Workspace]  [ ] Live OSV  [Export .cdx.json]   |
+----------------------------------------------------------------------------------------------------+
|  [ Components: 142 ]   [ Vulnerable Pkgs: 3 ]   [ Crit/High CVEs: 1 / 2 ]   [ OWASP A06: FAIL ]    |
+----------------------------------------------------------------------------------------------------+
|  CUSTOM MANIFEST AUDIT (package.json)                                    [ Run Manifest Audit ]    |
|  { "name": "service", "dependencies": { "lodash": "4.17.19", "minimist": "1.2.5" } }               |
+----------------------------------------------------------------------------------------------------+
|  [* CVE Findings (3) ]   [ SBOM Components (142) ]   Target: [Select Target v] [Promote Backlog]   |
|  [CRITICAL] CVE-2021-44906  minimist@1.2.5 -> 1.2.6   |  npm install minimist@^1.2.6               |
|  [HIGH]     CVE-2021-23337  lodash@4.17.19 -> 4.17.21 |  npm install lodash@^4.17.21               |
+----------------------------------------------------------------------------------------------------+
```

### 3.5 Cyber Attack & Threat Simulation Engine (BAS & Chaos)
```text
+----------------------------------------------------------------------------------------------------+
|  BREACH & ATTACK SIMULATION (BAS)  |  Target: [ https://example.com v ]  |  Workers: [ 25 ]  [5s]  |
+----------------------------------------------------------------------------------------------------+
|  ATTACK VECTOR: [ * SQLi Storm ]  [ XSS Polyglot ]  [ Brute Force ]  [ Port Recon ]  [ L7 DDoS ]   |
|  MODE: [ Calibrated Heuristic ]  [ Live HTTP Flood ]   [x] WAF Evasion Mutations  [ Execute BAS ]  |
+----------------------------------------------------------------------------------------------------+
|  CYBER ATTACK & THREAT DEFENSE SCORECARD (BAS)                                                     |
|  Posture Grade: SECURE_HARDENED  |  Deflection Ratio: 96% (48 Deflected / 2 Bypassed)  | MITRE T1190|
+----------------------------------------------------------------------------------------------------+
```

---

## 4. Multi-Framework Compliance Engine Architecture

The compliance engine evaluates vulnerability findings across 5 major regulatory and enterprise frameworks:

1. **OWASP Top 10 (2021)**:
   - `A01:2021-Broken Access Control`
   - `A02:2021-Cryptographic Failures`
   - `A03:2021-Injection`
   - `A05:2021-Security Misconfiguration`
   - `A07:2021-Identification and Authentication Failures`
2. **SOC 2 Type II Trust Services Criteria**:
   - `CC6.1` (Logical Boundary Defense)
   - `CC6.6` (Network & Boundary Protections)
   - `CC6.8` (Malicious Code & Injection Prevention)
   - `CC7.1` (Infrastructure Vulnerability Monitoring)
   - `CC7.2` (Security Telemetry & Anomaly Logging)
3. **ISO/IEC 27001:2022**:
   - `A.8.8` (Management of Technical Vulnerabilities)
   - `A.8.20` (Network Security Management)
   - `A.8.24` (Use of Cryptography)
   - `A.8.28` (Secure Coding & Injection Prevention)
4. **PCI-DSS v4.0**:
   - `Req 6.3` (Vulnerability Identification & Triage)
   - `Req 6.4` (Public Web Application & Header Protection)
   - `Req 4.1` (Strong Cryptography & TLS During Transmission)
   - `Req 10.2` (Audit Trail Logging & Integrity)
5. **HIPAA Security Rule (45 CFR §164)**:
   - `164.312(a)(1)` (Access Control & Unique User Identification)
   - `164.312(c)(1)` (Integrity Controls & Unauthorized Alteration Protection)
   - `164.312(e)(1)` (Transmission Security & End-to-End Encryption)
   - `164.308(a)(1)` (Security Management Process & Risk Analysis)

---

## 5. Breach & Attack Simulation (BAS) & Threat Emulation Engine

This historical BAS design describes threat emulation for reviewing Web Application Firewalls (WAFs), ingress rate limiters, and perimeter security controls. Hosted traffic execution is paused. The hosted stress endpoint provides an offline model with synthetic outcomes.

```mermaid
flowchart LR
    VectorChoice["Selected Attack Vector\n(SQLi / XSS / Brute Force / Port Scan)"]
    PayloadSynthesizer["Payload Synthesizer\n(CWE & MITRE ATT&CK Mapping)"]
    PerimeterProbe["Perimeter Probe Dispatcher\n(High-Entropy Injection Stream)"]
    TelemetryInterceptor["Telemetry Interceptor\n(HTTP Status, WAF 403, Latency)"]
    ThreatScorecard["Cyber Threat Scorecard\n(Deflection Ratio %, MITRE Matrix, Posture Grade)"]

    VectorChoice --> PayloadSynthesizer
    PayloadSynthesizer --> PerimeterProbe
    PerimeterProbe --> TelemetryInterceptor
    TelemetryInterceptor --> ThreatScorecard
```

### 5.1 Adversarial Threat Vectors & MITRE ATT&CK Alignment
| Vector Code | Description | Target CWE | MITRE ATT&CK ID | MITRE Tactic |
|---|---|---|---|---|
| `SQLI_INJECTION_FLOOD` | Union-based, boolean-blind, and time-delay SQL injection payloads | CWE-89 | `T1190` | Initial Access |
| `XSS_POLYGLOT_STORM` | Reflected, DOM, SVG onload, and script context escape polyglots | CWE-79 | `T1190` | Initial Access |
| `BRUTE_FORCE_CREDENTIAL_STUFFING` | High-frequency credential stuffing with rotating scanner User-Agents (`Hydra`, `sqlmap`) | CWE-307 | `T1110` | Credential Access |
| `PORT_SCAN_RECON_FLOOD` | Multi-port service discovery sweeps (80, 443, 8080, 8443, 3000, 5432, 6379, 27017) | CWE-200 | `T1046` | Discovery |
| `HTTP2_RAPID_RESET_EMULATION` | HTTP/2 rapid stream cancellation storms | CWE-400 | `T1498` | Impact |
| `SLOWLORIS_CONNECTION_DRAIN` | Low-and-slow HTTP header starvation and socket exhaustion | CWE-400 | `T1498` | Impact |
| `CACHE_BUST_ORIGIN` | High-entropy parameter and header injection to bypass CDN caches | CWE-400 | `T1498` | Impact |

### 5.2 Security Posture Grading Rubric
The engine evaluates the Deflection Rate `(Blocked Payloads / Total Payloads) * 100`:
- **SECURE_HARDENED** ($\ge 90\%$): WAF and rate limiters actively shielding application endpoints.
- **ADEQUATE** ($\ge 75\%$): Majority of attacks deflected; minor perimeter tuning recommended.
- **PERIMETER_AT_RISK** ($\ge 50\%$): Critical payload bypasses detected; immediate rule enforcement required.
- **HIGHLY_VULNERABLE** ($< 50\%$): Perimeter defenses failed to detect or deflect adversarial vectors.

---

## 6. High Concurrency Persistence & Memory Bounded Infrastructure

- **Dual-Mode Database Architecture**:
  - **Production Primary**: Turso libSQL Cloud (`@prisma/adapter-libsql`), delivering global low-latency persistent cloud storage across container reboots with zero cost.
  - **Embedded Fallback**: SQLite 3 with Write-Ahead Logging (`PRAGMA journal_mode = WAL`) and automatic DDL table provisioning (`tursoSchemaDdl.ts`).
- **Pragmas (Offline SQLite)**:
  - `busy_timeout = 5000` (Prevents database lock contention under high write volume).
  - `synchronous = NORMAL` (Maximizes write throughput while guaranteeing ACID durability in WAL mode).
  - `foreign_keys = ON` (Guarantees relational integrity between Targets, ScanJobs, and Vulnerabilities).
- **Concurrency & Memory Protection**:
  - **In-Process Scan Concurrency Queue (`scanQueueManager.ts`)**: Enforces a strict semaphore (default `MAX_CONCURRENT_SCANS = 2`). Additional scans transition to `QUEUED` with real-time queue position indicators.
  - **Render 512MB RAM Bounding**: V8 runtime tuned via `NODE_OPTIONS="--max-old-space-size=384"` in `startCommand` (leaving unthrottled heap for build steps) to guarantee pre-emptive garbage collection safely inside Render's 512 MiB container ceiling.
  - **In-Memory Log Clamping**: API responses restrict historical telemetry to `.slice(-100)` to eliminate multi-megabyte JSON memory bloat.
  - **Crash & Restart Recovery (`lifecycleManager.ts`)**: On server startup, automatically reconciles any interrupted `RUNNING` scan jobs to `FAILED` with diagnostic crash recovery logs.
  - **Graceful Shutdown**: Intercepts `SIGTERM` / `SIGINT` to safely disconnect Prisma and clean up active timers.

---

## 7. Production Deployment Reference

The repository’s default hosted origin and public reference URLs are listed below.
- **Production Host**: [https://veydris.onrender.com](https://veydris.onrender.com)
- **Live Health & Telemetry Endpoint**: [https://veydris.onrender.com/api/health](https://veydris.onrender.com/api/health)
- **OpenAPI 3.1 Specification**: [https://veydris.onrender.com/api/docs](https://veydris.onrender.com/api/docs)
- **RFC 9116 Security Policy**: [https://veydris.onrender.com/.well-known/security.txt](https://veydris.onrender.com/.well-known/security.txt)
- **W3C Search Engine Sitemap**: [https://veydris.onrender.com/sitemap.xml](https://veydris.onrender.com/sitemap.xml)

### 7.1 Reference Edge Security, Ingress & Database Topology
```mermaid
flowchart LR
    Client["Client Browser / CI Runner"]
    CloudflareEdge["Cloudflare Edge CDN\n(TLS 1.3, HTTP/2, HTTP/3 ALPN)"]
    RenderRouter["Render Ingress Router\n(DDoS Shield & Health Probes)"]
    NextApp["Next.js 15 Node Runtime\n(Veydris Engine)"]
    Heartbeat["Autonomous Keep-Alive Daemon\n(8m Egress Ingress Loop)"]
    TursoCloud["Turso libSQL Cloud\n(libsql:// - Zero Cold Storage)"]
    SQLiteWAL["SQLite 3 WAL Engine\n(Offline Fallback)"]

    Client -->|"HTTPS / HSTS (443)"| CloudflareEdge
    CloudflareEdge -->|"Encrypted Reverse Proxy"| RenderRouter
    RenderRouter -->|"HTTP/2 Proxy"| NextApp
    NextApp -->|"Prisma libSQL Adapter"| TursoCloud
    NextApp -.->|"Prisma Local Fallback"| SQLiteWAL
    Heartbeat -->|"Outbound HTTPS (every 8m)"| CloudflareEdge
```

### 7.2 Hardened Response Header Baseline
The Next.js production configuration sets the following response headers.
- `Strict-Transport-Security: max-age=31536000; includeSubDomains` (Zero SSL-stripping)
- `X-Content-Type-Options: nosniff` (Zero MIME-sniffing execution)
- `X-Frame-Options: DENY` (Strict clickjacking immunity)
- `Permissions-Policy: camera=(), microphone=(), geolocation=()` (Zero hardware capability exposure)
- `Referrer-Policy: strict-origin-when-cross-origin` (Zero referer leakage)
- `X-DNS-Prefetch-Control: on` (High-speed DNS resolution)
