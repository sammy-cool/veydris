import { resolveTxt } from "node:dns/promises";
import { ISecurityScannerPlugin, SecurityPluginContext, SecurityPluginExecutionResult, ScanFindingInput } from "@/lib/domain/ports";

export class DnsSecurityPlugin implements ISecurityScannerPlugin {
  name = "DNS & Email Spoofing Defense Auditor";
  description = "Audits SPF (Sender Policy Framework) and DMARC policies for domain impersonation and email spoofing risks";

  private extractDomain(rawUrl: string): string {
    try {
      const parsed = new URL(/^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`);
      const hostname = parsed.hostname;

      if (
        hostname === "localhost" ||
        /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname) ||
        hostname.includes(":") ||
        hostname.endsWith(".local") ||
        hostname.endsWith(".internal")
      ) {
        return hostname;
      }

      const parts = hostname.split(".");

      // Recognition for multi-part country code top-level domains (ccTLDs)
      const commonSecondLevels = new Set(["co", "com", "gov", "org", "edu", "net", "ac", "nic", "res"]);
      if (
        parts.length >= 3 &&
        commonSecondLevels.has(parts[parts.length - 2].toLowerCase()) &&
        parts[parts.length - 1].length === 2
      ) {
        // e.g. api.service.gov.in -> service.gov.in, gitroast.co.uk -> gitroast.co.uk
        return parts.slice(-3).join(".");
      }

      if (parts.length > 2) {
        // e.g. api.veydris.io -> veydris.io
        return parts.slice(-2).join(".");
      }
      return hostname;
    } catch {
      return "veydris.local";
    }
  }

  async execute(ctx: SecurityPluginContext): Promise<SecurityPluginExecutionResult> {
    const start = Date.now();
    const findings: ScanFindingInput[] = [];
    const logs: string[] = [];
    const domain = this.extractDomain(ctx.targetUrl);

    logs.push(`[DnsPlugin] Resolving DNS security records for apex domain: ${domain}`);

    if (ctx.mockMode) {
      findings.push({
        title: "Missing DMARC Alignment Policy (Domain Spoofing Risk)",
        severity: "MEDIUM",
        cweId: "CWE-345",
        cvssScore: 5.8,
        affectedUrl: `dns://_dmarc.${domain}`,
        httpMethod: "TXT",
        description: `The apex domain '${domain}' does not publish an enforced DMARC (Domain-based Message Authentication, Reporting, and Conformance) policy under _dmarc.${domain}. Attackers can forge emails appearing to originate from this trusted domain.`,
        proofOfConcept: `dig TXT _dmarc.${domain} +short\n;; (No TXT record returned; NXDOMAIN or empty response)`,
        remediation: `Publish a TXT record for _dmarc.${domain}:\n\n_dmarc.${domain} IN TXT "v=DMARC1; p=reject; rua=mailto:security-reports@${domain}; pct=100;"`,
      });

      findings.push({
        title: "Permissive or Missing SPF (Sender Policy Framework) Record",
        severity: "LOW",
        cweId: "CWE-345",
        cvssScore: 4.3,
        affectedUrl: `dns://${domain}`,
        httpMethod: "TXT",
        description: `The domain '${domain}' lacks a strict SPF TXT record with hard fail (-all). Without hard fail enforcement, unauthorized mail transfer agents (MTAs) can deliver spoofed emails without strict rejection.`,
        proofOfConcept: `dig TXT ${domain} +short\n;; (Missing 'v=spf1' record or found '~all' softfail without DMARC)`,
        remediation: `Configure an explicit SPF TXT record on apex domain:\n\n${domain} IN TXT "v=spf1 include:_spf.mx-provider.com -all"`,
      });

      return {
        pluginName: this.name,
        durationMs: Date.now() - start,
        findings,
        logs: [...logs, `[DnsPlugin] Detected 2 DNS/Email spoofing security misconfigurations`],
      };
    }

    const isLocalOrIp =
      domain === "localhost" ||
      domain.endsWith(".local") ||
      domain.endsWith(".internal") ||
      /^(?:\d{1,3}\.){3}\d{1,3}$/.test(domain) ||
      domain.includes(":");

    if (isLocalOrIp) {
      logs.push(`[DnsPlugin] Target host '${domain}' is an IP/internal host; skipping SPF/DMARC email authentication records.`);
      return {
        pluginName: this.name,
        durationMs: Date.now() - start,
        findings: [],
        logs,
      };
    }

    // Live DNS Inspection
    const resolveTxtWithTimeout = async (host: string, timeoutMs = 4000): Promise<string[][]> => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        return await Promise.race([
          resolveTxt(host),
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(new Error("DNS_TIMEOUT")), timeoutMs);
          }),
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
    };

    try {
      await this.auditSpfRecord(domain, resolveTxtWithTimeout, findings, logs);
      await this.auditDmarcRecord(domain, resolveTxtWithTimeout, findings, logs);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Unknown error";
      logs.push(`[DnsPlugin] DNS audit completed with notice: ${msg}`);
    }

    return {
      pluginName: this.name,
      durationMs: Date.now() - start,
      findings,
      logs: [...logs, `[DnsPlugin] Completed DNS audit with ${findings.length} findings`],
    };
  }

  private async auditSpfRecord(
    domain: string,
    resolveTxtWithTimeout: (host: string) => Promise<string[][]>,
    findings: ScanFindingInput[],
    logs: string[]
  ): Promise<void> {
    logs.push(`[DnsPlugin] Querying TXT records for ${domain}...`);
    let apexTxtRecords: string[][] = [];
    try {
      apexTxtRecords = await resolveTxtWithTimeout(domain);
    } catch (err: unknown) {
      logs.push(`[DnsPlugin] Apex TXT lookup note: ${err instanceof Error ? err.message : "Lookup failed"}`);
    }

    const spfRecord = apexTxtRecords
      .map((r) => r.join(""))
      .find((r) => r.toLowerCase().startsWith("v=spf1"));

    if (!spfRecord) {
      findings.push({
        title: "Missing SPF (Sender Policy Framework) Record",
        severity: "LOW",
        cweId: "CWE-345",
        cvssScore: 4.3,
        affectedUrl: `dns://${domain}`,
        httpMethod: "TXT",
        description: `The domain '${domain}' does not have an active SPF TXT record defined. Mail servers cannot verify authorized sending IPs.`,
        proofOfConcept: `Host: ${domain}\nStatus: No 'v=spf1' record found in apex TXT query.`,
        remediation: `Add a valid SPF record: "v=spf1 mx -all"`,
      });
      logs.push(`[DnsPlugin] [WARN] Missing SPF record on ${domain}`);
      return;
    }
    logs.push(`[DnsPlugin] [OK] Active SPF record discovered: ${spfRecord.slice(0, 40)}...`);
  }

  private async auditDmarcRecord(
    domain: string,
    resolveTxtWithTimeout: (host: string) => Promise<string[][]>,
    findings: ScanFindingInput[],
    logs: string[]
  ): Promise<void> {
    const dmarcHost = `_dmarc.${domain}`;
    logs.push(`[DnsPlugin] Querying DMARC TXT record for ${dmarcHost}...`);
    let dmarcTxtRecords: string[][] = [];
    try {
      dmarcTxtRecords = await resolveTxtWithTimeout(dmarcHost);
    } catch (err: unknown) {
      logs.push(`[DnsPlugin] DMARC TXT lookup note: ${err instanceof Error ? err.message : "Lookup failed"}`);
    }

    const dmarcRecord = dmarcTxtRecords
      .map((r) => r.join(""))
      .find((r) => r.toLowerCase().startsWith("v=dmarc1"));

    if (!dmarcRecord) {
      findings.push({
        title: "Missing DMARC Alignment Policy (Domain Spoofing Risk)",
        severity: "MEDIUM",
        cweId: "CWE-345",
        cvssScore: 5.8,
        affectedUrl: `dns://${dmarcHost}`,
        httpMethod: "TXT",
        description: `No DMARC policy discovered on '${dmarcHost}'. Domain is vulnerable to phishing impersonation.`,
        proofOfConcept: `Host: ${dmarcHost}\nStatus: NXDOMAIN or no 'v=DMARC1' TXT record found.`,
        remediation: `Publish a DMARC policy TXT record at ${dmarcHost}: "v=DMARC1; p=quarantine; pct=100"`,
      });
      logs.push(`[DnsPlugin] [WARN] Missing DMARC record on ${dmarcHost}`);
      return;
    }

    if (/(?:^|;)\s*p=none(?:\s|;|$)/i.test(dmarcRecord)) {
      findings.push({
        title: "Permissive DMARC Policy (p=none)",
        severity: "LOW",
        cweId: "CWE-345",
        cvssScore: 3.5,
        affectedUrl: `dns://${dmarcHost}`,
        httpMethod: "TXT",
        description: `The DMARC policy for '${domain}' is set to monitoring mode (p=none) without active quarantine or rejection.`,
        proofOfConcept: `TXT Record: ${dmarcRecord}`,
        remediation: `Upgrade DMARC policy from 'p=none' to 'p=quarantine' or 'p=reject'`,
      });
      logs.push(`[DnsPlugin] [INFO] DMARC policy found with p=none`);
      return;
    }
    logs.push(`[DnsPlugin] [OK] Enforced DMARC policy active: ${dmarcRecord.slice(0, 40)}...`);
  }
}
