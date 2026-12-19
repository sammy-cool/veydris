import { describe, it, expect } from "vitest";
import { parseCliArgs, formatSarifOutput, runCli } from "@/cli/index";
import { OastManager } from "@/lib/scanner/oastManager";
import { WebSocketSecurityPlugin } from "@/lib/scanner/plugins/websocket";
import { WebhookDlqManager } from "@/lib/notifications/webhookDlq";
import { WebAuthnManager } from "@/lib/auth/webauthn";
import { GET as vulnsGet } from "@/app/api/vulnerabilities/route";
import { GET as reportsGet } from "@/app/api/reports/route";
import { GET as oastCallbackGet } from "@/app/api/oast/callback/route";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";

describe("Roadmap Features Suite: CLI, CSV, OAST, WebSocket, DLQ & WebAuthn", () => {
  describe("1. Veydris Headless CLI & SARIF Engine", () => {
    it("parses CLI arguments correctly", () => {
      const args = ["sast", "--dir", "./src", "--format", "sarif", "--fail-on", "CRITICAL"];
      const opts = parseCliArgs(args);
      expect(opts.command).toBe("sast");
      expect(opts.dir).toBe("./src");
      expect(opts.format).toBe("sarif");
      expect(opts.failOn).toBe("CRITICAL");
    });

    it("generates valid SARIF 2.1 schema from code issues", () => {
      const mockIssues = [
        {
          id: "AST-S1523-10-2",
          ruleId: "S1523",
          category: "VULNERABILITY" as const,
          severity: "BLOCKER" as const,
          title: "Dynamic Code Execution eval()",
          cweId: "CWE-95",
          effortMin: 45,
          line: 10,
          column: 2,
          snippet: "eval(payload)",
          message: "Dangerous dynamic execution",
          remediation: "Use JSON.parse",
        },
      ];

      const sarif = formatSarifOutput(mockIssues);
      expect(sarif.version).toBe("2.1.0");
      expect(sarif.runs).toHaveLength(1);
      expect(sarif.runs[0].results).toHaveLength(1);
      expect(sarif.runs[0].results[0].ruleId).toBe("S1523");
      expect(sarif.runs[0].results[0].level).toBe("error");
    });

    it("executes CLI version and help commands cleanly", async () => {
      const verRes = await runCli(["--version"]);
      expect(verRes.exitCode).toBe(0);
      expect(verRes.output).toContain("Veydris CLI v1.0.0");

      const helpRes = await runCli(["--help"]);
      expect(helpRes.exitCode).toBe(0);
      expect(helpRes.output).toContain("USAGE:");
    });
  });

  describe("2. Compliance CSV Exports", () => {
    it("exports vulnerabilities in standard RFC 4180 CSV format", async () => {
      const token = await createSignedSessionToken({ email: "auditor@veydris.io", role: "AUDITOR" });
      const req = new Request("http://localhost:3000/api/vulnerabilities?format=csv", {
        headers: { cookie: `veydris_session=${token}` },
      });
      const res = await vulnsGet(req);
      expect(res.status).toBe(200);
      expect(res.headers.get("content-type")).toContain("text/csv");
      expect(res.headers.get("content-disposition")).toContain("veydris-vulnerabilities-");

      const text = await res.text();
      const lines = text.split("\r\n");
      expect(lines[0]).toBe("ID,Target,Title,Severity,CVSS,Status,Affected URL,CVE,CWE,Detected At,Verification Status");
    });

    it("exports compliance matrix in CSV format", async () => {
      const token = await createSignedSessionToken({ email: "auditor@veydris.io", role: "AUDITOR" });
      const req = new Request("http://localhost:3000/api/reports?format=csv&type=compliance", {
        headers: { cookie: `veydris_session=${token}` },
      });
      const res = await reportsGet(req);
      expect(res.status).toBe(200);
      expect(res.headers.get("content-type")).toContain("text/csv");

      const text = await res.text();
      expect(text).toContain("Framework,Control ID,Control Name,Status,Review Notes,Evidence Basis");
      expect(text).toContain("OWASP Top 10 (2021 legacy mapping)");
    });
  });

  describe("3. Advanced DAST: OAST Callback & WebSocket Security", () => {
    it("generates OAST canary tokens and registers callbacks via API route", async () => {
      const token = OastManager.createCanaryToken("Blind-SSRF", "https://victim.internal", 60);
      expect(token.tokenId).toMatch(/^vyd-oast-/);
      expect(token.callbackUrl).toContain(token.tokenId);

      // Verify no callback initially
      expect(OastManager.verifyCallback(token.tokenId).verified).toBe(false);

      // Simulate incoming callback ping to /api/oast/callback
      const callbackReq = new Request(`http://localhost:3000/api/oast/callback?token=${token.tokenId}`);
      const callbackRes = await oastCallbackGet(callbackReq);
      expect(callbackRes.status).toBe(200);
      const ackData = await callbackRes.json();
      expect(ackData.status).toBe("ACK");

      // Verify interaction recorded
      const check = OastManager.verifyCallback(token.tokenId);
      expect(check.verified).toBe(true);
      expect(check.interactionCount).toBe(1);
    });

    it("WebSocket security plugin detects CSWSH on untrusted origins", async () => {
      const plugin = new WebSocketSecurityPlugin();
      const mockResult = await plugin.execute({
        targetUrl: "https://realtime.veydris.test",
        mockMode: true,
      });

      expect(mockResult.findings).toHaveLength(1);
      expect(mockResult.findings[0].cweId).toBe("CWE-1385");
      expect(mockResult.findings[0].title).toContain("Cross-Site WebSocket Hijacking");
    });
  });

  describe("4. Reliability: Webhook DLQ & WebAuthn FIDO2", () => {
    it("enqueues failed webhooks to DLQ and computes exponential backoff", async () => {
      const item = WebhookDlqManager.enqueue(
        "https://offline-siem.local/webhook",
        { alert: "Critical finding" },
        "Connection refused",
        3
      );

      expect(item.id).toMatch(/^dlq-/);
      expect(item.status).toBe("PENDING");
      expect(item.attempts).toBe(1);
      expect(item.nextRetryAt).toBeGreaterThan(Date.now());

      const stats = WebhookDlqManager.getStats();
      expect(stats.pending).toBeGreaterThanOrEqual(1);
    });

    it("generates WebAuthn registration & assertion options and verifies challenge", () => {
      const user = { id: "usr_9988", email: "secops@veydris.io", name: "Security Officer" };
      const regOptions = WebAuthnManager.generateRegistrationOptions(user, "veydris.io");

      expect(regOptions.challenge).toBeDefined();
      expect(regOptions.rp.id).toBe("veydris.io");
      expect(regOptions.user.name).toBe("secops@veydris.io");

      const authOptions = WebAuthnManager.generateAuthenticationOptions("veydris.io");
      expect(authOptions.challenge).toBeDefined();

      // Timing-safe challenge verification
      const validClientData = JSON.stringify({
        type: "webauthn.get",
        challenge: authOptions.challenge,
        origin: "https://veydris.io",
      });
      const validCheck = WebAuthnManager.verifyClientData(validClientData, authOptions.challenge);
      expect(validCheck.valid).toBe(true);

      const invalidClientData = JSON.stringify({
        type: "webauthn.get",
        challenge: "wrong_challenge_token",
        origin: "https://veydris.io",
      });
      const invalidCheck = WebAuthnManager.verifyClientData(invalidClientData, authOptions.challenge);
      expect(invalidCheck.valid).toBe(false);
    });
  });
});
