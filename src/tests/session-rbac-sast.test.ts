import { describe, it, expect, vi } from "vitest";
import { createSignedSessionToken, verifySignedSessionToken } from "@/lib/auth/sessionToken";
import { enforceRbac } from "@/lib/auth/rbac";
import { CodeQualityAnalyzer } from "@/lib/sonar/codeQualityAnalyzer";

describe("Phase 1: Cryptographic Session Authentication & RBAC", () => {
  it("generates and verifies cryptographically signed session tokens", async () => {
    const token = await createSignedSessionToken({
      email: "ciso@enterprise.local",
      name: "Chief InfoSec Officer",
      role: "ADMIN",
    });

    expect(token).toContain(".");
    const [b64, sig] = token.split(".");
    expect(b64.length).toBeGreaterThan(10);
    expect(sig.length).toBe(64);

    const verified = await verifySignedSessionToken(token);
    expect(verified.valid).toBe(true);
    expect(verified.user?.email).toBe("ciso@enterprise.local");
    expect(verified.user?.role).toBe("ADMIN");
  });

  it("rejects tampered session tokens", async () => {
    const token = await createSignedSessionToken({
      email: "auditor@enterprise.local",
      role: "AUDITOR",
    });

    const [b64, sig] = token.split(".");
    const tamperedSig = sig.slice(0, -2) + (sig.slice(-2) === "00" ? "11" : "00");
    const tamperedToken = `${b64}.${tamperedSig}`;

    const verified = await verifySignedSessionToken(tamperedToken);
    expect(verified.valid).toBe(false);
  });

  it("detects expired tokens", async () => {
    const expiredToken = await createSignedSessionToken(
      { email: "old@veydris.local", role: "OPERATOR" },
      -1000 // already expired
    );

    const verified = await verifySignedSessionToken(expiredToken);
    expect(verified.valid).toBe(false);
    expect(verified.expired).toBe(true);
  });

  it("requires persistent claims and a configured secret in production", async () => {
    vi.stubEnv("NODE_ENV", "production");
    vi.stubEnv("SESSION_SECRET", "production-test-secret-not-for-deployment");
    try {
      const user = { email: "admin@corp.com", role: "ADMIN" };
      const incomplete = await createSignedSessionToken(user);
      expect((await verifySignedSessionToken(incomplete)).valid).toBe(false);
      const complete = await createSignedSessionToken({ ...user, uid: "u1", wid: "w1", tv: 0 });
      expect((await verifySignedSessionToken(complete)).valid).toBe(true);
      vi.stubEnv("SESSION_SECRET", "");
      expect((await verifySignedSessionToken(complete)).valid).toBe(false);
      await expect(createSignedSessionToken(user)).rejects.toThrow("SESSION_SECRET");
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("enforces role-based access control (RBAC)", async () => {
    const adminToken = await createSignedSessionToken({ email: "admin@corp.com", role: "ADMIN" });
    const auditorToken = await createSignedSessionToken({ email: "auditor@corp.com", role: "AUDITOR" });

    const adminReq = new Request("http://localhost:3000/api/targets?id=t1", {
      method: "DELETE",
      headers: { cookie: `veydris_session=${adminToken}` },
    });

    const adminCheck = await enforceRbac(adminReq, ["ADMIN"]);
    expect(adminCheck.allowed).toBe(true);

    const auditorReq = new Request("http://localhost:3000/api/targets?id=t1", {
      method: "DELETE",
      headers: { cookie: `veydris_session=${auditorToken}` },
    });

    const auditorCheck = await enforceRbac(auditorReq, ["ADMIN"]);
    expect(auditorCheck.allowed).toBe(false);
    expect(auditorCheck.errorResponse?.status).toBe(403);
  });
});

describe("Phase 1: SAST False-Positive Comment Sanitization", () => {
  it("ignores vulnerability patterns mentioned inside code comments", () => {
    const codeWithComments = `
      // Rule S5247 warning: Never use dangerouslySetInnerHTML in user profiles
      /*
       * SELECT * FROM users WHERE id = ' + req.query.id + '
       * eval(userInput)
       */
      function renderUserSafe(name: string) {
        // eval(name);
        const safeText = name;
        return safeText;
      }
    `;

    const report = CodeQualityAnalyzer.analyzeCode(codeWithComments, "safeComponent.tsx", "typescript");
    const xssIssue = report.issues.find((i) => i.ruleId === "S5247");
    const sqliIssue = report.issues.find((i) => i.ruleId === "S3649");
    const evalIssue = report.issues.find((i) => i.ruleId === "S1523");

    expect(xssIssue).toBeUndefined();
    expect(sqliIssue).toBeUndefined();
    expect(evalIssue).toBeUndefined();
  });

  it("accurately detects real code vulnerabilities while ignoring inline comments", () => {
    const realVulnerableCode = `
      function renderDangerous(content: string) {
        // Safe comment before sink
        document.write(content); // inline note: legacy sink
      }
    `;

    const report = CodeQualityAnalyzer.analyzeCode(realVulnerableCode, "danger.ts", "typescript");
    const xssIssue = report.issues.find((i) => i.ruleId === "S5247");
    expect(xssIssue).toBeDefined();
    expect(xssIssue?.line).toBe(4);
  });
});
