import { describe, it, expect } from "vitest";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import { calculateShannonEntropy, scanForHardcodedSecrets } from "@/lib/sonar/secretScanner";
import { CodeQualityAnalyzer } from "@/lib/sonar/codeQualityAnalyzer";
import { POST as githubPrCheckPost } from "@/app/api/github/pr-check/route";

describe("Secret & Credential Leak Scanner (SAST + PR Bot)", () => {
  it("detects and redacts AWS keys, GitHub PATs, PEM keys, DB URIs, and high-entropy secrets", () => {
    const sample = [
      'const awsKey = "AKIAIOSFODNN7EXAMPLE";',
      'const gh = "ghp_1234567890abcdefghij1234567890abcd";',
      'const pem = "-----BEGIN RSA PRIVATE KEY-----";',
      'const db = "postgres://admin:S3cr3tP@ssw0rd!@db.internal:5432/prod";',
      'const jwtSecret = "9fA2!kLp0#zQx7Vm3Bn8Wd4Rt6Yq1Zs";',
      'const safePlaceholder = "your_api_key_placeholder_here";',
      'const fromEnv = process.env.JWT_SECRET || "";',
    ].join("\n");

    const findings = scanForHardcodedSecrets(sample, "src/config/secrets.ts");
    const ruleIds = findings.map((f) => f.ruleId);

    expect(ruleIds).toContain("SEC-AWS-001");
    expect(ruleIds).toContain("SEC-GH-001");
    expect(ruleIds).toContain("SEC-PEM-001");
    expect(ruleIds).toContain("SEC-DB-001");
    expect(ruleIds).toContain("SEC-ENTROPY-001");
    expect(findings.length).toBe(5);

    // Ensure secrets are redacted in messages and snippets
    for (const f of findings) {
      expect(f.cweId).toBe("CWE-798");
      expect(f.message).not.toContain("AKIAIOSFODNN7EXAMPLE");
      expect(f.message).not.toContain("ghp_1234567890abcdefghij1234567890abcd");
      expect(f.snippet).not.toContain("S3cr3tP@ssw0rd!");
    }

    expect(calculateShannonEntropy("aaaaaaaaaaaa")).toBe(0);
    expect(calculateShannonEntropy("9fA2!kLp0#zQx7Vm")).toBeGreaterThan(3.5);
  });

  it("integrates into CodeQualityAnalyzer and fails GitHub PR Quality Gate on leaked credentials", async () => {
    const report = CodeQualityAnalyzer.analyzeCode(
      'export const stripeKey = "sk_live_51H9xYzAbCdEfGhIjKlMnOpQrStUvWx";',
      "src/billing.ts",
      "typescript"
    );
    expect(report.qualityGate).toBe("FAILED");
    expect(report.issues.some((i) => i.ruleId === "SEC-STRIPE-001")).toBe(true);

    const token = await createSignedSessionToken({ email: "sec@veydris.test", role: "OPERATOR" });
    const req = new Request("http://localhost/api/github/pr-check", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: `veydris_session=${token}`,
      },
      body: JSON.stringify({
        repo: "sammy-cool/veydris",
        pullRequest: 99,
        commitSha: "abc1234567",
        files: [
          {
            filename: "src/auth.ts",
            content: 'const ghToken = "ghp_1234567890abcdefghij1234567890abcd";',
          },
        ],
      }),
    });

    const res = await githubPrCheckPost(req);
    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.qualityGate).toBe("FAILED");
    expect(data.prCommentMarkdown).toContain("SEC-GH-001");
  });
});
