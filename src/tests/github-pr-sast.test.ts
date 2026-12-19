import { describe, it, expect, beforeAll } from "vitest";
import { POST } from "@/app/api/github/pr-check/route";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";

describe("Phase 4: DevSecOps GitHub PR SAST Review Gate", () => {
  let operatorToken: string;

  beforeAll(async () => {
    operatorToken = await createSignedSessionToken({ email: "ci@veydris.io", role: "OPERATOR" });
  });

  it("flags blocker vulnerabilities and marks quality gate FAILED with remediation markdown", async () => {
    const vulnerableFile = `
      import express from "express";
      const app = express();

      app.get("/user", async (req, res) => {
        const id = req.query.id;
        // SQL injection blocker vulnerability
        const query = "SELECT * FROM users WHERE id = '" + id + "'";
        const user = await db.query(query);
        res.json(user);
      });
    `;

    const req = new Request("http://localhost:3000/api/github/pr-check", {
      method: "POST",
      headers: { "Content-Type": "application/json", cookie: `veydris_session=${operatorToken}` },
      body: JSON.stringify({
        repo: "acme-corp/user-service",
        pullRequest: 142,
        commitSha: "a1b2c3d4e5f6",
        files: [
          {
            filename: "src/controllers/userController.ts",
            content: vulnerableFile,
          },
        ],
      }),
    });

    const res = await POST(req);
    expect(res.status).toBe(200);

    const json = await res.json();
    expect(json.success).toBe(true);
    expect(json.qualityGate).toBe("FAILED");
    expect(json.summary.blockers).toBeGreaterThanOrEqual(1);
    expect(json.summary.filesAnalyzed).toBe(1);

    // Markdown PR Comment Table Validation
    expect(json.prCommentMarkdown).toContain("Veydris SAST Security Review");
    expect(json.prCommentMarkdown).toContain("Quality Gate: FAILED");
    expect(json.prCommentMarkdown).toContain("S3649");
    expect(json.prCommentMarkdown).toContain("SQL Injection");
    expect(json.prCommentMarkdown).toContain("userController.ts");
  });

  it("reports a local rule pass without approving a merge", async () => {
    const cleanFile = `
      import express from "express";
      const app = express();

      app.get("/user", async (req, res) => {
        const id = String(req.query.id);
        // Safe parameterized query
        const user = await db.query("SELECT * FROM users WHERE id = $1", [id]);
        res.json(user);
      });
    `;

    const req = new Request("http://localhost:3000/api/github/pr-check", {
      method: "POST",
      headers: { "Content-Type": "application/json", cookie: `veydris_session=${operatorToken}` },
      body: JSON.stringify({
        repo: "acme-corp/user-service",
        pullRequest: 143,
        commitSha: "e9f8d7c6b5a4",
        files: [
          {
            filename: "src/controllers/userController.ts",
            content: cleanFile,
          },
        ],
      }),
    });

    const res = await POST(req);
    expect(res.status).toBe(200);

    const json = await res.json();
    expect(json.success).toBe(true);
    expect(json.qualityGate).toBe("PASSED");
    expect(json.summary.blockers).toBe(0);
    expect(json.repositoryVerified).toBe(false);
    expect(json.releaseApproved).toBe(false);
    expect(json.evidenceBasis).toBe("CALLER_SUPPLIED_FILES");
    expect(json.summary.criticals).toBe(0);
    expect(json.prCommentMarkdown).toContain("Quality Gate: PASSED");
    expect(json.prCommentMarkdown).toContain("No matches reported by the executed rules");
  });

  it("does not fabricate absent repository metadata", async () => {
    const req = new Request("http://localhost:3000/api/github/pr-check", {
      method: "POST",
      headers: { "Content-Type": "application/json", cookie: `veydris_session=${operatorToken}` },
      body: JSON.stringify({ files: [{ filename: "src/index.ts", content: "export const x = 1;" }] }),
    });
    const res = await POST(req);
    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.repo).toBeNull();
    expect(json.pullRequest).toBeNull();
    expect(json.commitSha).toBeNull();
    expect(json.releaseApproved).toBe(false);
  });

  it("rejects an oversized body before file validation", async () => {
    const req = new Request("http://localhost:3000/api/github/pr-check", {
      method: "POST",
      headers: { "Content-Type": "application/json", cookie: `veydris_session=${operatorToken}` },
      body: JSON.stringify({ files: [], padding: "x".repeat(4 * 1024 * 1024) }),
    });
    expect((await POST(req)).status).toBe(413);
  });

  it("rejects invalid payloads gracefully with 400", async () => {
    const req = new Request("http://localhost:3000/api/github/pr-check", {
      method: "POST",
      headers: { "Content-Type": "application/json", cookie: `veydris_session=${operatorToken}` },
      body: JSON.stringify({ files: [] }),
    });

    const res = await POST(req);
    expect(res.status).toBe(400);
  });
});
