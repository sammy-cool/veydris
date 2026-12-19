import { describe, it, expect, beforeEach } from "vitest";
import { prisma } from "@/lib/db/prisma";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import { AUTH_CONSTANTS } from "@/constants";
import { GET as getBadge } from "@/app/api/badge/route";
import { GET as getReports } from "@/app/api/reports/route";

describe("Dynamic Security Posture SVG Badge & OWASP A06 Compliance", () => {
  beforeEach(async () => {
    await prisma.vulnerability.deleteMany({
      where: { title: { contains: "Test A06 CVE" } },
    });
  });

  it("returns a valid SVG posture badge with XML-escaped custom label", async () => {
    const req = new Request("http://localhost/api/badge?label=Veydris<script>");
    const res = await getBadge(req);
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toContain("image/svg+xml");

    const svg = await res.text();
    expect(svg).toContain("<svg");
    expect(svg).toContain("Veydris&lt;script&gt;");
    expect(svg).not.toContain("<script>");
  });

  it("handles non-existent targetId gracefully on /api/badge", async () => {
    const req = new Request("http://localhost/api/badge?targetId=non-existent-id-999");
    const res = await getBadge(req);
    expect(res.status).toBe(200);
    const svg = await res.text();
    expect(svg).toContain("No Targets");
  });

  it("marks legacy OWASP A06 for review when an active CVE/SBOM vulnerability exists", async () => {
    const target = await prisma.target.create({
      data: {
        name: "A06 Badge Test Target",
        url: "https://a06-test.example.com",
        environment: "PRODUCTION",
        securityScore: 75,
        sslStatus: "Valid",
      },
    });

    await prisma.vulnerability.create({
      data: {
        targetId: target.id,
        title: "Test A06 CVE-2024-99999 Vulnerable Dependency",
        description: "Simulated SBOM dependency CVE for compliance verification",
        severity: "HIGH",
        cveId: "CVE-2024-99999",
        cweId: "CWE-1104",
        cvssScore: 7.5,
        status: "OPEN",
        affectedUrl: "package.json",
        remediation: "Upgrade package to patched version",
      },
    });

    const token = await createSignedSessionToken({
      email: "auditor@veydris.local",
      role: "AUDITOR",
    });

    const req = new Request(`http://localhost/api/reports?targetId=${target.id}`, {
      headers: { Cookie: `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${token}` },
    });
    const res = await getReports(req);
    expect(res.status).toBe(200);

    const data = await res.json();
    const owasp = data.frameworks.find((fw: { id: string }) => fw.id === "owasp");
    const a06 = owasp.controls.find((c: { id: string }) => c.id === "A06");
    expect(a06.status).toBe("REVIEW_REQUIRED");
    expect(owasp.complianceScore).toBeNull();
    expect(a06.note).toContain("SBOM / SCA");

    await prisma.target.delete({ where: { id: target.id } });
  });
});
