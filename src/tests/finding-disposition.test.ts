import { describe, expect, it } from "vitest";
import { randomUUID } from "node:crypto";
import { prisma } from "@/lib/db/prisma";
import { updateVulnerabilityStatusAndRescore } from "@/lib/repositories/vulnerabilityRepository";

// Uses the existing disposable verification database wrapper.
describe("Recorded finding disposition", () => {
  it("commits status and audit together, preserves timestamps on repeats, and rejects another workspace", async () => {
    const suffix = randomUUID();
    const workspace = await prisma.workspace.create({ data: { name: "Disposition test", slug: `disposition-${suffix}` } });
    try {
      const target = await prisma.target.create({ data: { workspaceId: workspace.id, name: "Test fixture", url: `https://${suffix}.example.test` } });
      const finding = await prisma.vulnerability.create({ data: {
        targetId: target.id, title: "Recorded test finding", description: "Fixture", affectedUrl: target.url,
      } });
      const actor = "test-reviewer@example.test";
      const auditWhere = { workspaceId: workspace.id, action: "VULNERABILITY_STATUS_CHANGED" };
      await expect(updateVulnerabilityStatusAndRescore(finding.id, "RESOLVED", "other-workspace", actor)).rejects.toThrow(/not found/);
      expect(await prisma.auditLog.count({ where: auditWhere })).toBe(0);
      const result = await updateVulnerabilityStatusAndRescore(finding.id, "RESOLVED", workspace.id, actor);
      expect(result.changed).toBe(true);
      expect(result.record.status).toBe("RESOLVED");
      expect(result.record.resolvedAt).toBeInstanceOf(Date);
      const repeat = await updateVulnerabilityStatusAndRescore(finding.id, "RESOLVED", workspace.id, actor);
      expect(repeat.changed).toBe(false);
      expect(repeat.record.resolvedAt).toEqual(result.record.resolvedAt);
      const logs = await prisma.auditLog.findMany({ where: auditWhere });
      expect(logs).toHaveLength(1);
      expect(logs[0].actor).toBe(actor);
      expect(JSON.parse(logs[0].details)).toMatchObject({ vulnId: finding.id, previousStatus: "OPEN", status: "RESOLVED", basis: "MANUAL_TRIAGE", verificationStatus: "NOT_VERIFIED" });
      const reopened = await updateVulnerabilityStatusAndRescore(finding.id, "OPEN", workspace.id, actor);
      expect(reopened.record.resolvedAt).toBeNull();
      expect(await prisma.auditLog.count({ where: auditWhere })).toBe(2);
    } finally {
      await prisma.auditLog.deleteMany({ where: { workspaceId: workspace.id } });
      await prisma.target.deleteMany({ where: { workspaceId: workspace.id } });
      await prisma.workspace.delete({ where: { id: workspace.id } });
    }
  });
});
