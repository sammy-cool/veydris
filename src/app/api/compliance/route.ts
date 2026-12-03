import { NextResponse } from "next/server";
import { listComplianceVulnerabilities } from "@/lib/repositories/vulnerabilityRepository";
import { enforceRbac } from "@/lib/auth/rbac";
import { evaluateCompliance } from "@/lib/compliance/complianceEngine";
import { VulnerabilityDto } from "@/types";

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const rawVulns = await listComplianceVulnerabilities(5000, rbac.auth.workspaceId);

    const vulnerabilities: VulnerabilityDto[] = rawVulns.map((v) => ({
      id: v.id,
      title: v.title,
      description: v.description || "",
      severity: v.severity as VulnerabilityDto["severity"],
      cveId: v.cveId || undefined,
      cweId: v.cweId || undefined,
      cvssScore: v.cvssScore,
      affectedUrl: v.affectedUrl,
      httpMethod: v.httpMethod,
      proofOfConcept: v.proofOfConcept || undefined,
      remediation: v.remediation || "",
      status: v.status as VulnerabilityDto["status"],
      detectedAt: v.detectedAt.toISOString(),
      targetId: v.targetId,
    }));

    const frameworks = evaluateCompliance(vulnerabilities);

    const values = Object.values(frameworks);
    const overallReadiness = Math.round(
      values.reduce((sum, f) => sum + f.readinessPercentage, 0) / Math.max(1, values.length)
    );
    const totalCompliant = values.reduce((sum, f) => sum + f.compliantCount, 0);
    const totalNonCompliant = values.reduce((sum, f) => sum + f.nonCompliantCount, 0);
    const totalControls = values.reduce((sum, f) => sum + f.totalControls, 0);

    return NextResponse.json({
      overallReadiness,
      totalCompliant,
      totalNonCompliant,
      totalControls,
      evaluatedAt: new Date().toISOString(),
      frameworks,
    });
  } catch {
    return NextResponse.json({ error: "Failed to evaluate compliance" }, { status: 500 });
  }
}
