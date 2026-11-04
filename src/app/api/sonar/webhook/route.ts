import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";

export async function POST(req: NextRequest) {
  try {
    const payload = await req.json();

    if (!payload || !payload.project || !payload.qualityGate) {
      return NextResponse.json(
        { error: "Invalid SonarQube webhook payload format" },
        { status: 400 }
      );
    }

    const {
      project,
      qualityGate,
      analysedAt,
      branch,
    } = payload;

    const projectKey = project.key || "unknown_project";
    const projectName = project.name || projectKey;
    const qgStatus = qualityGate.status === "OK" ? "PASSED" : "FAILED";

    // Attempt to match an existing Target by project name, key, or repository URL
    const matchedTarget = await prisma.target.findFirst({
      where: {
        OR: [
          { name: { contains: projectName } },
          { url: { contains: projectKey } },
        ],
      },
    });

    // Parse conditions into issues or summary
    const conditions = Array.isArray(qualityGate.conditions)
      ? qualityGate.conditions
      : [];

    let bugsCount = 0;
    let vulnsCount = 0;
    let smellsCount = 0;
    let hotspotsCount = 0;

    for (const cond of conditions) {
      const metric = (cond.metric || "").toLowerCase();
      const val = parseInt(cond.value, 10) || 0;
      if (metric.includes("bug")) bugsCount += val;
      if (metric.includes("vulnerabilit")) vulnsCount += val;
      if (metric.includes("code_smell")) smellsCount += val;
      if (metric.includes("security_hotspot")) hotspotsCount += val;
    }

    // Persist into CodeAnalysis table
    const record = await prisma.codeAnalysis.create({
      data: {
        targetId: matchedTarget ? matchedTarget.id : null,
        fileName: `${projectKey}${branch ? ` [${branch.name}]` : ""}`,
        language: "sonar-project",
        linesOfCode: 0,
        cyclomaticComplexity: 0,
        cognitiveComplexity: 0,
        technicalDebtMin: 0,
        qualityGate: qgStatus,
        securityRating: qgStatus === "PASSED" ? "A" : "D",
        reliabilityRating: bugsCount === 0 ? "A" : "C",
        maintainabilityRating: smellsCount === 0 ? "A" : "B",
        hotspotsRating: hotspotsCount === 0 ? "A" : "C",
        bugsCount,
        vulnsCount,
        smellsCount,
        hotspotsCount,
        issuesJson: JSON.stringify(conditions),
        analyzedAt: analysedAt ? new Date(analysedAt) : new Date(),
      },
    });

    return NextResponse.json({
      status: "received",
      analysisId: record.id,
      matchedTargetId: matchedTarget?.id || null,
      projectKey,
      qualityGate: qgStatus,
      conditionsChecked: conditions.length,
    });
  } catch (error) {
    console.error("[Sonar Webhook Error]:", error);
    return NextResponse.json(
      { error: "Failed to process SonarQube webhook" },
      { status: 500 }
    );
  }
}
