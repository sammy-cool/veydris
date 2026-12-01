import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { SonarQubeClient } from "@/lib/sonar/sonarClient";
import { enforceRbac } from "@/lib/auth/rbac";
import { logger } from "@/lib/logger";
import { parseJsonBody } from "@/lib/api/apiResponse";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";
import { encryptSecretAtRest, decryptSecretAtRest } from "@/lib/security/secretBox";

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    let config = await prisma.sonarConfig.findFirst();
    if (!config) {
      config = await prisma.sonarConfig.create({
        data: {
          serverUrl: "https://sonarcloud.io",
          token: "",
          organization: "",
          defaultGate: "Sonar way",
          autoSync: false,
        },
      });
    }

    return NextResponse.json({
      config: {
        id: config.id,
        serverUrl: config.serverUrl,
        hasToken: Boolean(config.token && config.token.length > 0),
        organization: config.organization || "",
        defaultGate: config.defaultGate,
        autoSync: config.autoSync,
        lastSyncedAt: config.lastSyncedAt,
      },
    });
  } catch (error) {
    logger.error("Failed to load Sonar configuration", { error });
    return NextResponse.json({ error: "Failed to load Sonar configuration" }, { status: 500 });
  }
}

export async function POST(req: NextRequest) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { serverUrl, token, organization, defaultGate, autoSync } = parsedBody.data;

    if (!serverUrl || typeof serverUrl !== "string" || !serverUrl.trim()) {
      return NextResponse.json({ error: "Sonar server URL is required" }, { status: 400 });
    }

    const ssrfCheck = await validateSsrfTarget(serverUrl.trim());
    if (!ssrfCheck.valid) {
      return NextResponse.json({ error: `SSRF Security Violation: ${ssrfCheck.error}` }, { status: 403 });
    }

    const safeOrg = typeof organization === "string" && organization.trim() ? organization.trim() : null;
    const safeGate = typeof defaultGate === "string" && defaultGate.trim() ? defaultGate.trim() : "Sonar way";

    const existing = await prisma.$transaction(async (tx) => {
      const current = await tx.sonarConfig.findFirst();
      if (current) {
        const updateData: {
          serverUrl: string;
          organization: string | null;
          defaultGate: string;
          autoSync: boolean;
          token?: string;
        } = {
          serverUrl: serverUrl.trim(),
          organization: safeOrg,
          defaultGate: safeGate,
          autoSync: Boolean(autoSync),
        };
        if (typeof token === "string" && token.trim().length > 0) {
          updateData.token = encryptSecretAtRest(token.trim());
        }
        return tx.sonarConfig.update({
          where: { id: current.id },
          data: updateData,
        });
      }
      return tx.sonarConfig.create({
        data: {
          serverUrl: serverUrl.trim(),
          token: typeof token === "string" && token.trim() ? encryptSecretAtRest(token.trim()) : "",
          organization: safeOrg,
          defaultGate: safeGate,
          autoSync: Boolean(autoSync),
        },
      });
    });

    return NextResponse.json({
      success: true,
      message: "SonarQube configuration saved successfully",
      config: {
        serverUrl: existing.serverUrl,
        hasToken: Boolean(existing.token && existing.token.length > 0),
        organization: existing.organization,
        autoSync: existing.autoSync,
      },
    });
  } catch (error) {
    logger.error("Failed to update Sonar configuration", { error });
    return NextResponse.json({ error: "Failed to update Sonar configuration" }, { status: 500 });
  }
}

export async function PUT(req: NextRequest) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { serverUrl, token } = parsedBody.data;

    let targetUrl = typeof serverUrl === "string" ? serverUrl : "";
    let targetToken = typeof token === "string" ? token : "";

    if (!targetUrl) {
      const config = await prisma.sonarConfig.findFirst();
      if (!config) {
        return NextResponse.json({ error: "No Sonar server configured" }, { status: 400 });
      }
      targetUrl = config.serverUrl;
      targetToken = decryptSecretAtRest(config.token);
    }

    const ssrfCheck = await validateSsrfTarget(targetUrl);
    if (!ssrfCheck.valid) {
      return NextResponse.json(
        { success: false, error: `SSRF Security Violation: ${ssrfCheck.error}` },
        { status: 403 }
      );
    }

    const result = await SonarQubeClient.testConnection(targetUrl, targetToken || "");
    return NextResponse.json(result);
  } catch (error: unknown) {
    logger.error("Failed to test Sonar server connection", { error });
    return NextResponse.json(
      { success: false, error: "Failed to test Sonar server connection" },
      { status: 500 }
    );
  }
}
