import { summarizeRecordedPosture } from "@/lib/domain/targetAssessment";
import { findTargetScores } from "@/lib/repositories/targetRepository";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import { BRAND } from "@/config/brand";
import { AUTH_CONSTANTS } from "@/constants";
import { getScoreGrade } from "@/lib/domain/calculator";

function escapeXml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function getBadgeColor(score: number): string {
  if (score >= 90) return "#10b981"; // emerald-500
  if (score >= 80) return "#3b82f6"; // blue-500
  if (score >= 70) return "#f59e0b"; // amber-500
  return "#ef4444"; // red-500
}

function getDefconTag(score: number): string {
  if (score >= 90) return "DEFCON 5";
  if (score >= 75) return "DEFCON 4";
  if (score >= 60) return "DEFCON 3";
  return "DEFCON 2";
}

function renderSvgBadge(label: string, message: string, color: string): string {
  const safeLabel = escapeXml(label);
  const safeMessage = escapeXml(message);
  const labelWidth = Math.max(54, safeLabel.length * 7 + 16);
  const msgWidth = Math.max(76, safeMessage.length * 6.8 + 18);
  const totalWidth = labelWidth + msgWidth;

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="20" role="img" aria-label="${safeLabel}: ${safeMessage}">
  <title>${safeLabel}: ${safeMessage}</title>
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r">
    <rect width="${totalWidth}" height="20" rx="3" fill="#fff"/>
  </clipPath>
  <g clip-path="url(#r)">
    <rect width="${labelWidth}" height="20" fill="#0f172a"/>
    <rect x="${labelWidth}" width="${msgWidth}" height="20" fill="${color}"/>
    <rect width="${totalWidth}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="11">
    <text aria-hidden="true" x="${labelWidth / 2}" y="15" fill="#010101" fill-opacity=".3">${safeLabel}</text>
    <text x="${labelWidth / 2}" y="14" fill="#fff">${safeLabel}</text>
    <text aria-hidden="true" x="${labelWidth + msgWidth / 2}" y="15" fill="#010101" fill-opacity=".3">${safeMessage}</text>
    <text x="${labelWidth + msgWidth / 2}" y="14" fill="#fff" font-weight="600">${safeMessage}</text>
  </g>
</svg>`;
}

/**
 * Public Dynamic Security Posture SVG Badge Endpoint.
 * Designed for embedding in GitHub READMEs and CI/CD dashboards.
 * Supports optional ?targetId=<id> and ?label=<customLabel>.
 */
export async function GET(req: Request) {
  try {
    const { searchParams } = new URL(req.url);
    const targetId = searchParams.get("targetId");
    const customLabel = (searchParams.get("label") || BRAND.name).slice(0, 32);

    const auth = await validateRequestAuth(req).catch(() => null);
    const isAuthenticated = Boolean(auth?.authenticated);
    const scopedWorkspaceId = isAuthenticated ? auth!.workspaceId : AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID;
    const cacheControl = isAuthenticated ? "private, max-age=30" : "public, max-age=60, s-maxage=60";
    const targets = await findTargetScores(targetId, scopedWorkspaceId);

    if (targets.length === 0) {
      const svg = renderSvgBadge(customLabel, "No Targets", "#64748b");
      return new Response(svg, {
        headers: {
          "Content-Type": "image/svg+xml; charset=utf-8",
          "Cache-Control": cacheControl,
          "X-Content-Type-Options": "nosniff",
        },
      });
    }

    const summary = summarizeRecordedPosture(targets);
    if (summary.average === null || summary.unassessed > 0) {
      return new Response(renderSvgBadge(customLabel, "Assessment Incomplete", "#64748b"), {
        headers: {
          "Content-Type": "image/svg+xml; charset=utf-8",
          "Cache-Control": cacheControl,
          "X-Content-Type-Options": "nosniff",
        },
      });
    }
    const avgScore = summary.average;
    const grade = getScoreGrade(avgScore);
    const defcon = getDefconTag(avgScore);
    const color = getBadgeColor(avgScore);
    const message = `${grade} (${avgScore}/100) · ${defcon}`;

    const svg = renderSvgBadge(customLabel, message, color);

    return new Response(svg, {
      headers: {
        "Content-Type": "image/svg+xml; charset=utf-8",
        "Cache-Control": cacheControl,
        "X-Content-Type-Options": "nosniff",
      },
    });
  } catch {
    const svg = renderSvgBadge(BRAND.name, "Posture Unavailable", "#64748b");
    return new Response(svg, {
      status: 200,
      headers: {
        "Content-Type": "image/svg+xml; charset=utf-8",
        "Cache-Control": "no-cache",
        "X-Content-Type-Options": "nosniff",
      },
    });
  }
}
