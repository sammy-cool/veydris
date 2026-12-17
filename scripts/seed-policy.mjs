/** Select seeding mode before opening a database. No implicit demo reset. */
export function selectSeedMode({ args, production, remote }) {
  const known = new Set(["--bootstrap", "--if-empty", "--force-demo"]);
  if (args.some((arg) => !known.has(arg)) || args.length > 1) {
    throw new Error("Choose exactly one seed mode: --bootstrap, --if-empty or --force-demo.");
  }
  const mode = args[0] ?? "--bootstrap";
  if (remote && !production) {
    throw new Error("Remote database bootstrap requires NODE_ENV=production.");
  }
  if (production || remote) {
    if (mode === "--force-demo") {
      throw new Error("Destructive demo seeding is forbidden in production or on remote databases.");
    }
    return "bootstrap";
  }
  if (mode === "--force-demo") return "reset-demo";
  if (mode === "--if-empty") return "demo-if-empty";
  return "bootstrap";
}

/** Existing application data, even without targets, must not trigger demo insertion. */
export async function hasExistingData(prisma) {
  const counts = await Promise.all([
    prisma.user.count(),
    prisma.target.count(),
    prisma.apiKey.count(),
    prisma.vulnerability.count(),
    prisma.scanJob.count(),
    prisma.complianceAudit.count(),
    prisma.workspace.count({ where: { id: { not: "ws_default" } } }),
    prisma.auditLog.count(),
    prisma.scanSchedule.count(),
    prisma.codeAnalysis.count(),
    prisma.customRule.count(),
    prisma.webhookConfig.count(),
    prisma.sonarConfig.count(),
    prisma.revokedSession.count(),
    prisma.passwordResetToken.count(),
    prisma.teamMember.count(),
    prisma.rateLimitRecord.count(),
  ]);
  return counts.some((count) => count > 0);
}
