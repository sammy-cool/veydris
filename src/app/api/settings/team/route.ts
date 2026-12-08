import { NextResponse } from "next/server";
import { z } from "zod";
import { enforceRbac } from "@/lib/auth/rbac";
import { isPrismaNotFoundError, parseJsonBody } from "@/lib/api/apiResponse";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import {
  countActiveAdmins,
  createPasswordResetTokenRecord,
  deleteWorkspaceUserById,
  findUserById,
  incrementUserTokenVersion,
  listWorkspaceUsers,
  provisionInvitedUserAtomic,
  setWorkspaceUserDisabled,
  updateWorkspaceName,
  updateWorkspaceUserRole,
} from "@/lib/repositories/userRepository";

const teamEmailSchema = z.string().trim().toLowerCase().email();

type RbacRole = "ADMIN" | "OPERATOR" | "AUDITOR";

const ROLE_LABELS: Record<RbacRole, string> = {
  ADMIN: "ADMIN (Full Control)",
  OPERATOR: "OPERATOR (Scans & Triage)",
  AUDITOR: "AUDITOR (Read-Only & Compliance)",
};

const ROLE_BADGES: Record<RbacRole, string> = {
  ADMIN: "bg-brand-500/10 text-brand-400 border-brand-500/20",
  OPERATOR: "bg-emerald-500/10 text-emerald-400 border-emerald-500/20",
  AUDITOR: "bg-cyan-500/10 text-cyan-400 border-cyan-500/20",
};

function normalizeInviteRole(raw: unknown): RbacRole | null {
  const val = typeof raw === "string" ? raw.trim().toUpperCase() : "";
  if (val === "ADMIN" || val === "WORKSPACE ADMINISTRATOR") return "ADMIN";
  if (val === "OPERATOR" || val === "SECURITY OPERATOR" || val === "DEVOPS ENGINEER") return "OPERATOR";
  if (val === "AUDITOR" || val === "READ-ONLY" || val === "READONLY") return "AUDITOR";
  return null;
}

function serializeWorkspaceUser(
  u: {
    id: string;
    name: string;
    email: string;
    role: string;
    disabled: boolean;
    totpEnabled: boolean;
    createdAt: Date;
  },
  currentEmail?: string
) {
  const canonicalRole: RbacRole =
    u.role === "ADMIN" || u.role === "OPERATOR" ? u.role : "AUDITOR";
  return {
    id: u.id,
    name: u.name,
    email: u.email,
    role: canonicalRole,
    roleLabel: ROLE_LABELS[canonicalRole],
    roleBadge: ROLE_BADGES[canonicalRole],
    status: u.disabled ? "Suspended" : "Active",
    disabled: u.disabled,
    totpEnabled: u.totpEnabled,
    createdAt: u.createdAt.toISOString(),
    isCurrentUser: Boolean(currentEmail && currentEmail.toLowerCase() === u.email.toLowerCase()),
  };
}

async function listSerializedWorkspaceUsers(currentEmail?: string, workspaceId?: string) {
  const users = await listWorkspaceUsers(workspaceId);
  return users.map((u) => serializeWorkspaceUser(u, currentEmail));
}

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const members = await listSerializedWorkspaceUsers(rbac.auth.userEmail, rbac.auth.workspaceId);
    return NextResponse.json(members);
  } catch {
    return NextResponse.json({ error: "Failed to load workspace users" }, { status: 500 });
  }
}

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { name, email, role } = parsedBody.data;

    if (typeof name !== "string" || !name.trim() || typeof email !== "string" || !email.trim()) {
      return NextResponse.json({ error: "Name and email strings are required" }, { status: 400 });
    }

    const parsedEmail = teamEmailSchema.safeParse(email);
    if (!parsedEmail.success) {
      return NextResponse.json({ error: "A valid email address is required" }, { status: 400 });
    }

    const canonicalRole = role === undefined ? "AUDITOR" : normalizeInviteRole(role);
    if (!canonicalRole) {
      return NextResponse.json(
        { error: "Invalid role. Must be ADMIN, OPERATOR, or AUDITOR." },
        { status: 400 }
      );
    }
    const provisioned = await provisionInvitedUserAtomic({
      workspaceId: rbac.auth.workspaceId,
      email: parsedEmail.data,
      name: name.trim(),
      role: canonicalRole,
      ttlHours: 24,
    });

    if (provisioned.conflict) {
      return NextResponse.json(
        { error: "A user with this email address already exists" },
        { status: 409 }
      );
    }

    await recordAuditEvent({
      workspaceId: rbac.auth.workspaceId,
      actor: rbac.auth.userEmail || rbac.auth.keyName || "Admin",
      action: "RBAC_USER_PROVISIONED",
      severity: "WARNING",
      details: {
        userId: provisioned.user.id,
        email: provisioned.user.email,
        role: canonicalRole,
      },
    });

    const members = await listSerializedWorkspaceUsers(rbac.auth.userEmail, rbac.auth.workspaceId);
    return NextResponse.json(
      {
        success: true,
        member: serializeWorkspaceUser(provisioned.user, rbac.auth.userEmail),
        inviteUrl: `/reset-password?token=${encodeURIComponent(provisioned.rawToken)}`,
        expiresAt: provisioned.expiresAt.toISOString(),
        members,
      },
      { status: 201 }
    );
  } catch {
    return NextResponse.json({ error: "Failed to provision team user" }, { status: 500 });
  }
}

async function handleTeamRoleUpdate(
  targetUser: { id: string; email: string; role: string },
  workspaceId: string,
  actor: string,
  role: unknown
): Promise<NextResponse | null> {
  const nextRole = normalizeInviteRole(role);
  if (!nextRole) {
    return NextResponse.json({ error: "Invalid role. Must be ADMIN, OPERATOR, or AUDITOR." }, { status: 400 });
  }
  if (targetUser.role === "ADMIN" && nextRole !== "ADMIN") {
    const otherAdmins = await countActiveAdmins(workspaceId, targetUser.id);
    if (otherAdmins === 0) {
      return NextResponse.json({ error: "Cannot demote the last active ADMIN account." }, { status: 403 });
    }
  }
  await updateWorkspaceUserRole(targetUser.id, nextRole);
  await recordAuditEvent({
    workspaceId,
    actor,
    action: "RBAC_ROLE_UPDATED",
    severity: "WARNING",
    details: { userId: targetUser.id, email: targetUser.email, newRole: nextRole },
  });
  return null;
}

async function handleTeamDisableToggle(
  targetUser: { id: string; email: string; role: string; disabled: boolean },
  workspaceId: string,
  actor: string,
  isSelf: boolean,
  disabled: unknown
): Promise<NextResponse | null> {
  const nextDisabled = typeof disabled === "boolean" ? disabled : !targetUser.disabled;
  if (nextDisabled && isSelf) {
    return NextResponse.json({ error: "Cannot suspend your own active session account." }, { status: 403 });
  }
  if (nextDisabled && targetUser.role === "ADMIN") {
    const otherAdmins = await countActiveAdmins(workspaceId, targetUser.id);
    if (otherAdmins === 0) {
      return NextResponse.json({ error: "Cannot suspend the last active ADMIN account." }, { status: 403 });
    }
  }
  await setWorkspaceUserDisabled(targetUser.id, nextDisabled);
  await recordAuditEvent({
    workspaceId,
    actor,
    action: nextDisabled ? "RBAC_USER_SUSPENDED" : "RBAC_USER_REACTIVATED",
    severity: "WARNING",
    details: { userId: targetUser.id, email: targetUser.email },
  });
  return null;
}

async function applyTeamMemberPatch(params: {
  action: unknown;
  targetUser: { id: string; email: string; role: string; disabled: boolean };
  workspaceId: string;
  actor: string;
  isSelf: boolean;
  role: unknown;
  disabled: unknown;
}): Promise<NextResponse | null> {
  const { action, targetUser, workspaceId, actor, isSelf, role, disabled } = params;

  if (action === "update_role") {
    return handleTeamRoleUpdate(targetUser, workspaceId, actor, role);
  }
  if (action === "toggle_disabled") {
    return handleTeamDisableToggle(targetUser, workspaceId, actor, isSelf, disabled);
  }

  if (action === "revoke_sessions") {
    await incrementUserTokenVersion(targetUser.id);
    await recordAuditEvent({
      workspaceId,
      actor,
      action: "USER_SESSIONS_REVOKED",
      severity: "WARNING",
      details: { userId: targetUser.id, email: targetUser.email },
    });
    return null;
  }

  if (action === "create_reset_link") {
    const { rawToken, expiresAt } = await createPasswordResetTokenRecord(targetUser.id, "RESET", 15);
    await recordAuditEvent({
      workspaceId,
      actor,
      action: "PASSWORD_RESET_LINK_ISSUED",
      severity: "WARNING",
      details: { userId: targetUser.id, email: targetUser.email },
    });
    return NextResponse.json({
      success: true,
      resetUrl: `/reset-password?token=${encodeURIComponent(rawToken)}`,
      expiresAt: expiresAt.toISOString(),
      email: targetUser.email,
    });
  }

  return NextResponse.json({ error: "Unsupported user action" }, { status: 400 });
}

export async function PATCH(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { userId, action, role, disabled, workspaceName } = parsedBody.data;
    const actor = rbac.auth.userEmail || rbac.auth.keyName || "Admin";

    if (action === "update_workspace") {
      if (typeof workspaceName !== "string" || !workspaceName.trim() || workspaceName.trim().length > 80) {
        return NextResponse.json(
          { error: "Workspace name must be between 1 and 80 characters." },
          { status: 400 }
        );
      }
      const updatedWorkspace = await updateWorkspaceName(rbac.auth.workspaceId, workspaceName.trim());
      await recordAuditEvent({
        workspaceId: rbac.auth.workspaceId,
        actor,
        action: "WORKSPACE_PROFILE_UPDATED",
        severity: "INFO",
        details: { workspaceName: updatedWorkspace.name },
      });
      return NextResponse.json({ success: true, workspace: updatedWorkspace });
    }

    if (typeof userId !== "string" || !userId.trim()) {
      return NextResponse.json({ error: "userId is required" }, { status: 400 });
    }

    const targetUser = await findUserById(userId.trim());
    if (!targetUser || targetUser.workspaceId !== rbac.auth.workspaceId) {
      return NextResponse.json({ error: "User not found" }, { status: 404 });
    }

    const isSelf = Boolean(
      rbac.auth.userEmail && rbac.auth.userEmail.toLowerCase() === targetUser.email.toLowerCase()
    );

    const actionResponse = await applyTeamMemberPatch({
      action,
      targetUser,
      workspaceId: rbac.auth.workspaceId,
      actor,
      isSelf,
      role,
      disabled,
    });
    if (actionResponse) return actionResponse;

    const members = await listSerializedWorkspaceUsers(rbac.auth.userEmail, rbac.auth.workspaceId);
    return NextResponse.json({ success: true, members });
  } catch {
    return NextResponse.json({ error: "Failed to update workspace user" }, { status: 500 });
  }
}

export async function DELETE(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const { searchParams } = new URL(req.url);
    const id = searchParams.get("id");

    if (!id) {
      return NextResponse.json({ error: "Member id is required" }, { status: 400 });
    }

    const targetUser = await findUserById(id);
    if (!targetUser || targetUser.workspaceId !== rbac.auth.workspaceId) {
      return NextResponse.json({ error: "User not found" }, { status: 404 });
    }

    if (
      rbac.auth.userEmail &&
      rbac.auth.userEmail.toLowerCase() === targetUser.email.toLowerCase()
    ) {
      return NextResponse.json(
        { error: "Cannot delete your own currently signed-in account." },
        { status: 403 }
      );
    }

    if (targetUser.role === "ADMIN" && !targetUser.disabled) {
      const otherAdmins = await countActiveAdmins(rbac.auth.workspaceId, targetUser.id);
      if (otherAdmins === 0) {
        return NextResponse.json(
          { error: "Cannot remove the primary / last active ADMIN account." },
          { status: 403 }
        );
      }
    }

    await deleteWorkspaceUserById(id);
    await recordAuditEvent({
      workspaceId: rbac.auth.workspaceId,
      actor: rbac.auth.userEmail || "Admin",
      action: "RBAC_USER_DELETED",
      severity: "WARNING",
      details: { userId: id, email: targetUser.email },
    });

    const members = await listSerializedWorkspaceUsers(rbac.auth.userEmail, rbac.auth.workspaceId);
    return NextResponse.json({ success: true, members });
  } catch (err) {
    if (isPrismaNotFoundError(err)) {
      return NextResponse.json({ error: "User not found" }, { status: 404 });
    }
    return NextResponse.json({ error: "Failed to remove workspace user" }, { status: 500 });
  }
}
