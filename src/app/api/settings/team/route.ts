import { NextResponse } from "next/server";
import { z } from "zod";
import { BRAND } from "@/config/brand";
import { enforceRbac } from "@/lib/auth/rbac";
import { parseJsonBody, isPrismaNotFoundError } from "@/lib/api/apiResponse";
import {
  ensureDefaultTeamMembers,
  listTeamMembers,
  findTeamMemberByEmail,
  findTeamMemberById,
  createTeamMemberRecord,
  deleteTeamMemberById,
} from "@/lib/repositories/settingsRepository";

const teamEmailSchema = z.string().trim().toLowerCase().email();

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    await ensureDefaultTeamMembers();
    const members = await listTeamMembers();
    return NextResponse.json(members);
  } catch {
    return NextResponse.json({ error: "Failed to load team members" }, { status: 500 });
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
    const normalizedEmail = parsedEmail.data;
    const trimmedName = name.trim();

    const existing = await findTeamMemberByEmail(normalizedEmail);
    if (existing) {
      return NextResponse.json({ error: "Team member with this email already exists" }, { status: 409 });
    }

    const roleBadgeMap: Record<string, string> = {
      "Security Admin": "bg-brand-500/10 text-brand-400 border-brand-500/20",
      "DevOps Engineer": "bg-emerald-500/10 text-emerald-400 border-emerald-500/20",
      "Security Auditor": "bg-cyan-500/10 text-cyan-400 border-cyan-500/20",
      "Service Account": "bg-slate-800 text-slate-300 border-slate-700",
    };

    const safeRole = typeof role === "string" && role.trim() ? role.trim() : "Security Auditor";

    const newMember = await createTeamMemberRecord({
      name: trimmedName,
      email: normalizedEmail,
      role: safeRole,
      roleBadge: roleBadgeMap[safeRole] || "bg-cyan-500/10 text-cyan-400 border-cyan-500/20",
      status: "Active",
    });

    const allMembers = await listTeamMembers();
    return NextResponse.json({ success: true, member: newMember, members: allMembers }, { status: 201 });
  } catch {
    return NextResponse.json({ error: "Failed to invite team member" }, { status: 500 });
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

    const targetMember = await findTeamMemberById(id);
    if (targetMember && (targetMember.role === "Owner / SecOps" || targetMember.email === BRAND.defaultAdminEmail)) {
      return NextResponse.json(
        { error: "Cannot remove the primary workspace owner." },
        { status: 403 }
      );
    }

    try {
      await deleteTeamMemberById(id);
    } catch (err) {
      if (isPrismaNotFoundError(err)) {
        return NextResponse.json({ error: "Team member not found" }, { status: 404 });
      }
      throw err;
    }
    const allMembers = await listTeamMembers();
    return NextResponse.json({ success: true, members: allMembers });
  } catch {
    return NextResponse.json({ error: "Failed to remove team member" }, { status: 500 });
  }
}
