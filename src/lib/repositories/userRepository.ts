import { prisma } from "@/lib/db/prisma";
import { AUTH_CONSTANTS } from "@/constants";
import { hashPassword } from "@/lib/auth/password";
import { generateOneTimeResetToken, hashOneTimeToken } from "@/lib/auth/recovery";
import crypto from "node:crypto";

export async function countUsers(): Promise<number> {
  return prisma.user.count();
}

export async function findUserByEmail(email: string) {
  return prisma.user.findUnique({ where: { email } });
}

export async function findUserById(id: string) {
  return prisma.user.findUnique({ where: { id } });
}

export async function findUserTwoFactorAuthState(email: string) {
  return prisma.user.findUnique({
    where: { email },
    select: {
      id: true,
      passwordHash: true,
      totpEnabled: true,
      totpSecret: true,
      recoveryCodesHash: true,
      tokenVersion: true,
    },
  });
}

export async function findActiveUserSessionState(opts: { uid?: string; email?: string }) {
  if (opts.uid) {
    return prisma.user.findUnique({
      where: { id: opts.uid },
      select: {
        id: true,
        email: true,
        name: true,
        role: true,
        disabled: true,
        tokenVersion: true,
      },
    });
  }
  if (opts.email) {
    return prisma.user.findUnique({
      where: { email: opts.email.toLowerCase().trim() },
      select: {
        id: true,
        email: true,
        name: true,
        role: true,
        disabled: true,
        tokenVersion: true,
      },
    });
  }
  return null;
}

export async function revokeSessionJti(jti: string, expiresAt: Date): Promise<void> {
  await prisma.revokedSession.upsert({
    where: { jti },
    update: { expiresAt, revokedAt: new Date() },
    create: { jti, expiresAt },
  });
  // Opportunistic cleanup of expired revocation entries
  await prisma.revokedSession
    .deleteMany({
      where: { expiresAt: { lt: new Date() } },
    })
    .catch(() => {});
}

export async function isSessionJtiRevoked(jti?: string): Promise<boolean> {
  if (!jti) return false;
  try {
    const found = await prisma.revokedSession.findUnique({
      where: { jti },
      select: { jti: true },
    });
    return Boolean(found);
  } catch {
    return false;
  }
}

export async function incrementUserTokenVersion(userId: string): Promise<number> {
  const updated = await prisma.user.update({
    where: { id: userId },
    data: { tokenVersion: { increment: 1 } },
    select: { tokenVersion: true },
  });
  return updated.tokenVersion;
}

export async function incrementUserTokenVersionByEmail(email: string): Promise<void> {
  await prisma.user.updateMany({
    where: { email: email.toLowerCase().trim() },
    data: { tokenVersion: { increment: 1 } },
  });
}

export async function registerUserAtomic(params: {
  email: string;
  password: string;
  displayName?: string;
  allowProductionPublicRegistration: boolean;
}) {
  return prisma.$transaction(async (tx) => {
    const userCount = await tx.user.count();
    const isFirstUser = userCount === 0;

    if (!isFirstUser && params.allowProductionPublicRegistration === false) {
      return {
        status: 403 as const,
        error: "Public registration is disabled. Please contact your organization administrator.",
      };
    }

    const existingUser = await tx.user.findUnique({
      where: { email: params.email },
    });
    if (existingUser) {
      return {
        status: 409 as const,
        error: "A user with this email address already exists.",
      };
    }

    const passwordHash = hashPassword(params.password);
    const effectiveRole = isFirstUser
      ? AUTH_CONSTANTS.DEFAULT_ROLE
      : AUTH_CONSTANTS.PUBLIC_REGISTRATION_ROLE;

    const created = await tx.user.create({
      data: {
        email: params.email,
        name: params.displayName || params.email.split("@")[0].toUpperCase(),
        passwordHash,
        role: effectiveRole,
        tokenVersion: 1,
        disabled: false,
      },
    });

    return {
      status: 200 as const,
      newUser: created,
      isFirstUser,
    };
  });
}

export async function activateUserTotpSecret(
  userId: string,
  encryptedSecret: string,
  recoveryCodesHashJson?: string
) {
  return prisma.user.update({
    where: { id: userId },
    data: {
      totpSecret: encryptedSecret,
      totpEnabled: true,
      ...(recoveryCodesHashJson !== undefined ? { recoveryCodesHash: recoveryCodesHashJson } : {}),
    },
  });
}

export async function updateUserRecoveryCodesHash(
  userId: string,
  remainingHashesJson: string
) {
  return prisma.user.update({
    where: { id: userId },
    data: { recoveryCodesHash: remainingHashesJson },
  });
}

export async function listWorkspaceUsers() {
  return prisma.user.findMany({
    orderBy: { createdAt: "asc" },
    select: {
      id: true,
      email: true,
      name: true,
      role: true,
      totpEnabled: true,
      disabled: true,
      createdAt: true,
      updatedAt: true,
    },
  });
}

export async function countActiveAdmins(excludeUserId?: string): Promise<number> {
  return prisma.user.count({
    where: {
      role: "ADMIN",
      disabled: false,
      ...(excludeUserId ? { id: { not: excludeUserId } } : {}),
    },
  });
}

export async function provisionInvitedUserAtomic(params: {
  email: string;
  name: string;
  role: "ADMIN" | "OPERATOR" | "AUDITOR";
  ttlHours?: number;
}) {
  const normalizedEmail = params.email.toLowerCase().trim();
  const lockedRandomPassword = crypto.randomBytes(32).toString("hex");
  const placeholderPasswordHash = hashPassword(lockedRandomPassword);
  const { rawToken, tokenHash } = generateOneTimeResetToken();
  const expiresAt = new Date(Date.now() + (params.ttlHours ?? 24) * 60 * 60 * 1000);

  return prisma.$transaction(async (tx) => {
    const existing = await tx.user.findUnique({ where: { email: normalizedEmail } });
    if (existing) {
      return { conflict: true as const };
    }

    const user = await tx.user.create({
      data: {
        email: normalizedEmail,
        name: params.name.trim(),
        passwordHash: placeholderPasswordHash,
        role: params.role,
        disabled: false,
        tokenVersion: 1,
      },
      select: {
        id: true,
        email: true,
        name: true,
        role: true,
        totpEnabled: true,
        disabled: true,
        createdAt: true,
        updatedAt: true,
      },
    });

    await tx.passwordResetToken.create({
      data: {
        userId: user.id,
        tokenHash,
        purpose: "INVITE",
        expiresAt,
      },
    });

    return { conflict: false as const, user, rawToken, expiresAt };
  });
}

export async function createPasswordResetTokenRecord(
  userId: string,
  purpose: "INVITE" | "RESET" = "RESET",
  ttlMinutes = 15
) {
  const { rawToken, tokenHash } = generateOneTimeResetToken();
  const expiresAt = new Date(Date.now() + ttlMinutes * 60 * 1000);

  await prisma.$transaction(async (tx) => {
    await tx.passwordResetToken.deleteMany({
      where: {
        OR: [{ userId, usedAt: null }, { expiresAt: { lt: new Date() } }],
      },
    });

    await tx.passwordResetToken.create({
      data: {
        userId,
        tokenHash,
        purpose,
        expiresAt,
      },
    });
  });

  return { rawToken, expiresAt };
}

export async function inspectPasswordResetToken(rawToken: string) {
  const tokenHash = hashOneTimeToken(rawToken);
  const record = await prisma.passwordResetToken.findUnique({
    where: { tokenHash },
    include: {
      user: {
        select: {
          id: true,
          email: true,
          name: true,
          role: true,
          disabled: true,
        },
      },
    },
  });

  if (!record || record.usedAt || record.expiresAt < new Date() || record.user.disabled) {
    return null;
  }

  return record;
}

export async function consumePasswordResetTokenAndSetPassword(
  rawToken: string,
  newPassword: string
) {
  const tokenHash = hashOneTimeToken(rawToken);
  const nextPasswordHash = hashPassword(newPassword);

  return prisma.$transaction(async (tx) => {
    const record = await tx.passwordResetToken.findUnique({
      where: { tokenHash },
      include: { user: true },
    });

    if (!record || record.usedAt || record.expiresAt < new Date() || record.user.disabled) {
      return null;
    }

    await tx.passwordResetToken.update({
      where: { id: record.id },
      data: { usedAt: new Date() },
    });

    const updatedUser = await tx.user.update({
      where: { id: record.userId },
      data: {
        passwordHash: nextPasswordHash,
        tokenVersion: { increment: 1 },
      },
    });

    return { updatedUser, purpose: record.purpose };
  });
}

export async function updateWorkspaceUserRole(
  userId: string,
  role: "ADMIN" | "OPERATOR" | "AUDITOR"
) {
  return prisma.user.update({
    where: { id: userId },
    data: {
      role,
      tokenVersion: { increment: 1 },
    },
    select: {
      id: true,
      email: true,
      name: true,
      role: true,
      totpEnabled: true,
      disabled: true,
      createdAt: true,
      updatedAt: true,
    },
  });
}

export async function setWorkspaceUserDisabled(userId: string, disabled: boolean) {
  return prisma.user.update({
    where: { id: userId },
    data: {
      disabled,
      tokenVersion: { increment: 1 },
    },
    select: {
      id: true,
      email: true,
      name: true,
      role: true,
      totpEnabled: true,
      disabled: true,
      createdAt: true,
      updatedAt: true,
    },
  });
}

export async function deleteWorkspaceUserById(userId: string) {
  return prisma.user.delete({ where: { id: userId } });
}

export async function resetAdminViaCli(params: {
  email: string;
  newPassword: string;
  disable2fa?: boolean;
}) {
  const normalizedEmail = params.email.toLowerCase().trim();
  const existing = await prisma.user.findUnique({ where: { email: normalizedEmail } });
  if (!existing) {
    return null;
  }

  return prisma.user.update({
    where: { id: existing.id },
    data: {
      passwordHash: hashPassword(params.newPassword),
      disabled: false,
      tokenVersion: { increment: 1 },
      ...(params.disable2fa
        ? { totpEnabled: false, totpSecret: null, recoveryCodesHash: null }
        : {}),
    },
    select: { id: true, email: true, role: true, totpEnabled: true },
  });
}
