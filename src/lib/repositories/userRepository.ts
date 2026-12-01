import { prisma } from "@/lib/db/prisma";
import { AUTH_CONSTANTS } from "@/constants";
import { hashPassword } from "@/lib/auth/password";

export async function countUsers(): Promise<number> {
  return prisma.user.count();
}

export async function findUserByEmail(email: string) {
  return prisma.user.findUnique({ where: { email } });
}

export async function findUserTwoFactorAuthState(email: string) {
  return prisma.user.findUnique({
    where: { email },
    select: {
      id: true,
      passwordHash: true,
      totpEnabled: true,
      totpSecret: true,
    },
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
      },
    });

    return {
      status: 200 as const,
      newUser: created,
      isFirstUser,
    };
  });
}

export async function activateUserTotpSecret(userId: string, encryptedSecret: string) {
  return prisma.user.update({
    where: { id: userId },
    data: {
      totpSecret: encryptedSecret,
      totpEnabled: true,
    },
  });
}
