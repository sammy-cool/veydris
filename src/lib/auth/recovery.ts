import crypto from "node:crypto";

const BACKUP_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

function normalizeCode(code: string): string {
  return code.toUpperCase().replace(/[^A-Z0-9]/g, "");
}

export function hashRecoveryCode(code: string): string {
  const normalized = normalizeCode(code);
  return crypto.createHash("sha256").update(`veydris:mfa:${normalized}`).digest("hex");
}

function generateSingleBackupCode(): string {
  const bytes = crypto.randomBytes(8);
  let raw = "";
  for (let i = 0; i < 8; i++) {
    raw += BACKUP_ALPHABET[bytes[i] % BACKUP_ALPHABET.length];
  }
  return `${raw.slice(0, 4)}-${raw.slice(4)}`;
}

/**
 * Generates single-use 2FA backup recovery codes and their SHA-256 digest list.
 */
export function generateRecoveryBackupCodes(count = 8): {
  plainCodes: string[];
  hashesJson: string;
} {
  const plainCodes: string[] = [];
  const hashes: string[] = [];

  for (let i = 0; i < count; i++) {
    const code = generateSingleBackupCode();
    plainCodes.push(code);
    hashes.push(hashRecoveryCode(code));
  }

  return {
    plainCodes,
    hashesJson: JSON.stringify(hashes),
  };
}

/**
 * Verifies a user-supplied backup recovery code against stored SHA-256 hashes and consumes it.
 */
export function verifyAndConsumeRecoveryCode(
  hashesJson: string | null | undefined,
  candidateCode: string
): { matched: boolean; remainingHashesJson: string } {
  if (!hashesJson || !candidateCode.trim()) {
    return { matched: false, remainingHashesJson: hashesJson || "[]" };
  }

  let storedHashes: string[] = [];
  try {
    const parsed: unknown = JSON.parse(hashesJson);
    if (!Array.isArray(parsed)) {
      return { matched: false, remainingHashesJson: "[]" };
    }
    storedHashes = parsed.filter((item): item is string => typeof item === "string");
  } catch {
    return { matched: false, remainingHashesJson: "[]" };
  }

  const candidateDigest = Buffer.from(hashRecoveryCode(candidateCode), "hex");
  let matchIndex = -1;

  for (let i = 0; i < storedHashes.length; i++) {
    const storedBuf = Buffer.from(storedHashes[i], "hex");
    if (
      storedBuf.length === candidateDigest.length &&
      crypto.timingSafeEqual(storedBuf, candidateDigest)
    ) {
      matchIndex = i;
      break;
    }
  }

  if (matchIndex === -1) {
    return { matched: false, remainingHashesJson: JSON.stringify(storedHashes) };
  }

  const remaining = storedHashes.filter((_, idx) => idx !== matchIndex);
  return {
    matched: true,
    remainingHashesJson: JSON.stringify(remaining),
  };
}

export function hashOneTimeToken(rawToken: string): string {
  return crypto.createHash("sha256").update(rawToken.trim()).digest("hex");
}

export function generateOneTimeResetToken(): {
  rawToken: string;
  tokenHash: string;
} {
  const rawToken = crypto.randomBytes(32).toString("base64url");
  return {
    rawToken,
    tokenHash: hashOneTimeToken(rawToken),
  };
}
