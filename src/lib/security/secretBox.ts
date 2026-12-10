import crypto from "node:crypto";
import { logger } from "@/lib/logger";

const ENCRYPTED_PREFIX = "enc:v1:";

function deriveKey(): Buffer | null {
  const secretMaterial =
    process.env.ENCRYPTION_KEY?.trim() || process.env.SESSION_SECRET?.trim() || "";
  if (!secretMaterial) {
    return null;
  }
  return crypto.createHash("sha256").update(secretMaterial).digest();
}

/**
 * Encrypts sensitive secret strings (e.g. TOTP secrets, SonarQube tokens) using AES-256-GCM
 * when persistent key material (ENCRYPTION_KEY or SESSION_SECRET) is configured.
 * Leaves empty values or already-encrypted payloads unchanged.
 */
export function encryptSecretAtRest(plaintext: string): string {
  if (!plaintext || plaintext.startsWith(ENCRYPTED_PREFIX)) {
    return plaintext;
  }
  const key = deriveKey();
  if (!key) {
    if (process.env.NODE_ENV === "production") {
      throw new Error("ENCRYPTION_KEY or SESSION_SECRET is required in production to encrypt sensitive secrets.");
    }
    return plaintext;
  }

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return `${ENCRYPTED_PREFIX}${iv.toString("hex")}:${authTag.toString("hex")}:${encrypted.toString("hex")}`;
}

/**
 * Decrypts AES-256-GCM at-rest secrets while transparently supporting unencrypted legacy values.
 */
export function decryptSecretAtRest(stored: string): string {
  if (!stored || !stored.startsWith(ENCRYPTED_PREFIX)) {
    return stored;
  }
  const key = deriveKey();
  if (!key) {
    logger.warn("Secret decryption skipped: missing ENCRYPTION_KEY or SESSION_SECRET");
    return "";
  }

  try {
    const remainder = stored.slice(ENCRYPTED_PREFIX.length);
    const parts = remainder.split(":");
    if (parts.length !== 3) {
      logger.warn("Secret decryption failed: malformed ciphertext envelope");
      return "";
    }
    const [ivHex, tagHex, cipherHex] = parts;
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(ivHex, "hex"));
    decipher.setAuthTag(Buffer.from(tagHex, "hex"));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(cipherHex, "hex")),
      decipher.final(),
    ]);
    return decrypted.toString("utf8");
  } catch (err) {
    logger.warn("Secret decryption failed: key mismatch or corrupted auth tag", { error: err });
    return "";
  }
}
