import crypto from "node:crypto";
import { BRAND } from "@/config/brand";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/**
 * Base32 encoder for RFC 6238 TOTP secrets.
 */
export function encodeBase32(buffer: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = "";

  for (let i = 0; i < buffer.length; i++) {
    value = (value << 8) | buffer[i];
    bits += 8;

    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }

  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }

  return output;
}

/**
 * Base32 decoder for RFC 6238 TOTP secrets.
 */
export function decodeBase32(str: string): Buffer {
  let clean = str.toUpperCase().replace(/\s+/g, "");
  while (clean.endsWith("=")) {
    clean = clean.slice(0, -1);
  }
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];

  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) continue;

    value = (value << 5) | idx;
    bits += 5;

    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }

  return Buffer.from(bytes);
}

/**
 * Generates a cryptographically random 160-bit TOTP secret in Base32 format.
 */
export function generateTotpSecret(lengthBytes = 20): string {
  const buffer = crypto.randomBytes(lengthBytes);
  return encodeBase32(buffer);
}

/**
 * Computes the 6-digit TOTP token for a given secret at time t (in seconds).
 */
export function computeTotpToken(secretBase32: string, timeSec: number = Math.floor(Date.now() / 1000)): string {
  const key = decodeBase32(secretBase32);
  const counter = Math.floor(timeSec / 30);

  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigInt64BE(BigInt(counter), 0);

  const hmac = crypto.createHmac("sha1", key);
  hmac.update(counterBuf);
  const digest = hmac.digest();

  // Dynamic truncation
  const offset = digest[digest.length - 1] & 0xf;
  const code =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);

  const tokenNum = code % 1_000_000;
  return tokenNum.toString().padStart(6, "0");
}

interface UsedTotpEntry {
  step: number;
  expiresAt: number;
}

const usedTotpSteps = new Map<string, UsedTotpEntry>();

function matchTotpStep(token: string, secretBase32: string, windowSteps: number): number | null {
  const cleanToken = typeof token === "string" ? token.trim() : "";
  if (!/^\d{6}$/.test(cleanToken)) return null;
  if (decodeBase32(secretBase32).length < 10) return null;
  const currentSec = Math.floor(Date.now() / 1000);
  const tokenBuf = Buffer.from(cleanToken, "utf8");

  for (let i = -windowSteps; i <= windowSteps; i++) {
    const testTime = currentSec + i * 30;
    const expected = computeTotpToken(secretBase32, testTime);
    const expectedBuf = Buffer.from(expected, "utf8");
    if (tokenBuf.length === expectedBuf.length && crypto.timingSafeEqual(tokenBuf, expectedBuf)) {
      return Math.floor(testTime / 30);
    }
  }
  return null;
}

/**
 * Verifies a 6-digit TOTP token allowing +/- 1 window (30 seconds) clock drift.
 */
export function verifyTotpToken(token: string, secretBase32: string, windowSteps = 1): boolean {
  return matchTotpStep(token, secretBase32, windowSteps) !== null;
}

/**
 * Verifies a 6-digit TOTP token and prevents immediate replay of the same time-step.
 */
export function verifyAndConsumeTotpToken(
  scopeKey: string,
  token: string,
  secretBase32: string,
  windowSteps = 1
): boolean {
  const matchedStep = matchTotpStep(token, secretBase32, windowSteps);
  if (matchedStep === null) return false;

  const key = `${scopeKey}:${crypto.createHash("sha256").update(secretBase32).digest("hex").slice(0, 12)}`;
  const now = Date.now();
  const existing = usedTotpSteps.get(key);
  if (existing && matchedStep <= existing.step && existing.expiresAt > now) {
    return false;
  }
  if (usedTotpSteps.size >= 5000) {
    for (const [k, entry] of usedTotpSteps.entries()) {
      if (entry.expiresAt <= now) {
        usedTotpSteps.delete(k);
      }
    }
    if (usedTotpSteps.size >= 5000) {
      const oldestKey = usedTotpSteps.keys().next().value;
      if (oldestKey) usedTotpSteps.delete(oldestKey);
    }
  }
  const ttlMs = (windowSteps + 2) * 30 * 1000;
  usedTotpSteps.set(key, { step: matchedStep, expiresAt: now + ttlMs });
  return true;
}

/**
 * Generates an otpauth:// URI for authenticator QR apps (Google Authenticator, Authy, 1Password).
 */
export function generateTotpUri(userEmail: string, secretBase32: string, issuer = BRAND.name): string {
  const cleanEmail = encodeURIComponent(userEmail);
  const cleanIssuer = encodeURIComponent(issuer);
  return `otpauth://totp/${cleanIssuer}:${cleanEmail}?secret=${secretBase32}&issuer=${cleanIssuer}&algorithm=SHA1&digits=6&period=30`;
}
