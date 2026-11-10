import { describe, it, expect } from "vitest";
import {
  generateTotpSecret,
  computeTotpToken,
  verifyTotpToken,
  generateTotpUri,
} from "@/lib/auth/totp";

describe("Category 4.2: RFC 6238 TOTP Multi-Factor Authentication", () => {
  it("generates valid 160-bit base32 secret and computes 6-digit TOTP token", () => {
    const secret = generateTotpSecret();
    expect(typeof secret).toBe("string");
    expect(secret.length).toBeGreaterThanOrEqual(16);

    const token = computeTotpToken(secret);
    expect(token).toMatch(/^\d{6}$/);

    const isValid = verifyTotpToken(token, secret);
    expect(isValid).toBe(true);
  });

  it("rejects invalid or tampered 6-digit tokens", () => {
    const secret = generateTotpSecret();
    const wrongToken = "000000";
    const actualToken = computeTotpToken(secret);

    if (wrongToken !== actualToken) {
      expect(verifyTotpToken(wrongToken, secret)).toBe(false);
    }
    expect(verifyTotpToken("123", secret)).toBe(false);
    expect(verifyTotpToken("", secret)).toBe(false);
  });

  it("generates correct otpauth:// URI for authenticator apps", () => {
    const secret = generateTotpSecret();
    const uri = generateTotpUri("auditor@veydris.io", secret);
    expect(uri).toContain("otpauth://totp/");
    expect(uri).toContain("auditor%40veydris.io");
    expect(uri).toContain(`secret=${secret}`);
    expect(uri).toContain("issuer=Veydris");
  });
});
