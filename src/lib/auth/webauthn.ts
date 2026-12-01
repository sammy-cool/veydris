import crypto from "node:crypto";

export interface WebAuthnUserDescriptor {
  id: string;
  name: string;
  displayName: string;
}

export interface PublicKeyCredentialCreationOptions {
  challenge: string;
  rp: {
    name: string;
    id: string;
  };
  user: WebAuthnUserDescriptor;
  pubKeyCredParams: Array<{ alg: number; type: "public-key" }>;
  timeout: number;
  attestation: "none" | "direct" | "indirect";
}

export interface PublicKeyCredentialRequestOptions {
  challenge: string;
  timeout: number;
  rpId: string;
  userVerification: "preferred" | "required" | "discouraged";
}

/**
 * Lightweight Zero-Dependency FIDO2 / WebAuthn Passkeys Engine
 * Powers passwordless MFA and hardware security key authentication (YubiKey / Touch ID).
 */
export class WebAuthnManager {
  /**
   * Generates standard W3C WebAuthn registration options.
   */
  public static generateRegistrationOptions(
    user: { id: string; email: string; name?: string },
    rpId = "localhost",
    rpName = "Veydris Cyber Operations"
  ): PublicKeyCredentialCreationOptions {
    const challenge = crypto.randomBytes(32).toString("base64url");
    const userIdBase64 = Buffer.from(user.id).toString("base64url");

    return {
      challenge,
      rp: {
        id: rpId,
        name: rpName,
      },
      user: {
        id: userIdBase64,
        name: user.email,
        displayName: user.name || user.email.split("@")[0],
      },
      pubKeyCredParams: [
        { alg: -7, type: "public-key" },   // ES256
        { alg: -257, type: "public-key" }, // RS256
      ],
      timeout: 60000,
      attestation: "none",
    };
  }

  /**
   * Generates standard W3C WebAuthn authentication/assertion options.
   */
  public static generateAuthenticationOptions(rpId = "localhost"): PublicKeyCredentialRequestOptions {
    const challenge = crypto.randomBytes(32).toString("base64url");

    return {
      challenge,
      timeout: 60000,
      rpId,
      userVerification: "preferred",
    };
  }

  /**
   * Verifies clientDataJSON against expected challenge using timing-safe buffer comparison.
   */
  public static verifyClientData(
    rawClientDataJSON: string,
    expectedChallenge: string
  ): { valid: boolean; error?: string } {
    try {
      const parsed = JSON.parse(rawClientDataJSON);
      if (!parsed.challenge) {
        return { valid: false, error: "Missing challenge in clientDataJSON" };
      }

      const receivedBuf = Buffer.from(parsed.challenge);
      const expectedBuf = Buffer.from(expectedChallenge);

      if (receivedBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(receivedBuf, expectedBuf)) {
        return { valid: false, error: "Challenge mismatch or expired passkey challenge" };
      }

      return { valid: true };
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : "Malformed clientDataJSON";
      return { valid: false, error: `Invalid clientDataJSON: ${msg}` };
    }
  }
}
