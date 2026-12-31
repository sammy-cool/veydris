import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { GET } from "@/app/api/auth/2fa/route";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import { findUserTwoFactorAuthState } from "@/lib/repositories/userRepository";

vi.mock("@/lib/auth/apiKeyValidator", () => ({ validateRequestAuth: vi.fn() }));
vi.mock("@/lib/repositories/userRepository", () => ({ findUserTwoFactorAuthState: vi.fn() }));
const read = vi.mocked(findUserTwoFactorAuthState);
const identity = {
  authenticated: true, source: "internal_session", userEmail: "self@example.org", workspaceId: "first",
} as const;
const account = {
  id: "one", workspaceId: "first", disabled: false, passwordHash: "private",
  totpEnabled: true, totpSecret: "private", recoveryCodesHash: null, tokenVersion: 2,
};
const status = (email = "") => GET(new Request("https://app.test/api/auth/2fa?status=true&email=" + encodeURIComponent(email)));
beforeEach(() => { vi.mocked(validateRequestAuth).mockResolvedValue(identity); });
afterEach(() => { vi.resetAllMocks(); });

it.each([[null, 0], ["invalid", 0], ["{}", 0], ['["private","other"]', 2]] as const)(
  "returns only the recovery count for %s", async (stored, count) => {
    read.mockResolvedValue({ ...account, recoveryCodesHash: stored });
    const result = await status(" SELF@example.org ");
    expect(read).toHaveBeenCalledWith(identity.userEmail);
    expect(await result.json()).toEqual({ success: true, totpEnabled: true, remainingRecoveryCodes: count });
  },
);
it("rejects other accounts and absent identities before storage", async () => {
  expect((await status("other@example.org")).status).toBe(403);
  vi.mocked(validateRequestAuth).mockResolvedValue({ ...identity, userEmail: undefined });
  expect((await status()).status).toBe(400);
  expect(read).not.toHaveBeenCalled();
});
it("distinguishes a missing account from a foreign workspace without leaking secrets", async () => {
  vi.mocked(validateRequestAuth).mockResolvedValue({ ...identity, userRole: "ADMIN" });
  read.mockResolvedValueOnce(null).mockResolvedValueOnce({ ...account, workspaceId: "second" });
  expect((await status("missing@example.org")).status).toBe(404);
  const response = await status("other@example.org");
  expect(response.status).toBe(403);
  expect(await response.text()).not.toContain("private");
});
it("redacts storage failures", async () => {
  read.mockRejectedValue(new Error("private"));
  const result = await status();
  expect(result.status).toBe(500);
  expect(await result.text()).not.toContain("private");
});
