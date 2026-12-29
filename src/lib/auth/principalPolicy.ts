/** Pure authorization policy. Missing persisted scope or role never grants access. */
export type PrincipalRole = "ADMIN" | "OPERATOR" | "AUDITOR";

type SessionClaims = {
  uid?: string;
  wid?: string;
  jti?: string;
  tv?: number;
  role?: string;
};

type PersistedUser = {
  id: string;
  workspaceId: string;
  role: string;
  disabled: boolean;
  tokenVersion: number;
};

export function isScopeIdentifier(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.trim() === value;
}

export function persistedRole(value: unknown): PrincipalRole | null {
  if (typeof value !== "string") return null;
  const role = value.toUpperCase();
  return role === "ADMIN" || role === "OPERATOR" || role === "AUDITOR" ? role : null;
}

export function resolveApiKeyScope(key: { workspaceId: unknown; role: unknown }) {
  const role = persistedRole(key.role);
  return role && isScopeIdentifier(key.workspaceId) ? { workspaceId: key.workspaceId, role } : null;
}

export function hasPersistentSessionClaims(claims: SessionClaims): boolean {
  return isScopeIdentifier(claims.uid) && isScopeIdentifier(claims.wid) &&
    isScopeIdentifier(claims.jti) && typeof claims.tv === "number" &&
    Number.isSafeInteger(claims.tv) && claims.tv >= 0;
}

function resolveFixtureScope(claims: SessionClaims, testWorkspaceId: string) {
  if (claims.uid !== undefined || claims.tv !== undefined) return null;
  const role = persistedRole(claims.role);
  const workspaceId = claims.wid ?? testWorkspaceId;
  return role && isScopeIdentifier(workspaceId) ? { workspaceId, role } : null;
}

export function resolveSessionScope(
  claims: SessionClaims,
  user: PersistedUser | null,
  allowTestFixture: boolean,
  testWorkspaceId: string
): { workspaceId: string; role: PrincipalRole } | null {
  if (!allowTestFixture && !hasPersistentSessionClaims(claims)) return null;
  if (!user) {
    // Existing stateless fixtures are supported only by the test runner.
    return allowTestFixture ? resolveFixtureScope(claims, testWorkspaceId) : null;
  }
  if (user.disabled || !isScopeIdentifier(user.id) || !isScopeIdentifier(user.workspaceId)) return null;
  if (claims.uid !== undefined && claims.uid !== user.id) return null;
  if (claims.wid !== undefined && claims.wid !== user.workspaceId) return null;
  if (claims.tv !== undefined && claims.tv !== user.tokenVersion) return null;
  const role = persistedRole(user.role);
  return role ? { workspaceId: user.workspaceId, role } : null;
}
