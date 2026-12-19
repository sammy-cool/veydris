/** Browser-origin checks supplement, never replace, authenticated RBAC. */
export function allowsGovernanceMutation(request: Request, source: string): boolean {
  if (source !== "internal_session" || request.signal.aborted) return false;
  const origin = request.headers.get("origin");
  if (origin !== null && origin !== new URL(request.url).origin) return false;
  const site = request.headers.get("sec-fetch-site");
  return site === null || site === "same-origin" || site === "none";
}

export type MemberChange =
  | { kind: "role"; role: "ADMIN" | "OPERATOR" | "AUDITOR" }
  | { kind: "disabled"; disabled?: boolean }
  | { kind: "revoke" }
  | { kind: "delete" };

export function memberChangeAllowed(
  member: { role: string; disabled: boolean }, change: MemberChange, self: boolean, otherAdmins: number
): boolean {
  if (change.kind === "revoke") return true;
  if (change.kind === "role") {
    if (self && change.role !== member.role) return false;
    return member.role !== "ADMIN" || member.disabled || change.role === "ADMIN" || otherAdmins > 0;
  }
  const removesAccess = change.kind === "delete" || (change.disabled ?? !member.disabled);
  if (!removesAccess) return true;
  if (self) return false;
  return member.role !== "ADMIN" || member.disabled || otherAdmins > 0;
}

export function explicitDisabled(value: unknown): boolean | undefined {
  // Preserve the legacy omitted-value toggle, but never toggle on malformed input.
  if (value === undefined || typeof value === "boolean") return value;
  throw new Error("disabled must be a boolean");
}

export function keyRoleLabel(role: unknown): string {
  if (typeof role !== "string") return "INVALID";
  const normalized = role.toUpperCase();
  return ["ADMIN", "OPERATOR", "AUDITOR"].includes(normalized) ? normalized : "INVALID";
}
