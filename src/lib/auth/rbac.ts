import { NextResponse } from "next/server";
import { validateRequestAuth, AuthValidationResult } from "./apiKeyValidator";

export type Role = "ADMIN" | "OPERATOR" | "AUDITOR";

export interface RbacCheckResult {
  allowed: boolean;
  auth: AuthValidationResult;
  errorResponse?: NextResponse;
}

/**
 * Checks request authentication and enforces Role-Based Access Control (RBAC).
 */
export async function enforceRbac(
  req: Request,
  allowedRoles: Role[] = ["ADMIN"]
): Promise<RbacCheckResult> {
  const auth = await validateRequestAuth(req);

  if (!auth.authenticated) {
    return {
      allowed: false,
      auth,
      errorResponse: NextResponse.json(
        { error: "Unauthorized: Valid session or API bearer token required." },
        { status: 401 }
      ),
    };
  }

  const userRole = auth.userRole;

  if (!userRole || !allowedRoles.includes(userRole)) {
    return {
      allowed: false,
      auth,
      errorResponse: NextResponse.json(
        {
          error: `Forbidden: Role '${userRole || "NONE"}' has insufficient permissions for this operation. Required: ${allowedRoles.join(", ")}`,
        },
        { status: 403 }
      ),
    };
  }

  return { allowed: true, auth };
}
