import { enforceRbac } from "@/lib/auth/rbac";
import { apiError } from "@/lib/api/apiResponse";

export async function POST(req: Request) {
  const rbac = await enforceRbac(req, ["ADMIN"]);
  if (!rbac.allowed) return rbac.errorResponse!;
  return apiError("Workspace demo reset is paused. Existing records have not been changed.", 409);
}
