import { z } from "zod";
import { AUTH_CONSTANTS } from "@/constants";

/**
 * Centralized Single Source of Truth for Zod Request & Input Validation Schemas.
 */

export const createTargetSchema = z.object({
  name: z.string().trim().min(1, "Name is required").max(120),
  url: z.string().trim().min(1, "URL is required").max(500),
  environment: z.enum(["production", "staging", "development", "PRODUCTION", "STAGING", "DEVELOPMENT"]).optional().default("production"),
});

export const triggerScanSchema = z.object({
  targetId: z.string().trim().min(1, "targetId is required"),
  profile: z.enum(["FAST_RECON", "OWASP_TOP_10", "FULL_DAST", "SSL_AUDIT"]).optional().default("OWASP_TOP_10"),
  wait: z.boolean().optional().default(false),
});

export const updateVulnerabilitySchema = z.object({
  id: z.string().trim().min(1, "Vulnerability id is required"),
  status: z.enum(["OPEN", "IN_REVIEW", "RESOLVED", "FALSE_POSITIVE"]),
});

export const authSessionSchema = z.object({
  email: z.string().trim().email("A valid email address is required"),
  password: z.string().min(AUTH_CONSTANTS.MIN_PASSWORD_LENGTH, `Password must be at least ${AUTH_CONSTANTS.MIN_PASSWORD_LENGTH} characters long.`),
  name: z.string().trim().max(100).optional(),
  action: z.enum(["login", "register"]).optional(),
  totpCode: z.string().trim().optional(),
});

export type CreateTargetInput = z.infer<typeof createTargetSchema>;
export type TriggerScanInput = z.infer<typeof triggerScanSchema>;
export type UpdateVulnerabilityInput = z.infer<typeof updateVulnerabilitySchema>;
export type AuthSessionInput = z.infer<typeof authSessionSchema>;
