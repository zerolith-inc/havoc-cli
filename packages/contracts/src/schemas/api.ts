import { z } from "zod";
import { ATTESTATION_HEADER } from "../constants.js";

export const ApiErrorCodeSchema = z.enum([
  "unauthorized",
  "forbidden",
  "not_found",
  "validation_error",
  "script_compile_error",
  "unverified_domain_cap_exceeded",
  "ssrf_blocked_target",
  "insufficient_credits",
  "no_runner_available",
  "domain_verification_failed",
  "billing_not_configured",
  "webhook_signature_invalid",
  "conflict",
  "internal_error",
]);
export type ApiErrorCode = z.infer<typeof ApiErrorCodeSchema>;

export const ApiErrorResponseSchema = z.object({
  error: z.object({
    code: ApiErrorCodeSchema,
    message: z.string(),
    details: z.unknown().optional(),
  }),
});
export type ApiErrorResponse = z.infer<typeof ApiErrorResponseSchema>;

export const HealthResponseSchema = z.object({
  ok: z.literal(true),
  version: z.string(),
  connectedRunners: z.number().int().nonnegative(),
  regions: z.array(z.string()),
  timestamp: z.string(),
});
export type HealthResponse = z.infer<typeof HealthResponseSchema>;

export const PublicIpsResponseSchema = z.object({
  ipv4: z.array(z.string()),
  ipv6: z.array(z.string()),
  attestationHeader: z.literal(ATTESTATION_HEADER),
  updatedAt: z.string(),
});
export type PublicIpsResponse = z.infer<typeof PublicIpsResponseSchema>;
