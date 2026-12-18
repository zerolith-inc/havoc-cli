import { z } from "zod";

export const AuthProvidersResponseSchema = z.object({
  github: z.boolean(),
  google: z.boolean(),
});
export type AuthProvidersResponse = z.infer<typeof AuthProvidersResponseSchema>;

export const MeResponseSchema = z.object({
  user: z.object({
    id: z.string(),
    email: z.string(),
    name: z.string(),
    image: z.string().nullable(),
  }),
  org: z.object({
    id: z.string(),
    slug: z.string(),
    name: z.string(),
    plan: z.enum(["free", "pro"]),
    role: z.enum(["owner", "admin", "member"]),
    attestationSecret: z.string(),
    subscriptionNeedsAttention: z.boolean(),
    unlimitedCredits: z.boolean().default(false),
  }),
  credits: z.object({
    availableMicroUsd: z.number().int(),
    heldMicroUsd: z.number().int(),
    availableUsd: z.string(),
    availableVuh: z.number(),
    priceMicroUsdPerVuh: z.number().int(),
  }),
  features: z.object({
    stripeEnabled: z.boolean(),
    githubAuthEnabled: z.boolean(),
  }),
});
export type MeResponse = z.infer<typeof MeResponseSchema>;

export const ApiKeySummarySchema = z.object({
  id: z.string(),
  name: z.string(),
  prefix: z.string(),
  start: z.string(),
  createdAt: z.string(),
  lastRequestAt: z.string().nullable(),
  expiresAt: z.string().nullable(),
});
export type ApiKeySummary = z.infer<typeof ApiKeySummarySchema>;

export const CreateApiKeyRequestSchema = z.object({
  name: z.string().trim().min(1).max(64),
  expiresInDays: z.number().int().min(1).max(365).optional(),
});
export type CreateApiKeyRequest = z.infer<typeof CreateApiKeyRequestSchema>;

export const CreateApiKeyResponseSchema = ApiKeySummarySchema.extend({
  key: z.string(),
});
export type CreateApiKeyResponse = z.infer<typeof CreateApiKeyResponseSchema>;

export const ListApiKeysResponseSchema = z.object({
  keys: z.array(ApiKeySummarySchema),
});
export type ListApiKeysResponse = z.infer<typeof ListApiKeysResponseSchema>;

export const OrganizationNameSchema = z.object({
  name: z.string().trim().min(1).max(80),
});

export const SettingsResponseSchema = z.object({
  organizations: z.array(MeResponseSchema.shape.org.pick({ id: true, name: true, role: true })),
  defaultOrgId: z.string(),
  providers: z.array(z.string()),
});
export type SettingsResponse = z.infer<typeof SettingsResponseSchema>;
