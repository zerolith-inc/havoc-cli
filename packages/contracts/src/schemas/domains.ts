import { z } from "zod";
import { DOMAIN_VERIFY_HEADER } from "../constants.js";

export const DomainVerificationMethodSchema = z.enum(["dns_txt", "http_well_known", "http_header"]);
export type DomainVerificationMethod = z.infer<typeof DomainVerificationMethodSchema>;

export const DomainStatusSchema = z.enum(["pending", "verified"]);
export type DomainStatus = z.infer<typeof DomainStatusSchema>;

export const VerifiedDomainSchema = z.object({
  id: z.string(),
  hostname: z.string(),
  status: DomainStatusSchema,
  verificationToken: z.string(),
  verifiedMethod: DomainVerificationMethodSchema.nullable(),
  verifiedAt: z.string().nullable(),
  lastCheckedAt: z.string().nullable(),
  createdAt: z.string(),
  instructions: z.object({
    dnsTxtHost: z.string(),
    dnsTxtValue: z.string(),
    wellKnownUrl: z.string(),
    wellKnownBody: z.string(),
    headerUrl: z.string(),
    headerName: z.literal(DOMAIN_VERIFY_HEADER),
    headerValue: z.string(),
    cloudflareWafRule: z.string(),
    awsWafRuleJson: z.string(),
  }),
});
export type VerifiedDomain = z.infer<typeof VerifiedDomainSchema>;

export const CreateDomainRequestSchema = z.object({
  hostname: z
    .string()
    .trim()
    .toLowerCase()
    .regex(
      /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/,
      "Enter a bare public hostname such as api.example.com (no scheme or path)",
    ),
});
export type CreateDomainRequest = z.infer<typeof CreateDomainRequestSchema>;

export const VerifyDomainRequestSchema = z.object({
  method: DomainVerificationMethodSchema.optional(),
});
export type VerifyDomainRequest = z.infer<typeof VerifyDomainRequestSchema>;

export const ListDomainsResponseSchema = z.object({
  domains: z.array(VerifiedDomainSchema),
});
export type ListDomainsResponse = z.infer<typeof ListDomainsResponseSchema>;
