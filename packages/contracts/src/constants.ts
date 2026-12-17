export * from "./pricing.js";
export * from "./limits.js";

export const API_KEY_PREFIX = "chp_live_" as const;
export const ATTESTATION_HEADER = "X-Havoc-Attestation" as const;
export const DOMAIN_VERIFY_HEADER = "X-Havoc-Verify" as const;

export const CLI_EXIT_UNVERIFIED_DOMAIN_CAP = 108 as const;
export const CLI_EXIT_THRESHOLD_FAILED = 99 as const;
