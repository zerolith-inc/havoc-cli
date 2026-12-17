export const MAX_UNVERIFIED_VUS = 25 as const;
export const MAX_UNVERIFIED_DURATION_SEC = 60 as const;
export const MAX_VERIFIED_VUS = 50_000 as const;
export const MAX_VERIFIED_DURATION_SEC = 3_600 as const;
export const MAX_SCRIPT_BYTES = 512 * 1024; // 512 KiB
export const MAX_CUSTOM_METRICS = 256 as const;
export const MAX_PROTO_FILES = 64 as const;
export const MAX_PROTO_BUNDLE_BYTES = 512 * 1024; // 512 KiB

export const CIRCUIT_BREAKER_ERROR_RATE = 0.7 as const;
export const CIRCUIT_BREAKER_MIN_WINDOW_REQS = 50 as const;
export const CIRCUIT_BREAKER_CONSECUTIVE_TICKS = 2 as const;
export const CIRCUIT_BREAKER_WARMUP_SEC = 5 as const;
