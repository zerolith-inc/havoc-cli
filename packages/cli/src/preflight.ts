import {
  MAX_UNVERIFIED_DURATION_SEC,
  MAX_UNVERIFIED_VUS,
  MAX_VERIFIED_DURATION_SEC,
  MAX_VERIFIED_VUS,
  analyzeK6Script,
  computeCostMicroUsd,
  evaluateDomainVerificationCap,
  microUsdToUsdString,
  microUsdToVuh,
  parseK6DurationToSec,
  iterationCountError,
  resolveRunExecutionPlan,
} from "@charpy/contracts";

const FORBIDDEN_NODE_BUILTINS = new Set([
  "fs",
  "fs/promises",
  "path",
  "child_process",
  "net",
  "tls",
  "dgram",
  "cluster",
  "worker_threads",
  "os",
  "v8",
  "vm",
]);

function checkForbiddenNodeImports(transpiledJs: string): string | null {
  const pattern =
    /(?:^|\n)\s*import\s+(?:[^"'\n;]+\s+from\s+)?["']([^"']+)["']|\brequire\s*\(\s*["']([^"']+)["']\s*\)/g;
  for (const match of transpiledJs.matchAll(pattern)) {
    const specifier = (match[1] ?? match[2] ?? "").trim();
    if (specifier.startsWith("node:") || FORBIDDEN_NODE_BUILTINS.has(specifier)) {
      return `Unsupported Node.js builtin import '${specifier}'. Use k6 standard modules instead.`;
    }
  }
  return null;
}

export function parseDurationFlag(raw: string): number | null {
  const parsed = parseK6DurationToSec(raw);
  if (parsed === null || parsed < 1 || parsed > MAX_VERIFIED_DURATION_SEC) {
    return null;
  }
  return parsed;
}

export type PreflightErrorCode =
  | "script_compile_error"
  | "ssrf_blocked_target"
  | "validation_error"
  | "unverified_domain_cap_exceeded";

export interface PreflightReport {
  ok: boolean;
  code?: PreflightErrorCode;
  errors: string[];
  warnings: string[];
  vus: number;
  durationSec: number;
  explicitDuration: boolean;
  iterations: number | null;
  targetHostnames: string[];
  requiresVerifiedDomains: boolean;
  estimatedMicroUsd: number;
  estimatedUsd: string;
  estimatedVuh: number;
}

export function preflightScript(
  source: string,
  overrides: {
    scriptName?: string;
    vus?: number;
    durationSec?: number;
    iterations?: number;
    env?: Record<string, string>;
    verifiedDomains?: readonly string[];
  } = {},
): PreflightReport {
  const analyzed = analyzeK6Script(source, {
    scriptName: overrides.scriptName,
    env: overrides.env,
    overrides: {
      durationSec: overrides.durationSec,
      iterations: overrides.iterations,
    },
  });
  if (!analyzed.ok) {
    return {
      ok: false,
      code: analyzed.code,
      errors: [analyzed.message],
      warnings: [],
      vus: overrides.vus ?? 1,
      durationSec: overrides.durationSec ?? 10,
      explicitDuration: true,
      iterations: overrides.iterations ?? null,
      targetHostnames: analyzed.targetHostnames ?? [],
      requiresVerifiedDomains: false,
      estimatedMicroUsd: 0,
      estimatedUsd: "0.0000",
      estimatedVuh: 0,
    };
  }

  const forbiddenImportErr = checkForbiddenNodeImports(analyzed.transpiledJs);
  if (forbiddenImportErr) {
    return {
      ok: false,
      code: "script_compile_error",
      errors: [forbiddenImportErr],
      warnings: [],
      vus: overrides.vus ?? 1,
      durationSec: overrides.durationSec ?? 10,
      explicitDuration: true,
      iterations: overrides.iterations ?? null,
      targetHostnames: analyzed.targetHostnames,
      requiresVerifiedDomains: false,
      estimatedMicroUsd: 0,
      estimatedUsd: "0.0000",
      estimatedVuh: 0,
    };
  }

  const plan = resolveRunExecutionPlan(analyzed, {
    vus: overrides.vus,
    durationSec: overrides.durationSec,
    iterations: overrides.iterations,
  });

  const errors: string[] = [];
  const warnings: string[] = [];
  let errorCode: PreflightErrorCode | undefined;

  if (plan.vus < 1 || plan.vus > MAX_VERIFIED_VUS) {
    errors.push(`VUs (${plan.vus}) must be between 1 and ${MAX_VERIFIED_VUS}.`);
    errorCode = "validation_error";
  }
  const iterationError = iterationCountError(plan);
  if (iterationError) {
    errors.push(iterationError);
    errorCode = "validation_error";
  }
  if (plan.maxDurationSec < 1 || plan.maxDurationSec > MAX_VERIFIED_DURATION_SEC) {
    errors.push(
      `Duration (${plan.maxDurationSec}s) must be between 1s and ${MAX_VERIFIED_DURATION_SEC}s.`,
    );
    errorCode = "validation_error";
  }

  const targetHostnames = [...analyzed.targetHostnames].toSorted();
  const requiresVerifiedDomains =
    plan.vus > MAX_UNVERIFIED_VUS || plan.maxDurationSec > MAX_UNVERIFIED_DURATION_SEC;

  if (errors.length === 0 && requiresVerifiedDomains) {
    if (overrides.verifiedDomains !== undefined) {
      const cap = evaluateDomainVerificationCap({
        vus: plan.vus,
        maxDurationSec: plan.maxDurationSec,
        targetHostnames,
        hasUnresolvedDynamicUrl: analyzed.hasUnresolvedDynamicUrl,
        verifiedDomains: overrides.verifiedDomains,
      });
      if (!cap.allowed) {
        errors.push(cap.message);
        errorCode = "unverified_domain_cap_exceeded";
      }
    } else if (targetHostnames.length === 0 || analyzed.hasUnresolvedDynamicUrl) {
      const cap = evaluateDomainVerificationCap({
        vus: plan.vus,
        maxDurationSec: plan.maxDurationSec,
        targetHostnames,
        hasUnresolvedDynamicUrl: analyzed.hasUnresolvedDynamicUrl,
        verifiedDomains: targetHostnames,
      });
      if (!cap.allowed) {
        errors.push(cap.message);
        errorCode = "unverified_domain_cap_exceeded";
      }
    } else {
      warnings.push(
        `Workload exceeds ${MAX_UNVERIFIED_VUS} VUs or ${MAX_UNVERIFIED_DURATION_SEC}s; target domain(s) [${targetHostnames.join(", ")}] must be verified on your Havoc organization.`,
      );
    }
  }

  const estimatedMicroUsd = computeCostMicroUsd(plan.vus * plan.maxDurationSec);

  return {
    ok: errors.length === 0,
    ...(errorCode ? { code: errorCode } : {}),
    errors,
    warnings,
    vus: plan.vus,
    durationSec: plan.maxDurationSec,
    explicitDuration: plan.explicitDuration,
    iterations: plan.iterations,
    targetHostnames,
    requiresVerifiedDomains,
    estimatedMicroUsd,
    estimatedUsd: microUsdToUsdString(estimatedMicroUsd),
    estimatedVuh: microUsdToVuh(estimatedMicroUsd),
  };
}
