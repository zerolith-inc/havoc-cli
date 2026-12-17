import { MAX_UNVERIFIED_VUS, MAX_UNVERIFIED_DURATION_SEC, MAX_VERIFIED_VUS } from "../limits.js";
import { isHostnameVerified } from "./hosts.js";
import { type AnalyzedK6Script } from "./analyze.js";
import { type ScriptStage } from "./options.js";

export interface StageSchedulePlan {
  initialVus: number;
  maxVus: number;
  stages: ScriptStage[];
}

export interface resolvedRunPlan {
  vus: number;
  startVus: number | null;
  maxDurationSec: number;
  explicitDuration: boolean;
  durationOverride: boolean;
  iterations: number | null;
  stageSchedule: StageSchedulePlan | null;
}

/**
 * Resolves effective `(vus, startVus, maxDurationSec, explicitDuration, durationOverride, iterations)`
 * from CLI/API overrides and analyzed script `options`, preserving k6 stages, fixed-iteration, and
 * default 1-iteration behavior.
 */
export function resolveRunExecutionPlan(
  analyzed: Pick<
    AnalyzedK6Script,
    | "scriptVus"
    | "explicitVus"
    | "stagePeakVus"
    | "scriptDurationSec"
    | "scriptIterations"
    | "hasStages"
    | "stages"
  >,
  overrides: { vus?: number; durationSec?: number; maxDurationSec?: number; iterations?: number },
): resolvedRunPlan {
  const capDuration = (resolvedSec: number): number =>
    overrides.maxDurationSec !== undefined
      ? Math.min(resolvedSec, overrides.maxDurationSec)
      : resolvedSec;

  // Explicit --duration or --iterations discards script stages (and any peak inferred from targets).
  if (overrides.durationSec !== undefined) {
    const vus = overrides.vus ?? analyzed.explicitVus ?? 1;
    // Explicit duration override clears script fixed-iteration count unless overrides.iterations was also set
    return {
      vus,
      startVus: null,
      stageSchedule: null,
      maxDurationSec: capDuration(overrides.durationSec),
      explicitDuration: true,
      durationOverride: true,
      iterations: overrides.iterations ?? null,
    };
  }

  if (overrides.iterations !== undefined) {
    const vus = overrides.vus ?? analyzed.explicitVus ?? 1;
    return {
      vus,
      startVus: null,
      stageSchedule: null,
      maxDurationSec: overrides.maxDurationSec ?? MAX_UNVERIFIED_DURATION_SEC,
      explicitDuration: false,
      durationOverride: false,
      iterations: overrides.iterations,
    };
  }

  if (analyzed.hasStages) {
    const startVus = overrides.vus ?? analyzed.explicitVus;
    const initialVus = startVus ?? 0;
    const stagePeak = analyzed.stagePeakVus ?? analyzed.scriptVus ?? 0;
    const vus = Math.max(1, initialVus, stagePeak);
    return {
      vus,
      stageSchedule: { initialVus, maxVus: vus, stages: analyzed.stages },
      startVus,
      maxDurationSec: capDuration(analyzed.scriptDurationSec ?? 10),
      explicitDuration: true,
      durationOverride: false,
      iterations: null,
    };
  }

  const vus = overrides.vus ?? analyzed.explicitVus ?? 1;

  if (analyzed.scriptDurationSec !== null) {
    return {
      vus,
      startVus: null,
      stageSchedule: null,
      maxDurationSec: capDuration(analyzed.scriptDurationSec),
      explicitDuration: true,
      durationOverride: false,
      iterations: analyzed.scriptIterations,
    };
  }

  if (analyzed.scriptIterations !== null) {
    // Fixed-iteration script without explicit duration: give generous safety ceiling (60s if <=25 VUs, else 600s)
    const ceiling = vus <= MAX_UNVERIFIED_VUS ? MAX_UNVERIFIED_DURATION_SEC : 600;
    return {
      vus,
      startVus: null,
      stageSchedule: null,
      maxDurationSec: overrides.maxDurationSec ?? ceiling,
      explicitDuration: false,
      durationOverride: false,
      iterations: analyzed.scriptIterations,
    };
  }

  // A Console run without a script schedule uses its time limit. With only vus, k6 runs one iteration per VU.
  return {
    vus,
    startVus: null,
    stageSchedule: null,
    maxDurationSec: overrides.maxDurationSec ?? 30,
    explicitDuration: overrides.maxDurationSec !== undefined,
    durationOverride: false,
    iterations: overrides.maxDurationSec === undefined ? vus : null,
  };
}

export function iterationCountError({ iterations, vus }: resolvedRunPlan): string | null {
  return iterations !== null && iterations < vus
    ? `Iterations (${iterations}) must be at least the number of VUs (${vus}).`
    : null;
}

export function evaluateDomainVerificationCap(params: {
  vus: number;
  maxDurationSec: number;
  targetHostnames: readonly string[];
  hasUnresolvedDynamicUrl: boolean;
  verifiedDomains: readonly string[];
}): { allowed: true } | { allowed: false; unverifiedHostnames: string[]; message: string } {
  const unverified = params.targetHostnames.filter(
    (h) => !isHostnameVerified(h, params.verifiedDomains),
  );
  const hasUnverifiedTarget =
    params.targetHostnames.length === 0 || params.hasUnresolvedDynamicUrl || unverified.length > 0;

  if (!hasUnverifiedTarget) {
    return { allowed: true };
  }

  const exceedsVus = params.vus > MAX_UNVERIFIED_VUS;
  const exceedsDuration = params.maxDurationSec > MAX_UNVERIFIED_DURATION_SEC;

  if (!exceedsVus && !exceedsDuration) {
    return { allowed: true };
  }

  const reason =
    unverified.length > 0
      ? `Unverified target domain(s): ${unverified.join(", ")}.`
      : "Dynamic or undetected target URLs cannot be pre-verified.";

  return {
    allowed: false,
    unverifiedHostnames: unverified,
    message: `${reason} Unverified targets are capped at ${MAX_UNVERIFIED_VUS} VUs and ${MAX_UNVERIFIED_DURATION_SEC}s. Verify domain ownership to unlock up to ${MAX_VERIFIED_VUS.toLocaleString()} VUs.`,
  };
}
