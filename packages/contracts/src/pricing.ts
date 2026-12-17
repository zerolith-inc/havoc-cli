import type { StageSchedulePlan } from "./preflight/plan.js";

export const MICRO_USD_PER_USD = 1_000_000 as const;
export const PRICE_MICRO_USD_PER_VUH = 3_000 as const; // $0.003 / VUh
export const PRO_MONTHLY_USD = 29 as const;
export const PRO_INCLUDED_VUH = 25_000 as const;
export const PRO_OVERAGE_MICRO_USD_PER_VUH = 2_000 as const; // $0.002 / VUh
export const FREE_SIGNUP_CREDIT_MICRO_USD = 1_000_000 as const; // $1.00 = 333.33 VUh
export const SECONDS_PER_HOUR = 3_600 as const;
export const MIN_BILLABLE_DURATION_SEC = 1 as const;

export function priceMicroUsdPerVuhForPlan(plan: "free" | "pro"): number {
  return plan === "pro" ? PRO_OVERAGE_MICRO_USD_PER_VUH : PRICE_MICRO_USD_PER_VUH;
}

/** Exact integer ceiling reserve/charge calculation: ceil((vuSeconds * rateMicroUsdPerVuh) / 3600). */
export function computeCostMicroUsd(
  vuSeconds: number,
  rateMicroUsdPerVuh: number = PRICE_MICRO_USD_PER_VUH,
): number {
  if (vuSeconds <= 0) return 0;
  return Math.max(1, Math.ceil((vuSeconds * rateMicroUsdPerVuh) / SECONDS_PER_HOUR));
}

function gcdBigInt(a: bigint, b: bigint): bigint {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y !== 0n) {
    const r = x % y;
    x = y;
    y = r;
  }
  return x === 0n ? 1n : x;
}

/**
 * Exact ceiling integral of a piecewise-linear clamped stage VU schedule over `[0, elapsedMs]`,
 * returning integer VU-seconds.
 */
export function integrateStageVuSeconds(schedule: StageSchedulePlan, elapsedMs: number): number {
  if (!Number.isFinite(elapsedMs) || elapsedMs <= 0) return 0;
  let rem = BigInt(Math.trunc(elapsedMs)) * 1_000_000n;
  if (rem <= 0n) return 0;

  const maxVus = BigInt(Math.max(0, Math.trunc(schedule.maxVus)));
  if (maxVus === 0n) return 0;

  let prev = BigInt(Math.max(0, Math.trunc(schedule.initialVus)));
  let totalNum = 0n;
  let totalDen = 1n;

  const addFraction = (num: bigint, den: bigint) => {
    if (num <= 0n || den <= 0n) return;
    const g = gcdBigInt(num, den);
    const n = num / g;
    const d = den / g;
    const g2 = gcdBigInt(totalDen, d);
    const nextDen = (totalDen / g2) * d;
    const nextNum = totalNum * (d / g2) + n * (totalDen / g2);
    const g3 = gcdBigInt(nextNum, nextDen);
    totalNum = nextNum / g3;
    totalDen = nextDen / g3;
  };

  for (const stage of schedule.stages) {
    if (rem <= 0n) break;
    const d = BigInt(Math.max(0, Math.trunc(stage.durationNs)));
    const target = BigInt(Math.max(0, Math.trunc(stage.target)));
    if (d === 0n) {
      prev = target;
      continue;
    }

    const t = rem < d ? rem : d;
    const a = prev;
    const b = target;

    if (a === b) {
      const clamped = a < maxVus ? a : maxVus;
      addFraction(clamped * t, 1n);
    } else if (a < b) {
      const diff = b - a;
      if (a >= maxVus) {
        addFraction(maxVus * t, 1n);
      } else if (a * d + diff * t <= maxVus * d) {
        if (t === d) {
          addFraction((a + b) * d, 2n);
        } else {
          addFraction(2n * a * d * t + diff * t * t, 2n * d);
        }
      } else {
        const gap = maxVus - a;
        addFraction(2n * maxVus * t * diff - gap * gap * d, 2n * diff);
      }
    } else {
      const diff = a - b;
      if (a * d - diff * t >= maxVus * d) {
        addFraction(maxVus * t, 1n);
      } else if (a <= maxVus) {
        if (t === d) {
          addFraction((a + b) * d, 2n);
        } else {
          addFraction(2n * a * d * t - diff * t * t, 2n * d);
        }
      } else {
        const excess = t * diff - d * (a - maxVus);
        addFraction(2n * maxVus * t * d * diff - excess * excess, 2n * d * diff);
      }
    }

    rem -= t;
    prev = target;
  }

  if (totalNum <= 0n) return 0;
  const vuSecDen = totalDen * 1_000_000_000n;
  return Number((totalNum + vuSecDen - 1n) / vuSecDen);
}

export function microUsdToUsdString(microUsd: number): string {
  return (microUsd / MICRO_USD_PER_USD).toFixed(4);
}

export function microUsdToVuh(
  microUsd: number,
  rateMicroUsdPerVuh: number = PRICE_MICRO_USD_PER_VUH,
): number {
  return Number((microUsd / rateMicroUsdPerVuh).toFixed(2));
}
