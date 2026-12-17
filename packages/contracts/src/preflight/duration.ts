const NS_PER_MS = 1_000_000;
const NS_PER_SEC = 1_000_000_000;
const MAX_K6_DURATION_NS = 86_400 * NS_PER_SEC;

/**
 * Parses compound k6 durations ("0s", "500ms", "30s", "1m30s", "1h2m10s") into exact integer nanoseconds.
 * Returns null if malformed, negative, exceeding 86,400s, or zero when `allowZero` is false.
 */
export function parseK6DurationToNs(raw: string, opts?: { allowZero?: boolean }): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const tokenRe = /(\d+(?:\.\d+)?)(ms|s|m|h)/g;
  let totalNs = 0;
  let lastIndex = 0;
  let matched = false;
  for (const m of trimmed.matchAll(tokenRe)) {
    if (m.index !== lastIndex) return null;
    const val = Number(m[1]);
    const unit = m[2];
    if (!Number.isFinite(val) || val < 0) return null;
    let unitNs = NS_PER_SEC;
    if (unit === "ms") unitNs = NS_PER_MS;
    else if (unit === "m") unitNs = 60 * NS_PER_SEC;
    else if (unit === "h") unitNs = 3_600 * NS_PER_SEC;
    let segNs = Math.round(val * unitNs);
    if (val > 0 && segNs === 0) segNs = 1;
    if (!Number.isFinite(segNs) || segNs > MAX_K6_DURATION_NS) return null;
    totalNs += segNs;
    if (!Number.isFinite(totalNs) || totalNs > MAX_K6_DURATION_NS) return null;
    lastIndex = (m.index ?? 0) + m[0].length;
    matched = true;
  }
  if (!matched || lastIndex !== trimmed.length || !Number.isFinite(totalNs)) {
    return null;
  }
  if (!opts?.allowZero && totalNs <= 0) {
    return null;
  }
  return totalNs;
}

/** Parses compound k6 durations ("500ms", "30s", "1m30s", "1h2m10s") into positive integer seconds (ceiling). */
export function parseK6DurationToSec(raw: string): number | null {
  const ns = parseK6DurationToNs(raw, { allowZero: false });
  if (ns === null) return null;
  const ceilSec = Math.max(1, Math.ceil(ns / NS_PER_SEC));
  if (ceilSec > 86_400) return null;
  return ceilSec;
}
