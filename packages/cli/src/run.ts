import { basename } from "node:path";
import {
  CLI_EXIT_THRESHOLD_FAILED,
  CLI_EXIT_UNVERIFIED_DOMAIN_CAP,
  microUsdToUsdString,
  microUsdToVuh,
  type CustomMetricSummary,
  type TestRunRecord,
} from "@charpy/contracts";
import { Effect, Schedule } from "effect";
import {
  apiGetRunDetail,
  apiStartRun,
  streamRunUntilFinished,
  type HavocClientConfig,
} from "./client.js";
import { resolveClientConfig, type ParsedFlags } from "./flags.js";
import type { CliIo } from "./io.js";

export interface RunExitInput {
  status: "queued" | "running" | "completed" | "failed" | "stopped";
  stopReason: string | null;
  summary: { thresholdsPassed: boolean } | null;
}

export function exitCodeForRun(run: RunExitInput): number {
  if (run.stopReason === "unverified_domain_guard") {
    return CLI_EXIT_UNVERIFIED_DOMAIN_CAP;
  }
  if (
    run.stopReason === "threshold_failed" ||
    (run.status === "completed" && run.summary?.thresholdsPassed === false)
  ) {
    return CLI_EXIT_THRESHOLD_FAILED;
  }
  if (run.status === "completed") {
    return 0;
  }
  return 1;
}

function pollRunUntilFinished(config: HavocClientConfig, runId: string) {
  const isLocal = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?(\/|$)/i.test(config.apiUrl);
  const pollIntervalMs = isLocal ? 50 : 1_000;
  return apiGetRunDetail(config, runId).pipe(
    Effect.map(({ run }) => run),
    Effect.repeat({
      schedule: Schedule.spaced(pollIntervalMs),
      while: (run) => run.status === "queued" || run.status === "running",
    }),
  );
}

function watchRun(
  config: HavocClientConfig,
  started: TestRunRecord,
  flags: ParsedFlags,
  io: CliIo,
) {
  const poll = pollRunUntilFinished(config, started.id);
  if (!flags.watch) return poll;
  return streamRunUntilFinished(config, started.streamWsUrl, (ev) => {
    if (ev.type === "tick" && !flags.json) {
      const t = ev.tick;
      const sec = (t.elapsedMs / 1_000).toFixed(0).padStart(6);
      const vus = String(t.activeVus).padStart(5);
      const rps = t.rps.toFixed(1).padStart(10);
      const p50 = t.latency.p50Ms.toFixed(1).padStart(9);
      const p95 = t.latency.p95Ms.toFixed(1).padStart(9);
      const p99 = t.latency.p99Ms.toFixed(1).padStart(9);
      const errs = String(t.totalErrors).padStart(8);
      io.stdout(`${sec} ${vus} ${rps} ${p50} ${p95} ${p99} ${errs}\n`);
    }
  }).pipe(Effect.catch(() => poll));
}

function formatCustomMetricLine(name: string, metric: CustomMetricSummary): string {
  const unit = metric.isTime ? "ms" : "";
  switch (metric.type) {
    case "counter":
      return `  ${name}: count=${metric.count}${unit} (${metric.rate.toFixed(2)}/s)`;
    case "rate":
      return `  ${name}: ${(metric.rate * 100).toFixed(2)}% (${metric.passes}/${metric.passes + metric.fails})`;
    case "trend":
      return `  ${name}: min=${metric.min}${unit} avg=${metric.avg.toFixed(2)}${unit} p50=${metric.med}${unit} p95=${metric.p95}${unit} max=${metric.max}${unit} (n=${metric.count})`;
    case "gauge":
      return `  ${name}: value=${metric.value}${unit} (min=${metric.min}${unit}, max=${metric.max}${unit})`;
  }
}

export function startRun(
  filePath: string,
  source: string,
  flags: ParsedFlags,
  io: CliIo,
  protoFiles?: Record<string, string>,
) {
  return Effect.gen(function* () {
    const config = yield* resolveClientConfig(flags);
    const started = yield* apiStartRun(config, {
      script: source,
      scriptName: basename(filePath),
      vus: flags.vus,
      durationSec: flags.durationSec,
      iterations: flags.iterations,
      region: flags.region,
      env: flags.envVars,
      insecureSkipTlsVerify: flags.insecureSkipTlsVerify,
      ...(protoFiles ? { protoFiles } : {}),
    });

    if (!flags.json) {
      io.stdout(
        `Run ${started.id} started (${started.vus} VUs, ${started.maxDurationSec}s max, region ${started.region})\n`,
      );
      io.stdout("  t(s)   VUs      req/s    p50(ms)   p95(ms)   p99(ms)   errors\n");
    }

    const finalRun = yield* watchRun(config, started, flags, io);
    if (flags.json) {
      io.stdout(`${JSON.stringify(finalRun, null, 2)}\n`);
      return exitCodeForRun(finalRun);
    }

    const chargedMicro = finalRun.chargedMicroUsd ?? finalRun.heldMicroUsd;
    io.stdout(
      [
        "",
        `Status:   ${finalRun.status} (${finalRun.stopReason ?? "n/a"})`,
        ...(finalRun.errorMessage ? [`Error:    ${finalRun.errorMessage}`] : []),
        ...(finalRun.summary
          ? [
              `Requests: ${finalRun.summary.httpReqs + (finalRun.summary.grpcReqs ?? 0)} total (${finalRun.summary.rps.toFixed(1)} req/s, ${finalRun.summary.httpReqFailed + (finalRun.summary.grpcReqFailed ?? 0)} failed)`,
              ...(finalRun.summary.grpcReqs
                ? [
                    `gRPC:     ${finalRun.summary.grpcReqs} total (${finalRun.summary.grpcReqFailed ?? 0} failed${
                      finalRun.summary.grpcLatency
                        ? `, p50=${finalRun.summary.grpcLatency.p50Ms.toFixed(1)}ms p95=${finalRun.summary.grpcLatency.p95Ms.toFixed(1)}ms p99=${finalRun.summary.grpcLatency.p99Ms.toFixed(1)}ms`
                        : ""
                    })`,
                  ]
                : []),
              `Latency:  p50=${finalRun.summary.latency.p50Ms.toFixed(1)}ms p95=${finalRun.summary.latency.p95Ms.toFixed(1)}ms p99=${finalRun.summary.latency.p99Ms.toFixed(1)}ms`,
              `Checks:   ${finalRun.summary.checksPassed} passed, ${finalRun.summary.checksFailed} failed`,
              `Thresh:   ${finalRun.summary.thresholdsPassed ? "PASS" : `FAIL (${finalRun.summary.thresholdFailures.join(", ")})`}`,
              ...(finalRun.summary.customMetrics &&
              Object.keys(finalRun.summary.customMetrics).length > 0
                ? [
                    "Metrics:",
                    ...Object.entries(finalRun.summary.customMetrics).map(([name, metric]) =>
                      formatCustomMetricLine(name, metric),
                    ),
                  ]
                : []),
            ]
          : []),
        `Billed:   $${microUsdToUsdString(chargedMicro)} USD (${microUsdToVuh(chargedMicro)} VUh)`,
      ].join("\n") + "\n",
    );

    return exitCodeForRun(finalRun);
  });
}
