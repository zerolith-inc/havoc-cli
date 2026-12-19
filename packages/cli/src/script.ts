import { basename } from "node:path";
import { CLI_EXIT_UNVERIFIED_DOMAIN_CAP } from "@charpy/contracts";
import { Effect } from "effect";
import type { ParsedFlags } from "./flags.js";
import type { CliIo } from "./io.js";
import { bundleScript } from "./modules.js";
import { preflightFailure, preflightScript } from "./preflight.js";
import { bundleLocalProtoFiles } from "./proto.js";
import { startRun } from "./run.js";

export function scriptCommand(cmd: "check" | "run", flags: ParsedFlags, io: CliIo) {
  return Effect.gen(function* () {
    const filePath = flags.positionals[1];
    if (!filePath) {
      io.stderr(`Error: Provide a script file path: havoc ${cmd} <script.js|ts>\n`);
      return 1;
    }
    const overrides = {
      scriptName: basename(filePath).trim(),
      vus: flags.vus,
      durationSec: flags.durationSec,
      iterations: flags.iterations,
      env: flags.envVars,
    };
    const { source, report } = yield* Effect.tryPromise((signal) =>
      bundleScript(filePath, signal),
    ).pipe(
      Effect.match({
        onSuccess: (script) => ({ source: script, report: preflightScript(script, overrides) }),
        onFailure: ({ cause }) => ({
          source: "",
          report: preflightFailure(
            overrides,
            cause instanceof Error ? cause.message : String(cause),
          ),
        }),
      }),
    );
    let protoFiles: Record<string, string> | undefined;
    if (report.ok) {
      const bundled = yield* Effect.tryPromise(() =>
        bundleLocalProtoFiles(filePath, source, flags.envVars),
      );
      if (!bundled.ok) {
        report.ok = false;
        report.code = "validation_error";
        report.errors.push(bundled.error);
      } else {
        protoFiles = bundled.protoFiles;
      }
    }
    if (cmd === "run" && report.ok) return yield* startRun(filePath, source, flags, io, protoFiles);
    const failCode =
      report.code === "unverified_domain_cap_exceeded" ? CLI_EXIT_UNVERIFIED_DOMAIN_CAP : 1;

    if (cmd === "check" && flags.json) {
      io.stdout(`${JSON.stringify(report, null, 2)}\n`);
      return report.ok ? 0 : failCode;
    }

    if (!report.ok) {
      for (const err of report.errors) {
        io.stderr(`${cmd === "run" ? "Preflight error" : "Error"}: ${err}\n`);
      }
      return failCode;
    }

    io.stdout(
      [
        `Preflight OK: ${basename(filePath)}`,
        `  VUs:          ${report.vus}`,
        `  Duration:     ${report.durationSec}s${report.explicitDuration ? "" : " (safety ceiling)"}`,
        ...(report.iterations !== null ? [`  Iterations:   ${report.iterations}`] : []),
        `  Targets:      ${report.targetHostnames.join(", ") || "(dynamic)"}`,
        `  Est. Cost:    $${report.estimatedUsd} USD (${report.estimatedVuh} VUh)`,
        ...report.warnings.map((w) => `  Warning:      ${w}`),
        "",
      ].join("\n"),
    );
    return 0;
  });
}
