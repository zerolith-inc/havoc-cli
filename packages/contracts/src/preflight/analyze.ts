import * as Result from "effect/Result";
import { MAX_SCRIPT_BYTES } from "../limits.js";
import { checkUnsupportedGrpc } from "./grpc-unsupported.js";
import { hasWildcardRebindSuffix } from "./hosts.js";
import { readModule } from "./module.js";
import { parseScript } from "./parser.js";
import { readOptions, type ScriptStage } from "./options.js";
import { readTargets } from "./targets.js";

export interface AnalyzedK6Script {
  ok: true;
  transpiledJs: string;
  scriptVus: number | null;
  explicitVus: number | null;
  stagePeakVus: number | null;
  scriptDurationSec: number | null;
  scriptIterations: number | null;
  hasStages: boolean;
  stages: ScriptStage[];
  targetHostnames: string[];
  hasUnresolvedDynamicUrl: boolean;
}

export interface AnalyzedK6ScriptError {
  ok: false;
  code: "script_compile_error" | "ssrf_blocked_target" | "validation_error";
  message: string;
  targetHostnames?: string[];
}

function failure(code: AnalyzedK6ScriptError["code"]) {
  return (message: string): AnalyzedK6ScriptError => ({ ok: false, code, message });
}

/**
 * Pure-JS TypeScript + ES2023 AST preflight analyzer for k6 scripts (`sucrase` + `acorn`).
 * Correctly handles RegExp literals, TypeScript type annotations on `export const options: Options = {...}`,
 * `__ENV` and `const` option expressions, compound durations (`"1m30s"`), `stages`,
 * and request-site URL extraction (ignoring headers/body URLs).
 */
export function analyzeK6Script(
  script: string,
  opts?: {
    scriptName?: string;
    env?: Record<string, string>;
    overrides?: { durationSec?: number; iterations?: number };
  },
): AnalyzedK6Script | AnalyzedK6ScriptError {
  if (!script || !script.trim()) {
    return { ok: false, code: "script_compile_error", message: "Script is empty" };
  }
  const byteLen = new TextEncoder().encode(script).byteLength;
  if (byteLen > MAX_SCRIPT_BYTES) {
    return {
      ok: false,
      code: "validation_error",
      message: `Script exceeds maximum size of ${MAX_SCRIPT_BYTES} bytes`,
    };
  }

  const analysis = Result.gen(function* () {
    const compileError = failure("script_compile_error");
    const { transpiledJs, ast } = yield* Result.mapError(
      parseScript(script, opts?.scriptName),
      compileError,
    );
    const module = readModule(ast, opts?.env ?? {});
    if (!module.hasDefaultExport) {
      return yield* Result.fail(
        compileError("k6 script must declare an `export default function` entrypoint"),
      );
    }
    const hasScheduleOverride =
      opts?.overrides?.durationSec !== undefined || opts?.overrides?.iterations !== undefined;
    const options = yield* Result.mapError(
      readOptions(module, { hasScheduleOverride }),
      failure("validation_error"),
    );
    const targets = yield* Result.mapError(readTargets(module), (err): AnalyzedK6ScriptError => ({
      ok: false,
      code: err.code,
      message: err.message,
    }));
    const blocked = targets.targetHostnames.find(hasWildcardRebindSuffix);
    if (blocked) {
      return yield* Result.fail({
        ok: false,
        code: "ssrf_blocked_target",
        message: `Blocked wildcard loopback domain '${blocked}'`,
        targetHostnames: targets.targetHostnames,
      } satisfies AnalyzedK6ScriptError);
    }
    yield* Result.mapError(checkUnsupportedGrpc(module), failure("validation_error"));
    return { ok: true, transpiledJs, ...options, ...targets } satisfies AnalyzedK6Script;
  });
  return Result.merge(analysis);
}
