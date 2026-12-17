import * as Result from "effect/Result";
import type { ScriptModule } from "./module.js";
import type { StaticPrimitive } from "./scope.js";
import {
  evalStaticValue,
  resolveStaticObjectProps,
  resolveStaticArrayElements,
} from "./evaluator.js";
import { optionProperties, type ScopedNode } from "./option-properties.js";
import { validateStaticThresholds } from "./thresholds.js";
import { parseK6DurationToNs, parseK6DurationToSec } from "./duration.js";
import { MAX_VERIFIED_DURATION_SEC, MAX_VERIFIED_VUS } from "../limits.js";

export interface ScriptStage {
  durationNs: number;
  target: number;
}

function integerOption(value: StaticPrimitive): number {
  if (typeof value === "number") return value;
  return typeof value === "string" && /^\+?\d+$/.test(value) ? Number(value) : NaN;
}

function readStages(stagesProp: ScopedNode | undefined, env: ScriptModule["env"]) {
  const stages: ScriptStage[] = [];
  let hasStages = false;
  let stageTotalNs = 0;
  let stageTotalSec = 0;
  let stagePeakVus = 0;
  if (stagesProp) {
    const stagesVal = evalStaticValue(stagesProp.node, stagesProp.scope, env);
    const isNullish =
      stagesVal.kind === "primitive" && (stagesVal.value === null || stagesVal.value === undefined);
    if (isNullish) {
      return Result.succeed({ hasStages, stageTotalSec, stagePeakVus, stages });
    }
    if (stagesVal.kind !== "node" || stagesVal.node.type !== "ArrayExpression") {
      return Result.fail(
        "Unsupported dynamic expression for options.stages; use a static array of stage objects",
      );
    }
    const stagesArr = resolveStaticArrayElements(stagesVal.node, stagesVal.scope, env, 0);
    if (!stagesArr.ok) {
      return Result.fail(`Unsupported options.stages entry (${stagesArr.reason})`);
    }
    if (stagesArr.elements.length > 0) {
      hasStages = true;
    }
    for (const elem of stagesArr.elements) {
      const elemVal = evalStaticValue(elem.node, elem.scope, env);
      if (elemVal.kind !== "node" || elemVal.node.type !== "ObjectExpression") {
        return Result.fail(
          "Each entry in options.stages must be a statically analyzable stage object",
        );
      }
      const stageProps = resolveStaticObjectProps(elemVal.node, elemVal.scope, env, 0);
      if (!stageProps.ok) {
        return Result.fail(`Unsupported property in options.stages entry (${stageProps.reason})`);
      }

      const sDurProp = stageProps.props.get("duration");
      if (!sDurProp) {
        return Result.fail("Each stage in options.stages must define a valid duration");
      }
      const sDurVal = evalStaticValue(sDurProp.node, sDurProp.scope, env);
      if (sDurVal.kind !== "primitive" || typeof sDurVal.value !== "string") {
        return Result.fail("Stage duration must resolve to a valid k6 duration string");
      }
      const ns = parseK6DurationToNs(sDurVal.value, { allowZero: true });
      if (ns === null) {
        return Result.fail(`Invalid stage duration '${sDurVal.value}'`);
      }
      stageTotalNs += ns;

      const sTargetProp = stageProps.props.get("target");
      if (!sTargetProp) {
        return Result.fail("Each stage in options.stages must define a valid numeric target");
      }
      const sTargetVal = evalStaticValue(sTargetProp.node, sTargetProp.scope, env);
      if (sTargetVal.kind !== "primitive") {
        return Result.fail(
          "Unsupported dynamic expression for stage target; use a static integer, const, or __ENV expression",
        );
      }
      const count = integerOption(sTargetVal.value);
      if (!Number.isSafeInteger(count) || count < 0) {
        return Result.fail("Stage target must be a non-negative integer");
      }
      stages.push({ durationNs: ns, target: count });
      if (count > stagePeakVus) {
        stagePeakVus = count;
      }
    }
    if (hasStages) {
      if (stageTotalNs <= 0) {
        return Result.fail("Total stages duration must be greater than 0s");
      }
      stageTotalSec = Math.ceil(stageTotalNs / 1_000_000_000);
      if (stageTotalSec > MAX_VERIFIED_DURATION_SEC) {
        return Result.fail(
          `Total stages duration (${stageTotalSec}s) exceeds max ${MAX_VERIFIED_DURATION_SEC}s`,
        );
      }
      if (stagePeakVus > MAX_VERIFIED_VUS) {
        return Result.fail(
          `Peak stage target (${stagePeakVus}) exceeds max ${MAX_VERIFIED_VUS} VUs`,
        );
      }
    }
  }
  return Result.succeed({ hasStages, stageTotalSec, stagePeakVus, stages });
}

export function readOptions(script: ScriptModule, config?: { hasScheduleOverride?: boolean }) {
  return Result.gen(function* () {
    const { env } = script;
    const { props, mutatedNodes } = yield* optionProperties(script);
    let explicitVus: number | null = null;
    let explicitDurationSec: number | null = null;
    let scriptIterations: number | null = null;
    const vusProp = props.get("vus");
    if (vusProp) {
      const vusVal = evalStaticValue(vusProp.node, vusProp.scope, env);
      if (vusVal.kind !== "primitive") {
        return yield* Result.fail(
          "Unsupported dynamic expression for options.vus; use a static number, const, or __ENV expression",
        );
      }
      const count = integerOption(vusVal.value);
      if (!Number.isSafeInteger(count) || count < 1 || count > MAX_VERIFIED_VUS) {
        return yield* Result.fail(
          `options.vus must be an integer between 1 and ${MAX_VERIFIED_VUS}`,
        );
      }
      explicitVus = count;
    }

    const iterProp = props.get("iterations");
    if (iterProp) {
      const iterVal = evalStaticValue(iterProp.node, iterProp.scope, env);
      if (iterVal.kind !== "primitive") {
        return yield* Result.fail(
          "Unsupported dynamic expression for options.iterations; use a static integer, const, or __ENV expression",
        );
      }
      const count = integerOption(iterVal.value);
      if (!Number.isSafeInteger(count) || count < 1) {
        return yield* Result.fail("options.iterations must be a positive integer");
      }
      scriptIterations = count;
    }

    const durProp = props.get("duration");
    if (durProp) {
      const durVal = evalStaticValue(durProp.node, durProp.scope, env);
      if (durVal.kind !== "primitive") {
        return yield* Result.fail(
          "Unsupported dynamic expression for options.duration; use a static duration string, const, or __ENV expression",
        );
      }
      if (typeof durVal.value !== "string") {
        return yield* Result.fail(
          `options.duration must resolve to a valid k6 duration string (max ${MAX_VERIFIED_DURATION_SEC}s)`,
        );
      }
      const sec = parseK6DurationToSec(durVal.value);
      if (sec === null || sec > MAX_VERIFIED_DURATION_SEC) {
        return yield* Result.fail(
          `Invalid or out-of-range options.duration '${durVal.value}' (max ${MAX_VERIFIED_DURATION_SEC}s)`,
        );
      }
      explicitDurationSec = sec;
    }

    const scenariosProp = props.get("scenarios");
    if (scenariosProp) {
      const scenariosVal = evalStaticValue(scenariosProp.node, scenariosProp.scope, env);
      const isNullish =
        scenariosVal.kind === "primitive" &&
        (scenariosVal.value === null || scenariosVal.value === undefined);
      if (!isNullish) {
        return yield* Result.fail(
          "options.scenarios is not supported; use top-level vus, duration, iterations, or stages instead",
        );
      }
    }

    yield* validateStaticThresholds(props.get("thresholds"), env, mutatedNodes);

    const { hasStages, stageTotalSec, stagePeakVus, stages } = yield* readStages(
      props.get("stages"),
      env,
    );
    if (!config?.hasScheduleOverride) {
      if (hasStages && explicitDurationSec !== null) {
        return yield* Result.fail(
          "using `duration` and `stages` options simultaneously is not allowed",
        );
      }
      if (hasStages && scriptIterations !== null) {
        return yield* Result.fail(
          "using `iterations` and `stages` options simultaneously is not allowed",
        );
      }
    }
    const scriptDurationSec = stageTotalSec > 0 ? stageTotalSec : explicitDurationSec;
    const scriptVus =
      explicitVus !== null || stagePeakVus > 0 ? Math.max(explicitVus ?? 0, stagePeakVus) : null;

    return {
      scriptVus,
      explicitVus,
      stagePeakVus: hasStages ? stagePeakVus : null,
      scriptDurationSec,
      scriptIterations,
      hasStages,
      stages,
    };
  });
}
