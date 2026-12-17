import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { analyzeK6Script, resolveRunExecutionPlan } from "@charpy/contracts";
import { expect, test } from "vitest";
import { preflightScript } from "../src/preflight.js";

interface Stage {
  durationMs: number;
  target: number;
}

interface Options {
  vus: number | null;
  durationSec: number | null;
  iterations: number | null;
  stages: Stage[];
}

interface Plan {
  executor: string;
  vus: number;
  startVus: number | null;
  durationSec: number | null;
  durationMs: number | null;
  explicitDuration: boolean;
  durationOverride: boolean;
  iterations: number | null;
}

interface Case {
  name: string;
  script: Options;
  cli: Options;
  plan: Plan | null;
}

const dir = process.env.CHARPY_LEAN_CASES;

test.runIf(dir)(
  "Lean, official k6 and Charpy agree on execution shortcuts",
  { timeout: 60_000 },
  () => {
    const cases: Case[] = JSON.parse(readFileSync(join(dir!, "Options.json"), "utf8"));
    expect(cases).toHaveLength(90);
    for (const { name, script, cli, plan } of cases) {
      const options = {
        vus: script.vus ?? undefined,
        stages:
          script.stages.length > 0
            ? script.stages.map((st) => ({ duration: `${st.durationMs}ms`, target: st.target }))
            : undefined,
        duration: script.durationSec ? `${script.durationSec}s` : undefined,
        iterations: script.iterations ?? undefined,
      };
      const source = `export const options = ${JSON.stringify(options)}; export default function () {}`;
      const args = ["run", "--quiet", "--no-usage-report", "--log-format", "raw"];
      if (cli.vus) args.push("--vus", String(cli.vus));
      if (cli.iterations) args.push("--iterations", String(cli.iterations));
      if (cli.durationSec) args.push("--duration", `${cli.durationSec}s`);
      // Inspect the final executor in setup before any iterations or network traffic.
      const k6 = spawnSync(process.env.K6_BIN ?? "k6", [...args, "-"], {
        input: `import exec from "k6/execution";
        ${source}
        export function setup() {
          console.log(JSON.stringify(exec.test.options.scenarios.default));
          exec.test.abort("inspected");
        }`,
        encoding: "utf8",
        timeout: 5000,
      });
      const actual = preflightScript(source, {
        vus: cli.vus ?? undefined,
        iterations: cli.iterations ?? undefined,
        durationSec: cli.durationSec ?? undefined,
      });
      if (plan === null) {
        expect(k6.status, name).toBe(104);
        const isStageConflict =
          script.stages.length > 0 &&
          cli.durationSec === null &&
          cli.iterations === null &&
          (script.durationSec !== null || script.iterations !== null);
        expect(k6.stderr, name).toContain(
          isStageConflict
            ? "options simultaneously is not allowed"
            : "can't be less than the number of VUs",
        );
        expect(actual, name).toMatchObject({ ok: false, code: "validation_error" });
        continue;
      }
      expect(k6.status, name + k6.stderr).toBe(108);
      const scenario = JSON.parse(k6.stderr.split("\n")[0]!);
      expect(scenario.executor, name).toBe(plan.executor);
      if (plan.executor === "ramping-vus") {
        expect(scenario.startVUs ?? null, name).toBe(plan.startVus);
        expect(scenario.stages, name).toHaveLength(script.stages.length);
      } else {
        expect(scenario.vus ?? 1, name).toBe(plan.vus);
        expect(scenario.stages, name).toBeUndefined();
        expect(
          scenario.iterations ?? (scenario.executor === "per-vu-iterations" ? 1 : null),
          name,
        ).toBe(plan.iterations);
        expect(scenario.duration ?? scenario.maxDuration ?? null, name).toBe(
          plan.durationSec ? `${plan.durationSec}s` : null,
        );
      }
      expect(actual, name).toMatchObject({
        ok: true,
        vus: plan.vus,
        iterations: plan.iterations,
        explicitDuration: plan.explicitDuration,
        ...(plan.durationSec !== null ? { durationSec: plan.durationSec } : {}),
      });
      const analyzed = analyzeK6Script(source, {
        overrides: {
          iterations: cli.iterations ?? undefined,
          durationSec: cli.durationSec ?? undefined,
        },
      });
      expect(analyzed.ok, name).toBe(true);
      if (analyzed.ok) {
        const resolved = resolveRunExecutionPlan(analyzed, {
          vus: cli.vus ?? undefined,
          iterations: cli.iterations ?? undefined,
          durationSec: cli.durationSec ?? undefined,
        });
        expect(resolved.stageSchedule, name).toEqual(
          plan.executor === "ramping-vus"
            ? {
                initialVus: plan.startVus ?? 0,
                maxVus: plan.vus,
                stages: script.stages.map(({ durationMs, target }) => ({
                  durationNs: durationMs * 1_000_000,
                  target,
                })),
              }
            : null,
        );
        expect(resolved, name).toMatchObject({
          vus: plan.vus,
          startVus: plan.startVus,
          explicitDuration: plan.explicitDuration,
          durationOverride: plan.durationOverride,
          iterations: plan.iterations,
          ...(plan.durationSec !== null ? { maxDurationSec: plan.durationSec } : {}),
        });
      }
    }
  },
);

interface ArrivalRateSpec {
  rejectedScenarios: Array<{ executor: string; charpyAccepted: boolean }>;
}

interface RampingSpec {
  conflicts: Array<{
    name: string;
    hasStages: boolean;
    hasDuration: boolean;
    hasIterations: boolean;
    valid: boolean;
  }>;
}

test.runIf(dir)(
  "Lean and Charpy preflight reject unsupported scenarios and conflicting stage shortcuts",
  () => {
    const arrivalSpec: ArrivalRateSpec = JSON.parse(
      readFileSync(join(dir!, "ArrivalRate.json"), "utf8"),
    );
    expect(arrivalSpec.rejectedScenarios.length).toBeGreaterThan(0);

    const scenarioConfigs: Record<string, string> = {
      "constant-arrival-rate":
        "{ executor: 'constant-arrival-rate', rate: 10, timeUnit: '1s', duration: '5s', preAllocatedVUs: 2 }",
      "ramping-arrival-rate":
        "{ executor: 'ramping-arrival-rate', startRate: 2, timeUnit: '1s', preAllocatedVUs: 2, stages: [{ duration: '5s', target: 10 }] }",
      "constant-vus": "{ executor: 'constant-vus', vus: 2, duration: '5s' }",
      "ramping-vus":
        "{ executor: 'ramping-vus', startVUs: 1, stages: [{ duration: '5s', target: 4 }] }",
      "shared-iterations": "{ executor: 'shared-iterations', vus: 2, iterations: 4 }",
      "per-vu-iterations": "{ executor: 'per-vu-iterations', vus: 2, iterations: 2 }",
      "externally-controlled": "{ executor: 'externally-controlled', vus: 2, duration: '5s' }",
    };

    for (const { executor, charpyAccepted } of arrivalSpec.rejectedScenarios) {
      expect(charpyAccepted, executor).toBe(false);
      const cfg = scenarioConfigs[executor];
      expect(cfg, `missing fixture for ${executor}`).toBeDefined();
      const source = `export const options = { scenarios: { s: ${cfg} } }; export default function () {}`;
      const actual = preflightScript(source);
      expect(actual, executor).toMatchObject({ ok: false, code: "validation_error" });
      expect(actual.errors.join(" ").toLowerCase(), executor).toContain("scenarios");
    }

    const rampingSpec: RampingSpec = JSON.parse(readFileSync(join(dir!, "Ramping.json"), "utf8"));
    for (const c of rampingSpec.conflicts) {
      const fields: string[] = [];
      if (c.hasStages) fields.push("stages: [{ duration: '1s', target: 2 }]");
      if (c.hasDuration) fields.push("duration: '1s'");
      if (c.hasIterations) fields.push("iterations: 2");
      const source = `export const options = { ${fields.join(", ")} }; export default function () {}`;
      const actual = preflightScript(source);
      if (c.valid) {
        expect(actual.ok, c.name).toBe(true);
      } else {
        expect(actual, c.name).toMatchObject({ ok: false, code: "validation_error" });
      }
    }
  },
);
