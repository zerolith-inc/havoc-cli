import { expect, test } from "vitest";
import { analyzeK6Script } from "../src/preflight.js";

const analyze = (options: string) =>
  analyzeK6Script(`export const options = ${options}; export default function () {}`, {
    env: { VUS: "+2", ITERS: "05", DATE: "2026-12-15" },
  });
test("k6 accepts base-ten integer strings from the environment", () => {
  expect(analyze("{vus:__ENV.VUS,iterations:__ENV.ITERS}")).toMatchObject({
    ok: true,
    scriptVus: 2,
    scriptIterations: 5,
  });
  expect(analyze("{stages:[{target:__ENV.VUS,duration:'1s'}]}")).toMatchObject({
    ok: true,
    scriptVus: 2,
  });
});
test("string comparisons in options use JavaScript ordering", () => {
  expect(analyze("{iterations:__ENV.DATE >= '2026-12-01' ? 10 : 1}")).toMatchObject({
    ok: true,
    scriptIterations: 10,
  });
});
test("never schedule stale counts after assigning options at init", () => {
  expect(
    analyze("{iterations:1}; if(__ENV.ITERS) options.iterations=Number(__ENV.ITERS)"),
  ).toMatchObject({ ok: true, scriptIterations: 5 });
});
