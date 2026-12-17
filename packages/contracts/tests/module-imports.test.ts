import { expect, test } from "vitest";
import { analyzeK6Script } from "../src/preflight.js";

test.each([
  ['import { browser } from "k6/browser"; export { browser };', "k6/browser"],
  ['import "k6/x/extension";', "k6/x/extension"],
  ['import {} from "./setup.js";', "./setup.js"],
  ['export { /* side effects */ } from "./setup.js";', "./setup.js"],
  ['export { setup } from "./helpers.js";', "./helpers.js"],
  ['export * from "https://example.com/utils.js";', "https://example.com/utils.js"],
])("rejects an unsupported module in %s", (declaration, moduleName) => {
  const result = analyzeK6Script(`
    import type { Options } from "k6/options";
    export type { Page } from "./types.js";
    import "k6/http";
    ${declaration}
    export const options: Options = { vus: 1 };
    export default function () {}
  `);
  expect(result).toMatchObject({
    ok: false,
    code: "script_compile_error",
    message: expect.stringContaining(moduleName),
  });
});

test.each(["load.js", "load.MJS"])("checks unused imports in %s as JavaScript", (scriptName) => {
  const script = `import { browser } from "k6/browser";
    import { check } from "k6";
    export default function () { check(1, { ok: x => x === 1 }); }`;
  expect(analyzeK6Script(script, { scriptName })).toMatchObject({
    ok: false,
    code: "script_compile_error",
    message: expect.stringContaining("k6/browser"),
  });
  expect(analyzeK6Script(script, { scriptName: "load.ts" }).ok).toBe(true);
});

test("checks imports after removing TypeScript non-null assertions before division", () => {
  const script = `import http from "k6/http";
    export default function () {
      const res = http.get("https://example.com", { headers: {} });
      const ms: number | undefined = res.timings.duration;
      console.log(ms! / 1000);
    }`;
  expect(analyzeK6Script(script + '\nimport { type Options } from "k6/options";').ok).toBe(true);
  expect(analyzeK6Script(script + '\nexport { /* setup */ } from "./fixtures.js";')).toMatchObject({
    ok: false,
    message: expect.stringContaining("./fixtures.js"),
  });
});

test("distinguishes a type re-export from a runtime use of the same import", () => {
  const script = `import { Options } from "k6/options";
    export type { Options };
    export const options: Options = { vus: 1, iterations: 1 };
    export default function () {}`;
  expect(analyzeK6Script(script).ok).toBe(true);
  expect(analyzeK6Script(script + "\nconsole.log(Options);")).toMatchObject({
    ok: false,
    message: expect.stringContaining("k6/options"),
  });
});
