import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MAX_SCRIPT_BYTES } from "@charpy/contracts";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { runCli } from "../src/cli.js";
import { createFakeHavocApi } from "./fake-api.js";

let dir: string;
let root: string;
let entry: string;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "havoc-modules-"));
  root = join(dir, "suite");
  entry = join(root, "tests/api/run.ts");
  await mkdir(join(root, "tests/api"), { recursive: true });
  await writeFile(join(root, ".git"), "gitdir: elsewhere");
});

afterEach(async () => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  await rm(dir, { recursive: true, force: true });
});

async function cli(cmd: string, ...args: string[]) {
  let stdout = "";
  let stderr = "";
  const code = await runCli([cmd, entry, "--json", ...args], {
    stdout: (s) => {
      stdout += s;
    },
    stderr: (s) => {
      stderr += s;
    },
  });
  return { code, stderr, report: stdout && JSON.parse(stdout) };
}

test("check and run use one module with entry-relative proto keys, k6 exports, and unbundled single-file pass-through", async () => {
  const singleSource = 'import {sleep} from "k6";\n\nexport default function(){sleep(0.02)}\n';
  await writeFile(entry, singleSource);
  await writeFile(join(root, "config.json"), '{"vus":2,"iterations":4}');
  await writeFile(
    join(root, "http.mjs"),
    'import http from "k6/http"; export function hit(){ return http.get("https://api.example.com"); }',
  );
  await writeFile(
    join(root, "ws.js"),
    'import ws from "k6/ws"; export function chat(){ws.connect("wss://ws.example.com", () => {});}',
  );
  await writeFile(
    join(root, "grpc.ts"),
    `
    import grpc from "k6/net/grpc";
    const client = new grpc.Client();
    client.load(["defs"], "echo.proto");
    export function ping(text: string) {
      client.connect("grpc.example.com:443");
      client.invoke("demo.Echo/Ping", {text});
    }`,
  );
  const proto = 'syntax = "proto3"; message Echo {}';
  await mkdir(join(root, "tests/api/defs"));
  await writeFile(join(root, "tests/api/defs/echo.proto"), proto);

  const api = createFakeHavocApi();
  const url = await api.start();
  try {
    expect((await cli("run", "--api-url", url, "--api-key", "chp_live_local_modules")).code).toBe(
      0,
    );
    expect(api.getLastRunRequest()?.script).toBe(singleSource);

    await writeFile(
      entry,
      `
      export { default as options } from "../../config.json";
      import {hit} from "../../http.mjs";
      import {chat} from "../../ws.js";
      import {ping} from "../../grpc.ts";
      export function setup() {return "hello";}
      export function teardown() {}
      export function handleSummary() {return {};}
      export function scenario(value: string){hit();chat();ping(value);}
      export default scenario;`,
    );
    expect(await cli("check")).toMatchObject({
      code: 0,
      report: {
        ok: true,
        vus: 2,
        iterations: 4,
        targetHostnames: ["api.example.com", "grpc.example.com", "ws.example.com"],
      },
    });
    const run = await cli("run", "--api-url", url, "--api-key", "chp_live_local_modules");
    expect(run.code, run.stderr).toBe(0);
    const request = api.getLastRunRequest()!;
    expect(request.protoFiles).toEqual({ "defs/echo.proto": proto });
    expect(request.script).not.toContain("../../");
    const exports = request.script.slice(request.script.lastIndexOf("export {"));
    for (const name of ["default", "options", "setup", "teardown", "handleSummary", "scenario"])
      expect(exports).toContain(name);
  } finally {
    await api.close();
  }
});

test.each([
  ["../../../outside.js", /outside the script project/],
  ["/etc/passwd", /Use k6, a relative module or https:\/\/jslib\.k6\.io\//],
  ["./x\0.js", /Invalid module specifier/],
  ["..\\outside.js", /Invalid module specifier/],
  ["node:fs", /Use k6, a relative module or https:\/\/jslib\.k6\.io\//],
  ["fs", /Use k6, a relative module or https:\/\/jslib\.k6\.io\//],
  ["path", /Use k6, a relative module or https:\/\/jslib\.k6\.io\//],
  ["net", /Use k6, a relative module or https:\/\/jslib\.k6\.io\//],
  ["lodash", /Use k6, a relative module or https:\/\/jslib\.k6\.io\//],
  ["http://jslib.k6.io/a.js", /Use k6, a relative module or https:\/\/jslib\.k6\.io\//],
  ["https://example.com/x", /Only https:\/\/jslib\.k6\.io\/ modules are allowed/],
  ["https://jslib.k6.io.evil.test/x", /Only https:\/\/jslib\.k6\.io\/ modules are allowed/],
  ["https://jslib.k6.io@evil.test/x", /Only https:\/\/jslib\.k6\.io\/ modules are allowed/],
  ["https://a@jslib.k6.io/x", /Only https:\/\/jslib\.k6\.io\/ modules are allowed/],
  ["https://jslib.k6.io:443/x", /Only https:\/\/jslib\.k6\.io\/ modules are allowed/],
  ["//jslib.k6.io/x", /Use k6, a relative module or https:\/\/jslib\.k6\.io\//],
] as const)("rejects %s before fetch", async (spec, pattern) => {
  const fetcher = vi.fn();
  vi.stubGlobal("fetch", fetcher);
  await writeFile(join(dir, "outside.js"), "export const x=1;");
  await writeFile(entry, `import ${JSON.stringify(spec)}; export default function(){}`);
  expect(await cli("check")).toMatchObject({
    code: 1,
    report: { ok: false, code: "script_compile_error", errors: [expect.stringMatching(pattern)] },
  });
  expect(fetcher).not.toHaveBeenCalled();
});

test("respects the nearest package root, directory symlinks, and the no-marker fallback", async () => {
  await writeFile(join(root, "module.js"), "export const x=1;");
  await writeFile(entry, 'import "../../module.js"; export default function(){}');
  expect((await cli("check")).code).toBe(0);
  const marker = join(root, "tests/package.json");
  await writeFile(marker, "{}");
  expect((await cli("check")).code).toBe(1);
  await rm(marker);
  await rm(join(root, ".git"));
  vi.stubEnv("HOME", dir); // Isolate the fallback from markers above the test directory.
  expect((await cli("check")).code).toBe(1);
  await symlink(root, join(root, "tests/api/link"));
  await symlink(join(root, "module.js"), join(root, "tests/api/file.js"));
  for (const spec of ["./link/module.js", "./file.js"]) {
    await writeFile(entry, `import "${spec}"; export default function(){}`);
    expect(await cli("check")).toMatchObject({
      code: 1,
      report: { code: "script_compile_error", errors: [expect.stringMatching(/outside/)] },
    });
  }
});

const remote = "https://jslib.k6.io/lib/index.js";
test("resolves relative remote dependencies against the final URL, with CommonJS interop", async () => {
  const fetcher = vi.fn(async (url: string, init: RequestInit) => {
    expect(init.redirect).toBe("manual");
    expect(init.signal).toBeInstanceOf(AbortSignal);
    if (url === remote) return Response.redirect("https://jslib.k6.io/v1/index.js");
    if (url === "https://jslib.k6.io/v1/index.js")
      return new Response('export { helper } from "./util.js"');
    if (url === "https://jslib.k6.io/v1/util.js")
      return new Response("module.exports={helper: () => 42}");
    throw new Error(String(url));
  });
  vi.stubGlobal("fetch", fetcher);
  await writeFile(
    entry,
    `import {helper} from "${remote}"; export default function(){return helper();}`,
  );
  expect(await cli("check")).toMatchObject({ code: 0, report: { ok: true } });
  expect(fetcher).toHaveBeenCalledTimes(3);
});

test.each(["redirect", "nested", "size", "cycle"])("blocks remote %s violations", async (mode) => {
  const fetcher = vi.fn(async () => {
    if (mode === "redirect") return Response.redirect("https://example.org/lib");
    if (mode === "cycle") return Response.redirect(remote);
    if (mode === "nested") return new Response('import "//example.org/library.js"');
    return new Response("//" + "x".repeat(MAX_SCRIPT_BYTES));
  });
  vi.stubGlobal("fetch", fetcher);
  await writeFile(entry, `import "${remote}"; export default function(){}`);
  expect(await cli("check")).toMatchObject({ code: 1, report: { code: "script_compile_error" } });
  expect(fetcher.mock.calls.length).toBeGreaterThan(0);
  expect(fetcher.mock.calls.length).toBeLessThanOrEqual(mode === "cycle" ? 6 : 1);
});

test("checks the size of the final script", async () => {
  await writeFile(join(root, "data.json"), JSON.stringify("x".repeat(MAX_SCRIPT_BYTES - 10)));
  await writeFile(
    entry,
    'import data from "../../data.json"; export default function(){return data;}',
  );
  expect(await cli("check")).toMatchObject({
    code: 1,
    report: { errors: [expect.stringMatching(/maximum size/)] },
  });
});

test("elides k6/options types in a bundled TS suite", async () => {
  await writeFile(join(root, "tests/api/suite.ts"), "export const size:number=3;");
  await writeFile(
    entry,
    `import { Options } from "k6/options";
    import { size } from "./suite.ts";
    export const options: Options = {vus:size,iterations:3};
    export default function(){}`,
  );
  expect(await cli("check")).toMatchObject({ code: 0, report: { vus: 3 } });
});

test.each([
  'import("https://other.example/"+__ENV.NAME)',
  'import("./lib/url_"+__ENV.NAME+".js")',
  'import("./helper.js")',
  "require(__ENV.NAME)",
])("rejects dynamic and CWD-glob module expressions: %s", async (expression) => {
  const outsideCwd = join(dir, "other-cwd");
  await mkdir(join(outsideCwd, "lib"), { recursive: true });
  await writeFile(join(outsideCwd, "lib/url_1_0_0.js"), "export const leaked = 'SECRET';");
  await writeFile(join(root, "tests/helpers.ts"), "export function hit() {}");
  await writeFile(
    entry,
    `import { hit } from "../helpers.ts"; export default function(){ hit(); return ${expression}; }`,
  );
  const prev = process.cwd();
  process.chdir(outsideCwd);
  try {
    expect(await cli("check")).toMatchObject({
      code: 1,
      report: { ok: false, code: "script_compile_error" },
    });
  } finally {
    process.chdir(prev);
  }
});

test("limits aggregate downloads even when tree shaking removes the content", async () => {
  vi.stubGlobal("fetch", async () => new Response("//" + "x".repeat(MAX_SCRIPT_BYTES - 2)));
  await writeFile(
    entry,
    Array.from({ length: 5 }, (_, i) => `import "${remote}?${i}";`).join("\n") +
      "export default function(){}",
  );
  expect(await cli("check")).toMatchObject({
    code: 1,
    report: { code: "script_compile_error", errors: [expect.stringMatching(/total/)] },
  });
});
