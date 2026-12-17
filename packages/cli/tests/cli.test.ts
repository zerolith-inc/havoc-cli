import { execFile } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import type { TestRunRecord } from "@charpy/contracts";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { createFakeHavocApi } from "./fake-api.js";
import { runCli } from "../src/cli.js";

const execFileAsync = promisify(execFile);
const cliPkgRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");

function createIoBuffer() {
  let stdout = "";
  let stderr = "";
  return {
    io: {
      stdout: (text: string) => {
        stdout += text;
      },
      stderr: (text: string) => {
        stderr += text;
      },
    },
    getStdout: () => stdout,
    getStderr: () => stderr,
  };
}

describe("havoc CLI & local stdio MCP (packages/cli)", () => {
  let tempDir = "";

  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "havoc-cli-test-"));
  });

  afterEach(async () => {
    if (tempDir) {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("havoc check validates k6 imports, options, cap warnings, and rejects SSRF / broken syntax", async () => {
    const goodScript = join(tempDir, "load.ts");
    await writeFile(
      goodScript,
      `
      import http from "k6/http";
      import { check, sleep } from "k6";
      export const options = { vus: 20, duration: "30s" };
      export default function () {
        const res = http.get("https://api.example.com/v1/health");
        check(res, { "is 200": (r) => r.status === 200 });
        sleep(1);
      }
      `,
      "utf8",
    );

    const out1 = createIoBuffer();
    const code1 = await runCli(["check", goodScript], out1.io);
    expect(code1).toBe(0);
    expect(out1.getStdout()).toContain("api.example.com");
    expect(out1.getStdout()).toContain("20");

    const ssrfScript = join(tempDir, "ssrf.js");
    await writeFile(
      ssrfScript,
      `import http from "k6/http"; export default function () { http.get("http://127.0.0.1:8080/internal"); }`,
      "utf8",
    );
    const out2 = createIoBuffer();
    const code2 = await runCli(["check", ssrfScript], out2.io);
    expect(code2).toBe(1);
    expect(out2.getStderr().toLowerCase()).toContain("blocked");

    const wildcard = join(tempDir, "wildcard.js");
    const request = 'http.get("https://api.example.com/", {headers: {Origin: __ENV.ORIGIN}});';
    for (const [extraHost, envOrigin] of [
      [null, "https://app.lvh.me"],
      [null, "https://lvh.me"],
      ["sub.nip.io", "https://app.lvh.me"],
      ["lvh.me", "https://lvh.me"],
      ["localtest.me", "https://localtest.me"],
    ] as const) {
      const extra = extraHost ? `http.get("https://${extraHost}/");` : "";
      await writeFile(
        wildcard,
        `import http from "k6/http"; export default function () { ${request} ${extra} }`,
      );
      const output = createIoBuffer();
      const code = await runCli(
        ["check", wildcard, "--env", `ORIGIN=${envOrigin}`, "--json"],
        output.io,
      );
      expect(code, String(extraHost)).toBe(extraHost ? 1 : 0);
      expect(JSON.parse(output.getStdout()).targetHostnames).toEqual(
        extraHost ? ["api.example.com", extraHost] : ["api.example.com"],
      );
    }

    const v4CompatScript = join(tempDir, "v4compat.js");
    await writeFile(
      v4CompatScript,
      `import http from "k6/http"; export default function () { http.get("https://[::127.0.0.1]/"); }`,
      "utf8",
    );
    const outCompat = createIoBuffer();
    expect(await runCli(["check", v4CompatScript, "--json"], outCompat.io)).toBe(1);
    expect(JSON.parse(outCompat.getStdout()).code).toBe("ssrf_blocked_target");

    const nodeFsScript = join(tempDir, "bad-import.js");
    await writeFile(
      nodeFsScript,
      `import fs from "node:fs"; export default function () { return fs; }`,
      "utf8",
    );
    const out3 = createIoBuffer();
    const code3 = await runCli(["check", nodeFsScript], out3.io);
    expect(code3).toBe(1);
  });

  test("havoc domains and havoc keys execute full CRUD flows", async () => {
    const fake = createFakeHavocApi("pass");
    const apiUrl = await fake.start();
    const apiKey = "chp_live_testkey1234567890";

    try {
      const addBuf = createIoBuffer();
      expect(
        await runCli(
          ["domains", "add", "api.example.com", "--api-url", apiUrl, "--api-key", apiKey],
          addBuf.io,
        ),
      ).toBe(0);
      expect(addBuf.getStdout()).toContain("havoc-verify=");

      const verifyBuf = createIoBuffer();
      expect(
        await runCli(
          ["domains", "verify", "api.example.com", "--api-url", apiUrl, "--api-key", apiKey],
          verifyBuf.io,
        ),
      ).toBe(0);
      expect(verifyBuf.getStdout()).toContain("verified");

      const listBuf = createIoBuffer();
      expect(
        await runCli(["domains", "list", "--api-url", apiUrl, "--api-key", apiKey], listBuf.io),
      ).toBe(0);
      expect(listBuf.getStdout()).toContain("api.example.com");

      const keyCreateBuf = createIoBuffer();
      expect(
        await runCli(
          ["keys", "create", "deploy-bot", "--api-url", apiUrl, "--api-key", apiKey],
          keyCreateBuf.io,
        ),
      ).toBe(0);
      expect(keyCreateBuf.getStdout()).toContain("chp_live_newkey1234567890abcdef");

      const keyListBuf = createIoBuffer();
      expect(
        await runCli(["keys", "list", "--api-url", apiUrl, "--api-key", apiKey], keyListBuf.io),
      ).toBe(0);
      expect(keyListBuf.getStdout()).toContain("deploy-bot");
    } finally {
      await fake.close();
    }
  });

  test("havoc run exits 0 on pass, 99 on threshold failure, and 1 on runtime failure (k6 CI parity)", async () => {
    const scriptPath = join(tempDir, "ci.ts");
    await writeFile(
      scriptPath,
      `import http from "k6/http"; export default function () { http.get("https://api.example.com/v1/ping"); }`,
      "utf8",
    );
    const apiKey = "chp_live_testkey1234567890";

    const passApi = createFakeHavocApi("pass");
    const passUrl = await passApi.start();
    try {
      const buf = createIoBuffer();
      const code = await runCli(
        [
          "run",
          scriptPath,
          "--vus",
          "10",
          "--duration",
          "10s",
          "--api-url",
          passUrl,
          "--api-key",
          apiKey,
        ],
        buf.io,
      );
      expect(code).toBe(0);
      expect(buf.getStdout()).toContain("500");

      const jsonBuf = createIoBuffer();
      const jsonCode = await runCli(
        ["run", scriptPath, "--json", "--api-url", passUrl, "--api-key", apiKey],
        jsonBuf.io,
      );
      expect(jsonCode).toBe(0);
      const parsed = JSON.parse(jsonBuf.getStdout()) as TestRunRecord;
      expect(parsed.status).toBe("completed");
    } finally {
      await passApi.close();
    }

    const threshApi = createFakeHavocApi("threshold_fail");
    const threshUrl = await threshApi.start();
    try {
      const buf = createIoBuffer();
      const code = await runCli(
        ["run", scriptPath, "--api-url", threshUrl, "--api-key", apiKey],
        buf.io,
      );
      expect(code).toBe(99);
    } finally {
      await threshApi.close();
    }

    const failApi = createFakeHavocApi("runtime_fail");
    const failUrl = await failApi.start();
    try {
      const buf = createIoBuffer();
      const code = await runCli(
        ["run", scriptPath, "--api-url", failUrl, "--api-key", apiKey],
        buf.io,
      );
      expect(code).toBe(1);
    } finally {
      await failApi.close();
    }
  });

  test("havoc mcp stdio server forwards tools/list and tools/call to HAVOC_API_URL", async () => {
    await execFileAsync("pnpm", ["run", "build"], { cwd: cliPkgRoot });

    const fake = createFakeHavocApi("pass");
    const apiUrl = await fake.start();
    try {
      const transport = new StdioClientTransport({
        command: process.execPath,
        args: [join(cliPkgRoot, "bin", "havoc.js"), "mcp"],
        env: {
          ...process.env,
          HAVOC_API_URL: apiUrl,
          HAVOC_API_KEY: "chp_live_stdio_key_12345",
        },
      });
      const client = new Client({ name: "stdio-test", version: "0.1.0" });
      await client.connect(transport);

      const listed = await client.listTools();
      expect(listed.tools.map((t) => t.name)).toContain("havoc_list_domains");

      const called = await client.callTool({
        name: "havoc_list_domains",
        arguments: {},
      });
      expect(called.isError).not.toBe(true);

      await client.close();
    } finally {
      await fake.close();
    }
  });

  test("Round 1 regression: parseArgs --vus=50 syntax, strict NaN/invalid flag rejection, RegExp & TS AST preflight, and --env URL interpolation", async () => {
    const regexTsScript = join(tempDir, "regex-ts.ts");
    await writeFile(
      regexTsScript,
      `
      import http from "k6/http";
      export const options: { vus: number; duration: string; iterations: number } = { vus: 50, duration: "30s", iterations: 200 };
      export default function () {
        const re1 = /can't/i;
        const re2 = /\\(/g;
        if (re1.test("can't") && !re2.test("ok")) {
          http.get(\`\${__ENV.TARGET_ORIGIN}/checkout\`);
        }
      }
      `,
      "utf8",
    );

    // Invalid flags must fail strictly with exit code 1 (no silent NaN)
    for (const badArgs of [
      ["check", regexTsScript, "--vus", "abc"],
      ["check", regexTsScript, "--vus=0"],
      ["check", regexTsScript, "--iterations=NaN"],
      ["check", regexTsScript, "--duration=notaduration"],
      ["check", regexTsScript, "--bogus-flag"],
    ]) {
      const badBuf = createIoBuffer();
      expect(await runCli(badArgs, badBuf.io)).toBe(1);
    }

    // TS-annotated options + RegExp literals + --env=KEY=VAL + --vus=100 + --duration=15s
    const checkBuf = createIoBuffer();
    const checkCode = await runCli(
      [
        "check",
        regexTsScript,
        "--vus=100",
        "--duration=15s",
        "--env=TARGET_ORIGIN=https://staging.verified.com",
        "--json",
      ],
      checkBuf.io,
    );
    expect(checkCode).toBe(0);
    const report = JSON.parse(checkBuf.getStdout()) as {
      ok: boolean;
      vus: number;
      durationSec: number;
      iterations: number | null;
      targetHostnames: string[];
      requiresVerifiedDomains: boolean;
    };
    expect(report.ok).toBe(true);
    expect(report.vus).toBe(100);
    expect(report.durationSec).toBe(15);
    expect(report.iterations).toBeNull();
    expect(report.targetHostnames).toEqual(["staging.verified.com"]);
    expect(report.requiresVerifiedDomains).toBe(true);
  });

  test("Round 1 regression: havoc keys revoke <id>, exit code 108 on unverified domain cap, WS mid-run fallback polling loop, and zero @charpy/contracts runtime deps", async () => {
    const apiKey = "chp_live_testkey1234567890";

    // 1) havoc keys revoke <id>
    const keysApi = createFakeHavocApi("pass");
    const keysUrl = await keysApi.start();
    try {
      const revokeBuf = createIoBuffer();
      expect(
        await runCli(
          ["keys", "revoke", "key_1", "--api-url", keysUrl, "--api-key", apiKey],
          revokeBuf.io,
        ),
      ).toBe(0);

      const listBuf = createIoBuffer();
      expect(
        await runCli(
          ["keys", "list", "--json", "--api-url", keysUrl, "--api-key", apiKey],
          listBuf.io,
        ),
      ).toBe(0);
      const listed = JSON.parse(listBuf.getStdout()) as { keys: Array<{ id: string }> };
      expect(listed.keys).toHaveLength(0);
    } finally {
      await keysApi.close();
    }

    // 2) Exit code 108 on local preflight unverified dynamic cap (>25 VUs with unresolved dynamic target)
    const dynScript = join(tempDir, "dyn.ts");
    await writeFile(
      dynScript,
      `import http from "k6/http"; export default function () { http.get(__ENV.UNSET_ORIGIN + "/x"); }`,
      "utf8",
    );
    const localCapBuf = createIoBuffer();
    expect(await runCli(["check", dynScript, "--vus=50"], localCapBuf.io)).toBe(108);

    // 3) Exit code 108 when POST /v1/runs returns unverified_domain_cap_exceeded
    const staticScript = join(tempDir, "static50.ts");
    await writeFile(
      staticScript,
      `import http from "k6/http"; export const options = { vus: 50, duration: "30s" }; export default function () { http.get("https://unverified.example.com/a"); }`,
      "utf8",
    );
    const cap403Api = createFakeHavocApi("unverified_cap_403");
    const cap403Url = await cap403Api.start();
    try {
      const buf = createIoBuffer();
      expect(
        await runCli(["run", staticScript, "--api-url", cap403Url, "--api-key", apiKey], buf.io),
      ).toBe(108);
    } finally {
      await cap403Api.close();
    }

    // 4) Exit code 108 when terminal run finishes with stopReason === "unverified_domain_guard"
    const guardApi = createFakeHavocApi("unverified_guard_finish");
    const guardUrl = await guardApi.start();
    try {
      const buf = createIoBuffer();
      expect(
        await runCli(
          ["run", staticScript, "--vus=10", "--api-url", guardUrl, "--api-key", apiKey],
          buf.io,
        ),
      ).toBe(108);
    } finally {
      await guardApi.close();
    }

    // 5) WS mid-run disconnect falls back to polling loop until terminal completion (not single GET exit 1)
    const dropApi = createFakeHavocApi("ws_drop_then_poll");
    const dropUrl = await dropApi.start();
    try {
      const buf = createIoBuffer();
      const code = await runCli(
        [
          "run",
          staticScript,
          "--vus=10",
          "--duration=12s",
          "--api-url",
          dropUrl,
          "--api-key",
          apiKey,
        ],
        buf.io,
      );
      expect(code).toBe(0);
      expect(dropApi.getPollCount()).toBeGreaterThanOrEqual(3);
    } finally {
      await dropApi.close();
    }

    // 6) Standalone packaging: zero @charpy/* in runtime dependencies and zero @charpy/contracts imports in dist/index.d.ts
    await execFileAsync("pnpm", ["run", "build"], { cwd: cliPkgRoot });
    const { readFile: rf } = await import("node:fs/promises");
    const pkgJson = JSON.parse(await rf(join(cliPkgRoot, "package.json"), "utf8")) as {
      name?: string;
      bin?: Record<string, string>;
      engines?: Record<string, string>;
      publishConfig?: Record<string, string>;
      dependencies?: Record<string, string>;
    };
    expect(pkgJson.name).toBe("havoc-run");
    expect(pkgJson.bin).toEqual({ havoc: "./bin/havoc.js" });
    expect(pkgJson.engines?.node).toBe(">=22");
    expect(pkgJson.publishConfig?.access).toBe("public");
    expect(Object.keys(pkgJson.dependencies ?? {}).some((d) => d.startsWith("@charpy/"))).toBe(
      false,
    );
    const dtsContent = await rf(join(cliPkgRoot, "dist", "index.d.ts"), "utf8");
    expect(dtsContent).not.toContain("@charpy/contracts");

    const readme = await rf(join(cliPkgRoot, "README.md"), "utf8");
    const ghAction = await rf(
      join(cliPkgRoot, "examples", "github-action", "load-test.yml"),
      "utf8",
    );
    for (const doc of [readme, ghAction]) {
      expect(doc).toContain("npm install -g havoc-run");
      expect(doc).not.toContain("havoc.tgz");
    }
  });

  test("havoc check allows --iterations and --duration overrides on stage-conflicting scripts while rejecting unoverridden conflicts and scenarios", async () => {
    const conflictPath = join(tempDir, "stage-conflict.js");
    await writeFile(
      conflictPath,
      `export const options = { vus: 2, iterations: 10, stages: [{ duration: "1s", target: 3 }] };
export default function () {}
`,
      "utf8",
    );

    const noOverrideBuf = createIoBuffer();
    expect(await runCli(["check", conflictPath, "--json"], noOverrideBuf.io)).toBe(1);
    expect(JSON.parse(noOverrideBuf.getStdout())).toMatchObject({
      ok: false,
      code: "validation_error",
    });

    const vusOnlyBuf = createIoBuffer();
    expect(await runCli(["check", conflictPath, "--vus", "3", "--json"], vusOnlyBuf.io)).toBe(1);
    expect(JSON.parse(vusOnlyBuf.getStdout())).toMatchObject({
      ok: false,
      code: "validation_error",
    });

    const iterBuf = createIoBuffer();
    expect(await runCli(["check", conflictPath, "--iterations", "5", "--json"], iterBuf.io)).toBe(
      0,
    );
    expect(JSON.parse(iterBuf.getStdout())).toMatchObject({
      ok: true,
      vus: 2,
      iterations: 5,
      explicitDuration: false,
    });

    const durBuf = createIoBuffer();
    expect(await runCli(["check", conflictPath, "--duration", "2s", "--json"], durBuf.io)).toBe(0);
    expect(JSON.parse(durBuf.getStdout())).toMatchObject({
      ok: true,
      vus: 2,
      durationSec: 2,
      explicitDuration: true,
      iterations: null,
    });

    const scenariosPath = join(tempDir, "scenarios-override.js");
    await writeFile(
      scenariosPath,
      `export const options = { scenarios: { api: { executor: "constant-vus", vus: 2, duration: "1s" } } };
export default function () {}
`,
      "utf8",
    );
    const scenIterBuf = createIoBuffer();
    expect(
      await runCli(["check", scenariosPath, "--iterations", "5", "--json"], scenIterBuf.io),
    ).toBe(1);
    expect(JSON.parse(scenIterBuf.getStdout())).toMatchObject({
      ok: false,
      code: "validation_error",
    });
  });

  test("havoc run prints custom k6/metrics summaries in human output and preserves them in --json", async () => {
    const scriptPath = join(tempDir, "custom-metrics.js");
    await writeFile(
      scriptPath,
      `import { Counter } from "k6/metrics"; const orders = new Counter("orders_created"); export default function () { orders.add(1); }`,
      "utf8",
    );

    const customMetrics = {
      orders_created: { type: "counter" as const, count: 12, rate: 12 },
      order_ok: { type: "rate" as const, passes: 9, fails: 1, rate: 0.9 },
      order_ms: {
        type: "trend" as const,
        count: 10,
        min: 1,
        avg: 5.5,
        med: 5,
        p90: 9,
        p95: 9.5,
        p99: 9.9,
        max: 10,
        isTime: true,
      },
      queue_depth: { type: "gauge" as const, value: 4, min: 1, max: 8 },
    };

    const fake = createFakeHavocApi("pass", { customMetrics });
    const apiUrl = await fake.start();
    const apiKey = "chp_live_cli_metrics_test";
    try {
      const textBuf = createIoBuffer();
      const textCode = await runCli(
        ["run", scriptPath, "--api-url", apiUrl, "--api-key", apiKey],
        textBuf.io,
      );
      expect(textCode).toBe(0);
      const out = textBuf.getStdout();
      expect(out).toContain("orders_created");
      expect(out).toContain("order_ok");
      expect(out).toContain("90.00%");
      expect(out).toContain("order_ms");
      expect(out).toContain("p95=9.5");
      expect(out).toContain("queue_depth");

      const jsonBuf = createIoBuffer();
      const jsonCode = await runCli(
        ["run", scriptPath, "--api-url", apiUrl, "--api-key", apiKey, "--json"],
        jsonBuf.io,
      );
      expect(jsonCode).toBe(0);
      const parsed = JSON.parse(jsonBuf.getStdout()) as TestRunRecord;
      expect(parsed.summary?.customMetrics).toEqual(customMetrics);
    } finally {
      await fake.close();
    }
  });

  test("havoc check rejects statically clear abortOnFail:true and tagged thresholds while preserving valid builtins", async () => {
    const abortPath = join(tempDir, "abort-on-fail.js");
    await writeFile(
      abortPath,
      `import { Counter } from "k6/metrics";
const c = new Counter("orders_created");
export const options = {
  iterations: 1,
  thresholds: { orders_created: [{ threshold: "count>0", abortOnFail: true }] },
};
export default function () { c.add(1); }
`,
      "utf8",
    );
    const abortBuf = createIoBuffer();
    expect(await runCli(["check", abortPath, "--json"], abortBuf.io)).toBe(1);
    expect(JSON.parse(abortBuf.getStdout())).toMatchObject({
      ok: false,
      code: "validation_error",
    });

    const taggedPath = join(tempDir, "tagged-threshold.js");
    await writeFile(
      taggedPath,
      `import { Counter } from "k6/metrics";
const c = new Counter("orders_created");
export const options = {
  iterations: 1,
  thresholds: { "orders_created{region:eu}": ["count>0"] },
};
export default function () { c.add(1, { region: "eu" }); }
`,
      "utf8",
    );
    const taggedBuf = createIoBuffer();
    expect(await runCli(["check", taggedPath, "--json"], taggedBuf.io)).toBe(1);
    expect(JSON.parse(taggedBuf.getStdout())).toMatchObject({
      ok: false,
      code: "validation_error",
    });

    const validPath = join(tempDir, "valid-thresholds.js");
    await writeFile(
      validPath,
      `import { Counter } from "k6/metrics";
const c = new Counter("orders_created");
export const options = {
  iterations: 1,
  thresholds: {
    http_req_duration: ["p(95)<500"],
    grpc_req_duration: ["p(95)<250"],
    ws_connecting: ["p(95)<100"],
    ws_msgs_sent: ["count>0"],
    orders_created: [{ threshold: "count>0", abortOnFail: false }],
  },
};
export default function () { c.add(1); }
`,
      "utf8",
    );
    const validBuf = createIoBuffer();
    expect(await runCli(["check", validPath, "--json"], validBuf.io)).toBe(0);
    expect(JSON.parse(validBuf.getStdout())).toMatchObject({ ok: true });
  });
});
