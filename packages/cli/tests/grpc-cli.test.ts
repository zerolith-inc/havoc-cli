import { chmod, mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { runCli } from "../src/cli.js";
import { createFakeHavocApi } from "./fake-api.js";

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

describe("havoc CLI gRPC check and local .proto bundling", () => {
  let tempDir = "";

  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "havoc-grpc-cli-"));
  });

  afterEach(async () => {
    if (tempDir) {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("havoc check extracts gRPC targets, rejects SSRF targets, and validates local .proto bundles", async () => {
    await mkdir(join(tempDir, "defs/common"), { recursive: true });
    await writeFile(
      join(tempDir, "defs/common/meta.proto"),
      `syntax = "proto3";\npackage common;\nmessage Meta { string tag = 1; }\n`,
      "utf8",
    );
    await writeFile(
      join(tempDir, "defs/echo.proto"),
      `syntax = "proto3";\npackage demo;\nimport "common/meta.proto";\nimport "google/protobuf/timestamp.proto";\nmessage Ping { string body = 1; common.Meta meta = 2; google.protobuf.Timestamp ts = 3; }\nservice Echo { rpc Send(Ping) returns (Ping); }\n`,
      "utf8",
    );

    const okScript = join(tempDir, "grpc-load.ts");
    await writeFile(
      okScript,
      `
      import grpc from "k6/net/grpc";
      const client = new grpc.Client();
      client.load(["defs"], "echo.proto");
      export const options = { vus: 5, duration: "10s" };
      export default function () {
        client.connect("grpc.example.com:443");
        client.invoke("demo.Echo/Send", { body: "hello" });
        client.close();
      }
      `,
      "utf8",
    );

    const outOk = createIoBuffer();
    expect(await runCli(["check", okScript, "--json"], outOk.io)).toBe(0);
    const report = JSON.parse(outOk.getStdout());
    expect(report.ok).toBe(true);
    expect(report.targetHostnames).toEqual(["grpc.example.com"]);

    const missingProtoScript = join(tempDir, "missing-proto.ts");
    await writeFile(
      missingProtoScript,
      `
      import grpc from "k6/net/grpc";
      const client = new grpc.Client();
      client.load(["defs"], "does-not-exist.proto");
      export default function () {
        client.connect("grpc.example.com:443");
      }
      `,
      "utf8",
    );
    const outMissing = createIoBuffer();
    expect(await runCli(["check", missingProtoScript, "--json"], outMissing.io)).toBe(1);
    expect(JSON.parse(outMissing.getStdout()).ok).toBe(false);

    const traversalScript = join(tempDir, "traversal-proto.ts");
    await writeFile(
      traversalScript,
      `
      import grpc from "k6/net/grpc";
      const client = new grpc.Client();
      client.load(["/etc"], "passwd");
      export default function () {
        client.connect("grpc.example.com:443");
      }
      `,
      "utf8",
    );
    const outTraversal = createIoBuffer();
    expect(await runCli(["check", traversalScript, "--json"], outTraversal.io)).toBe(1);
    expect(JSON.parse(outTraversal.getStdout()).ok).toBe(false);
  });

  test("havoc run sends bundled local .proto files to POST /v1/runs", async () => {
    await mkdir(join(tempDir, "defs"), { recursive: true });
    await writeFile(
      join(tempDir, "defs/echo.proto"),
      `syntax = "proto3";\npackage demo;\nmessage Ping { string body = 1; }\nservice Echo { rpc Send(Ping) returns (Ping); }\n`,
      "utf8",
    );
    const scriptPath = join(tempDir, "run-grpc.js");
    await writeFile(
      scriptPath,
      `
      import grpc from "k6/net/grpc";
      const client = new grpc.Client();
      client.load(["defs"], "echo.proto");
      export default function () {
        client.connect("grpc.example.com:443");
        client.invoke("demo.Echo/Send", { body: "hi" });
        client.close();
      }
      `,
      "utf8",
    );

    const api = createFakeHavocApi("pass");
    const apiUrl = await api.start();
    try {
      const out = createIoBuffer();
      const code = await runCli(
        ["run", scriptPath, "--api-url", apiUrl, "--api-key", "chp_live_testkey123456", "--json"],
        out.io,
      );
      expect(code).toBe(0);
      expect(api.getLastRunRequest()?.protoFiles).toMatchObject({
        "defs/echo.proto": expect.stringContaining("service Echo"),
      });
    } finally {
      await api.close();
    }
  });

  test("rejects non-.proto files and external symlinks before reading, while allowing in-tree .proto symlinks", async () => {
    const projectDir = join(tempDir, "project");
    const outsideDir = join(tempDir, "outside");
    await mkdir(join(projectDir, "defs"), { recursive: true });
    await mkdir(outsideDir, { recursive: true });

    const secretInTree = join(projectDir, "defs/secret.txt");
    await writeFile(secretInTree, "TOP_SECRET_LOCAL\n", "utf8");
    const secretOutsideProto = join(outsideDir, "external.proto");
    await writeFile(
      secretOutsideProto,
      `syntax = "proto3";\npackage ext;\nmessage Secret { string val = 1; }\n`,
      "utf8",
    );
    const unreadableOutside = join(outsideDir, "unreadable.proto");
    await writeFile(unreadableOutside, `syntax = "proto3";\n`, "utf8");
    await chmod(unreadableOutside, 0o000);

    await symlink(secretOutsideProto, join(projectDir, "defs/escape.proto"));
    await symlink(unreadableOutside, join(projectDir, "defs/escape-unreadable.proto"));
    await symlink(outsideDir, join(projectDir, "defs/outside-link"));
    await symlink(secretInTree, join(projectDir, "defs/masked-secret.proto"));

    await writeFile(
      join(projectDir, "defs/real.proto"),
      `syntax = "proto3";\npackage demo;\nmessage Ping { string body = 1; }\nservice Echo { rpc Send(Ping) returns (Ping); }\n`,
      "utf8",
    );
    await symlink(join(projectDir, "defs/real.proto"), join(projectDir, "defs/in-tree-link.proto"));

    const symlinkedProject = join(tempDir, "project-link");
    await symlink(projectDir, symlinkedProject);

    try {
      // 1. Direct non-.proto file must be rejected before reading.
      const nonProtoScript = join(projectDir, "non-proto.ts");
      await writeFile(
        nonProtoScript,
        `
        import grpc from "k6/net/grpc";
        const client = new grpc.Client();
        client.load(["defs"], "secret.txt");
        export default function () { client.connect("grpc.example.com:443"); }
        `,
        "utf8",
      );
      const outNonProto = createIoBuffer();
      expect(await runCli(["check", nonProtoScript, "--json"], outNonProto.io)).toBe(1);
      expect(JSON.parse(outNonProto.getStdout()).errors[0]).toMatch(/\.proto/i);

      // 2. Transitive non-.proto import must be rejected before reading.
      await writeFile(
        join(projectDir, "defs/bad-import.proto"),
        `syntax = "proto3";\nimport "secret.txt";\nmessage Bad {}\n`,
        "utf8",
      );
      const badImportScript = join(projectDir, "bad-import.ts");
      await writeFile(
        badImportScript,
        `
        import grpc from "k6/net/grpc";
        const client = new grpc.Client();
        client.load(["defs"], "bad-import.proto");
        export default function () { client.connect("grpc.example.com:443"); }
        `,
        "utf8",
      );
      const outBadImport = createIoBuffer();
      expect(await runCli(["check", badImportScript, "--json"], outBadImport.io)).toBe(1);
      expect(JSON.parse(outBadImport.getStdout()).errors[0]).toMatch(/\.proto/i);

      // 3. Symlink to external .proto file (readable and unreadable) must be rejected before reading.
      for (const linkFile of ["escape.proto", "escape-unreadable.proto"]) {
        const escapeScript = join(projectDir, `escape-${linkFile}.ts`);
        await writeFile(
          escapeScript,
          `
          import grpc from "k6/net/grpc";
          const client = new grpc.Client();
          client.load(["defs"], ${JSON.stringify(linkFile)});
          export default function () { client.connect("grpc.example.com:443"); }
          `,
          "utf8",
        );
        const outEscape = createIoBuffer();
        expect(await runCli(["check", escapeScript, "--json"], outEscape.io)).toBe(1);
        expect(JSON.parse(outEscape.getStdout()).errors[0]).toMatch(
          /outside|symlink|script directory/i,
        );
      }

      // 4. Symlinked directory escaping the real script directory must be rejected.
      const escapeDirScript = join(projectDir, "escape-dir.ts");
      await writeFile(
        escapeDirScript,
        `
        import grpc from "k6/net/grpc";
        const client = new grpc.Client();
        client.load(["defs/outside-link"], "external.proto");
        export default function () { client.connect("grpc.example.com:443"); }
        `,
        "utf8",
      );
      const outEscapeDir = createIoBuffer();
      expect(await runCli(["check", escapeDirScript, "--json"], outEscapeDir.io)).toBe(1);
      expect(JSON.parse(outEscapeDir.getStdout()).errors[0]).toMatch(
        /outside|symlink|script directory/i,
      );

      // 5. In-tree symlink pointing to a non-.proto file must be rejected before reading.
      const maskedScript = join(projectDir, "masked.ts");
      await writeFile(
        maskedScript,
        `
        import grpc from "k6/net/grpc";
        const client = new grpc.Client();
        client.load(["defs"], "masked-secret.proto");
        export default function () { client.connect("grpc.example.com:443"); }
        `,
        "utf8",
      );
      const outMasked = createIoBuffer();
      expect(await runCli(["check", maskedScript, "--json"], outMasked.io)).toBe(1);
      expect(JSON.parse(outMasked.getStdout()).errors[0]).toMatch(/\.proto/i);

      // 6. In-tree symlink to a valid .proto file (even when invoked through a symlinked project dir) succeeds.
      const inTreeLinkScript = join(symlinkedProject, "in-tree-link.ts");
      await writeFile(
        inTreeLinkScript,
        `
        import grpc from "k6/net/grpc";
        const client = new grpc.Client();
        client.load(["defs"], "in-tree-link.proto");
        export default function () { client.connect("grpc.example.com:443"); }
        `,
        "utf8",
      );
      const outInTree = createIoBuffer();
      expect(await runCli(["check", inTreeLinkScript, "--json"], outInTree.io)).toBe(0);
      expect(JSON.parse(outInTree.getStdout()).ok).toBe(true);
    } finally {
      await chmod(unreadableOutside, 0o600).catch(() => {});
    }
  });

  test("bundles valid transitive .proto imports written on a single line", async () => {
    await mkdir(join(tempDir, "defs/common"), { recursive: true });
    await writeFile(
      join(tempDir, "defs/common/leaf.proto"),
      `syntax = "proto3"; package common; message Leaf { string id = 1; }\n`,
      "utf8",
    );
    await writeFile(
      join(tempDir, "defs/common/a.proto"),
      `syntax = "proto3"; package common; import "common/leaf.proto"; message A { Leaf leaf = 1; }\n`,
      "utf8",
    );
    await writeFile(
      join(tempDir, "defs/common/b.proto"),
      `syntax = "proto3"; package common; message B { int32 n = 1; }\n`,
      "utf8",
    );
    await writeFile(
      join(tempDir, "defs/root.proto"),
      `syntax = "proto3"; package demo; option go_package = "https://example.com/demo"; import "common/a.proto"; import public "common/b.proto"; message Req { common.A a = 1; common.B b = 2; } service Demo { rpc Call(Req) returns (Req); }\n`,
      "utf8",
    );

    const scriptPath = join(tempDir, "single-line-imports.js");
    await writeFile(
      scriptPath,
      `
      import grpc from "k6/net/grpc";
      const client = new grpc.Client();
      client.load(["defs"], "root.proto");
      export default function () {
        client.connect("grpc.example.com:443");
        client.invoke("demo.Demo/Call", {});
        client.close();
      }
      `,
      "utf8",
    );

    const api = createFakeHavocApi("pass");
    const apiUrl = await api.start();
    try {
      const out = createIoBuffer();
      const code = await runCli(
        ["run", scriptPath, "--api-url", apiUrl, "--api-key", "chp_live_testkey123456", "--json"],
        out.io,
      );
      expect(code).toBe(0);
      expect(Object.keys(api.getLastRunRequest()?.protoFiles ?? {}).toSorted()).toEqual([
        "defs/common/a.proto",
        "defs/common/b.proto",
        "defs/common/leaf.proto",
        "defs/root.proto",
      ]);
    } finally {
      await api.close();
    }
  });

  test("havoc run prints gRPC request counts and latency percentiles in human output and preserves them in --json", async () => {
    const scriptPath = join(tempDir, "grpc-summary.js");
    await writeFile(
      scriptPath,
      `
      import grpc from "k6/net/grpc";
      const client = new grpc.Client();
      export default function () {
        client.connect("grpc.example.com:443", { reflect: true });
        client.invoke("demo.Echo/Send", { body: "hi" });
        client.close();
      }
      `,
      "utf8",
    );

    const grpcLatency = {
      minMs: 0.4,
      avgMs: 2.1,
      p50Ms: 1.8,
      p90Ms: 3.4,
      p95Ms: 4.5,
      p99Ms: 7.2,
      maxMs: 9.0,
    };
    const api = createFakeHavocApi("pass", {
      summaryOverrides: {
        httpReqs: 0,
        httpReqFailed: 0,
        grpcReqs: 40,
        grpcReqFailed: 3,
        grpcLatency,
        rps: 40,
        latency: grpcLatency,
      },
    });
    const apiUrl = await api.start();
    try {
      const textOut = createIoBuffer();
      const textCode = await runCli(
        ["run", scriptPath, "--api-url", apiUrl, "--api-key", "chp_live_testkey123456"],
        textOut.io,
      );
      expect(textCode).toBe(0);
      const stdout = textOut.getStdout();
      expect(stdout).toContain("Requests: 40 total (40.0 req/s, 3 failed)");
      expect(stdout).toContain("gRPC:     40 total (3 failed, p50=1.8ms p95=4.5ms p99=7.2ms)");
      expect(stdout).not.toContain("gRPC Streams:");

      const jsonOut = createIoBuffer();
      const jsonCode = await runCli(
        ["run", scriptPath, "--api-url", apiUrl, "--api-key", "chp_live_testkey123456", "--json"],
        jsonOut.io,
      );
      expect(jsonCode).toBe(0);
      const parsed = JSON.parse(jsonOut.getStdout());
      expect(parsed.summary.grpcReqs).toBe(40);
      expect(parsed.summary.grpcReqFailed).toBe(3);
      expect(parsed.summary.grpcLatency).toEqual(grpcLatency);
      expect("grpcStreams" in parsed.summary).toBe(false);
    } finally {
      await api.close();
    }

    const grpcStreams = { streams: 12, msgsSent: 36, msgsReceived: 48 };
    const streamApi = createFakeHavocApi("pass", {
      summaryOverrides: {
        httpReqs: 0,
        httpReqFailed: 0,
        grpcReqs: 12,
        grpcReqFailed: 1,
        grpcLatency,
        grpcStreams,
        rps: 12,
        latency: grpcLatency,
      },
    });
    const streamApiUrl = await streamApi.start();
    try {
      const textOut = createIoBuffer();
      const textCode = await runCli(
        ["run", scriptPath, "--api-url", streamApiUrl, "--api-key", "chp_live_testkey123456"],
        textOut.io,
      );
      expect(textCode).toBe(0);
      const stdout = textOut.getStdout();
      expect(stdout).toContain("gRPC:     12 total (1 failed, p50=1.8ms p95=4.5ms p99=7.2ms)");
      expect(stdout).toContain("gRPC Streams: 12 streams (36 sent, 48 recv)");

      const jsonOut = createIoBuffer();
      const jsonCode = await runCli(
        [
          "run",
          scriptPath,
          "--api-url",
          streamApiUrl,
          "--api-key",
          "chp_live_testkey123456",
          "--json",
        ],
        jsonOut.io,
      );
      expect(jsonCode).toBe(0);
      const parsed = JSON.parse(jsonOut.getStdout());
      expect(parsed.summary.grpcStreams).toEqual(grpcStreams);
    } finally {
      await streamApi.close();
    }

    const streamOnlyApi = createFakeHavocApi("pass", {
      summaryOverrides: {
        httpReqs: 0,
        httpReqFailed: 0,
        grpcStreams: { streams: 3, msgsSent: 6, msgsReceived: 0 },
        rps: 0,
      },
    });
    const streamOnlyApiUrl = await streamOnlyApi.start();
    try {
      const textOut = createIoBuffer();
      const textCode = await runCli(
        ["run", scriptPath, "--api-url", streamOnlyApiUrl, "--api-key", "chp_live_testkey123456"],
        textOut.io,
      );
      expect(textCode).toBe(0);
      const stdout = textOut.getStdout();
      expect(stdout).not.toContain("gRPC:     ");
      expect(stdout).toContain("gRPC Streams: 3 streams (6 sent, 0 recv)");
    } finally {
      await streamOnlyApi.close();
    }
  });

  test("rejects dynamic and spread client.load() calls while honoring valid static paths", async () => {
    await mkdir(join(tempDir, "defs"), { recursive: true });
    const protoBody = `syntax = "proto3";\npackage demo;\nmessage Ping { string body = 1; }\nservice Echo { rpc Send(Ping) returns (Ping); }\n`;
    await writeFile(join(tempDir, "echo.proto"), protoBody, "utf8");
    await writeFile(join(tempDir, "defs/echo.proto"), protoBody, "utf8");

    const invalidCases: Array<[string, string]> = [
      [
        "dynamic-env.js",
        `
          import grpc from "k6/net/grpc";
          const client = new grpc.Client();
          client.load([], __ENV.PROTO);
          export default function () {
            client.connect("api.example.com:443");
          }
        `,
      ],
      [
        "spread-files.js",
        `
          import grpc from "k6/net/grpc";
          const client = new grpc.Client();
          const files = ["echo.proto"];
          client.load([], ...files);
          export default function () {
            client.connect("api.example.com:443");
          }
        `,
      ],
      [
        "dynamic-import-dir.js",
        `
          import grpc from "k6/net/grpc";
          const client = new grpc.Client();
          client.load([__ENV.PROTO_DIR], "echo.proto");
          export default function () {
            client.connect("api.example.com:443");
          }
        `,
      ],
      [
        "mixed-static-and-dynamic.js",
        `
          import grpc from "k6/net/grpc";
          const client = new grpc.Client();
          client.load(["defs"], "echo.proto");
          client.load(["defs"], __ENV.EXTRA_PROTO);
          export default function () {
            client.connect("api.example.com:443");
          }
        `,
      ],
    ];

    for (const [name, source] of invalidCases) {
      const scriptPath = join(tempDir, name);
      await writeFile(scriptPath, source, "utf8");
      const out = createIoBuffer();
      const code = await runCli(["check", scriptPath, "--json"], out.io);
      expect(code, name).toBe(1);
      const report = JSON.parse(out.getStdout());
      expect(report.ok, name).toBe(false);
      expect(report.code, name).toBe("validation_error");
      expect(report.errors[0], name).toMatch(/client\.load\(\)|reflect/i);
    }

    // Valid static forms (root dir, null importPaths, const bindings, resolved -e env) still succeed.
    const validStaticScript = join(tempDir, "valid-static.js");
    await writeFile(
      validStaticScript,
      `
        import grpc from "k6/net/grpc";
        const client = new grpc.Client();
        client.load();
        client.load([]);
        client.load(null);
        const DIR = "defs";
        const FILE = "echo.proto";
        client.load([], "echo.proto");
        client.load(null, "echo.proto");
        client.load([DIR], FILE);
        export default function () {
          client.connect("api.example.com:443");
        }
      `,
      "utf8",
    );
    const outValid = createIoBuffer();
    expect(await runCli(["check", validStaticScript, "--json"], outValid.io)).toBe(0);
    expect(JSON.parse(outValid.getStdout()).ok).toBe(true);

    // Env-backed load succeeds when -e PROTO=... resolves to a static relative .proto path.
    const envScript = join(tempDir, "env-resolved.js");
    await writeFile(
      envScript,
      `
        import grpc from "k6/net/grpc";
        const client = new grpc.Client();
        client.load(["defs"], __ENV.PROTO);
        export default function () {
          client.connect("api.example.com:443");
        }
      `,
      "utf8",
    );
    const outEnvOk = createIoBuffer();
    expect(
      await runCli(["check", envScript, "-e", "PROTO=echo.proto", "--json"], outEnvOk.io),
    ).toBe(0);
    expect(JSON.parse(outEnvOk.getStdout()).ok).toBe(true);

    // havoc run also fails locally before making any API call when client.load() is dynamic.
    const outRunFail = createIoBuffer();
    expect(
      await runCli(
        [
          "run",
          envScript,
          "--api-url",
          "http://127.0.0.1:1",
          "--api-key",
          "chp_live_testkey123456",
        ],
        outRunFail.io,
      ),
    ).toBe(1);
    expect(outRunFail.getStderr()).toMatch(/Preflight error:.*client\.load\(\)/i);
  });

  test("havoc check enforces engine-aligned gRPC ports and rejects unsupported gRPC APIs", async () => {
    const cases: Array<{
      name: string;
      source: string;
      expectedExit: number;
      expectedCode?: string;
    }> = [
      {
        name: "leading-zero-loopback.js",
        source: `
          import grpc from "k6/net/grpc";
          const client = new grpc.Client();
          export default function () {
            client.connect("127.0.0.1:050051", { plaintext: true, reflect: true });
          }
        `,
        expectedExit: 1,
        expectedCode: "ssrf_blocked_target",
      },
      {
        name: "out-of-range-port.js",
        source: `
          import grpc from "k6/net/grpc";
          const client = new grpc.Client();
          export default function () {
            client.connect("api.example.com:99999", { reflect: true });
          }
        `,
        expectedExit: 1,
        expectedCode: "validation_error",
      },
      {
        name: "zero-port.js",
        source: `
          import grpc from "k6/net/grpc";
          const client = new grpc.Client();
          export default function () {
            client.connect("api.example.com:0", { reflect: true });
          }
        `,
        expectedExit: 1,
        expectedCode: "validation_error",
      },
      {
        name: "leading-zero-verified-high-vu.js",
        source: `
          import grpc from "k6/net/grpc";
          const client = new grpc.Client();
          export const options = { vus: 50, duration: "10s" };
          export default function () {
            client.connect("api.verified.example.com:000443", { reflect: true });
          }
        `,
        expectedExit: 0,
      },
      {
        name: "unsupported-protoset.js",
        source: `
          import grpc from "k6/net/grpc";
          const client = new grpc.Client();
          client.loadProtoset("service.protoset");
          export default function () {
            client.connect("api.example.com:443");
          }
        `,
        expectedExit: 1,
        expectedCode: "validation_error",
      },
      {
        name: "supported-stream-default.js",
        source: `
          import grpc from "k6/net/grpc";
          const client = new grpc.Client();
          export default function () {
            client.connect("api.verified.example.com:443", { reflect: true });
            const stream = new grpc.Stream(client, "demo.Echo/Chat");
            stream.write({ body: "hi" });
            stream.end();
          }
        `,
        expectedExit: 0,
      },
      {
        name: "supported-stream-named-alias.js",
        source: `
          import * as grpcNs from "k6/net/grpc";
          import { Client, Stream as GrpcStream } from "k6/net/grpc";
          const { Stream } = grpcNs;
          const S = grpcNs.Stream;
          const client = new Client();
          export default function () {
            client.connect("api.verified.example.com:443", { reflect: true });
            new GrpcStream(client, "demo.Echo/Upload").end();
            new Stream(client, "demo.Echo/Feed").end();
            new S(client, "demo.Echo/Chat").end();
          }
        `,
        expectedExit: 0,
      },
      {
        name: "stream-ssrf-blocked.js",
        source: `
          import { Client, Stream } from "k6/net/grpc";
          const client = new Client();
          export default function () {
            client.connect("127.0.0.1:50051", { plaintext: true, reflect: true });
            new Stream(client, "demo.Echo/Chat").end();
          }
        `,
        expectedExit: 1,
        expectedCode: "ssrf_blocked_target",
      },
      {
        name: "stream-dynamic-target-cap.js",
        source: `
          import { Client, Stream } from "k6/net/grpc";
          const client = new Client();
          export const options = { vus: 50, duration: "10s" };
          export default function () {
            client.connect(__ENV.UNKNOWN_GRPC_TARGET, { reflect: true });
            new Stream(client, "demo.Echo/Chat").end();
          }
        `,
        expectedExit: 108,
        expectedCode: "unverified_domain_cap_exceeded",
      },
      {
        name: "unsupported-healthcheck.js",
        source: `
          import grpc from "k6/net/grpc";
          const client = new grpc.Client();
          export default function () {
            client.connect("api.example.com:443", { reflect: true });
            client.healthCheck();
          }
        `,
        expectedExit: 1,
        expectedCode: "validation_error",
      },
      {
        name: "unsupported-tls.js",
        source: `
          import grpc from "k6/net/grpc";
          const client = new grpc.Client();
          export default function () {
            client.connect("api.example.com:443", { reflect: true, tls: { cert: "a", key: "b" } });
          }
        `,
        expectedExit: 1,
        expectedCode: "validation_error",
      },
    ];

    for (const c of cases) {
      const scriptPath = join(tempDir, c.name);
      await writeFile(scriptPath, c.source, "utf8");
      const out = createIoBuffer();
      const code = await runCli(["check", scriptPath, "--json"], out.io);
      expect(code, c.name).toBe(c.expectedExit);
      const report = JSON.parse(out.getStdout());
      if (c.expectedExit === 0) {
        expect(report.ok, c.name).toBe(true);
        expect(report.targetHostnames, c.name).toEqual(["api.verified.example.com"]);
      } else {
        expect(report.ok, c.name).toBe(false);
        expect(report.code, c.name).toBe(c.expectedCode);
      }
    }
  });

  test("havoc check and run accept grpc.Stream with bundled local .proto files", async () => {
    await mkdir(join(tempDir, "defs"), { recursive: true });
    await writeFile(
      join(tempDir, "defs/chat.proto"),
      `syntax = "proto3";\npackage demo;\nmessage ChatMsg { string body = 1; }\nservice Echo { rpc Chat(stream ChatMsg) returns (stream ChatMsg); }\n`,
      "utf8",
    );

    const streamScript = join(tempDir, "stream-proto.ts");
    await writeFile(
      streamScript,
      `
      import { Client, Stream } from "k6/net/grpc";
      const client = new Client();
      client.load(["defs"], "chat.proto");
      export const options = { vus: 5, duration: "10s" };
      export default function () {
        client.connect("grpc.example.com:443");
        const stream = new Stream(client, "demo.Echo/Chat");
        stream.on("data", () => {});
        stream.on("end", () => {
          client.close();
        });
        stream.write({ body: "hello" });
        stream.end();
      }
      `,
      "utf8",
    );

    const outCheck = createIoBuffer();
    expect(await runCli(["check", streamScript, "--json"], outCheck.io)).toBe(0);
    const report = JSON.parse(outCheck.getStdout());
    expect(report.ok).toBe(true);
    expect(report.targetHostnames).toEqual(["grpc.example.com"]);

    const api = createFakeHavocApi("pass");
    const apiUrl = await api.start();
    try {
      const outRun = createIoBuffer();
      const code = await runCli(
        ["run", streamScript, "--api-url", apiUrl, "--api-key", "chp_live_testkey123456", "--json"],
        outRun.io,
      );
      expect(code).toBe(0);
      expect(api.getLastRunRequest()?.protoFiles).toMatchObject({
        "defs/chat.proto": expect.stringContaining(
          "rpc Chat(stream ChatMsg) returns (stream ChatMsg)",
        ),
      });
    } finally {
      await api.close();
    }
  });
});
