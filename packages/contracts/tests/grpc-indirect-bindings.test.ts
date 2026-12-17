import { describe, expect, test } from "vitest";
import {
  analyzeK6Script,
  evaluateDomainVerificationCap,
  extractGrpcProtoLoads,
} from "../src/preflight.js";

describe("indirect k6/net/grpc Client bindings in preflight", () => {
  test("resolves class fields, constructor assignments, private fields, and static fields for targets, SSRF, and proto loads", () => {
    const script = `
      import grpc from "k6/net/grpc";

      class EchoWrapper {
        #priv = new grpc.Client();
        static shared = new grpc.Client();
        client: grpc.Client;

        constructor() {
          this.client = new grpc.Client();
          this.client.load(["protos"], "echo.proto");
          this.#priv.load([], "priv.proto");
          EchoWrapper.shared.load([], "shared.proto");
        }

        ping() {
          this.client.connect("class-ctor.example.com:443", { reflect: false });
          this.#priv.connect("class-priv.example.com:443", { reflect: false });
          EchoWrapper.shared.connect("class-static.example.com:443", { reflect: false });
          this.client.invoke("demo.Echo/Ping", { text: "hi" });
          this.client.close();
        }
      }

      const wrapper = new EchoWrapper();

      export default function () {
        wrapper.ping();
        wrapper.client.connect("class-ext.example.com:443", { reflect: false });
      }
    `;

    const res = analyzeK6Script(script);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.hasUnresolvedDynamicUrl).toBe(false);
      expect(res.targetHostnames.toSorted()).toEqual([
        "class-ctor.example.com",
        "class-ext.example.com",
        "class-priv.example.com",
        "class-static.example.com",
      ]);
    }

    const protos = extractGrpcProtoLoads(script);
    expect(protos.hasDynamicLoad).toBe(false);
    expect(protos.loads).toEqual([
      { importPaths: ["protos"], files: ["echo.proto"] },
      { importPaths: [], files: ["priv.proto"] },
      { importPaths: [], files: ["shared.proto"] },
    ]);

    const ssrfScript = `
      import grpc from "k6/net/grpc";
      class EchoWrapper {
        constructor() {
          this.client = new grpc.Client();
          this.client.load([], "does-not-exist.proto");
        }
        run() {
          this.client.connect("127.0.0.1:50051", { plaintext: true });
        }
      }
      const w = new EchoWrapper();
      export default function () { w.run(); }
    `;
    const ssrfRes = analyzeK6Script(ssrfScript);
    expect(ssrfRes.ok).toBe(false);
    if (!ssrfRes.ok) {
      expect(ssrfRes.code).toBe("ssrf_blocked_target");
    }
    const ssrfProtos = extractGrpcProtoLoads(ssrfScript);
    expect(ssrfProtos.loads).toEqual([{ importPaths: [], files: ["does-not-exist.proto"] }]);
  });

  test("resolves object literal properties, nested objects, mutated properties, object methods, and destructuring", () => {
    const script = `
      import grpc from "k6/net/grpc";

      const clients = {
        echo: new grpc.Client(),
        nested: {
          sub: new grpc.Client(),
        },
        callSub() {
          this.echo.connect("obj-this.example.com:443", { reflect: true });
        },
      };
      clients.echo.load([], "obj-lit.proto");
      clients.nested.sub.load([], "obj-nested.proto");

      const dynamicBag: Record<string, any> = {};
      dynamicBag.mut = new grpc.Client();
      dynamicBag.mut.load([], "obj-mut.proto");

      const { echo } = clients;

      export default function () {
        clients.callSub();
        clients.nested.sub.connect("obj-nested.example.com:443", { reflect: true });
        dynamicBag.mut.connect("obj-mut.example.com:443", { reflect: true });
        echo.connect("obj-destructured.example.com:443", { reflect: true });
      }
    `;

    const res = analyzeK6Script(script);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.hasUnresolvedDynamicUrl).toBe(false);
      expect(res.targetHostnames.toSorted()).toEqual([
        "obj-destructured.example.com",
        "obj-mut.example.com",
        "obj-nested.example.com",
        "obj-this.example.com",
      ]);
    }

    const protos = extractGrpcProtoLoads(script);
    expect(protos.hasDynamicLoad).toBe(false);
    expect(protos.loads).toEqual([
      { importPaths: [], files: ["obj-lit.proto"] },
      { importPaths: [], files: ["obj-nested.proto"] },
      { importPaths: [], files: ["obj-mut.proto"] },
    ]);
  });

  test("resolves factory functions, arrow factories, method factories, wrapper factories, and parameter passing", () => {
    const script = `
      import grpc from "k6/net/grpc";

      function makeRaw() {
        const c = new grpc.Client();
        c.load([], "factory-raw.proto");
        return c;
      }

      const makeArrow = () => makeRaw();

      const factoryObj = {
        create() {
          return new grpc.Client();
        },
      };

      function makeBundle() {
        return { primary: new grpc.Client() };
      }

      function connectHelper(client) {
        client.connect("factory-param.example.com:443", { reflect: true });
      }

      function connectDefault(client = new grpc.Client()) {
        client.connect("default-param.example.com:443", { reflect: true });
      }

      class TsParamPropWrapper {
        constructor(private readonly client: grpc.Client = new grpc.Client()) {
          this.client.load([], "ts-param-prop.proto");
        }
        call() {
          this.client.connect("ts-param-prop.example.com:443", { reflect: true });
        }
      }

      const c1 = makeArrow();
      const c2 = factoryObj.create();
      const bundle = makeBundle();
      bundle.primary.load([], "factory-bundle.proto");
      const tsWrapped = new TsParamPropWrapper();

      export default function () {
        c1.connect("factory-fn.example.com:443", { reflect: true });
        c2.connect("factory-method.example.com:443", { reflect: true });
        makeRaw().connect("factory-inline.example.com:443", { reflect: true });
        connectHelper(bundle.primary);
        connectDefault();
        tsWrapped.call();
      }
    `;

    const res = analyzeK6Script(script);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.hasUnresolvedDynamicUrl).toBe(false);
      expect(res.targetHostnames.toSorted()).toEqual([
        "default-param.example.com",
        "factory-fn.example.com",
        "factory-inline.example.com",
        "factory-method.example.com",
        "factory-param.example.com",
        "ts-param-prop.example.com",
      ]);
    }

    const protos = extractGrpcProtoLoads(script);
    expect(protos.hasDynamicLoad).toBe(false);
    expect(protos.loads).toEqual([
      { importPaths: [], files: ["factory-raw.proto"] },
      { importPaths: [], files: ["ts-param-prop.proto"] },
      { importPaths: [], files: ["factory-bundle.proto"] },
    ]);
  });

  test("resolves let declarations and reassignments without bypassing SSRF or domain verification caps", () => {
    const ssrfScript = `
      import grpc from "k6/net/grpc";
      import http from "k6/http";

      let client = new grpc.Client();
      client.load([], "let-reassigned.proto");

      export const options = { vus: 100, duration: "120s" };

      export default function () {
        http.get("https://verified.example.com/health");
        client = new grpc.Client();
        client.connect("127.0.0.1:50051", { plaintext: true });
      }
    `;
    const ssrfRes = analyzeK6Script(ssrfScript);
    expect(ssrfRes.ok).toBe(false);
    if (!ssrfRes.ok) {
      expect(ssrfRes.code).toBe("ssrf_blocked_target");
    }
    expect(extractGrpcProtoLoads(ssrfScript).loads).toEqual([
      { importPaths: [], files: ["let-reassigned.proto"] },
    ]);

    const capScript = `
      import grpc from "k6/net/grpc";
      import http from "k6/http";

      let client = null;

      export const options = { vus: 100, duration: "120s" };

      export default function () {
        http.get("https://verified.example.com/health");
        client ??= new grpc.Client();
        client.connect("unverified.example.org:443", { reflect: true });
      }
    `;
    const capRes = analyzeK6Script(capScript);
    expect(capRes.ok).toBe(true);
    if (capRes.ok) {
      expect(capRes.targetHostnames.toSorted()).toEqual([
        "unverified.example.org",
        "verified.example.com",
      ]);
      const cap = evaluateDomainVerificationCap({
        vus: 100,
        maxDurationSec: 120,
        targetHostnames: capRes.targetHostnames,
        hasUnresolvedDynamicUrl: capRes.hasUnresolvedDynamicUrl,
        verifiedDomains: ["verified.example.com"],
      });
      expect(cap.allowed).toBe(false);
    }
  });

  test("resolves homogeneous arrays of grpc.Client (indexed and for-of)", () => {
    const script = `
      import grpc from "k6/net/grpc";

      const pool = [new grpc.Client(), new grpc.Client()];
      pool[0].load([], "pool0.proto");

      export default function () {
        pool[__VU % pool.length].connect("pool.example.com:443", { reflect: true });
        for (const c of pool) {
          c.connect("pool-iter.example.com:443", { reflect: true });
        }
      }
    `;
    const res = analyzeK6Script(script);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.hasUnresolvedDynamicUrl).toBe(false);
      expect(res.targetHostnames.toSorted()).toEqual(["pool-iter.example.com", "pool.example.com"]);
    }
    expect(extractGrpcProtoLoads(script).loads).toEqual([
      { importPaths: [], files: ["pool0.proto"] },
    ]);
  });

  test("respects lexical shadowing and ignores unrelated object/class connect and load methods", () => {
    const script = `
      import grpc from "k6/net/grpc";
      import http from "k6/http";

      let client = new grpc.Client();
      const bag = {
        grpc: new grpc.Client(),
        local: {
          connect(_addr: string) { return "ok"; },
          load(_dirs: string[], _file: string) {},
        },
      };

      class LocalService {
        client = {
          connect(_addr: string) { return "ok"; },
          load(_dirs: string[], _file: string) {},
        };
        run() {
          this.client.load([], "not-a-proto.txt");
          this.client.connect("127.0.0.1:50051");
        }
      }

      function shadowedParam(client) {
        client.load([], "shadowed-param.proto");
        client.connect("127.0.0.1:50051");
      }

      export default function () {
        client = new grpc.Client();
        client.connect("real.example.com:443", { reflect: true });
        bag.grpc.connect("bag-real.example.com:443", { reflect: true });
        bag.local.load([], "not-a-proto.txt");
        bag.local.connect("127.0.0.1:50051");
        new LocalService().run();
        shadowedParam({ connect() {}, load() {} });
        {
          const client = { connect() {}, load() {} };
          client.load([], "shadowed-block.proto");
          client.connect("127.0.0.1:50051");
        }
        http.get("https://public.example.com/ok");
      }
    `;

    const res = analyzeK6Script(script);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.hasUnresolvedDynamicUrl).toBe(false);
      expect(res.targetHostnames.toSorted()).toEqual([
        "bag-real.example.com",
        "public.example.com",
        "real.example.com",
      ]);
    }

    const protos = extractGrpcProtoLoads(script);
    expect(protos.hasDynamicLoad).toBe(false);
    expect(protos.loads).toEqual([]);
  });

  test("rejects unresolvable indirect grpc.Client patterns with clear unsupported diagnostics", () => {
    const cases: Array<{ name: string; script: string; expectDynamicLoad?: boolean }> = [
      {
        name: "escaped client via Map",
        script: `
          import grpc from "k6/net/grpc";
          const clients = new Map();
          clients.set("echo", new grpc.Client());
          clients.get("echo").load([], "escaped.proto");
          export default function () {
            const c = clients.get("echo");
            c.connect("127.0.0.1:50051", { plaintext: true });
          }
        `,
        expectDynamicLoad: true,
      },
      {
        name: "escaped client via dynamic computed property",
        script: `
          import grpc from "k6/net/grpc";
          const bag: Record<string, any> = {};
          const k = __ENV.KEY || "echo";
          bag[k] = new grpc.Client();
          export default function () {
            bag[__ENV.OTHER || "echo"].connect("127.0.0.1:50051", { plaintext: true });
          }
        `,
      },
      {
        name: "ambiguous mixed client and non-client receiver",
        script: `
          import grpc from "k6/net/grpc";
          const local = { connect(_a: string) {} };
          let client = __VU > 1 ? new grpc.Client() : local;
          export default function () {
            client.connect("api.example.com:443", { reflect: true });
          }
        `,
      },
      {
        name: "dynamic computed method call on known grpc.Client",
        script: `
          import grpc from "k6/net/grpc";
          const client = new grpc.Client();
          export default function () {
            client[__ENV.METHOD]("127.0.0.1:50051", { plaintext: true });
          }
        `,
      },
      {
        name: "indirect Function.prototype.call on grpc.Client method",
        script: `
          import grpc from "k6/net/grpc";
          const client = new grpc.Client();
          export default function () {
            client.connect.call(client, "127.0.0.1:50051", { plaintext: true });
          }
        `,
      },
    ];

    for (const tc of cases) {
      const res = analyzeK6Script(tc.script);
      expect(res.ok, `${tc.name} should fail preflight`).toBe(false);
      if (!res.ok) {
        expect(res.code, `${tc.name} should return validation_error`).toBe("validation_error");
        expect(res.message.toLowerCase()).toContain("grpc");
      }
      if (tc.expectDynamicLoad) {
        const protos = extractGrpcProtoLoads(tc.script);
        expect(protos.hasDynamicLoad, `${tc.name} should flag hasDynamicLoad`).toBe(true);
      }
    }
  });

  test("resolves Object.freeze, Object.seal, and Object.preventExtensions wrappers for targets, SSRF, and proto loads", () => {
    const script = `
      import grpc from "k6/net/grpc";

      const frozen = Object.freeze({ echo: new grpc.Client() });
      const sealed = Object.seal({ echo: new grpc.Client() });
      const prevented = Object.preventExtensions({ echo: new grpc.Client() });
      const directFrozen = Object.freeze(new grpc.Client());
      const frozenPool = Object.freeze([new grpc.Client()]);

      frozen.echo.load([], "frozen.proto");
      sealed.echo.load(["protos"], "sealed.proto");
      directFrozen.load([], "direct-frozen.proto");

      export default function () {
        frozen.echo.connect("frozen.example.com:443");
        frozen.echo.invoke("demo.Echo/Ping", { text: "hello" });
        frozen.echo.close();

        sealed.echo.connect("sealed.example.com:443");
        prevented.echo.connect("prevented.example.com:443");
        directFrozen.connect("direct-frozen.example.com:443");
        frozenPool[0].connect("pool-frozen.example.com:443");
      }
    `;

    const res = analyzeK6Script(script);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.hasUnresolvedDynamicUrl).toBe(false);
      expect(res.targetHostnames.toSorted()).toEqual([
        "direct-frozen.example.com",
        "frozen.example.com",
        "pool-frozen.example.com",
        "prevented.example.com",
        "sealed.example.com",
      ]);
    }

    const protos = extractGrpcProtoLoads(script);
    expect(protos.hasDynamicLoad).toBe(false);
    expect(protos.loads).toEqual([
      { importPaths: [], files: ["frozen.proto"] },
      { importPaths: ["protos"], files: ["sealed.proto"] },
      { importPaths: [], files: ["direct-frozen.proto"] },
    ]);

    const ssrfScript = `
      import grpc from "k6/net/grpc";
      const clients = Object.freeze({ echo: new grpc.Client() });
      clients.echo.load([], "echo.proto");
      export default function () {
        clients.echo.connect("127.0.0.1:50051", { plaintext: true });
      }
    `;
    const ssrfRes = analyzeK6Script(ssrfScript);
    expect(ssrfRes.ok).toBe(false);
    if (!ssrfRes.ok) {
      expect(ssrfRes.code).toBe("ssrf_blocked_target");
    }
  });

  test("resolves subclasses extending grpc.Client (direct, multi-level, methods, super, frozen) and rejects ambiguous mixes", () => {
    const script = `
      import grpc, { Client } from "k6/net/grpc";

      class EchoClient extends grpc.Client {}
      class SubEchoClient extends EchoClient {
        constructor() {
          super();
          this.load([], "sub-this.proto");
        }
        ping() {
          this.connect("sub-this.example.com:443");
          super.connect("sub-super.example.com:443");
        }
      }
      const NamedSub = class extends Client {};

      const clients = Object.freeze({
        echo: new EchoClient(),
        sub: new SubEchoClient(),
        named: new NamedSub(),
      });
      clients.echo.load([], "echo.proto");
      clients.named.load(["protos"], "named.proto");

      export default function () {
        clients.echo.connect("sub-direct.example.com:443");
        clients.echo.invoke("demo.Echo/Ping", { text: "hello" });
        clients.echo.close();
        clients.sub.ping();
        clients.named.connect("sub-named.example.com:443");
      }
    `;

    const res = analyzeK6Script(script);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.hasUnresolvedDynamicUrl).toBe(false);
      expect(res.targetHostnames.toSorted()).toEqual([
        "sub-direct.example.com",
        "sub-named.example.com",
        "sub-super.example.com",
        "sub-this.example.com",
      ]);
    }

    const protos = extractGrpcProtoLoads(script);
    expect(protos.hasDynamicLoad).toBe(false);
    expect(protos.loads).toEqual([
      { importPaths: [], files: ["sub-this.proto"] },
      { importPaths: [], files: ["echo.proto"] },
      { importPaths: ["protos"], files: ["named.proto"] },
    ]);

    const ssrfScript = `
      import grpc from "k6/net/grpc";
      class EchoClient extends grpc.Client {}
      const clients = { echo: new EchoClient() };
      export default function () {
        clients.echo.connect("127.0.0.1:50051", { plaintext: true });
      }
    `;
    const ssrfRes = analyzeK6Script(ssrfScript);
    expect(ssrfRes.ok).toBe(false);
    if (!ssrfRes.ok) {
      expect(ssrfRes.code).toBe("ssrf_blocked_target");
    }

    const ambiguousScript = `
      import grpc from "k6/net/grpc";
      class EchoClient extends grpc.Client {}
      class LocalMock { connect(_a: string) {} }
      let client = __VU > 1 ? new EchoClient() : new LocalMock();
      export default function () {
        client.connect("api.example.com:443");
      }
    `;
    const ambiguousRes = analyzeK6Script(ambiguousScript);
    expect(ambiguousRes.ok).toBe(false);
    if (!ambiguousRes.ok) {
      expect(ambiguousRes.code).toBe("validation_error");
      expect(ambiguousRes.message.toLowerCase()).toContain("grpc");
    }

    const ambiguousSuperScript = `
      import grpc from "k6/net/grpc";
      class LocalBase { connect(_a: string) {} }
      class MaybeClient extends (__VU > 1 ? grpc.Client : LocalBase) {}
      const client = new MaybeClient();
      export default function () {
        client.connect("api.example.com:443");
      }
    `;
    const ambiguousSuperRes = analyzeK6Script(ambiguousSuperScript);
    expect(ambiguousSuperRes.ok).toBe(false);
    if (!ambiguousSuperRes.ok) {
      expect(ambiguousSuperRes.code).toBe("validation_error");
      expect(ambiguousSuperRes.message.toLowerCase()).toContain("grpc");
    }
  });
});
