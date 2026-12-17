import { describe, expect, test } from "vitest";
import { analyzeK6Script, evaluateDomainVerificationCap } from "../src/preflight.js";

describe("indirect WebSocket bindings and internal bridge descriptors", () => {
  test("extracts hosts, blocks SSRF, and preserves cap checks for class AppSocket extends WebSocket", () => {
    const unverifiedScript = `
      import http from "k6/http";
      import { WebSocket } from "k6/websockets";

      class AppSocket extends WebSocket {}
      class MidSocket extends WebSocket {}
      class DeepSocket extends MidSocket {
        constructor(url: string) {
          super(url);
        }
      }
      class PathSocket extends WebSocket {
        constructor(path: string) {
          super(\`wss://path.example.org\${path}\`);
        }
      }
      const ExprSocket = class extends WebSocket {};

      export const options = { vus: 100, duration: "120s" };

      export default function () {
        http.get("https://verified.example.com/health");
        new AppSocket("wss://sub1.example.org/ws");
        new DeepSocket("wss://sub2.example.org/ws");
        new PathSocket("/chat");
        new ExprSocket("wss://sub3.example.org/ws");
      }
    `;

    const analyzed = analyzeK6Script(unverifiedScript);
    expect(analyzed.ok).toBe(true);
    if (analyzed.ok) {
      expect(analyzed.hasUnresolvedDynamicUrl).toBe(false);
      expect(analyzed.targetHostnames.toSorted()).toEqual([
        "path.example.org",
        "sub1.example.org",
        "sub2.example.org",
        "sub3.example.org",
        "verified.example.com",
      ]);
      const cap = evaluateDomainVerificationCap({
        vus: 100,
        maxDurationSec: 120,
        targetHostnames: analyzed.targetHostnames,
        hasUnresolvedDynamicUrl: analyzed.hasUnresolvedDynamicUrl,
        verifiedDomains: ["verified.example.com"],
      });
      expect(cap.allowed).toBe(false);
    }

    const ssrfCases = [
      `
        import http from "k6/http";
        import { WebSocket } from "k6/websockets";
        class AppSocket extends WebSocket {}
        export default function () {
          http.get("https://verified.example.com/health");
          new AppSocket("ws://127.0.0.1:8080/ws");
        }
      `,
      `
        import http from "k6/http";
        class AppSocket extends WebSocket {}
        export default function () {
          http.get("https://verified.example.com/health");
          new AppSocket("ws://10.0.0.1:8080/ws");
        }
      `,
      `
        import http from "k6/http";
        import * as websockets from "k6/websockets";
        class AppSocket extends websockets.WebSocket {
          constructor() {
            super("ws://169.254.169.254/latest");
          }
        }
        export default function () {
          http.get("https://verified.example.com/health");
          new AppSocket();
        }
      `,
      `
        import http from "k6/http";
        class AppSocket extends globalThis.WebSocket {
          constructor(host: string) {
            super(\`wss://\${host}/ws\`);
          }
        }
        export default function () {
          http.get("https://verified.example.com/health");
          new AppSocket("127.0.0.1");
        }
      `,
    ];

    for (const script of ssrfCases) {
      const res = analyzeK6Script(script);
      expect(res, script).toMatchObject({ ok: false, code: "ssrf_blocked_target" });
    }

    const dynamicScript = `
      import http from "k6/http";
      import { WebSocket } from "k6/websockets";
      class AppSocket extends WebSocket {
        constructor(url: string) {
          super(url);
        }
      }
      export const options = { vus: 100, duration: "120s" };
      export default function () {
        http.get("https://verified.example.com/health");
        new AppSocket(__ENV.WS_URL);
      }
    `;
    const dynRes = analyzeK6Script(dynamicScript);
    expect(dynRes.ok).toBe(true);
    if (dynRes.ok) {
      expect(dynRes.hasUnresolvedDynamicUrl).toBe(true);
      const cap = evaluateDomainVerificationCap({
        vus: 100,
        maxDurationSec: 120,
        targetHostnames: dynRes.targetHostnames,
        hasUnresolvedDynamicUrl: dynRes.hasUnresolvedDynamicUrl,
        verifiedDomains: ["verified.example.com"],
      });
      expect(cap.allowed).toBe(false);
    }

    // Verified static subclass with custom constructor must NOT suffer overbroad refusal.
    const verifiedStaticScript = `
      import http from "k6/http";
      import { WebSocket } from "k6/websockets";
      class AppSocket extends WebSocket {
        constructor(url: string) {
          super(url);
        }
      }
      export const options = { vus: 100, duration: "120s" };
      export default function () {
        http.get("https://verified.example.com/health");
        new AppSocket("wss://ws.verified.example.com/chat");
      }
    `;
    const verifiedRes = analyzeK6Script(verifiedStaticScript);
    expect(verifiedRes.ok).toBe(true);
    if (verifiedRes.ok) {
      expect(verifiedRes.hasUnresolvedDynamicUrl).toBe(false);
      expect(verifiedRes.targetHostnames.toSorted()).toEqual([
        "verified.example.com",
        "ws.verified.example.com",
      ]);
      const cap = evaluateDomainVerificationCap({
        vus: 100,
        maxDurationSec: 120,
        targetHostnames: verifiedRes.targetHostnames,
        hasUnresolvedDynamicUrl: verifiedRes.hasUnresolvedDynamicUrl,
        verifiedDomains: ["verified.example.com"],
      });
      expect(cap.allowed).toBe(true);
    }
  });

  test("extracts hosts and blocks SSRF for object-wrapped net = { ws, WebSocket } and container patterns", () => {
    const script = `
      import http from "k6/http";
      import ws from "k6/ws";
      import { WebSocket } from "k6/websockets";

      const net = { ws, WebSocket };
      const frozen = Object.freeze({ ...net, directConnect: ws.connect });
      const { ws: destructuredWs, WebSocket: DestructuredWS } = net;
      const bag: Record<string, any> = {};
      bag.ws = ws;
      bag.WebSocket = WebSocket;
      class NetSubSocket extends net.WebSocket {}
      const arr = [ws, WebSocket];

      export const options = { vus: 100, duration: "120s" };

      export default function () {
        http.get("https://verified.example.com/health");
        net.ws.connect("wss://net-ws.example.org/chat", () => {});
        new net.WebSocket("wss://net-std.example.org/events");
        net["ws"]["connect"]("wss://net-bracket.example.org/chat", () => {});
        new net["WebSocket"]("wss://net-bracket-std.example.org/events");
        frozen.directConnect("wss://frozen-direct.example.org/ws", () => {});
        destructuredWs.connect("wss://destr-ws.example.org/ws", () => {});
        new DestructuredWS("wss://destr-std.example.org/ws");
        bag.ws.connect("wss://bag-ws.example.org/ws", () => {});
        new bag.WebSocket("wss://bag-std.example.org/ws");
        new NetSubSocket("wss://net-sub.example.org/ws");
        arr[0].connect("wss://arr-ws.example.org/ws", () => {});
        new arr[1]("wss://arr-std.example.org/ws");
      }
    `;

    const analyzed = analyzeK6Script(script);
    expect(analyzed.ok).toBe(true);
    if (analyzed.ok) {
      expect(analyzed.hasUnresolvedDynamicUrl).toBe(false);
      expect(analyzed.targetHostnames.toSorted()).toEqual([
        "arr-std.example.org",
        "arr-ws.example.org",
        "bag-std.example.org",
        "bag-ws.example.org",
        "destr-std.example.org",
        "destr-ws.example.org",
        "frozen-direct.example.org",
        "net-bracket-std.example.org",
        "net-bracket.example.org",
        "net-std.example.org",
        "net-sub.example.org",
        "net-ws.example.org",
        "verified.example.com",
      ]);
      const cap = evaluateDomainVerificationCap({
        vus: 100,
        maxDurationSec: 120,
        targetHostnames: analyzed.targetHostnames,
        hasUnresolvedDynamicUrl: analyzed.hasUnresolvedDynamicUrl,
        verifiedDomains: ["verified.example.com"],
      });
      expect(cap.allowed).toBe(false);
    }

    const ssrfCases = [
      `
        import http from "k6/http";
        import ws from "k6/ws";
        import { WebSocket } from "k6/websockets";
        const net = { ws, WebSocket };
        export default function () {
          http.get("https://verified.example.com/health");
          net.ws.connect("ws://127.0.0.1:8080/ws", () => {});
        }
      `,
      `
        import http from "k6/http";
        import ws from "k6/ws";
        import { WebSocket } from "k6/websockets";
        const net = { ws, WebSocket };
        export default function () {
          http.get("https://verified.example.com/health");
          new net.WebSocket("ws://127.0.0.1:8080/ws");
        }
      `,
    ];

    for (const s of ssrfCases) {
      expect(analyzeK6Script(s), s).toMatchObject({ ok: false, code: "ssrf_blocked_target" });
    }

    const dynNet = analyzeK6Script(`
      import http from "k6/http";
      import ws from "k6/ws";
      import { WebSocket } from "k6/websockets";
      const net = { ws, WebSocket };
      export default function () {
        http.get("https://verified.example.com/health");
        net.ws.connect(__ENV.WS_URL, () => {});
      }
    `);
    expect(dynNet.ok).toBe(true);
    if (dynNet.ok) {
      expect(dynNet.hasUnresolvedDynamicUrl).toBe(true);
    }
  });

  test("tracks let reassignments for ws, ws.connect, WebSocket, subclasses, and containers", () => {
    const script = `
      import http from "k6/http";
      import ws from "k6/ws";
      import { WebSocket } from "k6/websockets";

      class AppSocket extends WebSocket {}

      let wsClient: any = null;
      let Ctor: any = null;
      let connectFn: any;
      let SubCtor: any = null;
      let net: any = null;

      function helperConnect() {
        wsClient.connect("wss://let-helper.example.org/ws", () => {});
      }

      export const options = { vus: 100, duration: "120s" };

      export default function () {
        http.get("https://verified.example.com/health");
        wsClient = ws;
        Ctor ??= WebSocket;
        connectFn = ws.connect;
        SubCtor = AppSocket;
        net = { ws, WebSocket };

        helperConnect();
        new Ctor("wss://let-ctor.example.org/ws");
        connectFn("wss://let-fn.example.org/ws", () => {});
        new SubCtor("wss://let-sub.example.org/ws");
        net.ws.connect("wss://let-net-ws.example.org/ws", () => {});
        new net.WebSocket("wss://let-net-std.example.org/ws");
      }
    `;

    const analyzed = analyzeK6Script(script);
    expect(analyzed.ok).toBe(true);
    if (analyzed.ok) {
      expect(analyzed.hasUnresolvedDynamicUrl).toBe(false);
      expect(analyzed.targetHostnames.toSorted()).toEqual([
        "let-ctor.example.org",
        "let-fn.example.org",
        "let-helper.example.org",
        "let-net-std.example.org",
        "let-net-ws.example.org",
        "let-sub.example.org",
        "verified.example.com",
      ]);
      const cap = evaluateDomainVerificationCap({
        vus: 100,
        maxDurationSec: 120,
        targetHostnames: analyzed.targetHostnames,
        hasUnresolvedDynamicUrl: analyzed.hasUnresolvedDynamicUrl,
        verifiedDomains: ["verified.example.com"],
      });
      expect(cap.allowed).toBe(false);
    }

    const ssrfCases = [
      `
        import http from "k6/http";
        import ws from "k6/ws";
        let sock = ws;
        export default function () {
          http.get("https://verified.example.com/health");
          sock = ws;
          sock.connect("ws://127.0.0.1:8080/ws", () => {});
        }
      `,
      `
        import http from "k6/http";
        import { WebSocket } from "k6/websockets";
        let Ctor: any = null;
        export default function () {
          http.get("https://verified.example.com/health");
          Ctor ??= WebSocket;
          new Ctor("ws://127.0.0.1:8080/ws");
        }
      `,
    ];

    for (const s of ssrfCases) {
      expect(analyzeK6Script(s), s).toMatchObject({ ok: false, code: "ssrf_blocked_target" });
    }

    const dynLet = analyzeK6Script(`
      import http from "k6/http";
      import { WebSocket } from "k6/websockets";
      let Ctor: any;
      export default function () {
        http.get("https://verified.example.com/health");
        Ctor = WebSocket;
        new Ctor(__ENV.WS_URL);
      }
    `);
    expect(dynLet.ok).toBe(true);
    if (dynLet.ok) {
      expect(dynLet.hasUnresolvedDynamicUrl).toBe(true);
    }
  });

  test("extracts hosts, blocks SSRF, and flags dynamic descriptors for __charpy_ws_poll and __charpy_ws_enqueue", () => {
    const unverifiedScript = `
      import http from "k6/http";
      const enqueue = __charpy_ws_enqueue;
      let poll: any = null;
      const connectCmd = { op: "start_connect", connect_id: 1, url: "wss://enqueue-var.example.org/ws" };

      export const options = { vus: 100, duration: "120s" };

      export default function () {
        http.get("https://verified.example.com/health");
        poll = globalThis.__charpy_ws_poll;
        __charpy_ws_enqueue({ op: "start_connect", connect_id: 1, url: "wss://enqueue-direct.example.org/ws" });
        globalThis.__charpy_ws_enqueue(connectCmd);
        enqueue({ op: "ping", session_id: 1 });
        __charpy_ws_poll(
          [
            { op: "text", session_id: 1, text: "hello" },
            { op: "start_connect", connect_id: 2, url: "wss://poll-direct.example.org/ws" },
          ],
          [1],
          1000,
          [2],
        );
        poll(
          [{ op: "start_connect", connect_id: 3, url: "wss://poll-alias.example.org/ws" }],
          [],
          500,
          [3],
        );
      }
    `;

    const analyzed = analyzeK6Script(unverifiedScript);
    expect(analyzed.ok).toBe(true);
    if (analyzed.ok) {
      expect(analyzed.hasUnresolvedDynamicUrl).toBe(false);
      expect(analyzed.targetHostnames.toSorted()).toEqual([
        "enqueue-direct.example.org",
        "enqueue-var.example.org",
        "poll-alias.example.org",
        "poll-direct.example.org",
        "verified.example.com",
      ]);
      const cap = evaluateDomainVerificationCap({
        vus: 100,
        maxDurationSec: 120,
        targetHostnames: analyzed.targetHostnames,
        hasUnresolvedDynamicUrl: analyzed.hasUnresolvedDynamicUrl,
        verifiedDomains: ["verified.example.com"],
      });
      expect(cap.allowed).toBe(false);
    }

    const ssrfCases = [
      `
        import http from "k6/http";
        export default function () {
          http.get("https://verified.example.com/health");
          __charpy_ws_enqueue({ op: "start_connect", connect_id: 1, url: "ws://127.0.0.1:8080/secret" });
        }
      `,
      `
        import http from "k6/http";
        export default function () {
          http.get("https://verified.example.com/health");
          globalThis.__charpy_ws_poll(
            [{ op: "start_connect", connect_id: 1, url: "ws://127.0.0.1:8080/secret" }],
            [],
            1000,
            [1],
          );
        }
      `,
      `
        import http from "k6/http";
        export default function () {
          http.get("https://verified.example.com/health");
          const cmds: any[] = [];
          cmds.push({ op: "start_connect", connect_id: 1, url: "ws://127.0.0.1:8080/secret" });
          __charpy_ws_poll(cmds, [], 1000, [1]);
        }
      `,
      `
        import http from "k6/http";
        export default function () {
          http.get("https://verified.example.com/health");
          __charpy_ws_enqueue({ op: "start_connect", connect_id: 1, url: "wss://sub.lvh.me/ws" });
        }
      `,
    ];

    for (const s of ssrfCases) {
      expect(analyzeK6Script(s), s).toMatchObject({ ok: false, code: "ssrf_blocked_target" });
    }

    const dynamicCases = [
      `
        import http from "k6/http";
        export default function (cmd: any) {
          http.get("https://verified.example.com/health");
          __charpy_ws_enqueue(cmd);
        }
      `,
      `
        import http from "k6/http";
        export default function (cmds: any) {
          http.get("https://verified.example.com/health");
          __charpy_ws_poll(cmds, [], 1000, []);
        }
      `,
      `
        import http from "k6/http";
        export default function () {
          http.get("https://verified.example.com/health");
          __charpy_ws_enqueue({ op: "start_connect", connect_id: 1, url: __ENV.WS_URL });
        }
      `,
      `
        import http from "k6/http";
        export default function () {
          http.get("https://verified.example.com/health");
          const cmd: any = { op: "ping", session_id: 1 };
          cmd.op = "start_connect";
          cmd.url = __ENV.WS_URL;
          __charpy_ws_enqueue(cmd);
        }
      `,
    ];

    for (const s of dynamicCases) {
      const res = analyzeK6Script(s);
      expect(res.ok, s).toBe(true);
      if (res.ok) {
        expect(res.hasUnresolvedDynamicUrl, s).toBe(true);
        const cap = evaluateDomainVerificationCap({
          vus: 100,
          maxDurationSec: 120,
          targetHostnames: res.targetHostnames,
          hasUnresolvedDynamicUrl: res.hasUnresolvedDynamicUrl,
          verifiedDomains: ["verified.example.com"],
        });
        expect(cap.allowed, s).toBe(false);
      }
    }

    // Non-start_connect internal commands alone must NOT mark the script dynamic.
    const nonConnectOnly = analyzeK6Script(`
      import http from "k6/http";
      export default function () {
        http.get("https://verified.example.com/health");
        __charpy_ws_enqueue({ op: "ping", session_id: 1 });
        __charpy_ws_poll([{ op: "text", session_id: 1, text: "ok" }], [1], 1000);
        __charpy_ws_poll([], [1], 1000);
      }
    `);
    expect(nonConnectOnly.ok).toBe(true);
    if (nonConnectOnly.ok) {
      expect(nonConnectOnly.hasUnresolvedDynamicUrl).toBe(false);
      expect(nonConnectOnly.targetHostnames).toEqual(["verified.example.com"]);
    }
  });

  test("preserves lexical shadowing and avoids overbroad refusal on unrelated objects and classes", () => {
    const script = `
      import http from "k6/http";
      import ws from "k6/ws";
      import { WebSocket } from "k6/websockets";

      class BaseMock {
        constructor(_url: string) {}
      }
      class LocalSocket extends BaseMock {}

      function shadowedParams(
        ws: any,
        WebSocket: any,
        __charpy_ws_poll: any,
        __charpy_ws_enqueue: any,
        __charpy_ws_connect: any,
        globalThis: any,
      ) {
        const net = { ws, WebSocket };
        net.ws.connect("ws://127.0.0.1:8080/shadow-param", () => {});
        new net.WebSocket("ws://127.0.0.1:8080/shadow-param");
        class AppSocket extends WebSocket {}
        new AppSocket("ws://127.0.0.1:8080/shadow-param");
        __charpy_ws_connect("ws://127.0.0.1:8080/shadow-param");
        __charpy_ws_enqueue({ op: "start_connect", url: "ws://127.0.0.1:8080/shadow-param" });
        __charpy_ws_poll([{ op: "start_connect", url: "ws://127.0.0.1:8080/shadow-param" }], [], 0);
        globalThis.__charpy_ws_poll([{ op: "start_connect", url: "ws://127.0.0.1:8080/shadow-param" }], [], 0);
      }

      export default function () {
        http.get("https://verified.example.com/health");
        new LocalSocket("ws://127.0.0.1:8080/unrelated");
        {
          class WebSocket {
            constructor(_url: string) {}
          }
          class AppSocket extends WebSocket {}
          const ws = { connect(_url: string) {} };
          const net = { ws, WebSocket };
          const __charpy_ws_poll = (_cmds: any[]) => {};
          const __charpy_ws_enqueue = (_cmd: any) => {};
          net.ws.connect("ws://127.0.0.1:8080/shadow-block");
          new net.WebSocket("ws://127.0.0.1:8080/shadow-block");
          new AppSocket("ws://127.0.0.1:8080/shadow-block");
          __charpy_ws_enqueue({ op: "start_connect", url: "ws://127.0.0.1:8080/shadow-block" });
          __charpy_ws_poll([{ op: "start_connect", url: "ws://127.0.0.1:8080/shadow-block" }]);
        }
        const fake = { connect(_url: string) {} };
        fake.connect("ws://127.0.0.1:8080/fake");
        shadowedParams(fake, BaseMock, () => {}, () => {}, () => {}, { __charpy_ws_poll: () => {} });
        const net = { ws, WebSocket };
        net.ws.connect("wss://real.verified.example.com/ws", () => {});
        new net.WebSocket("wss://std.verified.example.com/ws");
      }
    `;

    const analyzed = analyzeK6Script(script);
    expect(analyzed.ok).toBe(true);
    if (analyzed.ok) {
      expect(analyzed.hasUnresolvedDynamicUrl).toBe(false);
      expect(analyzed.targetHostnames.toSorted()).toEqual([
        "real.verified.example.com",
        "std.verified.example.com",
        "verified.example.com",
      ]);
    }
  });
});

test("uses the HTTP URL at each call before var redeclaration", () => {
  const result = analyzeK6Script(`
    import http from "k6/http";
    export default function () {
      var url = "https://api.example.org"; http.get(url);
      var url = "https://verified.example.com"; http.get(url);
    }
  `);
  expect(result.targetHostnames).toEqual(["api.example.org", "verified.example.com"]);
});

test("resolves quoted socket API keys in destructuring patterns", () => {
  const result = analyzeK6Script(`
    import ws from "k6/ws";
    import * as modern from "k6/websockets";
    const {"connect": openSocket} = ws;
    const {"WebSocket": Socket} = modern;
    export default function () {
      openSocket("wss://legacy.example.com", () => {});
      new Socket("wss://modern.example.com");
    }
  `);
  expect(result).toMatchObject({
    ok: true,
    hasUnresolvedDynamicUrl: false,
    targetHostnames: ["legacy.example.com", "modern.example.com"],
  });
});

test("resolves computed socket methods before a later var declaration changes the key", () => {
  const result = analyzeK6Script(`
    import ws from "k6/ws";
    import * as modern from "k6/websockets";
    import http from "k6/http";
    export default function () {
      var method = "connect";
      ws[method]("wss://other.example.org", () => {});
      var method = "WebSocket";
      const { [method]: Socket } = modern;
      var method = "get";
      new Socket("wss://socket.example.org");
      http[method]("https://verified.example.com");
    }
  `);
  expect(result).toMatchObject({
    ok: true,
    hasUnresolvedDynamicUrl: false,
    targetHostnames: ["other.example.org", "socket.example.org", "verified.example.com"],
  });
});
