import { describe, expect, test } from "vitest";
import { analyzeK6Script, evaluateDomainVerificationCap } from "../src/preflight.js";
import { RunStreamEventSchema } from "../src/schemas/runs.js";
import { RunFinalSummarySchema, RunTickSnapshotSchema } from "../src/schemas/telemetry.js";

describe("analyzeK6Script WebSocket target extraction and SSRF checks", () => {
  test("extracts ws:// and wss:// targets from k6/ws and k6/websockets imports and aliases", () => {
    const script = `
      import ws, { connect as wsConnect } from "k6/ws";
      import { WebSocket } from "k6/websockets";
      import { WebSocket as AliasWs } from "k6/websockets";
      import * as websockets from "k6/websockets";

      export const options = { vus: 50, duration: "30s" };

      export default function () {
        ws.connect("wss://ws1.example.com/chat", { headers: { Origin: "https://ignored.other.org" } }, () => {});
        wsConnect("wss://ws2.example.com/events", () => {});
        new WebSocket("wss://ws3.example.com/std");
        new AliasWs("wss://ws4.example.com/alias");
        new websockets.WebSocket("wss://ws5.example.com/ns");
      }
    `;

    const analyzed = analyzeK6Script(script);
    expect(analyzed.ok).toBe(true);
    if (!analyzed.ok) return;
    expect(analyzed.targetHostnames).toEqual([
      "ws1.example.com",
      "ws2.example.com",
      "ws3.example.com",
      "ws4.example.com",
      "ws5.example.com",
    ]);
    expect(analyzed.hasUnresolvedDynamicUrl).toBe(false);

    const cap = evaluateDomainVerificationCap({
      vus: 50,
      maxDurationSec: 30,
      targetHostnames: analyzed.targetHostnames,
      hasUnresolvedDynamicUrl: analyzed.hasUnresolvedDynamicUrl,
      verifiedDomains: ["example.com"],
    });
    expect(cap.allowed).toBe(true);
  });

  test("blocks SSRF targets passed to imported k6/websockets WebSocket and internal bindings", () => {
    const cases = [
      `
        import { WebSocket } from "k6/websockets";
        export default function () {
          new WebSocket("ws://127.0.0.1:8080/ws");
        }
      `,
      `
        import { WebSocket as WS } from "k6/websockets";
        export default function () {
          new WS("wss://169.254.169.254/latest");
        }
      `,
      `
        import * as wsm from "k6/websockets";
        export default function () {
          new wsm.WebSocket("ws://localhost:9000/socket");
        }
      `,
      `
        import { WebSocket } from "k6/websockets";
        export default function () {
          const Ctor = WebSocket;
          new Ctor("ws://10.0.0.1:8080/internal");
        }
      `,
      `
        export default function () {
          __charpy_ws_connect("ws://127.0.0.1:8080/raw", null, null);
        }
      `,
      `
        export default function () {
          globalThis.__charpy_ws_connect("ws://127.0.0.1:8080/raw", null, null);
        }
      `,
    ];

    for (const script of cases) {
      const res = analyzeK6Script(script);
      expect(res.ok, script).toBe(false);
      if (!res.ok) {
        expect(res.code, script).toBe("ssrf_blocked_target");
      }
    }
  });

  test("marks dynamic k6/websockets URL as unresolved for unverified domain cap enforcement", () => {
    const analyzed = analyzeK6Script(`
      import { WebSocket } from "k6/websockets";
      export const options = { vus: 40, duration: "10s" };
      export default function () {
        new WebSocket(__ENV.WS_URL);
      }
    `);
    expect(analyzed.ok).toBe(true);
    if (!analyzed.ok) return;
    expect(analyzed.hasUnresolvedDynamicUrl).toBe(true);
  });
});

describe("RunFinalSummarySchema optional WebSocket metrics", () => {
  const baseSummary = {
    vus: 10,
    iterations: 10,
    httpReqs: 0,
    httpReqFailed: 0,
    transportErrors: 0,
    checksPassed: 10,
    checksFailed: 0,
    bytesReceived: 1200,
    bytesSent: 800,
    elapsedMs: 500,
    rps: 0,
    latency: { minMs: 0, avgMs: 0, p50Ms: 0, p90Ms: 0, p95Ms: 0, p99Ms: 0, maxMs: 0 },
    thresholdsPassed: true,
    thresholdFailures: [],
    topErrors: [],
    peakRssKb: 32000,
  };

  test("preserves omitted ws field and validates present ws metrics including optional ping", () => {
    const withoutWs = RunFinalSummarySchema.parse(baseSummary);
    expect(withoutWs.ws).toBeUndefined();

    const withWs = RunFinalSummarySchema.parse({
      ...baseSummary,
      ws: {
        sessions: 10,
        msgsSent: 30,
        msgsReceived: 30,
        connecting: { minMs: 1, avgMs: 2, p50Ms: 2, p90Ms: 3, p95Ms: 4, p99Ms: 5, maxMs: 5 },
        sessionDuration: {
          minMs: 10,
          avgMs: 20,
          p50Ms: 20,
          p90Ms: 30,
          p95Ms: 35,
          p99Ms: 40,
          maxMs: 40,
        },
        ping: { minMs: 0.5, avgMs: 1, p50Ms: 1, p90Ms: 1.5, p95Ms: 2, p99Ms: 2.5, maxMs: 2.5 },
      },
    });
    expect(withWs.ws?.sessions).toBe(10);
    expect(withWs.ws?.msgsSent).toBe(30);
    expect(withWs.ws?.ping?.p95Ms).toBe(2);

    const invalidWs = RunFinalSummarySchema.safeParse({
      ...baseSummary,
      ws: {
        sessions: -1,
        msgsSent: 0,
        msgsReceived: 0,
        connecting: baseSummary.latency,
        sessionDuration: baseSummary.latency,
      },
    });
    expect(invalidWs.success).toBe(false);

    const combined = RunFinalSummarySchema.parse({
      ...baseSummary,
      ws: withWs.ws,
      customMetrics: {
        ws_echoes: { type: "counter", count: 30, rate: 60 },
        ws_ok: { type: "rate", passes: 30, fails: 0, rate: 1 },
      },
    });
    expect(combined.ws?.sessions).toBe(10);
    expect(combined.customMetrics?.ws_echoes).toEqual({ type: "counter", count: 30, rate: 60 });
  });

  test("preflight accepts combined k6/ws, k6/websockets, and k6/metrics imports", () => {
    const analyzed = analyzeK6Script(`
      import ws from "k6/ws";
      import { WebSocket } from "k6/websockets";
      import { Counter, Rate, Trend, Gauge } from "k6/metrics";
      const sent = new Counter("ws_sent_custom");
      const ok = new Rate("ws_ok_custom");
      const rtt = new Trend("ws_rtt_custom", true);
      const depth = new Gauge("ws_depth_custom");
      export const options = { vus: 4, duration: "10s" };
      export default function () {
        ws.connect("wss://ws-a.example.com/feed", () => { sent.add(1); ok.add(true); });
        new WebSocket("wss://ws-b.example.com/events");
        rtt.add(12);
        depth.add(1);
      }
    `);
    expect(analyzed.ok).toBe(true);
    if (!analyzed.ok) return;
    expect(analyzed.targetHostnames).toEqual(["ws-a.example.com", "ws-b.example.com"]);
  });
});

describe("RunTickSnapshotSchema optional WebSocket progress", () => {
  const baseTick = {
    seq: 1,
    elapsedMs: 1000,
    activeVus: 10,
    windowReqs: 0,
    windowErrors: 0,
    rps: 0,
    totalReqs: 0,
    totalErrors: 0,
    checksPassed: 10,
    checksFailed: 0,
    bytesReceived: 1200,
    bytesSent: 800,
    latency: { minMs: 0, avgMs: 0, p50Ms: 0, p90Ms: 0, p95Ms: 0, p99Ms: 0, maxMs: 0 },
    rssKb: 32000,
    timestamp: "2026-12-15T08:00:01.000Z",
  };

  test("preserves omitted ws field, parses present ws counters, and rejects invalid payloads", () => {
    const withoutWs = RunTickSnapshotSchema.parse(baseTick);
    expect(withoutWs.ws).toBeUndefined();

    const withWs = RunTickSnapshotSchema.parse({
      ...baseTick,
      ws: {
        sessions: 4,
        msgsSent: 12,
        msgsReceived: 10,
      },
    });
    expect(withWs.ws).toEqual({
      sessions: 4,
      msgsSent: 12,
      msgsReceived: 10,
    });

    const streamEvent = RunStreamEventSchema.parse({
      type: "tick",
      runId: "run_ws_1",
      tick: {
        ...baseTick,
        ws: {
          sessions: 4,
          msgsSent: 12,
          msgsReceived: 10,
        },
      },
    });
    expect(streamEvent.type === "tick" ? streamEvent.tick.ws : undefined).toEqual({
      sessions: 4,
      msgsSent: 12,
      msgsReceived: 10,
    });

    for (const invalidWs of [
      { sessions: -1, msgsSent: 0, msgsReceived: 0 },
      { sessions: 0, msgsSent: -2, msgsReceived: 0 },
      { sessions: 0, msgsSent: 0, msgsReceived: -3 },
      { sessions: 1.5, msgsSent: 0, msgsReceived: 0 },
      { sessions: 1, msgsSent: 2 },
      null,
    ]) {
      const parsed = RunTickSnapshotSchema.safeParse({
        ...baseTick,
        ws: invalidWs,
      });
      expect(parsed.success, JSON.stringify(invalidWs)).toBe(false);
    }
  });
});

test("recognizes aliased default imports for both socket APIs before dispatch", () => {
  for (const [module, call] of [
    ["ws", "socket.connect"],
    ["websockets", "new socket.WebSocket"],
  ]) {
    const result = analyzeK6Script(`import { default as socket } from "k6/${module}";
      export default function () { ${call}("ws://127.0.0.1:8080", () => {}); }`);
    expect(result).toMatchObject({ ok: false, code: "ssrf_blocked_target" });
  }
});

test("accepts named timer imports with WebSocket clients", () => {
  expect(
    analyzeK6Script(`import { setTimeout } from "k6/timers";
    import { WebSocket } from "k6/websockets";
    export default function () { const s = new WebSocket("wss://example.com"); setTimeout(() => s.close(), 20); }`)
      .ok,
  ).toBe(true);
});
