import { describe, expect, test } from "vitest";
import { MAX_CUSTOM_METRICS } from "../src/limits.js";
import { analyzeK6Script } from "../src/preflight.js";
import { CustomMetricSummarySchema, RunFinalSummarySchema } from "../src/schemas/telemetry.js";

const baseSummary = {
  vus: 4,
  iterations: 20,
  httpReqs: 20,
  httpReqFailed: 0,
  transportErrors: 0,
  checksPassed: 20,
  checksFailed: 0,
  bytesReceived: 4096,
  bytesSent: 1024,
  elapsedMs: 1000,
  rps: 20,
  latency: {
    minMs: 1,
    avgMs: 2,
    p50Ms: 2,
    p90Ms: 3,
    p95Ms: 4,
    p99Ms: 5,
    maxMs: 6,
  },
  thresholdsPassed: true,
  thresholdFailures: [],
  topErrors: [],
  peakRssKb: 10240,
};

describe("custom k6/metrics summary schemas and preflight", () => {
  test("accepts omitted customMetrics and all four CustomMetricSummary variants", () => {
    const withoutCustom = RunFinalSummarySchema.parse(baseSummary);
    expect(withoutCustom.customMetrics).toBeUndefined();

    const withCustom = RunFinalSummarySchema.parse({
      ...baseSummary,
      customMetrics: {
        orders_created: { type: "counter", count: 13.5, rate: 13.5 },
        order_success_rate: { type: "rate", passes: 18, fails: 6, rate: 0.75 },
        order_latency_ms: {
          type: "trend",
          count: 24,
          min: -5,
          avg: 17.5,
          med: 17.5,
          p90: 35.5,
          p95: 38,
          p99: 39.6,
          max: 40,
          isTime: true,
        },
        queue_depth: { type: "gauge", value: 7, min: -3, max: 42 },
      },
    });
    expect(withCustom.customMetrics?.orders_created).toEqual({
      type: "counter",
      count: 13.5,
      rate: 13.5,
    });
    expect(withCustom.customMetrics?.order_latency_ms?.isTime).toBe(true);
  });

  test("rejects malformed customMetrics entries and counts exceeding MAX_CUSTOM_METRICS", () => {
    expect(CustomMetricSummarySchema.safeParse({ type: "unknown", count: 1 }).success).toBe(false);
    expect(
      CustomMetricSummarySchema.safeParse({ type: "rate", passes: -1, fails: 0, rate: 0 }).success,
    ).toBe(false);
    expect(
      CustomMetricSummarySchema.safeParse({ type: "rate", passes: 1, fails: 0, rate: 1.5 }).success,
    ).toBe(false);
    expect(
      CustomMetricSummarySchema.safeParse({ type: "counter", count: Number.NaN, rate: 0 }).success,
    ).toBe(false);
    expect(
      CustomMetricSummarySchema.safeParse({
        type: "trend",
        count: -1,
        min: 0,
        avg: 0,
        med: 0,
        p90: 0,
        p95: 0,
        p99: 0,
        max: 0,
      }).success,
    ).toBe(false);

    const tooMany: Record<string, unknown> = {};
    for (let i = 0; i <= MAX_CUSTOM_METRICS; i++) {
      tooMany[`m_${i}`] = { type: "counter", count: i, rate: i };
    }
    expect(
      RunFinalSummarySchema.safeParse({
        ...baseSummary,
        customMetrics: tooMany,
      }).success,
    ).toBe(false);
  });

  test("rejects statically clear abortOnFail:true and tagged thresholds while preserving valid builtins and dynamic JS", () => {
    const rejectedCases: Array<{
      name: string;
      script: string;
      env?: Record<string, string>;
      needle: string;
    }> = [
      {
        name: "inline abortOnFail true on custom metric",
        script: `
          import { Counter } from "k6/metrics";
          const orders = new Counter("orders_created");
          export const options = {
            iterations: 1,
            thresholds: {
              orders_created: [{ threshold: "count>0", abortOnFail: true }],
            },
          };
          export default function () { orders.add(1); }
        `,
        needle: "abortonfail",
      },
      {
        name: "inline abortOnFail true on builtin metric",
        script: `
          import http from "k6/http";
          export const options = {
            iterations: 1,
            thresholds: {
              http_req_duration: [{ threshold: "p(95)<500", abortOnFail: true }],
            },
          };
          export default function () { http.get("https://api.example.com/"); }
        `,
        needle: "abortonfail",
      },
      {
        name: "const/env resolved abortOnFail true",
        script: `
          import { Counter } from "k6/metrics";
          const orders = new Counter("orders_created");
          const STRICT = __ENV.STRICT === "1";
          export const options = {
            iterations: 1,
            thresholds: {
              orders_created: [{ threshold: "count>0", abortOnFail: STRICT }],
            },
          };
          export default function () { orders.add(1); }
        `,
        env: { STRICT: "1" },
        needle: "abortonfail",
      },
      {
        name: "assigned options.thresholds with abortOnFail true",
        script: `
          import { Counter } from "k6/metrics";
          const orders = new Counter("orders_created");
          export const options = { iterations: 1 };
          options.thresholds = {
            orders_created: [{ threshold: "count>0", abortOnFail: true }],
          };
          export default function () { orders.add(1); }
        `,
        needle: "abortonfail",
      },
      {
        name: "tagged custom metric threshold",
        script: `
          import { Counter } from "k6/metrics";
          const orders = new Counter("orders_created");
          export const options = {
            iterations: 1,
            thresholds: {
              "orders_created{region:eu}": ["count>0"],
            },
          };
          export default function () { orders.add(1, { region: "eu" }); }
        `,
        needle: "tag",
      },
      {
        name: "tagged builtin metric threshold",
        script: `
          import http from "k6/http";
          export const options = {
            iterations: 1,
            thresholds: {
              "http_req_duration{status:200}": ["p(95)<500"],
            },
          };
          export default function () { http.get("https://api.example.com/"); }
        `,
        needle: "tag",
      },
      {
        name: "computed static tagged threshold key",
        script: `
          import { Counter } from "k6/metrics";
          const orders = new Counter("orders_created");
          const KEY = "orders_created{region:eu}";
          export const options = {
            iterations: 1,
            thresholds: { [KEY]: ["count>0"] },
          };
          export default function () { orders.add(1); }
        `,
        needle: "tag",
      },
      {
        name: "template literal with static tag braces and dynamic value",
        script: `
          import { Counter } from "k6/metrics";
          const orders = new Counter("orders_created");
          export const options = {
            iterations: 1,
            thresholds: {
              [\`orders_created{region:\${__ENV.REGION}}\`]: ["count>0"],
            },
          };
          export default function () { orders.add(1); }
        `,
        needle: "tag",
      },
    ];

    for (const tc of rejectedCases) {
      const res = analyzeK6Script(tc.script, { env: tc.env ?? {} });
      expect(res.ok, `Expected validation_error for ${tc.name}`).toBe(false);
      if (!res.ok) {
        expect(res.code, tc.name).toBe("validation_error");
        expect(res.message.toLowerCase(), tc.name).toContain(tc.needle);
      }
    }

    const allowedCases: Array<{
      name: string;
      script: string;
      env?: Record<string, string>;
    }> = [
      {
        name: "valid builtins including upcoming grpc_req_duration and ws_* plus custom abortOnFail:false",
        script: `
          import { Counter, Rate, Trend, Gauge } from "k6/metrics";
          const orders = new Counter("orders_created");
          const okRate = new Rate("order_ok");
          const lat = new Trend("order_lat");
          const depth = new Gauge("queue_depth");
          export const options = {
            iterations: 1,
            thresholds: {
              http_req_duration: ["p(95)<500"],
              http_req_failed: ["rate<0.01"],
              checks: ["rate>0.99"],
              http_reqs: ["count>0"],
              iterations: ["count>0"],
              grpc_req_duration: ["p(95)<250"],
              grpc_streams: ["count>0", "rate>0"],
              grpc_streams_msgs_sent: ["count>0", "rate>0"],
              grpc_streams_msgs_received: ["count>0", "rate>0"],
              ws_connecting: ["p(95)<100"],
              ws_msgs_sent: ["count>0"],
              ws_msgs_received: ["count>0"],
              ws_ping: ["p(95)<50"],
              ws_session_duration: ["p(95)<1000"],
              ws_sessions: ["count>0"],
              orders_created: [{ threshold: "count>0", abortOnFail: false }],
              order_ok: [{ threshold: "rate>0.5" }],
              order_lat: ["p(95)<100"],
              queue_depth: ["value>=0"],
            },
          };
          export default function () {
            orders.add(1);
            okRate.add(true);
            lat.add(5);
            depth.add(1);
          }
        `,
      },
      {
        name: "const/env resolved abortOnFail false",
        script: `
          import { Counter } from "k6/metrics";
          const orders = new Counter("orders_created");
          const STRICT = __ENV.STRICT === "1";
          export const options = {
            iterations: 1,
            thresholds: {
              orders_created: [{ threshold: "count>0", abortOnFail: STRICT }],
            },
          };
          export default function () { orders.add(1); }
        `,
        env: { STRICT: "0" },
      },
      {
        name: "dynamic thresholds builder",
        script: `
          function buildThresholds() { return { http_req_duration: ["p(95)<500"] }; }
          export const options = { iterations: 1, thresholds: buildThresholds() };
          export default function () {}
        `,
      },
      {
        name: "dynamic computed key and dynamic abortOnFail",
        script: `
          function metricName() { return "orders_created"; }
          function shouldAbort() { return false; }
          function makeSpecs() { return ["count>0"]; }
          export const options = {
            iterations: 1,
            thresholds: {
              [metricName()]: [{ threshold: "count>0", abortOnFail: shouldAbort() }],
              orders_created: makeSpecs(),
            },
          };
          export default function () {}
        `,
      },
      {
        name: "later dynamic spread may override abortOnFail",
        script: `
          function overrides() { return { abortOnFail: false }; }
          function thresholdOverrides() { return { orders_created: ["count>0"] }; }
          export const options = {
            iterations: 1,
            thresholds: {
              orders_created: [{ threshold: "count>0", abortOnFail: true, ...overrides() }],
              other_metric: [{ threshold: "count>0", abortOnFail: true }],
              ...thresholdOverrides(),
            },
          };
          export default function () {}
        `,
      },
      {
        name: "init mutation overwrites or deletes thresholds",
        script: `
          export const options = {
            iterations: 1,
            thresholds: {
              orders_created: [{ threshold: "count>0", abortOnFail: true }],
            },
          };
          options.thresholds = { orders_created: ["count>0"] };
          export default function () {}
        `,
      },
      {
        name: "in-place mutation of threshold spec clears abortOnFail",
        script: `
          export const options = {
            iterations: 1,
            thresholds: {
              orders_created: [{ threshold: "count>0", abortOnFail: true }],
            },
          };
          options.thresholds.orders_created[0].abortOnFail = false;
          export default function () {}
        `,
      },
      {
        name: "dynamic branch deleting thresholds",
        script: `
          function disableThresholds() { return true; }
          export const options = {
            iterations: 1,
            thresholds: {
              orders_created: [{ threshold: "count>0", abortOnFail: true }],
            },
          };
          if (disableThresholds()) {
            delete options.thresholds;
          }
          export default function () {}
        `,
      },
      {
        name: "imperative threshold addition does not fail dynamic options check",
        script: `
          export const options = {
            iterations: 1,
            thresholds: { http_req_duration: ["p(95)<500"] },
          };
          options.thresholds.extra_metric = ["count>0"];
          export default function () {}
        `,
      },
    ];

    for (const tc of allowedCases) {
      const res = analyzeK6Script(tc.script, { env: tc.env ?? {} });
      expect(
        res.ok,
        `Unexpected preflight error for ${tc.name}: ${res.ok ? "" : res.message}`,
      ).toBe(true);
    }
  });
  test("explicitly rejects __proto__ key in customMetrics instead of silently dropping it", () => {
    const onlyProto = JSON.parse(
      JSON.stringify(baseSummary).replace(
        /\}$/,
        ',"customMetrics":{"__proto__":{"type":"counter","count":1,"rate":1}}}',
      ),
    );
    expect(Object.hasOwn(onlyProto.customMetrics, "__proto__")).toBe(true);
    expect(RunFinalSummarySchema.safeParse(onlyProto).success).toBe(false);

    const mixedWithValid = JSON.parse(
      JSON.stringify(baseSummary).replace(
        /\}$/,
        ',"customMetrics":{"__proto__":{"type":"counter","count":1,"rate":1},"orders_created":{"type":"counter","count":2,"rate":2}}}',
      ),
    );
    expect(RunFinalSummarySchema.safeParse(mixedWithValid).success).toBe(false);

    const invalidProtoValue = JSON.parse(
      JSON.stringify(baseSummary).replace(
        /\}$/,
        ',"customMetrics":{"__proto__":{"type":"invalid"}}}',
      ),
    );
    expect(RunFinalSummarySchema.safeParse(invalidProtoValue).success).toBe(false);

    const nullProtoMap = Object.create(null) as Record<string, unknown>;
    nullProtoMap["__proto__"] = { type: "counter", count: 1, rate: 1 };
    expect(
      RunFinalSummarySchema.safeParse({
        ...baseSummary,
        customMetrics: nullProtoMap,
      }).success,
    ).toBe(false);
  });
});
