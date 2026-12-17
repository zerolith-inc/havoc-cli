import { describe, expect, test } from "vitest";
import { analyzeK6Script, evaluateDomainVerificationCap } from "../src/preflight.js";
import { RunFinalSummarySchema } from "../src/schemas/telemetry.js";

describe("mixed HTTP, WebSocket, gRPC, and custom metrics preflight and schema contracts", () => {
  test("extracts target hostnames across HTTP, k6/ws, k6/websockets, and k6/net/grpc together", () => {
    const script = `
      import http from "k6/http";
      import ws from "k6/ws";
      import { WebSocket } from "k6/websockets";
      import grpc from "k6/net/grpc";
      import { Counter, Rate, Trend, Gauge } from "k6/metrics";

      const ops = new Counter("mixed_ops");
      const okRate = new Rate("mixed_ok");
      const score = new Trend("mixed_score", true);
      const depth = new Gauge("mixed_depth");
      const client = new grpc.Client();

      export const options = {
        vus: 40,
        duration: "30s",
        thresholds: {
          http_req_duration: ["p(95)<200"],
          grpc_req_duration: ["p(95)<200"],
          ws_sessions: ["count>=1"],
          mixed_ops: ["count>=1"],
        },
      };

      export default function () {
        http.get("https://api.example.com/health");
        ws.connect("wss://ws.example.com/chat", () => {});
        new WebSocket("wss://events.example.com/stream");
        client.connect("grpc.example.com:443", { reflect: true });
        client.connect("dns:///grpc2.example.com:8443", { reflect: true });
        ops.add(1);
        okRate.add(true);
        score.add(12);
        depth.add(2);
      }
    `;

    const analyzed = analyzeK6Script(script);
    expect(analyzed.ok).toBe(true);
    if (!analyzed.ok) return;
    expect(analyzed.targetHostnames).toEqual([
      "api.example.com",
      "ws.example.com",
      "events.example.com",
      "grpc.example.com",
      "grpc2.example.com",
    ]);
    expect(analyzed.hasUnresolvedDynamicUrl).toBe(false);

    const verified = evaluateDomainVerificationCap({
      vus: 40,
      maxDurationSec: 30,
      targetHostnames: analyzed.targetHostnames,
      hasUnresolvedDynamicUrl: false,
      verifiedDomains: ["example.com"],
    });
    expect(verified.allowed).toBe(true);

    const partial = evaluateDomainVerificationCap({
      vus: 40,
      maxDurationSec: 30,
      targetHostnames: analyzed.targetHostnames,
      hasUnresolvedDynamicUrl: false,
      verifiedDomains: ["api.example.com", "ws.example.com", "events.example.com"],
    });
    expect(partial.allowed).toBe(false);
  });

  test("blocks SSRF if any single protocol targets a private address in a mixed script", () => {
    const cases = [
      `
        import http from "k6/http";
        import ws from "k6/ws";
        import grpc from "k6/net/grpc";
        const client = new grpc.Client();
        export default function () {
          http.get("https://api.example.com/ok");
          ws.connect("wss://ws.example.com/ok", () => {});
          client.connect("127.0.0.1:50051", { plaintext: true });
        }
      `,
      `
        import http from "k6/http";
        import ws from "k6/ws";
        import grpc from "k6/net/grpc";
        const client = new grpc.Client();
        export default function () {
          http.get("https://api.example.com/ok");
          client.connect("grpc.example.com:443", { reflect: true });
          ws.connect("ws://10.0.0.5:8080/internal", () => {});
        }
      `,
      `
        import http from "k6/http";
        import { WebSocket } from "k6/websockets";
        import grpc from "k6/net/grpc";
        const client = new grpc.Client();
        export default function () {
          http.get("https://api.example.com/ok");
          client.connect("grpc.example.com:443", { reflect: true });
          new WebSocket("ws://169.254.169.254/latest");
        }
      `,
    ];

    for (const script of cases) {
      const res = analyzeK6Script(script);
      expect(res.ok, script).toBe(false);
      if (!res.ok) {
        expect(res.code).toBe("ssrf_blocked_target");
      }
    }
  });

  test("RunFinalSummarySchema parses combined HTTP, gRPC, WebSocket, and customMetrics simultaneously", () => {
    const latency = {
      minMs: 1,
      avgMs: 4,
      p50Ms: 3.5,
      p90Ms: 7,
      p95Ms: 8.5,
      p99Ms: 10,
      maxMs: 12,
    };
    const combined = {
      vus: 4,
      iterations: 20,
      httpReqs: 20,
      httpReqFailed: 2,
      grpcReqs: 40,
      grpcReqFailed: 4,
      grpcLatency: {
        minMs: 0.5,
        avgMs: 2.1,
        p50Ms: 2,
        p90Ms: 3.5,
        p95Ms: 4.2,
        p99Ms: 5.5,
        maxMs: 6.8,
      },
      grpcStreams: {
        streams: 10,
        msgsSent: 30,
        msgsReceived: 45,
      },
      transportErrors: 0,
      checksPassed: 60,
      checksFailed: 0,
      bytesReceived: 12_000,
      bytesSent: 6_000,
      elapsedMs: 2_000,
      rps: 30,
      latency,
      thresholdsPassed: true,
      thresholdFailures: [],
      topErrors: [],
      peakRssKb: 22_000,
      ws: {
        sessions: 20,
        msgsSent: 60,
        msgsReceived: 60,
        connecting: latency,
        sessionDuration: latency,
        ping: { minMs: 0.2, avgMs: 0.8, p50Ms: 0.7, p90Ms: 1.2, p95Ms: 1.5, p99Ms: 1.8, maxMs: 2 },
      },
      customMetrics: {
        mixed_ops: { type: "counter" as const, count: 100, rate: 50 },
        mixed_ok: { type: "rate" as const, passes: 18, fails: 2, rate: 0.9 },
        mixed_score: {
          type: "trend" as const,
          count: 20,
          min: 1,
          avg: 5,
          med: 5,
          p90: 8,
          p95: 9,
          p99: 10,
          max: 10,
          isTime: true,
        },
        mixed_depth: { type: "gauge" as const, value: 3, min: 1, max: 5 },
      },
    };

    const parsed = RunFinalSummarySchema.parse(combined);
    expect(parsed).toEqual(combined);
  });
});
