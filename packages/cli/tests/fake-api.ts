import { createServer, type Server as HttpServer } from "node:http";
import { WebSocketServer } from "ws";
import {
  API_KEY_PREFIX,
  DOMAIN_VERIFY_HEADER,
  type CreateDomainRequest,
  type CreateRunRequest,
  type CustomMetricSummary,
  type RunFinalSummary,
  type RunStreamEvent,
  type TestRunRecord,
  type VerifiedDomain,
  type WsMetricsSummary,
} from "@charpy/contracts";

export function createFakeHavocApi(
  mode:
    | "pass"
    | "threshold_fail"
    | "runtime_fail"
    | "unverified_cap_403"
    | "unverified_guard_finish"
    | "ws_drop_then_poll"
    | "ws_only"
    | "ws_mixed"
    | "ws_then_http" = "pass",
  options?: {
    customMetrics?: Record<string, CustomMetricSummary>;
    ws?: WsMetricsSummary;
    summaryOverrides?: Partial<RunFinalSummary>;
  },
) {
  let pollCount = 0;
  let lastRunRequest: CreateRunRequest | null = null;
  const domains: VerifiedDomain[] = [];
  const runs = new Map<string, TestRunRecord>();
  const keys = [
    {
      id: "key_1",
      name: "default-ci",
      prefix: API_KEY_PREFIX,
      start: "chp_live_abcd1234",
      createdAt: "2026-12-15T00:00:00.000Z",
      lastRequestAt: null,
      expiresAt: null,
    },
  ];

  let port = 0;
  const wss = new WebSocketServer({ noServer: true });

  const server: HttpServer = createServer(async (req, res) => {
    const auth = req.headers.authorization ?? "";
    if (!auth.startsWith(`Bearer ${API_KEY_PREFIX}`)) {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: { code: "unauthorized", message: "Missing Bearer key" } }));
      return;
    }

    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.from(chunk));
    }
    const rawBody = Buffer.concat(chunks).toString("utf8");
    const url = new URL(req.url ?? "/", `http://127.0.0.1:${port}`);

    if (req.method === "GET" && url.pathname === "/v1/domains") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ domains }));
      return;
    }

    if (req.method === "POST" && url.pathname === "/v1/domains") {
      const parsed = JSON.parse(rawBody) as CreateDomainRequest;
      const token = "havoc-verify=0123456789abcdef0123456789abcdef";
      const dom: VerifiedDomain = {
        id: `dom_${domains.length + 1}`,
        hostname: parsed.hostname,
        status: "pending",
        verificationToken: token,
        verifiedMethod: null,
        verifiedAt: null,
        lastCheckedAt: null,
        createdAt: "2026-12-15T00:00:00.000Z",
        instructions: {
          dnsTxtHost: `_havoc-challenge.${parsed.hostname}`,
          dnsTxtValue: token,
          wellKnownUrl: `https://${parsed.hostname}/.well-known/havoc-verify.txt`,
          wellKnownBody: token,
          headerUrl: `https://${parsed.hostname}/`,
          headerName: DOMAIN_VERIFY_HEADER,
          headerValue: token,
          cloudflareWafRule: `(http.host eq "${parsed.hostname}")`,
          awsWafRuleJson: "{}",
        },
      };
      domains.push(dom);
      res.writeHead(201, { "content-type": "application/json" });
      res.end(JSON.stringify(dom));
      return;
    }

    if (req.method === "POST" && url.pathname.endsWith("/verify")) {
      const idOrHost = decodeURIComponent(url.pathname.split("/")[3] ?? "");
      const found = domains.find((d) => d.id === idOrHost || d.hostname === idOrHost);
      if (!found) {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: { code: "not_found", message: "Domain not found" } }));
        return;
      }
      found.status = "verified";
      found.verifiedMethod = "dns_txt";
      found.verifiedAt = "2026-12-15T00:01:00.000Z";
      found.lastCheckedAt = "2026-12-15T00:01:00.000Z";
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(found));
      return;
    }

    if (req.method === "GET" && url.pathname === "/v1/keys") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ keys }));
      return;
    }

    if (req.method === "POST" && url.pathname === "/v1/keys") {
      const body = JSON.parse(rawBody) as { name: string };
      const created = {
        id: `key_${keys.length + 1}`,
        name: body.name,
        prefix: API_KEY_PREFIX,
        start: "chp_live_newkey12",
        createdAt: "2026-12-15T00:00:00.000Z",
        lastRequestAt: null,
        expiresAt: null,
        key: "chp_live_newkey1234567890abcdef",
      };
      keys.push(created);
      res.writeHead(201, { "content-type": "application/json" });
      res.end(JSON.stringify(created));
      return;
    }

    if (req.method === "DELETE" && url.pathname.startsWith("/v1/keys/")) {
      const keyId = decodeURIComponent(url.pathname.slice("/v1/keys/".length));
      const idx = keys.findIndex((k) => k.id === keyId);
      if (idx < 0) {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: { code: "not_found", message: "API key not found" } }));
        return;
      }
      keys.splice(idx, 1);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    if (req.method === "GET" && url.pathname.startsWith("/v1/runs/")) {
      const runId = decodeURIComponent(url.pathname.slice("/v1/runs/".length));
      const found = runs.get(runId);
      if (!found) {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: { code: "not_found", message: "Run not found" } }));
        return;
      }
      pollCount++;
      if (mode === "ws_drop_then_poll" && pollCount >= 3) {
        const doneRun: TestRunRecord = {
          ...found,
          status: "completed",
          stopReason: "completed",
          chargedMicroUsd: 10,
          billedDurationSec: 1,
          billedVuSeconds: found.vus,
          finishedAt: "2026-12-15T00:00:02.000Z",
          summary: {
            vus: found.vus,
            iterations: 50,
            httpReqs: 50,
            httpReqFailed: 0,
            transportErrors: 0,
            checksPassed: 50,
            checksFailed: 0,
            bytesReceived: 5_000,
            bytesSent: 1_000,
            elapsedMs: 1_000,
            rps: 50,
            latency: { minMs: 1, avgMs: 4, p50Ms: 3, p90Ms: 6, p95Ms: 8, p99Ms: 10, maxMs: 15 },
            thresholdsPassed: true,
            thresholdFailures: [],
            topErrors: [],
            peakRssKb: 14_000,
          },
        };
        runs.set(runId, doneRun);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ run: doneRun, ticks: [] }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ run: found, ticks: [] }));
      return;
    }

    if (req.method === "POST" && url.pathname === "/v1/runs") {
      const body = JSON.parse(rawBody) as CreateRunRequest;
      lastRunRequest = body;
      if (mode === "unverified_cap_403") {
        res.writeHead(403, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            error: {
              code: "unverified_domain_cap_exceeded",
              message: "Unverified target domain capped at 25 VUs",
            },
          }),
        );
        return;
      }
      const runId = "run_test_1";
      const record: TestRunRecord = {
        id: runId,
        orgId: "org_1",
        createdByUserId: "usr_1",
        scriptName: body.scriptName ?? "script.ts",
        status: "running",
        stopReason: null,
        errorMessage: null,
        vus: body.vus ?? 10,
        maxDurationSec: body.durationSec ?? 10,
        iterations: body.iterations ?? null,
        region: body.region ?? "eu-west",
        targetHostnames: ["api.example.com"],
        heldMicroUsd: 100,
        chargedMicroUsd: null,
        billedDurationSec: null,
        billedVuSeconds: null,
        summary: null,
        createdAt: "2026-12-15T00:00:00.000Z",
        startedAt: "2026-12-15T00:00:00.000Z",
        finishedAt: null,
        streamWsUrl: `ws://127.0.0.1:${port}/v1/runs/${runId}/stream`,
      };
      runs.set(runId, record);
      res.writeHead(201, { "content-type": "application/json" });
      res.end(JSON.stringify(record));
      return;
    }

    if (req.method === "POST" && url.pathname === "/mcp") {
      const rpc = JSON.parse(rawBody) as {
        id?: number | string;
        method: string;
        params?: { name?: string; arguments?: unknown };
      };
      if (rpc.method === "initialize") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpc.id,
            result: {
              protocolVersion: "2024-11-05",
              capabilities: { tools: {} },
              serverInfo: { name: "havoc-control-plane", version: "0.1.0" },
            },
          }),
        );
        return;
      }
      if (rpc.method === "notifications/initialized") {
        res.writeHead(202);
        res.end();
        return;
      }
      if (rpc.method === "tools/list") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpc.id,
            result: {
              tools: [
                {
                  name: "havoc_list_domains",
                  description: "List verified and pending domains",
                  inputSchema: { type: "object", properties: {} },
                },
              ],
            },
          }),
        );
        return;
      }
      if (rpc.method === "tools/call") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpc.id,
            result: {
              content: [{ type: "text", text: JSON.stringify({ domains }) }],
            },
          }),
        );
        return;
      }
    }

    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: { code: "not_found", message: "Not found" } }));
  });

  server.on("upgrade", (req, socket, head) => {
    const auth = req.headers.authorization ?? "";
    if (!auth.startsWith(`Bearer ${API_KEY_PREFIX}`)) {
      socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
      socket.destroy();
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      const run = runs.get("run_test_1")!;
      const snap: RunStreamEvent = { type: "snapshot", run, ticks: [] };
      ws.send(JSON.stringify(snap));
      if (mode === "ws_drop_then_poll") {
        ws.close();
        return;
      }

      const zeroLatency = {
        minMs: 0,
        avgMs: 0,
        p50Ms: 0,
        p90Ms: 0,
        p95Ms: 0,
        p99Ms: 0,
        maxMs: 0,
      };
      const httpLatency = {
        minMs: 2,
        avgMs: 6,
        p50Ms: 5,
        p90Ms: 9,
        p95Ms: 11,
        p99Ms: 16,
        maxMs: 22,
      };

      if (mode === "ws_only") {
        for (const [seq, elapsedMs, sessions, msgsSent, msgsReceived] of [
          [1, 1_000, 4, 12, 10],
          [2, 2_000, 8, 24, 22],
        ] as const) {
          ws.send(
            JSON.stringify({
              type: "tick",
              runId: run.id,
              tick: {
                seq,
                elapsedMs,
                activeVus: run.vus,
                windowReqs: 0,
                windowErrors: 0,
                rps: 0,
                totalReqs: 0,
                totalErrors: 0,
                checksPassed: sessions,
                checksFailed: 0,
                bytesReceived: 1_200,
                bytesSent: 800,
                latency: zeroLatency,
                rssKb: 18_000,
                timestamp: `2026-12-15T00:00:0${seq}.000Z`,
                ws: { sessions, msgsSent, msgsReceived },
              },
            } satisfies RunStreamEvent),
          );
        }
      } else if (mode === "ws_mixed") {
        ws.send(
          JSON.stringify({
            type: "tick",
            runId: run.id,
            tick: {
              seq: 1,
              elapsedMs: 1_000,
              activeVus: run.vus,
              windowReqs: 250,
              windowErrors: 0,
              rps: 250,
              totalReqs: 250,
              totalErrors: 0,
              checksPassed: 250,
              checksFailed: 0,
              bytesReceived: 25_000,
              bytesSent: 5_000,
              latency: httpLatency,
              rssKb: 18_000,
              timestamp: "2026-12-15T00:00:01.000Z",
            },
          } satisfies RunStreamEvent),
        );
        ws.send(
          JSON.stringify({
            type: "tick",
            runId: run.id,
            tick: {
              seq: 2,
              elapsedMs: 2_000,
              activeVus: run.vus,
              windowReqs: 250,
              windowErrors: 1,
              rps: 250,
              totalReqs: 500,
              totalErrors: 1,
              checksPassed: 500,
              checksFailed: 0,
              bytesReceived: 50_000,
              bytesSent: 10_000,
              latency: httpLatency,
              rssKb: 18_000,
              timestamp: "2026-12-15T00:00:02.000Z",
              ws: { sessions: 4, msgsSent: 12, msgsReceived: 10 },
            },
          } satisfies RunStreamEvent),
        );
      } else if (mode === "ws_then_http") {
        ws.send(
          JSON.stringify({
            type: "tick",
            runId: run.id,
            tick: {
              seq: 1,
              elapsedMs: 1_000,
              activeVus: run.vus,
              windowReqs: 0,
              windowErrors: 0,
              rps: 0,
              totalReqs: 0,
              totalErrors: 0,
              checksPassed: 4,
              checksFailed: 0,
              bytesReceived: 1_200,
              bytesSent: 800,
              latency: zeroLatency,
              rssKb: 18_000,
              timestamp: "2026-12-15T00:00:01.000Z",
              ws: { sessions: 4, msgsSent: 12, msgsReceived: 10 },
            },
          } satisfies RunStreamEvent),
        );
        ws.send(
          JSON.stringify({
            type: "tick",
            runId: run.id,
            tick: {
              seq: 2,
              elapsedMs: 2_000,
              activeVus: run.vus,
              windowReqs: 120,
              windowErrors: 0,
              rps: 120,
              totalReqs: 120,
              totalErrors: 0,
              checksPassed: 124,
              checksFailed: 0,
              bytesReceived: 20_000,
              bytesSent: 4_000,
              latency: httpLatency,
              rssKb: 18_000,
              timestamp: "2026-12-15T00:00:02.000Z",
              ws: { sessions: 6, msgsSent: 18, msgsReceived: 16 },
            },
          } satisfies RunStreamEvent),
        );
      } else {
        const tickEvent: RunStreamEvent = {
          type: "tick",
          runId: run.id,
          tick: {
            seq: 1,
            elapsedMs: 1_000,
            activeVus: run.vus,
            windowReqs: 500,
            windowErrors: 0,
            rps: 500,
            totalReqs: 500,
            totalErrors: 0,
            checksPassed: 500,
            checksFailed: 0,
            bytesReceived: 50_000,
            bytesSent: 10_000,
            latency: httpLatency,
            rssKb: 18_000,
            timestamp: "2026-12-15T00:00:01.000Z",
          },
        };
        ws.send(JSON.stringify(tickEvent));
      }

      const wsSummary =
        mode === "ws_only"
          ? {
              sessions: 8,
              msgsSent: 24,
              msgsReceived: 22,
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
            }
          : mode === "ws_mixed" || mode === "ws_then_http"
            ? {
                sessions: mode === "ws_mixed" ? 4 : 6,
                msgsSent: mode === "ws_mixed" ? 12 : 18,
                msgsReceived: mode === "ws_mixed" ? 10 : 16,
                connecting: {
                  minMs: 1,
                  avgMs: 2,
                  p50Ms: 2,
                  p90Ms: 3,
                  p95Ms: 4,
                  p99Ms: 5,
                  maxMs: 5,
                },
                sessionDuration: {
                  minMs: 10,
                  avgMs: 20,
                  p50Ms: 20,
                  p90Ms: 30,
                  p95Ms: 35,
                  p99Ms: 40,
                  maxMs: 40,
                },
              }
            : undefined;

      const summary: RunFinalSummary = {
        vus: run.vus,
        iterations: mode === "ws_only" ? 8 : 500,
        httpReqs: mode === "ws_only" ? 0 : mode === "ws_then_http" ? 120 : 500,
        httpReqFailed: mode === "runtime_fail" ? 50 : mode === "ws_mixed" ? 1 : 0,
        transportErrors: 0,
        checksPassed: mode === "ws_only" ? 8 : 500,
        checksFailed: 0,
        bytesReceived: 50_000,
        bytesSent: 10_000,
        elapsedMs:
          mode === "ws_only" || mode === "ws_mixed" || mode === "ws_then_http" ? 2_000 : 1_000,
        rps: mode === "ws_only" ? 0 : mode === "ws_then_http" ? 60 : 500,
        latency: mode === "ws_only" ? zeroLatency : httpLatency,
        thresholdsPassed:
          mode === "pass" || mode === "ws_only" || mode === "ws_mixed" || mode === "ws_then_http",
        thresholdFailures: mode === "threshold_fail" ? ["http_req_duration: p(95)<5"] : [],
        topErrors: [],
        peakRssKb: 18_200,
        ...(wsSummary ? { ws: wsSummary } : {}),
        ...(options?.customMetrics ? { customMetrics: options.customMetrics } : {}),
        ...(options?.ws ? { ws: options.ws } : {}),
        ...options?.summaryOverrides,
      };

      const finishedRun: TestRunRecord =
        mode === "unverified_guard_finish"
          ? {
              ...run,
              status: "failed",
              stopReason: "unverified_domain_guard",
              errorMessage: "Unverified target domain cap triggered at runtime",
              chargedMicroUsd: 0,
              billedDurationSec: 0,
              billedVuSeconds: 0,
              summary: null,
              finishedAt: "2026-12-15T00:00:01.000Z",
            }
          : mode === "runtime_fail"
            ? {
                ...run,
                status: "failed",
                stopReason: "script_exception",
                errorMessage: "ReferenceError: foo is not defined",
                chargedMicroUsd: 10,
                billedDurationSec: 1,
                billedVuSeconds: run.vus,
                summary: null,
                finishedAt: "2026-12-15T00:00:01.000Z",
              }
            : {
                ...run,
                status: "completed",
                stopReason: mode === "threshold_fail" ? "threshold_failed" : "completed",
                chargedMicroUsd: 10,
                billedDurationSec: 1,
                billedVuSeconds: run.vus,
                summary,
                finishedAt: "2026-12-15T00:00:01.000Z",
              };

      const finEvent: RunStreamEvent = { type: "finished", run: finishedRun };
      ws.send(JSON.stringify(finEvent));
    });
  });

  return {
    getPollCount: () => pollCount,
    getLastRunRequest: () => lastRunRequest,
    async start() {
      await new Promise<void>((resolveListen) => {
        server.listen(0, "127.0.0.1", () => resolveListen());
      });
      const addr = server.address();
      if (!addr || typeof addr === "string") throw new Error("Failed to bind");
      port = addr.port;
      return `http://127.0.0.1:${port}`;
    },
    async close() {
      wss.close();
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
    },
  };
}
