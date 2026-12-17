import { execFile } from "node:child_process";
import { createServer, type IncomingMessage, type Server as HttpServer } from "node:http";
import { mkdir, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { WebSocketServer } from "ws";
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

interface FakeOAuthApiOptions {
  verificationUri?: string;
  verificationUriComplete?: string;
  expiresIn?: number;
  interval?: number;
  tokenResponses?: Array<
    | { status: 200; body: Record<string, unknown> }
    | { status: 400; body: { error: string; error_description: string } }
    | { status: 302; location: string }
    | { status: 500; body: { error: string; error_description: string } }
  >;
  redirectDomainsTo?: string;
  overrideStreamWsUrl?: string;
  rejectTokensWith401?: boolean;
  signOutStatus?: number;
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(Buffer.from(chunk));
  const raw = Buffer.concat(chunks).toString("utf8");
  return raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {};
}

function createFakeOAuthApi(options: FakeOAuthApiOptions = {}) {
  const receivedAuthHeaders: string[] = [];
  const tokenPollTimestamps: number[] = [];
  const deviceCodeRequests: Array<Record<string, unknown>> = [];
  const deviceTokenRequests: Array<Record<string, unknown>> = [];
  const signOutHeaders: string[] = [];
  const validTokens = new Set<string>();

  const deviceCode = "dev_secret_code_never_log_me_999";
  const userCode = "ABCD-1234";
  const accessToken = "sess_oauth_secret_token_never_log_me_777";

  let tokenPollIndex = 0;
  let port = 0;
  const wss = new WebSocketServer({ noServer: true });

  const server: HttpServer = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", `http://127.0.0.1:${port}`);
    const auth = req.headers.authorization ?? "";

    if (req.method === "POST" && url.pathname === "/api/auth/device/code") {
      const body = await readJson(req);
      deviceCodeRequests.push(body);
      const verificationUri = options.verificationUri ?? "https://havoc.run/device";
      const verificationUriComplete =
        options.verificationUriComplete ?? `${verificationUri}?user_code=${userCode}`;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          device_code: deviceCode,
          user_code: userCode,
          verification_uri: verificationUri,
          verification_uri_complete: verificationUriComplete,
          expires_in: options.expiresIn ?? 300,
          interval: options.interval ?? 0.05,
        }),
      );
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/auth/device/token") {
      const body = await readJson(req);
      deviceTokenRequests.push(body);
      tokenPollTimestamps.push(Date.now());
      const plan = options.tokenResponses ?? [
        {
          status: 400,
          body: { error: "authorization_pending", error_description: "Waiting for user" },
        },
        {
          status: 200,
          body: {
            access_token: accessToken,
            token_type: "Bearer",
            expires_in: 3600,
            scope: "",
          },
        },
      ];
      const next = plan[Math.min(tokenPollIndex, plan.length - 1)]!;
      tokenPollIndex++;
      if (next.status === 302) {
        res.writeHead(302, { location: next.location });
        res.end();
        return;
      }
      if (next.status === 200 && typeof next.body.access_token === "string") {
        validTokens.add(next.body.access_token);
      }
      res.writeHead(next.status, { "content-type": "application/json" });
      res.end(JSON.stringify(next.body));
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/auth/sign-out") {
      signOutHeaders.push(auth);
      const token = auth.replace(/^Bearer\s+/i, "");
      validTokens.delete(token);
      const status = options.signOutStatus ?? 200;
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(status === 200 ? { success: true } : { error: "sign_out_failed" }));
      return;
    }

    receivedAuthHeaders.push(auth);

    if (options.redirectDomainsTo && req.method === "GET" && url.pathname === "/v1/domains") {
      res.writeHead(302, { location: options.redirectDomainsTo });
      res.end();
      return;
    }

    const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
    const authorized =
      !options.rejectTokensWith401 && (validTokens.has(token) || token.startsWith("chp_live_"));

    if (!authorized) {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: { code: "unauthorized", message: "Invalid credentials" } }));
      return;
    }

    if (req.method === "GET" && url.pathname === "/v1/me") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          user: { id: "usr_1", email: "dev@havoc.run", name: "Dev", image: null },
          org: {
            id: "org_1",
            slug: "dev",
            name: "Dev",
            plan: "free",
            role: "owner",
            attestationSecret: "att_secret",
            subscriptionNeedsAttention: false,
          },
          credits: {
            availableMicroUsd: 1_000_000,
            heldMicroUsd: 0,
            availableUsd: "1.00",
            availableVuh: 333.33,
            priceMicroUsdPerVuh: 3_000,
          },
          features: { stripeEnabled: false, githubAuthEnabled: true },
        }),
      );
      return;
    }

    if (req.method === "GET" && url.pathname === "/v1/domains") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ domains: [] }));
      return;
    }

    if (req.method === "GET" && url.pathname === "/v1/keys") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ keys: [] }));
      return;
    }

    if (req.method === "POST" && url.pathname === "/v1/runs") {
      const body = await readJson(req);
      const record = {
        id: "run_oauth_1",
        orgId: "org_1",
        createdByUserId: "usr_1",
        scriptName: String(body.scriptName ?? "script.ts"),
        status: "running",
        stopReason: null,
        errorMessage: null,
        vus: Number(body.vus ?? 10),
        maxDurationSec: Number(body.durationSec ?? 10),
        iterations: null,
        region: "ca-bhs",
        targetHostnames: ["api.example.com"],
        heldMicroUsd: 100,
        chargedMicroUsd: null,
        billedDurationSec: null,
        billedVuSeconds: null,
        summary: null,
        createdAt: "2026-12-17T00:00:00.000Z",
        startedAt: "2026-12-17T00:00:00.000Z",
        finishedAt: null,
        streamWsUrl:
          options.overrideStreamWsUrl ?? `ws://127.0.0.1:${port}/v1/runs/run_oauth_1/stream`,
      };
      res.writeHead(201, { "content-type": "application/json" });
      res.end(JSON.stringify(record));
      return;
    }

    if (req.method === "GET" && url.pathname === "/v1/runs/run_oauth_1") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          run: {
            id: "run_oauth_1",
            orgId: "org_1",
            createdByUserId: "usr_1",
            scriptName: "script.ts",
            status: "completed",
            stopReason: "completed",
            errorMessage: null,
            vus: 10,
            maxDurationSec: 10,
            iterations: null,
            region: "ca-bhs",
            targetHostnames: ["api.example.com"],
            heldMicroUsd: 100,
            chargedMicroUsd: 10,
            billedDurationSec: 1,
            billedVuSeconds: 10,
            summary: {
              vus: 10,
              iterations: 10,
              httpReqs: 10,
              httpReqFailed: 0,
              transportErrors: 0,
              checksPassed: 10,
              checksFailed: 0,
              bytesReceived: 1000,
              bytesSent: 500,
              elapsedMs: 1000,
              rps: 10,
              latency: { minMs: 1, avgMs: 2, p50Ms: 2, p90Ms: 3, p95Ms: 4, p99Ms: 5, maxMs: 6 },
              thresholdsPassed: true,
              thresholdFailures: [],
              topErrors: [],
              peakRssKb: 10000,
            },
            createdAt: "2026-12-17T00:00:00.000Z",
            startedAt: "2026-12-17T00:00:00.000Z",
            finishedAt: "2026-12-17T00:00:01.000Z",
            streamWsUrl: `ws://127.0.0.1:${port}/v1/runs/run_oauth_1/stream`,
          },
          ticks: [],
        }),
      );
      return;
    }

    if (req.method === "POST" && url.pathname === "/mcp") {
      const rpc = await readJson(req);
      if (rpc.method === "initialize") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpc.id,
            result: {
              protocolVersion: "2024-11-05",
              capabilities: { tools: {} },
              serverInfo: { name: "havoc-control-plane", version: "0.2.0" },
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
                  description: "List domains",
                  inputSchema: { type: "object", properties: {} },
                },
              ],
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
    receivedAuthHeaders.push(auth);
    const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
    if (!validTokens.has(token) && !token.startsWith("chp_live_")) {
      socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
      socket.destroy();
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      ws.send(
        JSON.stringify({
          type: "finished",
          run: {
            id: "run_oauth_1",
            orgId: "org_1",
            createdByUserId: "usr_1",
            scriptName: "script.ts",
            status: "completed",
            stopReason: "completed",
            errorMessage: null,
            vus: 10,
            maxDurationSec: 10,
            iterations: null,
            region: "ca-bhs",
            targetHostnames: ["api.example.com"],
            heldMicroUsd: 100,
            chargedMicroUsd: 10,
            billedDurationSec: 1,
            billedVuSeconds: 10,
            summary: {
              vus: 10,
              iterations: 10,
              httpReqs: 10,
              httpReqFailed: 0,
              transportErrors: 0,
              checksPassed: 10,
              checksFailed: 0,
              bytesReceived: 1000,
              bytesSent: 500,
              elapsedMs: 1000,
              rps: 10,
              latency: { minMs: 1, avgMs: 2, p50Ms: 2, p90Ms: 3, p95Ms: 4, p99Ms: 5, maxMs: 6 },
              thresholdsPassed: true,
              thresholdFailures: [],
              topErrors: [],
              peakRssKb: 10000,
            },
            createdAt: "2026-12-17T00:00:00.000Z",
            startedAt: "2026-12-17T00:00:00.000Z",
            finishedAt: "2026-12-17T00:00:01.000Z",
            streamWsUrl: `ws://127.0.0.1:${port}/v1/runs/run_oauth_1/stream`,
          },
        }),
      );
    });
  });

  return {
    deviceCode,
    userCode,
    accessToken,
    receivedAuthHeaders,
    tokenPollTimestamps,
    deviceCodeRequests,
    deviceTokenRequests,
    signOutHeaders,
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

describe("OAuth device login, credential storage, and logout (packages/cli)", () => {
  let tempDir = "";
  let savedConfigDir: string | undefined;
  let savedXdgConfigHome: string | undefined;
  let savedApiKey: string | undefined;
  let savedApiUrl: string | undefined;

  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "havoc-oauth-test-"));
    savedConfigDir = process.env.HAVOC_CONFIG_DIR;
    savedXdgConfigHome = process.env.XDG_CONFIG_HOME;
    savedApiKey = process.env.HAVOC_API_KEY;
    savedApiUrl = process.env.HAVOC_API_URL;
    delete process.env.HAVOC_CONFIG_DIR;
    process.env.XDG_CONFIG_HOME = join(tempDir, "xdg");
    delete process.env.HAVOC_API_KEY;
    delete process.env.HAVOC_API_URL;
  });

  afterEach(async () => {
    if (savedConfigDir === undefined) delete process.env.HAVOC_CONFIG_DIR;
    else process.env.HAVOC_CONFIG_DIR = savedConfigDir;
    if (savedXdgConfigHome === undefined) delete process.env.XDG_CONFIG_HOME;
    else process.env.XDG_CONFIG_HOME = savedXdgConfigHome;
    if (savedApiKey === undefined) delete process.env.HAVOC_API_KEY;
    else process.env.HAVOC_API_KEY = savedApiKey;
    if (savedApiUrl === undefined) delete process.env.HAVOC_API_URL;
    else process.env.HAVOC_API_URL = savedApiUrl;
    if (tempDir) {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("re-login revokes the previous session, then logout revokes the replacement", async () => {
    const api = createFakeOAuthApi({
      tokenResponses: ["first", "second"].map((access_token) => ({
        status: 200,
        body: { access_token, expires_in: 3600 },
      })),
    });
    const url = await api.start();
    try {
      const login = () => runCli(["login", "--no-browser", "--api-url", url], createIoBuffer().io);
      expect(await login()).toBe(0);
      expect(await login()).toBe(0);
      expect(api.signOutHeaders).toEqual(["Bearer first"]);
      expect(await runCli(["logout", "--api-url", url], createIoBuffer().io)).toBe(0);
      expect(api.signOutHeaders).toEqual(["Bearer first", "Bearer second"]);
    } finally {
      await api.close();
    }
  });

  test("havoc login --no-browser polls device flow, persists 0600 credentials, authenticates run/domains/keys/mcp, and revokes on havoc logout", async () => {
    const options: FakeOAuthApiOptions = {};
    const api = createFakeOAuthApi(options);
    const apiUrl = await api.start();
    const scriptPath = join(tempDir, "smoke.ts");
    await writeFile(
      scriptPath,
      `import http from "k6/http"; export const options = { vus: 5, duration: "5s" }; export default function () { http.get("https://api.example.com/ok"); }`,
      "utf8",
    );

    try {
      const loginBuf = createIoBuffer();
      const loginCode = await runCli(["login", "--no-browser", "--api-url", apiUrl], loginBuf.io);
      expect(loginCode).toBe(0);

      // Verify Better Auth RFC 8628 JSON payloads
      expect(api.deviceCodeRequests).toEqual([{ client_id: "havoc-cli" }]);
      expect(api.deviceTokenRequests[0]).toEqual({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: api.deviceCode,
        client_id: "havoc-cli",
      });

      // Output shows verification URL + code and NEVER leaks device_code or access_token
      const combinedLoginOut = loginBuf.getStdout() + loginBuf.getStderr();
      expect(combinedLoginOut).toContain(`https://havoc.run/device?user_code=${api.userCode}`);
      expect(combinedLoginOut).toContain(api.userCode);
      expect(combinedLoginOut).not.toContain(api.deviceCode);
      expect(combinedLoginOut).not.toContain(api.accessToken);

      // Credentials stored with strict 0700 dir and 0600 file permissions
      const credDir = join(tempDir, "xdg", "havoc");
      const credPath = join(credDir, "credentials.json");
      const dirStat = await stat(credDir);
      const fileStat = await stat(credPath);
      expect(dirStat.mode & 0o777).toBe(0o700);
      expect(fileStat.mode & 0o777).toBe(0o600);

      // Authenticated commands work without --api-key or HAVOC_API_KEY
      const domainsBuf = createIoBuffer();
      expect(await runCli(["domains", "list", "--api-url", apiUrl], domainsBuf.io)).toBe(0);

      const keysBuf = createIoBuffer();
      expect(await runCli(["keys", "list", "--api-url", apiUrl], keysBuf.io)).toBe(0);

      const runBuf = createIoBuffer();
      expect(await runCli(["run", scriptPath, "--api-url", apiUrl, "--json"], runBuf.io)).toBe(0);
      expect(JSON.parse(runBuf.getStdout()).status).toBe("completed");
      expect(api.receivedAuthHeaders).toContain(`Bearer ${api.accessToken}`);

      // MCP stdio bridge also uses stored OAuth credentials when HAVOC_API_KEY is unset
      await execFileAsync("pnpm", ["run", "build"], { cwd: cliPkgRoot });
      const mcpEnv: Record<string, string> = {};
      for (const [k, v] of Object.entries(process.env)) {
        if (v !== undefined && k !== "HAVOC_API_KEY") mcpEnv[k] = v;
      }
      mcpEnv.HAVOC_API_URL = apiUrl;
      mcpEnv.XDG_CONFIG_HOME = join(tempDir, "xdg");

      const transport = new StdioClientTransport({
        command: process.execPath,
        args: [join(cliPkgRoot, "bin", "havoc.js"), "mcp"],
        env: mcpEnv,
      });
      const mcpClient = new Client({ name: "oauth-mcp-test", version: "0.2.0" });
      await mcpClient.connect(transport);
      const listed = await mcpClient.listTools();
      expect(listed.tools.map((t) => t.name)).toContain("havoc_list_domains");
      options.tokenResponses = [
        { status: 200, body: { access_token: "replacement", expires_in: 3600 } },
      ];
      expect(await runCli(["login", "--no-browser", "--api-url", apiUrl], loginBuf.io)).toBe(0);
      await mcpClient.listTools();
      expect(api.receivedAuthHeaders.at(-1)).toBe("Bearer replacement");
      await mcpClient.close();

      // havoc logout revokes token via POST /api/auth/sign-out with Bearer and removes local credential
      const logoutBuf = createIoBuffer();
      expect(await runCli(["logout", "--api-url", apiUrl], logoutBuf.io)).toBe(0);
      expect(api.signOutHeaders).toEqual([`Bearer ${api.accessToken}`, "Bearer replacement"]);
      expect(logoutBuf.getStdout() + logoutBuf.getStderr()).not.toContain(api.accessToken);

      // Subsequent command fails with actionable havoc login guidance
      const afterLogoutBuf = createIoBuffer();
      expect(await runCli(["domains", "list", "--api-url", apiUrl], afterLogoutBuf.io)).toBe(1);
      expect(afterLogoutBuf.getStderr()).toContain("havoc login");

      // Second logout is idempotent
      const secondLogoutBuf = createIoBuffer();
      expect(await runCli(["logout", "--api-url", apiUrl], secondLogoutBuf.io)).toBe(0);
    } finally {
      await api.close();
    }
  }, 20_000);

  test("credentials are origin-isolated and explicit --api-key / HAVOC_API_KEY take priority over stored OAuth", async () => {
    const apiA = createFakeOAuthApi();
    const apiB = createFakeOAuthApi();
    const urlA = await apiA.start();
    const urlB = await apiB.start();

    try {
      const loginA = createIoBuffer();
      expect(await runCli(["login", "--no-browser", "--api-url", urlA], loginA.io)).toBe(0);

      // Origin B must NOT receive Origin A's token
      const listB = createIoBuffer();
      expect(await runCli(["domains", "list", "--api-url", urlB], listB.io)).toBe(1);
      expect(listB.getStderr()).toContain("havoc login");
      expect(apiB.receivedAuthHeaders).toHaveLength(0);

      // Log in to Origin B too
      const loginB = createIoBuffer();
      expect(await runCli(["login", "--no-browser", "--api-url", urlB], loginB.io)).toBe(0);

      // HAVOC_API_KEY overrides stored OAuth
      process.env.HAVOC_API_KEY = "chp_live_env_priority_1234";
      apiA.receivedAuthHeaders.length = 0;
      expect(await runCli(["domains", "list", "--api-url", urlA], createIoBuffer().io)).toBe(0);
      expect(apiA.receivedAuthHeaders).toEqual(["Bearer chp_live_env_priority_1234"]);

      // --api-key overrides HAVOC_API_KEY and stored OAuth
      apiA.receivedAuthHeaders.length = 0;
      expect(
        await runCli(
          ["domains", "list", "--api-url", urlA, "--api-key", "chp_live_flag_priority_5678"],
          createIoBuffer().io,
        ),
      ).toBe(0);
      expect(apiA.receivedAuthHeaders).toEqual(["Bearer chp_live_flag_priority_5678"]);
      delete process.env.HAVOC_API_KEY;

      // Logout from A leaves B logged in
      expect(await runCli(["logout", "--api-url", urlA], createIoBuffer().io)).toBe(0);
      expect(await runCli(["domains", "list", "--api-url", urlA], createIoBuffer().io)).toBe(1);
      expect(await runCli(["domains", "list", "--api-url", urlB], createIoBuffer().io)).toBe(0);
    } finally {
      await apiA.close();
      await apiB.close();
    }
  });

  test("handles expired local credentials, 401 server revocation, and keeps havoc check offline", async () => {
    const api = createFakeOAuthApi({ rejectTokensWith401: true });
    const apiUrl = await api.start();

    try {
      const credDir = join(tempDir, "xdg", "havoc");
      await mkdir(credDir, { recursive: true, mode: 0o700 });
      await writeFile(
        join(credDir, "credentials.json"),
        JSON.stringify({
          version: 1,
          origins: {
            [new URL(apiUrl).origin]: {
              accessToken: "sess_expired_token_000",
              tokenType: "Bearer",
              expiresAt: "2020-01-01T00:00:00.000Z",
              createdAt: "2019-12-01T00:00:00.000Z",
            },
          },
        }),
        { mode: 0o600 },
      );

      // Expired credential fails locally without sending the token
      const expBuf = createIoBuffer();
      expect(await runCli(["domains", "list", "--api-url", apiUrl], expBuf.io)).toBe(1);
      expect(expBuf.getStderr()).toContain("expired");
      expect(expBuf.getStderr()).toContain("havoc login");
      expect(expBuf.getStderr()).not.toContain("sess_expired_token_000");
      expect(api.receivedAuthHeaders).toHaveLength(0);

      // Non-expired credential rejected with 401 gives actionable havoc login guidance
      await writeFile(
        join(credDir, "credentials.json"),
        JSON.stringify({
          version: 1,
          origins: {
            [new URL(apiUrl).origin]: {
              accessToken: "sess_revoked_token_111",
              tokenType: "Bearer",
              expiresAt: "2099-01-01T00:00:00.000Z",
              createdAt: "2026-12-17T00:00:00.000Z",
            },
          },
        }),
        { mode: 0o600 },
      );
      const revBuf = createIoBuffer();
      expect(await runCli(["domains", "list", "--api-url", apiUrl], revBuf.io)).toBe(1);
      expect(revBuf.getStderr()).toContain("havoc login");
      expect(revBuf.getStderr()).not.toContain("sess_revoked_token_111");

      // Offline havoc check works even with corrupt credentials.json
      await writeFile(join(credDir, "credentials.json"), "{broken json", { mode: 0o600 });
      const scriptPath = join(tempDir, "offline.ts");
      await writeFile(
        scriptPath,
        `import http from "k6/http"; export const options = { vus: 5, duration: "10s" }; export default function () { http.get("https://api.example.com/"); }`,
        "utf8",
      );
      const checkBuf = createIoBuffer();
      expect(await runCli(["check", scriptPath, "--json"], checkBuf.io)).toBe(0);
      expect(JSON.parse(checkBuf.getStdout()).ok).toBe(true);
    } finally {
      await api.close();
    }
  });

  test("handles slow_down backoff, access_denied, expired_token, bounded expiry, and --json without leaking secrets", async () => {
    // 1) slow_down adds 5 seconds per RFC 8628
    const slowApi = createFakeOAuthApi({
      interval: 0.05,
      tokenResponses: [
        { status: 400, body: { error: "slow_down", error_description: "Polling too frequently" } },
        {
          status: 200,
          body: {
            access_token: "sess_after_slowdown_token",
            token_type: "Bearer",
            expires_in: 3600,
          },
        },
      ],
    });
    const slowUrl = await slowApi.start();
    try {
      const jsonBuf = createIoBuffer();
      expect(
        await runCli(["login", "--no-browser", "--json", "--api-url", slowUrl], jsonBuf.io),
      ).toBe(0);
      expect(slowApi.tokenPollTimestamps).toHaveLength(2);
      const deltaMs = slowApi.tokenPollTimestamps[1]! - slowApi.tokenPollTimestamps[0]!;
      expect(deltaMs).toBeGreaterThanOrEqual(4_800);

      // --json emits clean JSON on stdout with NO access_token or device_code, and URL/code on stderr
      const parsed = JSON.parse(jsonBuf.getStdout()) as Record<string, unknown>;
      expect(parsed.ok).toBe(true);
      expect(parsed.apiOrigin).toBe(new URL(slowUrl).origin);
      expect(jsonBuf.getStdout()).not.toContain("sess_after_slowdown_token");
      expect(jsonBuf.getStdout()).not.toContain(slowApi.deviceCode);
      expect(jsonBuf.getStderr()).toContain(slowApi.userCode);
    } finally {
      await slowApi.close();
    }

    // 2) access_denied exits 1 immediately
    const deniedApi = createFakeOAuthApi({
      interval: 0.05,
      tokenResponses: [
        { status: 400, body: { error: "access_denied", error_description: "User denied" } },
      ],
    });
    const deniedUrl = await deniedApi.start();
    try {
      const buf = createIoBuffer();
      expect(await runCli(["login", "--no-browser", "--api-url", deniedUrl], buf.io)).toBe(1);
      expect(buf.getStderr().toLowerCase()).toContain("denied");
      expect(buf.getStdout() + buf.getStderr()).not.toContain(deniedApi.deviceCode);
    } finally {
      await deniedApi.close();
    }

    // A code expiring before the first allowed poll cannot be redeemed.
    const expiringApi = createFakeOAuthApi({
      expiresIn: 0.2,
      interval: 1,
      tokenResponses: [
        {
          status: 400,
          body: { error: "authorization_pending", error_description: "Still pending" },
        },
      ],
    });
    const expiringUrl = await expiringApi.start();
    try {
      const buf = createIoBuffer();
      expect(await runCli(["login", "--no-browser", "--api-url", expiringUrl], buf.io)).toBe(1);
      expect(buf.getStderr().toLowerCase()).toContain("expired");
      expect(expiringApi.tokenPollTimestamps).toHaveLength(0);
    } finally {
      await expiringApi.close();
    }
  }, 15_000);

  test("blocks untrusted verification URIs, remote plaintext HTTP, HTTP redirects, and cross-origin WS stream URLs", async () => {
    // 1) Untrusted verification_uri
    const phishApi = createFakeOAuthApi({
      verificationUri: "https://evil.example.com/steal",
      verificationUriComplete: "https://evil.example.com/steal?user_code=ABCD-1234",
    });
    const phishUrl = await phishApi.start();
    try {
      const buf = createIoBuffer();
      expect(await runCli(["login", "--no-browser", "--api-url", phishUrl], buf.io)).toBe(1);
      expect(buf.getStdout()).not.toContain("evil.example.com");
    } finally {
      await phishApi.close();
    }

    // 2) Remote plaintext HTTP rejected before sending credentials
    const httpBuf = createIoBuffer();
    const network = vi
      .spyOn(globalThis, "fetch")
      .mockRejectedValue(new Error("Unexpected network access"));
    try {
      expect(
        await runCli(
          ["domains", "list", "--api-url", "http://api.invalid", "--api-key", "chp_live_secret"],
          httpBuf.io,
        ),
      ).toBe(1);
      expect(network).not.toHaveBeenCalled();
    } finally {
      network.mockRestore();
    }
    expect(httpBuf.getStderr().toLowerCase()).toContain("https");
    expect(httpBuf.getStderr()).not.toContain("chp_live_secret");

    // 3) HTTP 302 redirect is NOT followed and target never sees Authorization header
    let leakedHeaders = 0;
    const trapServer = createServer((req, res) => {
      if (req.headers.authorization) leakedHeaders++;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ domains: [] }));
    });
    await new Promise<void>((r) => trapServer.listen(0, "127.0.0.1", () => r()));
    const trapAddr = trapServer.address();
    if (!trapAddr || typeof trapAddr === "string") throw new Error("Failed to bind trap");
    const trapUrl = `http://127.0.0.1:${trapAddr.port}`;

    const redirApi = createFakeOAuthApi({ redirectDomainsTo: `${trapUrl}/stolen` });
    const redirUrl = await redirApi.start();
    try {
      const buf = createIoBuffer();
      expect(
        await runCli(
          ["domains", "list", "--api-url", redirUrl, "--api-key", "chp_live_no_leak_1234"],
          buf.io,
        ),
      ).toBe(1);
      expect(leakedHeaders).toBe(0);
    } finally {
      await redirApi.close();
      await new Promise<void>((r) => trapServer.close(() => r()));
    }

    // 4) Cross-origin streamWsUrl does NOT receive Bearer token
    let wsLeaked = 0;
    const trapWss = new WebSocketServer({ host: "127.0.0.1", port: 0 });
    await new Promise<void>((r) => trapWss.once("listening", () => r()));
    const wsAddr = trapWss.address();
    if (!wsAddr || typeof wsAddr === "string") throw new Error("Failed to bind trap WS");
    trapWss.on("connection", (ws, req) => {
      if (req.headers.authorization) wsLeaked++;
      ws.close();
    });

    const badWsApi = createFakeOAuthApi({
      overrideStreamWsUrl: `ws://127.0.0.1:${wsAddr.port}/steal`,
    });
    const badWsUrl = await badWsApi.start();
    const scriptPath = join(tempDir, "ws-check.ts");
    await writeFile(
      scriptPath,
      `import http from "k6/http"; export const options = { vus: 5, duration: "5s" }; export default function () { http.get("https://api.example.com/"); }`,
      "utf8",
    );
    try {
      const buf = createIoBuffer();
      // Falls back safely to polling same-origin GET /v1/runs/:id without ever connecting to trapWss
      const code = await runCli(
        ["run", scriptPath, "--api-url", badWsUrl, "--api-key", "chp_live_ws_no_leak", "--json"],
        buf.io,
      );
      expect(code).toBe(0);
      expect(wsLeaked).toBe(0);
    } finally {
      await badWsApi.close();
      await new Promise<void>((r) => trapWss.close(() => r()));
    }
  });

  test("help, README, and package.json reflect OAuth-first CLI v0.3.0", async () => {
    const helpBuf = createIoBuffer();
    expect(await runCli(["--help"], helpBuf.io)).toBe(0);
    expect(helpBuf.getStdout()).toContain("login");
    expect(helpBuf.getStdout()).toContain("--no-browser");
    expect(helpBuf.getStdout()).toContain("logout");

    const pkgJson = JSON.parse(await readFile(join(cliPkgRoot, "package.json"), "utf8")) as {
      version: string;
    };
    expect(pkgJson.version).toBe("0.3.0");

    const readme = await readFile(join(cliPkgRoot, "README.md"), "utf8");
    expect(readme).toContain("havoc login");
    expect(readme).toContain("havoc logout");
    expect(readme.indexOf("havoc login")).toBeLessThan(readme.indexOf("HAVOC_API_KEY"));
  });
});
