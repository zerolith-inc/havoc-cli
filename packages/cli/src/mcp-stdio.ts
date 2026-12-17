import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { loadOriginCredential } from "./credentials.js";
import { HavocClientError } from "./errors.js";
import { normalizeApiUrl } from "./urls.js";

export async function runLocalStdioMcpProxy(params: {
  apiUrl: string;
  apiKey: string;
  authSource?: "oauth" | "api_key";
}): Promise<void> {
  const { apiUrl, origin } = normalizeApiUrl(params.apiUrl);
  const endpoint = `${apiUrl}/mcp`;

  const safeFetch = async (url: string | URL, init?: RequestInit): Promise<Response> => {
    const target = new URL(typeof url === "string" ? url : url.toString());
    if (target.origin !== origin) {
      throw new HavocClientError(
        400,
        "untrusted_mcp_url",
        "Refusing to send credentials to an MCP endpoint on a different origin.",
      );
    }
    const headers = new Headers(init?.headers);
    let token = params.apiKey;
    if (params.authSource === "oauth") {
      const stored = await loadOriginCredential(origin);
      if (stored.status !== "valid") {
        throw new HavocClientError(401, "missing_auth", "Run 'havoc login' to sign in again.");
      }
      token = stored.credential.accessToken;
    }
    headers.set("authorization", `Bearer ${token}`);
    const res = await fetch(target, { ...init, headers, redirect: "manual" });
    if (res.status >= 300 && res.status < 400) {
      throw new HavocClientError(
        res.status,
        "redirect_not_allowed",
        "Refusing to follow HTTP redirect on MCP endpoint.",
      );
    }
    if (res.status === 401 && params.authSource === "oauth") {
      throw new HavocClientError(
        401,
        "unauthorized",
        "Authentication failed on MCP endpoint. Run 'havoc login' to sign in again.",
      );
    }
    return res;
  };

  const remoteTransport = new StreamableHTTPClientTransport(new URL(endpoint), {
    fetch: safeFetch,
  });

  const remoteClient = new Client({
    name: "havoc-cli-mcp-proxy",
    version: "0.3.0",
  });
  await remoteClient.connect(remoteTransport);

  const stdioServer = new Server(
    { name: "havoc", version: "0.3.0" },
    { capabilities: { tools: {} } },
  );

  stdioServer.setRequestHandler(ListToolsRequestSchema, async () => {
    return await remoteClient.listTools();
  });

  stdioServer.setRequestHandler(CallToolRequestSchema, async ({ params: callParams }) => {
    return await remoteClient.callTool({
      name: callParams.name,
      arguments: callParams.arguments ?? {},
    });
  });

  const localStdio = new StdioServerTransport();
  await stdioServer.connect(localStdio);

  await new Promise<void>((resolveExit) => {
    process.stdin.once("end", () => resolveExit());
    process.stdin.once("close", () => resolveExit());
  });

  await stdioServer.close().catch(() => {});
  await remoteClient.close().catch(() => {});
}
