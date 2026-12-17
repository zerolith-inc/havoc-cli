import { createServer } from "node:http";
import { once } from "node:events";
import { Effect, Exit } from "effect";
import { expect, test } from "vitest";
import { WebSocketServer } from "ws";
import { apiGetRunDetail, streamRunUntilFinished } from "../src/client.js";

test("interrupting a pending run detail request closes the HTTP connection", async () => {
  const server = createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("Failed to bind");
  try {
    const read = apiGetRunDetail(
      { apiUrl: `http://127.0.0.1:${addr.port}`, apiKey: "test" },
      "run_1",
    );
    const controller = new AbortController();
    const request = once(server, "request");
    const result = Effect.runPromiseExit(read, { signal: controller.signal });
    const [, response] = await request;
    const closed = once(response, "close");
    controller.abort();
    expect(Exit.hasInterrupts(await result)).toBe(true);
    await closed;
  } finally {
    server.closeAllConnections();
    server.close();
  }
}, 3000);

test("interrupting a live run stream closes its WebSocket", async () => {
  const server = new WebSocketServer({ host: "127.0.0.1", port: 0 });
  await once(server, "listening");
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("Failed to bind");
  try {
    const apiUrl = `http://127.0.0.1:${addr.port}`;
    const open = once(server, "connection");
    const controller = new AbortController();
    const watch = streamRunUntilFinished(
      { apiUrl, apiKey: "test" },
      `ws://127.0.0.1:${addr.port}`,
      () => {},
    );
    const result = Effect.runPromiseExit(watch, { signal: controller.signal });
    const [socket] = await open;
    const closed = once(socket, "close");
    controller.abort();
    expect(Exit.hasInterrupts(await result)).toBe(true);
    await closed;
  } finally {
    for (const client of server.clients) client.terminate();
    server.close();
  }
}, 3000);
