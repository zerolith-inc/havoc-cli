import { describe, expect, test } from "vitest";
import {
  analyzeK6Script,
  checkTargetHostnameSsrf,
  hasWildcardRebindSuffix,
  isHostnameVerified,
  isPrivateOrReservedIp,
} from "../src/preflight.js";

describe("SSRF hardening: reserved IPv6, loopback DNS apexes, and trailing-dot normalization", () => {
  test("blocks deprecated IPv4-compatible and non-global IPv6 while preserving public IPv6 and mapped public IPv4", () => {
    for (const blocked of [
      "::127.0.0.1",
      "::7f00:1",
      "::10.0.0.1",
      "::169.254.169.254",
      "::8.8.8.8",
      "0:0:0:0:0:0:127.0.0.1",
      "0:0:0:0:0:0:8.8.8.8",
      "::2",
      "0:1::1",
      "1000::1",
      "4000::1",
      "fe00::1",
      "2606:4700:4700::1111%eth0",
    ]) {
      expect(isPrivateOrReservedIp(blocked), blocked).toBe(true);
      expect(
        checkTargetHostnameSsrf(`[${blocked}]`, { allowIpLiterals: true }),
        blocked,
      ).not.toBeNull();
    }

    for (const allowed of [
      "2000::1",
      "2001:200::1",
      "3fff:1000::1",
      "3fff:ffff::1",
      "2606:4700:4700::1111",
      "::ffff:8.8.8.8",
      "::ffff:1.1.1.1",
    ]) {
      expect(isPrivateOrReservedIp(allowed), allowed).toBe(false);
      expect(
        checkTargetHostnameSsrf(`[${allowed}]`, { allowIpLiterals: true }),
        allowed,
      ).toBeNull();
    }
  });

  test("blocks loopback DNS apexes and multi-trailing-dot bypasses while preserving lookalikes and header-only Origin", () => {
    for (const blocked of [
      "lvh.me",
      "lvh.me.",
      "lvh.me..",
      "localtest.me",
      "localtest.me.",
      "localtest.me..",
      "nip.io",
      "sslip.io",
      "xip.io",
      "sub.lvh.me..",
      "sub.localtest.me..",
    ]) {
      expect(hasWildcardRebindSuffix(blocked), blocked).toBe(true);
      const res = analyzeK6Script(
        `import http from "k6/http"; export default function () { http.get("https://${blocked}/"); }`,
      );
      expect(res.ok, blocked).toBe(false);
      if (!res.ok) expect(res.code, blocked).toBe("ssrf_blocked_target");
    }

    for (const blockedHost of ["localhost..", "localhost...", "api.internal..", "127.0.0.1.."]) {
      expect(
        checkTargetHostnameSsrf(blockedHost, { allowIpLiterals: true }),
        blockedHost,
      ).not.toBeNull();
    }

    for (const allowed of ["notlvh.me", "mylocaltest.me", "notnip.io", "API.Example.COM.."]) {
      expect(hasWildcardRebindSuffix(allowed), allowed).toBe(false);
      expect(checkTargetHostnameSsrf(allowed, { allowIpLiterals: true }), allowed).toBeNull();
    }
    expect(isHostnameVerified("API.Example.COM..", ["example.com"])).toBe(true);

    const headerOnly = analyzeK6Script(
      `
      import http from "k6/http";
      export default function () {
        http.get("https://api.example.com/", {
          headers: { Origin: __ENV.ORIGIN, Referer: "https://localtest.me/" },
        });
      }
      `,
      { env: { ORIGIN: "https://lvh.me" } },
    );
    expect(headerOnly.ok).toBe(true);
    if (headerOnly.ok) {
      expect(headerOnly.targetHostnames).toEqual(["api.example.com"]);
    }
  });

  test("wildcard rebind SSRF takes precedence over invalid gRPC port, matching private hosts", () => {
    const cases: Array<[string, string]> = [
      [
        "sub.lvh.me WS before invalid gRPC port",
        `
          import ws from "k6/ws";
          import grpc from "k6/net/grpc";
          const client = new grpc.Client();
          export default function () {
            ws.connect("wss://sub.lvh.me/ws", () => {});
            client.connect("api.example.com:0", { reflect: true });
          }
        `,
      ],
      [
        "invalid gRPC port before sub.lvh.me HTTP",
        `
          import http from "k6/http";
          import grpc from "k6/net/grpc";
          const client = new grpc.Client();
          export default function () {
            client.connect("api.example.com:99999", { reflect: true });
            http.get("https://sub.lvh.me/");
          }
        `,
      ],
      [
        "invalid gRPC port before sub.lvh.me gRPC target",
        `
          import grpc from "k6/net/grpc";
          const client = new grpc.Client();
          export default function () {
            client.connect("api.example.com:0", { reflect: true });
            client.connect("sub.lvh.me:443", { reflect: true });
          }
        `,
      ],
      [
        "private IP before invalid gRPC port (baseline)",
        `
          import ws from "k6/ws";
          import grpc from "k6/net/grpc";
          const client = new grpc.Client();
          export default function () {
            ws.connect("wss://127.0.0.1/ws", () => {});
            client.connect("api.example.com:0", { reflect: true });
          }
        `,
      ],
    ];

    for (const [label, script] of cases) {
      const res = analyzeK6Script(script);
      expect(res, label).toMatchObject({ ok: false, code: "ssrf_blocked_target" });
    }
  });
});
