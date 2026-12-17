import { normalizeHostname } from "./hosts.js";

export interface ParsedGrpcTarget {
  host: string;
  port: number;
  authority: string;
}

export type ParseGrpcTargetResult =
  | { ok: true; target: ParsedGrpcTarget }
  | { ok: false; error: string };

function parseGrpcPort(
  raw: string,
  full: string,
): { ok: true; port: number } | { ok: false; error: string } {
  if (!raw || !/^[0-9]+$/.test(raw)) {
    return { ok: false, error: `Invalid port '${raw}' in gRPC target '${full}'` };
  }
  const stripped = raw.replace(/^0+/, "");
  if (!stripped) {
    return { ok: false, error: `Port 0 is invalid in gRPC target '${full}'` };
  }
  if (stripped.length > 5) {
    return { ok: false, error: `Port '${raw}' out of range in gRPC target '${full}'` };
  }
  const port = Number(stripped);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, error: `Port '${raw}' out of range in gRPC target '${full}'` };
  }
  return { ok: true, port };
}

/**
 * Parses a k6 `client.connect(address, params)` target string with the same
 * syntax, port validation (`1..=65535` with arbitrary leading ASCII zeros), and
 * host/authority canonicalization rules as `charpy-engine`'s `parse_grpc_target`.
 */
export function parseGrpcTarget(address: string, plaintext = false): ParseGrpcTargetResult {
  let raw = address.trim();
  if (!raw) {
    return { ok: false, error: "gRPC target address cannot be empty" };
  }
  if (/[\s\p{Cc}@#?]/u.test(raw)) {
    return { ok: false, error: `Invalid gRPC target address '${address}'` };
  }

  if (/^dns:\/\//i.test(raw)) {
    const rest = raw.slice("dns://".length);
    const slashIdx = rest.indexOf("/");
    if (slashIdx < 0) {
      return { ok: false, error: `Invalid dns:// gRPC target '${address}'` };
    }
    const afterSlash = rest.slice(slashIdx + 1);
    if (!afterSlash || afterSlash.includes("/")) {
      return { ok: false, error: `Invalid dns:// gRPC target '${address}'` };
    }
    raw = afterSlash;
  } else if (raw.includes("://") || raw.includes("/")) {
    return {
      ok: false,
      error: `Invalid gRPC target address '${address}': expected host:port (or dns:///host:port)`,
    };
  }

  const defaultPort = plaintext ? 80 : 443;
  let rawHost: string;
  let port: number;

  if (raw.startsWith("[")) {
    const closeIdx = raw.indexOf("]");
    if (closeIdx < 0) {
      return { ok: false, error: `Unclosed IPv6 bracket in gRPC target '${address}'` };
    }
    const inside = raw.slice(1, closeIdx);
    if (!inside) {
      return { ok: false, error: `Empty IPv6 host in gRPC target '${address}'` };
    }
    const tail = raw.slice(closeIdx + 1);
    if (!tail) {
      port = defaultPort;
    } else if (tail.startsWith(":")) {
      const parsedPort = parseGrpcPort(tail.slice(1), address);
      if (!parsedPort.ok) return parsedPort;
      port = parsedPort.port;
    } else {
      return { ok: false, error: `Invalid IPv6 gRPC target '${address}'` };
    }
    rawHost = inside;
  } else {
    const colonCount = (raw.match(/:/g) ?? []).length;
    if (colonCount > 1) {
      // Unbracketed IPv6 literal without port
      rawHost = raw;
      port = defaultPort;
    } else if (colonCount === 1) {
      const idx = raw.indexOf(":");
      const h = raw.slice(0, idx);
      const pStr = raw.slice(idx + 1);
      if (!h) {
        return { ok: false, error: `Missing host in gRPC target '${address}'` };
      }
      const parsedPort = parseGrpcPort(pStr, address);
      if (!parsedPort.ok) return parsedPort;
      rawHost = h;
      port = parsedPort.port;
    } else {
      rawHost = raw;
      port = defaultPort;
    }
  }

  if (/[^\p{ASCII}]/u.test(rawHost)) {
    if (rawHost.includes("\\") || rawHost.includes(":")) {
      return { ok: false, error: `Invalid gRPC target host '${rawHost}'` };
    }
    try {
      rawHost = new URL(`https://${rawHost}`).hostname;
    } catch {
      return { ok: false, error: `Invalid gRPC target host '${rawHost}'` };
    }
  }
  const host = normalizeHostname(rawHost);
  if (!host) {
    return { ok: false, error: `Empty host in gRPC target '${address}'` };
  }

  const authority = host.includes(":")
    ? `[${host}]:${port}`
    : port === defaultPort
      ? host
      : `${host}:${port}`;

  return { ok: true, target: { host, port, authority } };
}
