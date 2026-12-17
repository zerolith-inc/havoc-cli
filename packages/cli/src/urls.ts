import { HavocClientError } from "./errors.js";

export const DEFAULT_API_URL = "https://api.havoc.run";
const DEFAULT_WEB_ORIGIN = "https://havoc.run";

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "localhost" || lower === "127.0.0.1" || lower === "::1" || lower === "[::1]";
}

export interface NormalizedApiUrl {
  apiUrl: string;
  origin: string;
}

export function normalizeApiUrl(rawUrl: string): NormalizedApiUrl {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new HavocClientError(400, "invalid_api_url", `Invalid API URL '${rawUrl}'.`);
  }

  if (parsed.username || parsed.password) {
    throw new HavocClientError(
      400,
      "invalid_api_url",
      "API URL must not include embedded credentials.",
    );
  }

  const isHttps = parsed.protocol === "https:";
  const isLoopbackHttp = parsed.protocol === "http:" && isLoopbackHost(parsed.hostname);
  if (!isHttps && !isLoopbackHttp) {
    throw new HavocClientError(
      400,
      "insecure_api_url",
      "API URL must use HTTPS (http:// is only allowed for localhost or 127.0.0.1).",
    );
  }

  const normalized = parsed.toString().replace(/\/+$/, "");
  return { apiUrl: normalized, origin: parsed.origin };
}

function isTrustedVerificationOrigin(target: URL, api: URL): boolean {
  if (target.origin === api.origin) return true;

  if (
    target.origin === DEFAULT_WEB_ORIGIN &&
    (api.origin === DEFAULT_API_URL ||
      api.origin === DEFAULT_WEB_ORIGIN ||
      isLoopbackHost(api.hostname))
  ) {
    return true;
  }

  if (
    api.protocol === "https:" &&
    target.protocol === "https:" &&
    api.hostname.startsWith("api.") &&
    target.hostname === api.hostname.slice(4) &&
    target.port === api.port
  ) {
    return true;
  }

  if (isLoopbackHost(api.hostname) && isLoopbackHost(target.hostname)) {
    return target.protocol === "http:" || target.protocol === "https:";
  }

  return false;
}

export function validateVerificationUri(rawUri: string, apiOrigin: string): string {
  let target: URL;
  let api: URL;
  try {
    target = new URL(rawUri);
    api = new URL(apiOrigin);
  } catch {
    throw new HavocClientError(
      400,
      "untrusted_verification_uri",
      "Server returned an invalid verification URL.",
    );
  }

  if (target.username || target.password) {
    throw new HavocClientError(
      400,
      "untrusted_verification_uri",
      "Server returned a verification URL with embedded credentials.",
    );
  }

  if (target.protocol !== "https:" && target.protocol !== "http:") {
    throw new HavocClientError(
      400,
      "untrusted_verification_uri",
      "Server returned a verification URL with an unsupported protocol.",
    );
  }

  if (
    target.protocol === "http:" &&
    !(isLoopbackHost(api.hostname) && isLoopbackHost(target.hostname))
  ) {
    throw new HavocClientError(
      400,
      "untrusted_verification_uri",
      "Server returned a non-HTTPS verification URL.",
    );
  }

  if (!isTrustedVerificationOrigin(target, api)) {
    throw new HavocClientError(
      400,
      "untrusted_verification_uri",
      "Refusing to open untrusted verification URL returned by server.",
    );
  }

  return target.toString();
}

export function validateStreamWsUrl(rawWsUrl: string, apiOrigin: string): string {
  let target: URL;
  let api: URL;
  try {
    target = new URL(rawWsUrl);
    api = new URL(apiOrigin);
  } catch {
    throw new HavocClientError(
      400,
      "untrusted_stream_url",
      "Server returned an invalid run stream WebSocket URL.",
    );
  }

  if (target.username || target.password) {
    throw new HavocClientError(
      400,
      "untrusted_stream_url",
      "Run stream WebSocket URL must not include embedded credentials.",
    );
  }

  const allowedProtocol =
    api.protocol === "https:"
      ? target.protocol === "wss:"
      : target.protocol === "ws:" || target.protocol === "wss:";

  if (!allowedProtocol || target.host !== api.host) {
    throw new HavocClientError(
      400,
      "untrusted_stream_url",
      "Refusing to send credentials to a run stream WebSocket on a different origin.",
    );
  }

  return target.toString();
}
