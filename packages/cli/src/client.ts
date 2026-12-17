import {
  ApiErrorResponseSchema,
  CreateApiKeyResponseSchema,
  GetRunDetailResponseSchema,
  ListApiKeysResponseSchema,
  ListDomainsResponseSchema,
  RunStreamEventSchema,
  TestRunRecordSchema,
  VerifiedDomainSchema,
  type CreateApiKeyRequest,
  type CreateApiKeyResponse,
  type CreateRunRequest,
  type DomainVerificationMethod,
  type GetRunDetailResponse,
  type ListApiKeysResponse,
  type ListDomainsResponse,
  type RunStreamEvent,
  type TestRunRecord,
  type VerifiedDomain,
} from "@charpy/contracts";
import { Cause, Effect } from "effect";
import { WebSocket } from "ws";
import { z } from "zod";
import { HavocClientError } from "./errors.js";
import { normalizeApiUrl, validateStreamWsUrl } from "./urls.js";

export interface HavocClientConfig {
  apiUrl: string;
  apiKey: string;
  authSource?: "oauth" | "api_key";
}

type ApiResponse<T> = Effect.Effect<T, HavocClientError | Cause.UnknownError>;

const OkResponseSchema = z.object({
  ok: z.boolean(),
});

function formatAuthErrorMessage(
  status: number,
  message: string,
  authSource?: "oauth" | "api_key",
): string {
  if (status === 401 && authSource === "oauth" && !message.includes("havoc login")) {
    return `${message} Run 'havoc login' to sign in again.`;
  }
  return message;
}

function requestJson<T>(
  config: HavocClientConfig,
  path: string,
  init: RequestInit,
  parse: (raw: unknown) => T,
): ApiResponse<T> {
  return Effect.tryPromise({
    try: async (signal) => {
      const { apiUrl } = normalizeApiUrl(config.apiUrl);
      const res = await fetch(`${apiUrl}${path}`, {
        ...init,
        signal,
        redirect: "manual",
        headers: {
          authorization: `Bearer ${config.apiKey}`,
          "content-type": "application/json",
          ...init.headers,
        },
      });

      if (res.status >= 300 && res.status < 400) {
        throw new HavocClientError(
          res.status,
          "redirect_not_allowed",
          "Refusing to follow HTTP redirect while sending credentials.",
        );
      }

      const text = await res.text();
      let json: unknown = null;
      if (text.trim().length > 0) {
        try {
          json = JSON.parse(text);
        } catch {
          throw new HavocClientError(
            res.status,
            "invalid_response",
            `HTTP ${res.status}: ${text.slice(0, 200)}`,
          );
        }
      }

      if (!res.ok) {
        const parsedErr = ApiErrorResponseSchema.safeParse(json);
        if (parsedErr.success) {
          throw new HavocClientError(
            res.status,
            parsedErr.data.error.code,
            formatAuthErrorMessage(res.status, parsedErr.data.error.message, config.authSource),
          );
        }
        throw new HavocClientError(
          res.status,
          "http_error",
          formatAuthErrorMessage(res.status, `HTTP ${res.status}`, config.authSource),
        );
      }

      return parse(json);
    },
    catch: (error) => (error instanceof HavocClientError ? error : new Cause.UnknownError(error)),
  });
}

export function apiListDomains(config: HavocClientConfig): ApiResponse<ListDomainsResponse> {
  return requestJson(config, "/v1/domains", { method: "GET" }, (raw) =>
    ListDomainsResponseSchema.parse(raw),
  );
}

export function apiAddDomain(
  config: HavocClientConfig,
  hostname: string,
): ApiResponse<VerifiedDomain> {
  return requestJson(
    config,
    "/v1/domains",
    {
      method: "POST",
      body: JSON.stringify({ hostname }),
    },
    (raw) => VerifiedDomainSchema.parse(raw),
  );
}

export function apiVerifyDomain(
  config: HavocClientConfig,
  idOrHostname: string,
  method?: DomainVerificationMethod,
): ApiResponse<VerifiedDomain> {
  return requestJson(
    config,
    `/v1/domains/${encodeURIComponent(idOrHostname)}/verify`,
    {
      method: "POST",
      body: JSON.stringify(method ? { method } : {}),
    },
    (raw) => VerifiedDomainSchema.parse(raw),
  );
}

export function apiListKeys(config: HavocClientConfig): ApiResponse<ListApiKeysResponse> {
  return requestJson(config, "/v1/keys", { method: "GET" }, (raw) =>
    ListApiKeysResponseSchema.parse(raw),
  );
}

export function apiCreateKey(
  config: HavocClientConfig,
  input: CreateApiKeyRequest,
): ApiResponse<CreateApiKeyResponse> {
  return requestJson(
    config,
    "/v1/keys",
    {
      method: "POST",
      body: JSON.stringify(input),
    },
    (raw) => CreateApiKeyResponseSchema.parse(raw),
  );
}

export function apiRevokeKey(
  config: HavocClientConfig,
  keyId: string,
): ApiResponse<{ ok: boolean }> {
  return requestJson(config, `/v1/keys/${encodeURIComponent(keyId)}`, { method: "DELETE" }, (raw) =>
    OkResponseSchema.parse(raw),
  );
}

export function apiStartRun(
  config: HavocClientConfig,
  input: CreateRunRequest,
): ApiResponse<TestRunRecord> {
  return requestJson(
    config,
    "/v1/runs",
    {
      method: "POST",
      body: JSON.stringify(input),
    },
    (raw) => TestRunRecordSchema.parse(raw),
  );
}

export function apiGetRunDetail(
  config: HavocClientConfig,
  runId: string,
): ApiResponse<GetRunDetailResponse> {
  return requestJson(config, `/v1/runs/${encodeURIComponent(runId)}`, { method: "GET" }, (raw) =>
    GetRunDetailResponseSchema.parse(raw),
  );
}

export function streamRunUntilFinished(
  config: HavocClientConfig,
  streamWsUrl: string,
  onEvent: (event: RunStreamEvent) => void,
) {
  return Effect.acquireUseRelease(
    Effect.try(() => {
      const { origin } = normalizeApiUrl(config.apiUrl);
      const safeWsUrl = validateStreamWsUrl(streamWsUrl, origin);
      return new WebSocket(safeWsUrl, {
        headers: { authorization: `Bearer ${config.apiKey}` },
        followRedirects: false,
      });
    }),
    (ws) =>
      Effect.callback<TestRunRecord, Error>((resume) => {
        ws.on("message", (raw) => {
          try {
            const event = RunStreamEventSchema.parse(JSON.parse(raw.toString("utf8")));
            onEvent(event);
            if (
              event.type === "finished" ||
              (event.type === "snapshot" &&
                event.run.status !== "running" &&
                event.run.status !== "queued")
            ) {
              resume(Effect.succeed(event.run));
            }
          } catch (error) {
            resume(Effect.fail(error instanceof Error ? error : new Error(String(error))));
          }
        });
        ws.on("error", (error) => resume(Effect.fail(error)));
        ws.on("close", () =>
          resume(Effect.fail(new Error("Run stream WebSocket closed before terminal state"))),
        );
      }),
    (ws) => Effect.sync(() => ws.close()),
  );
}
