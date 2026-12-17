import { spawn } from "node:child_process";
import { MeResponseSchema } from "@charpy/contracts";
import { Cause, Effect } from "effect";
import { z } from "zod";
import {
  deleteOriginCredential,
  loadOriginCredential,
  saveOriginCredential,
} from "./credentials.js";
import { HavocClientError } from "./errors.js";
import { resolveApiUrl, type ParsedFlags } from "./flags.js";
import type { CliIo } from "./io.js";
import { normalizeApiUrl, validateVerificationUri } from "./urls.js";

const HAVOC_CLI_CLIENT_ID = "havoc-cli";
const DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code";
const DEFAULT_POLL_INTERVAL_SEC = 5;
const SLOW_DOWN_INCREMENT_MS = 5_000;
const MAX_LOGIN_WAIT_SEC = 1_800;
const MAX_TRANSIENT_ERRORS = 3;
const MAX_POLL_ATTEMPTS = 1_000;

const DeviceCodeResponseSchema = z.object({
  device_code: z.string().min(1),
  user_code: z.string().min(1),
  verification_uri: z.string().min(1),
  verification_uri_complete: z.string().min(1).optional(),
  expires_in: z.number().positive(),
  interval: z.number().nonnegative().optional(),
});

const DeviceTokenResponseSchema = z.object({
  access_token: z.string().min(1),
  token_type: z.string().optional(),
  expires_in: z.number().positive().optional(),
  scope: z.string().optional(),
});

const OAuthErrorResponseSchema = z.object({
  error: z.string().min(1),
  error_description: z.string().optional(),
});

function isHeadlessEnvironment(
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (env.CI && env.CI !== "0" && env.CI.toLowerCase() !== "false") return true;
  if (env.SSH_CONNECTION || env.SSH_TTY || env.SSH_CLIENT) return true;
  if (platform === "linux" && !env.DISPLAY && !env.WAYLAND_DISPLAY) return true;
  return false;
}

function openBrowserUrl(url: string): Promise<boolean> {
  return new Promise((resolveOpen) => {
    const command =
      process.platform === "darwin"
        ? "open"
        : process.platform === "win32"
          ? "rundll32.exe"
          : "xdg-open";
    const args = process.platform === "win32" ? ["url.dll,FileProtocolHandler", url] : [url];

    let settled = false;
    const finish = (ok: boolean) => {
      if (settled) return;
      settled = true;
      resolveOpen(ok);
    };

    try {
      const child = spawn(command, args, {
        detached: true,
        stdio: "ignore",
        shell: false,
      });

      const timer = setTimeout(() => {
        child.unref();
        finish(true);
      }, 150);
      timer.unref();

      child.once("error", () => {
        clearTimeout(timer);
        finish(false);
      });
      child.once("exit", (code) => {
        clearTimeout(timer);
        finish(code === 0);
      });
    } catch {
      finish(false);
    }
  });
}

async function fetchAuthJson(
  url: string,
  init: RequestInit,
): Promise<{ status: number; ok: boolean; json: unknown | null }> {
  const res = await fetch(url, {
    ...init,
    redirect: "manual",
    headers: {
      accept: "application/json",
      "content-type": "application/json",
      ...init.headers,
    },
  });

  if (res.status >= 300 && res.status < 400) {
    throw new HavocClientError(
      res.status,
      "redirect_not_allowed",
      "Refusing to follow HTTP redirect on authentication endpoint.",
    );
  }

  const text = await res.text();
  if (!text.trim()) {
    return { status: res.status, ok: res.ok, json: null };
  }

  try {
    return { status: res.status, ok: res.ok, json: JSON.parse(text) };
  } catch {
    throw new HavocClientError(
      res.status,
      "invalid_response",
      `Authentication endpoint returned a non-JSON response (HTTP ${res.status}).`,
    );
  }
}

function requestDeviceCode(apiUrl: string, apiOrigin: string) {
  return Effect.tryPromise({
    try: async (signal) => {
      const res = await fetchAuthJson(`${apiUrl}/api/auth/device/code`, {
        method: "POST",
        signal,
        body: JSON.stringify({ client_id: HAVOC_CLI_CLIENT_ID }),
      });

      if (!res.ok) {
        const oauthErr = OAuthErrorResponseSchema.safeParse(res.json);
        if (oauthErr.success) {
          throw new HavocClientError(
            res.status,
            oauthErr.data.error,
            oauthErr.data.error_description ??
              `Device authorization failed (${oauthErr.data.error}).`,
          );
        }
        throw new HavocClientError(
          res.status,
          "device_code_failed",
          `Failed to start login (HTTP ${res.status}).`,
        );
      }

      const parsed = DeviceCodeResponseSchema.safeParse(res.json);
      if (!parsed.success) {
        throw new HavocClientError(
          502,
          "invalid_response",
          "Server returned an invalid device authorization response.",
        );
      }

      const verificationUri = validateVerificationUri(parsed.data.verification_uri, apiOrigin);
      let rawComplete = parsed.data.verification_uri_complete;
      if (!rawComplete) {
        const built = new URL(verificationUri);
        built.searchParams.set("user_code", parsed.data.user_code);
        rawComplete = built.toString();
      }
      const verificationUriComplete = validateVerificationUri(rawComplete, apiOrigin);
      if (verificationUriComplete.includes(parsed.data.device_code)) {
        throw new HavocClientError(
          400,
          "untrusted_verification_uri",
          "Server returned an unsafe verification URL.",
        );
      }

      return {
        deviceCode: parsed.data.device_code,
        userCode: parsed.data.user_code,
        verificationUri,
        verificationUriComplete,
        expiresInSec: Math.min(parsed.data.expires_in, MAX_LOGIN_WAIT_SEC),
        intervalSec: parsed.data.interval ?? DEFAULT_POLL_INTERVAL_SEC,
      };
    },
    catch: (error) => (error instanceof HavocClientError ? error : new Cause.UnknownError(error)),
  });
}

type TokenPollOutcome =
  | { kind: "approved"; accessToken: string; expiresInSec: number | null }
  | { kind: "pending" }
  | { kind: "slow_down" }
  | { kind: "transient"; status: number };

function pollDeviceTokenOnce(apiUrl: string, deviceCode: string) {
  return Effect.tryPromise({
    try: async (signal): Promise<TokenPollOutcome> => {
      let res: { status: number; ok: boolean; json: unknown | null };
      try {
        res = await fetchAuthJson(`${apiUrl}/api/auth/device/token`, {
          method: "POST",
          signal,
          body: JSON.stringify({
            grant_type: DEVICE_GRANT_TYPE,
            device_code: deviceCode,
            client_id: HAVOC_CLI_CLIENT_ID,
          }),
        });
      } catch (error) {
        if (error instanceof HavocClientError) throw error;
        if (signal.aborted) throw error;
        return { kind: "transient", status: 0 };
      }

      if (res.ok) {
        const parsed = DeviceTokenResponseSchema.safeParse(res.json);
        if (!parsed.success) {
          throw new HavocClientError(
            502,
            "invalid_response",
            "Server returned an invalid token response.",
          );
        }
        return {
          kind: "approved",
          accessToken: parsed.data.access_token,
          expiresInSec: parsed.data.expires_in ?? null,
        };
      }

      if (res.status >= 500) {
        return { kind: "transient", status: res.status };
      }

      const oauthErr = OAuthErrorResponseSchema.safeParse(res.json);
      const code = oauthErr.success ? oauthErr.data.error : "token_error";
      switch (code) {
        case "authorization_pending":
          return { kind: "pending" };
        case "slow_down":
          return { kind: "slow_down" };
        case "expired_token":
          throw new HavocClientError(
            401,
            "expired_token",
            "Login code expired. Run 'havoc login' to try again.",
          );
        case "access_denied":
          throw new HavocClientError(403, "access_denied", "Login was denied in the browser.");
        default:
          throw new HavocClientError(
            res.status,
            code,
            `Login failed (${code}). Run 'havoc login' to try again.`,
          );
      }
    },
    catch: (error) => (error instanceof HavocClientError ? error : new Cause.UnknownError(error)),
  });
}

async function fetchSignedInEmail(
  apiUrl: string,
  accessToken: string,
): Promise<string | undefined> {
  try {
    const res = await fetchAuthJson(`${apiUrl}/v1/me`, {
      method: "GET",
      headers: { authorization: `Bearer ${accessToken}` },
      signal: AbortSignal.timeout(5_000),
    });
    if (!res.ok) return undefined;
    const parsed = MeResponseSchema.safeParse(res.json);
    return parsed.success ? parsed.data.user.email : undefined;
  } catch {
    return undefined;
  }
}

export function loginCommand(flags: ParsedFlags, io: CliIo) {
  return Effect.gen(function* () {
    const { apiUrl, origin } = yield* Effect.try({
      try: () => normalizeApiUrl(resolveApiUrl(flags)),
      catch: (error) => (error instanceof HavocClientError ? error : new Cause.UnknownError(error)),
    });

    const device = yield* requestDeviceCode(apiUrl, origin);
    const writePrompt = flags.json ? io.stderr : io.stdout;

    const shouldTryBrowser = !flags.noBrowser && !flags.json && !isHeadlessEnvironment();
    const opened = shouldTryBrowser
      ? yield* Effect.promise(() => openBrowserUrl(device.verificationUriComplete))
      : false;

    if (opened) {
      writePrompt(
        [
          "Opening browser to complete Havoc login...",
          `If it did not open, visit: ${device.verificationUriComplete}`,
          `Verification code: ${device.userCode}`,
          "Waiting for approval...",
          "",
        ].join("\n"),
      );
    } else {
      writePrompt(
        [
          "Open this URL in your browser to sign in to Havoc:",
          `  ${device.verificationUriComplete}`,
          `Verification code: ${device.userCode}`,
          "Waiting for approval...",
          "",
        ].join("\n"),
      );
    }

    const deadlineMs = Date.now() + Math.round(device.expiresInSec * 1_000);
    let intervalMs = Math.round(device.intervalSec * 1_000);
    let transientErrors = 0;
    let pollAttempts = 0;
    let approved: { accessToken: string; expiresInSec: number | null } | null = null;

    while (pollAttempts < MAX_POLL_ATTEMPTS) {
      const remainingMs = deadlineMs - Date.now();
      if (remainingMs <= 0) break;

      if (intervalMs >= remainingMs) break;
      yield* Effect.sleep(intervalMs);
      if (Date.now() >= deadlineMs) break;
      pollAttempts++;

      const outcome = yield* pollDeviceTokenOnce(apiUrl, device.deviceCode);
      if (outcome.kind === "approved") {
        approved = { accessToken: outcome.accessToken, expiresInSec: outcome.expiresInSec };
        break;
      }
      if (outcome.kind === "pending") {
        transientErrors = 0;
        continue;
      }
      if (outcome.kind === "slow_down") {
        transientErrors = 0;
        intervalMs += SLOW_DOWN_INCREMENT_MS;
        continue;
      }

      transientErrors++;
      if (transientErrors > MAX_TRANSIENT_ERRORS) {
        return yield* Effect.fail(
          new HavocClientError(
            outcome.status || 503,
            "login_poll_failed",
            "Could not reach Havoc to complete login. Run 'havoc login' to try again.",
          ),
        );
      }
    }

    if (!approved) {
      return yield* Effect.fail(
        new HavocClientError(
          401,
          "expired_token",
          "Login code expired before approval. Run 'havoc login' to try again.",
        ),
      );
    }

    const nowMs = Date.now();
    const expiresAt =
      approved.expiresInSec !== null
        ? new Date(nowMs + Math.round(approved.expiresInSec * 1_000)).toISOString()
        : null;
    const userEmail = yield* Effect.promise(() => fetchSignedInEmail(apiUrl, approved.accessToken));

    const previous = yield* Effect.tryPromise({
      try: () => loadOriginCredential(origin),
      catch: (error) => (error instanceof HavocClientError ? error : new Cause.UnknownError(error)),
    });
    if (previous.status !== "missing" && previous.credential.accessToken !== approved.accessToken) {
      const result = yield* revokeSession(apiUrl, previous.credential.accessToken);
      if (!result.ok) {
        yield* revokeSession(apiUrl, approved.accessToken);
        return yield* Effect.fail(
          new HavocClientError(
            502,
            "session_replacement_failed",
            "Could not revoke your previous CLI session. Retry 'havoc login'.",
          ),
        );
      }
    }

    yield* Effect.tryPromise({
      try: () =>
        saveOriginCredential(origin, {
          accessToken: approved.accessToken,
          tokenType: "Bearer",
          expiresAt,
          createdAt: new Date(nowMs).toISOString(),
          ...(userEmail ? { userEmail } : {}),
        }),
      catch: (error) => (error instanceof HavocClientError ? error : new Cause.UnknownError(error)),
    });

    if (flags.json) {
      io.stdout(
        `${JSON.stringify(
          {
            ok: true,
            apiOrigin: origin,
            expiresAt,
            ...(userEmail ? { userEmail } : {}),
          },
          null,
          2,
        )}\n`,
      );
      return 0;
    }

    io.stdout(
      userEmail ? `Logged in to ${origin} as ${userEmail}.\n` : `Logged in to ${origin}.\n`,
    );
    return 0;
  });
}

function revokeSession(apiUrl: string, accessToken: string) {
  return Effect.tryPromise({
    try: async (signal) => {
      try {
        const res = await fetchAuthJson(`${apiUrl}/api/auth/sign-out`, {
          method: "POST",
          signal,
          headers: {
            authorization: `Bearer ${accessToken}`,
          },
          body: JSON.stringify({ disableRedirect: true }),
        });
        if (res.ok) return { ok: true as const, revoked: true };
        if (res.status === 401 || res.status === 403) return { ok: true as const, revoked: false };
        return {
          ok: false as const,
          revoked: false,
          error: `Server returned HTTP ${res.status} while revoking session.`,
        };
      } catch (error) {
        if (error instanceof HavocClientError) {
          return { ok: false as const, revoked: false, error: error.message };
        }
        return {
          ok: false as const,
          revoked: false,
          error: "Could not reach server to revoke session.",
        };
      }
    },
    catch: (error) => new Cause.UnknownError(error),
  });
}

export function logoutCommand(flags: ParsedFlags, io: CliIo) {
  return Effect.gen(function* () {
    const { apiUrl, origin } = yield* Effect.try({
      try: () => normalizeApiUrl(resolveApiUrl(flags)),
      catch: (error) => (error instanceof HavocClientError ? error : new Cause.UnknownError(error)),
    });

    const loaded = yield* Effect.tryPromise({
      try: () => loadOriginCredential(origin),
      catch: (error) => (error instanceof HavocClientError ? error : new Cause.UnknownError(error)),
    });

    if (loaded.status === "missing") {
      if (flags.json) {
        io.stdout(
          `${JSON.stringify({ ok: true, apiOrigin: origin, loggedOut: false, revoked: false }, null, 2)}\n`,
        );
        return 0;
      }
      io.stdout(`Not logged in to ${origin}.\n`);
      return 0;
    }

    const remoteResult = yield* revokeSession(apiUrl, loaded.credential.accessToken);

    yield* Effect.tryPromise({
      try: () => deleteOriginCredential(origin),
      catch: (error) => (error instanceof HavocClientError ? error : new Cause.UnknownError(error)),
    });

    if (!remoteResult.ok) {
      if (flags.json) {
        io.stdout(
          `${JSON.stringify(
            {
              ok: false,
              apiOrigin: origin,
              loggedOut: true,
              revoked: false,
              error: remoteResult.error,
            },
            null,
            2,
          )}\n`,
        );
        return 1;
      }
      io.stderr(
        `Removed local credentials for ${origin}, but failed to revoke session on server: ${remoteResult.error}\n`,
      );
      return 1;
    }

    if (flags.json) {
      io.stdout(
        `${JSON.stringify(
          {
            ok: true,
            apiOrigin: origin,
            loggedOut: true,
            revoked: remoteResult.revoked,
          },
          null,
          2,
        )}\n`,
      );
      return 0;
    }

    io.stdout(`Logged out from ${origin}.\n`);
    if (process.env.HAVOC_API_KEY?.trim()) {
      io.stderr("Note: HAVOC_API_KEY is still set in your environment.\n");
    }
    return 0;
  });
}
