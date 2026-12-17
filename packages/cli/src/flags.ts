import { parseArgs } from "node:util";
import { Cause, Effect } from "effect";
import { loadOriginCredential } from "./credentials.js";
import { HavocClientError } from "./errors.js";
import { parseDurationFlag } from "./preflight.js";
import { DEFAULT_API_URL, normalizeApiUrl } from "./urls.js";

export interface ParsedFlags {
  positionals: string[];
  vus?: number;
  durationSec?: number;
  iterations?: number;
  region?: string;
  apiUrl?: string;
  apiKey?: string;
  method?: string;
  expiresDays?: number;
  envVars: Record<string, string>;
  watch: boolean;
  noBrowser: boolean;
  json: boolean;
  insecureSkipTlsVerify: boolean;
  help: boolean;
}

class CliFlagError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CliFlagError";
  }
}

function parseStrictPositiveInt(raw: string, flagName: string): number {
  const trimmed = raw.trim();
  if (!/^[1-9]\d*$/.test(trimmed)) {
    throw new CliFlagError(`Invalid ${flagName} '${raw}'. Expected a positive integer.`);
  }
  const num = Number(trimmed);
  if (!Number.isSafeInteger(num) || num < 1) {
    throw new CliFlagError(`Invalid ${flagName} '${raw}'. Expected a positive integer.`);
  }
  return num;
}

export function parseCliFlags(argv: readonly string[]): ParsedFlags {
  let parsed: ReturnType<typeof parseArgs>;
  try {
    parsed = parseArgs({
      args: [...argv],
      strict: true,
      allowPositionals: true,
      options: {
        help: { type: "boolean", short: "h" },
        json: { type: "boolean" },
        watch: { type: "boolean" },
        "no-watch": { type: "boolean" },
        "no-browser": { type: "boolean" },
        "insecure-skip-tls-verify": { type: "boolean" },
        vus: { type: "string", short: "u" },
        duration: { type: "string", short: "d" },
        iterations: { type: "string", short: "i" },
        region: { type: "string" },
        "api-url": { type: "string" },
        "api-key": { type: "string" },
        method: { type: "string" },
        "expires-days": { type: "string" },
        env: { type: "string", short: "e", multiple: true },
      },
    });
  } catch (err) {
    throw new CliFlagError(err instanceof Error ? err.message : String(err));
  }

  const values = parsed.values;
  const vus =
    typeof values.vus === "string" ? parseStrictPositiveInt(values.vus, "--vus") : undefined;
  const iterations =
    typeof values.iterations === "string"
      ? parseStrictPositiveInt(values.iterations, "--iterations")
      : undefined;
  const expiresDays =
    typeof values["expires-days"] === "string"
      ? parseStrictPositiveInt(values["expires-days"], "--expires-days")
      : undefined;

  let durationSec: number | undefined;
  if (typeof values.duration === "string") {
    const sec = parseDurationFlag(values.duration);
    if (sec === null) {
      throw new CliFlagError(
        `Invalid --duration '${values.duration}'. Use formats such as 30s, 2m, or 1h.`,
      );
    }
    durationSec = sec;
  }

  const envVars: Record<string, string> = {};
  const rawEnvs = Array.isArray(values.env) ? values.env : [];
  for (const item of rawEnvs) {
    if (typeof item !== "string") continue;
    const eq = item.indexOf("=");
    if (eq <= 0) {
      throw new CliFlagError(`Invalid --env '${item}'. Expected KEY=VALUE.`);
    }
    envVars[item.slice(0, eq)] = item.slice(eq + 1);
  }

  const region = typeof values.region === "string" ? values.region.trim() : undefined;
  if (region !== undefined && region.length === 0) {
    throw new CliFlagError("Invalid --region ''. Region cannot be empty.");
  }

  const watch = values["no-watch"] !== true && values.watch !== false;

  return {
    positionals: parsed.positionals,
    vus,
    durationSec,
    iterations,
    region,
    apiUrl: typeof values["api-url"] === "string" ? values["api-url"] : undefined,
    apiKey: typeof values["api-key"] === "string" ? values["api-key"] : undefined,
    method: typeof values.method === "string" ? values.method : undefined,
    expiresDays,
    envVars,
    watch,
    noBrowser: values["no-browser"] === true,
    json: values.json === true,
    insecureSkipTlsVerify: values["insecure-skip-tls-verify"] === true,
    help: values.help === true,
  };
}

export function resolveApiUrl(flags: ParsedFlags): string {
  return flags.apiUrl ?? process.env.HAVOC_API_URL ?? DEFAULT_API_URL;
}

export function resolveClientConfig(flags: ParsedFlags) {
  return Effect.gen(function* () {
    const { apiUrl, origin } = yield* Effect.try({
      try: () => normalizeApiUrl(resolveApiUrl(flags)),
      catch: (error) => (error instanceof HavocClientError ? error : new Cause.UnknownError(error)),
    });

    if (flags.apiKey !== undefined) {
      const explicitKey = flags.apiKey.trim();
      if (!explicitKey) {
        return yield* Effect.fail(
          new HavocClientError(
            400,
            "invalid_api_key",
            "Invalid --api-key ''. Value cannot be empty.",
          ),
        );
      }
      return { apiUrl, apiKey: explicitKey, authSource: "api_key" as const };
    }

    const envKey = process.env.HAVOC_API_KEY?.trim();
    if (envKey) {
      return { apiUrl, apiKey: envKey, authSource: "api_key" as const };
    }

    const stored = yield* Effect.tryPromise({
      try: () => loadOriginCredential(origin),
      catch: (error) => (error instanceof HavocClientError ? error : new Cause.UnknownError(error)),
    });

    if (stored.status === "valid") {
      return { apiUrl, apiKey: stored.credential.accessToken, authSource: "oauth" as const };
    }

    if (stored.status === "expired") {
      return yield* Effect.fail(
        new HavocClientError(
          401,
          "session_expired",
          `Your Havoc login for ${origin} has expired. Run 'havoc login' to sign in again, or set HAVOC_API_KEY for CI.`,
        ),
      );
    }

    return yield* Effect.fail(
      new HavocClientError(
        401,
        "missing_auth",
        `Not logged in to ${origin}. Run 'havoc login' to sign in with your browser, or pass --api-key / set HAVOC_API_KEY for CI.`,
      ),
    );
  });
}
