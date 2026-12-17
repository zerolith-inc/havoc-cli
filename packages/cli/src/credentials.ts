import { randomBytes } from "node:crypto";
import { chmod, lstat, mkdir, readFile, rename, unlink, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { z } from "zod";
import { HavocClientError } from "./errors.js";

const StoredOriginCredentialSchema = z.object({
  accessToken: z.string().min(1),
  tokenType: z.literal("Bearer").default("Bearer"),
  expiresAt: z.string().nullable(),
  createdAt: z.string(),
  userEmail: z.string().optional(),
});

export type StoredOriginCredential = z.infer<typeof StoredOriginCredentialSchema>;

const CredentialsStoreSchema = z.object({
  version: z.literal(1),
  origins: z.record(z.string(), StoredOriginCredentialSchema),
});

type CredentialsStore = z.infer<typeof CredentialsStoreSchema>;

export type LoadedOriginCredential =
  | { status: "missing" }
  | { status: "expired"; credential: StoredOriginCredential }
  | { status: "valid"; credential: StoredOriginCredential };

function resolveCredentialsPath(
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): string {
  const explicitDir = env.HAVOC_CONFIG_DIR?.trim();
  if (explicitDir) {
    return join(explicitDir, "credentials.json");
  }
  if (platform === "win32") {
    const appData = env.APPDATA?.trim() || join(homedir(), "AppData", "Roaming");
    return join(appData, "havoc", "credentials.json");
  }
  const xdgConfig = env.XDG_CONFIG_HOME?.trim() || join(homedir(), ".config");
  return join(xdgConfig, "havoc", "credentials.json");
}

function isEnoent(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { code?: unknown }).code === "ENOENT"
  );
}

async function readCredentialsStore(filePath: string): Promise<CredentialsStore | null> {
  let fileStat;
  try {
    fileStat = await lstat(filePath);
  } catch (error) {
    if (isEnoent(error)) return null;
    throw error;
  }

  if (fileStat.isSymbolicLink() || !fileStat.isFile()) {
    throw new HavocClientError(
      400,
      "invalid_credentials_file",
      "Refusing to read Havoc credentials from a symlink or non-regular file.",
    );
  }

  let raw: string;
  try {
    raw = await readFile(filePath, "utf8");
  } catch (error) {
    if (isEnoent(error)) return null;
    throw error;
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(raw);
  } catch {
    return null;
  }

  const parsed = CredentialsStoreSchema.safeParse(parsedJson);
  return parsed.success ? parsed.data : null;
}

async function ensureSecureConfigDir(dirPath: string): Promise<void> {
  try {
    const existing = await lstat(dirPath);
    if (existing.isSymbolicLink() || !existing.isDirectory()) {
      throw new HavocClientError(
        400,
        "invalid_credentials_dir",
        "Refusing to store Havoc credentials in a symlink or non-directory path.",
      );
    }
  } catch (error) {
    if (!isEnoent(error)) throw error;
    await mkdir(dirPath, { recursive: true, mode: 0o700 });
  }
  if (process.platform !== "win32") {
    await chmod(dirPath, 0o700);
  }
}

async function writeCredentialsStoreAtomically(
  filePath: string,
  store: CredentialsStore,
): Promise<void> {
  const dirPath = dirname(filePath);
  await ensureSecureConfigDir(dirPath);

  try {
    const existing = await lstat(filePath);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      throw new HavocClientError(
        400,
        "invalid_credentials_file",
        "Refusing to overwrite a symlink or non-regular Havoc credentials file.",
      );
    }
  } catch (error) {
    if (!isEnoent(error)) throw error;
  }

  const tmpPath = join(
    dirPath,
    `.credentials.${process.pid}.${randomBytes(8).toString("hex")}.tmp`,
  );
  const payload = `${JSON.stringify(store, null, 2)}\n`;

  try {
    await writeFile(tmpPath, payload, { encoding: "utf8", mode: 0o600, flag: "wx" });
    if (process.platform !== "win32") {
      await chmod(tmpPath, 0o600);
    }
    await rename(tmpPath, filePath);
  } catch (error) {
    await unlink(tmpPath).catch(() => {});
    throw error;
  }
}

export async function loadOriginCredential(
  origin: string,
  nowMs: number = Date.now(),
): Promise<LoadedOriginCredential> {
  const filePath = resolveCredentialsPath();
  const store = await readCredentialsStore(filePath);
  if (!store) return { status: "missing" };

  const entry = store.origins[origin];
  if (!entry) return { status: "missing" };

  if (entry.expiresAt !== null) {
    const expiresMs = Date.parse(entry.expiresAt);
    if (Number.isNaN(expiresMs) || expiresMs <= nowMs) {
      return { status: "expired", credential: entry };
    }
  }

  return { status: "valid", credential: entry };
}

export async function saveOriginCredential(
  origin: string,
  credential: StoredOriginCredential,
): Promise<void> {
  const filePath = resolveCredentialsPath();
  const existing = await readCredentialsStore(filePath);
  const next: CredentialsStore = {
    version: 1,
    origins: {
      ...existing?.origins,
      [origin]: credential,
    },
  };
  await writeCredentialsStoreAtomically(filePath, next);
}

export async function deleteOriginCredential(origin: string): Promise<boolean> {
  const filePath = resolveCredentialsPath();
  const existing = await readCredentialsStore(filePath);
  if (!existing || !(origin in existing.origins)) {
    return false;
  }

  const remaining: Record<string, StoredOriginCredential> = {};
  for (const [key, value] of Object.entries(existing.origins)) {
    if (key !== origin) {
      remaining[key] = value;
    }
  }

  if (Object.keys(remaining).length === 0) {
    try {
      await unlink(filePath);
    } catch (error) {
      if (!isEnoent(error)) throw error;
    }
    return true;
  }

  await writeCredentialsStoreAtomically(filePath, {
    version: 1,
    origins: remaining,
  });
  return true;
}
