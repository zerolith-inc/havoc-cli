import { randomBytes } from "node:crypto";
import { mkdir, rename, unlink, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const pkgRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const distDir = resolve(pkgRoot, "dist");

await mkdir(distDir, { recursive: true });

async function writeAtomic(targetPath, content) {
  const tmpPath = `${targetPath}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
  try {
    await writeFile(tmpPath, content);
    await rename(tmpPath, targetPath);
  } catch (error) {
    await unlink(tmpPath).catch(() => {});
    throw error;
  }
}

const result = await build({
  entryPoints: [resolve(pkgRoot, "src/index.ts")],
  outfile: resolve(distDir, "index.js"),
  bundle: true,
  platform: "node",
  target: "node22",
  format: "esm",
  sourcemap: true,
  write: false,
  external: [
    "@modelcontextprotocol/sdk",
    "@modelcontextprotocol/sdk/*",
    "effect",
    "esbuild",
    "ws",
    "zod",
  ],
});

for (const file of result.outputFiles) {
  await writeAtomic(file.path, file.contents);
}

const dts = `export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
}

export interface RunExitInput {
  status: "queued" | "running" | "completed" | "failed" | "stopped";
  stopReason: string | null;
  summary: { thresholdsPassed: boolean } | null;
}

export declare function runCli(argv: readonly string[], io?: CliIo): Promise<number>;
export declare function exitCodeForRun(run: RunExitInput): number;
`;

await writeAtomic(resolve(distDir, "index.d.ts"), dts);
