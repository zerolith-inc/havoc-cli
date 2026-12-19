import { constants } from "node:fs";
import { lstat, mkdtemp, open, realpath, rm } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, extname, isAbsolute, relative, resolve, sep } from "node:path";
import { MAX_SCRIPT_BYTES } from "@charpy/contracts";
import { build, type Loader, type OnResolveArgs, type OnResolveResult } from "esbuild";
import { createJslibLoader, jslibUrl } from "./jslib.js";

async function projectRoot(start: string) {
  const home = await realpath(homedir()).catch(() => homedir());
  for (let dir = start; dirname(dir) !== dir && dir !== home; dir = dirname(dir)) {
    for (const marker of [".git", "package.json"]) {
      try {
        await lstat(resolve(dir, marker));
        return dir;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
    }
  }
  return start;
}

function withinRoot(root: string, file: string) {
  const path = relative(root, file);
  if (dirname(root) === root || isAbsolute(path) || path === ".." || path.startsWith(".." + sep)) {
    throw new Error(`Module '${file}' is outside the script project`);
  }
  return path;
}

function loader(file: string): Loader {
  switch (extname(file).toLowerCase()) {
    case ".ts":
      return "ts";
    case ".js":
    case ".mjs":
      return "js";
    case ".json":
      return "json";
    default:
      throw new Error(`Unsupported local module '${file}'. Use .js, .mjs, .ts or .json`);
  }
}

async function readModule(root: string, path: string, entry: boolean, signal: AbortSignal) {
  const file = resolve(root, path);
  const target = await realpath(file);
  withinRoot(root, target);
  if (!entry) loader(target);
  const stat = await lstat(target);
  if (!stat.isFile()) throw new Error(`Module '${path}' must be a regular file`);
  const handle = await open(
    target,
    constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
  );
  try {
    const opened = await handle.stat();
    if (!opened.isFile() || opened.dev !== stat.dev || opened.ino !== stat.ino)
      throw new Error(`Module '${path}' changed while opening`);
    if (!entry && opened.size > MAX_SCRIPT_BYTES)
      throw new Error(`Module '${path}' exceeds maximum size of ${MAX_SCRIPT_BYTES} bytes`);
    return await handle.readFile({ encoding: "utf8", signal });
  } finally {
    await handle.close();
  }
}

function resolveImport(
  root: string,
  { path, namespace, importer, kind, pluginData }: OnResolveArgs,
): OnResolveResult {
  if (kind === "dynamic-import") {
    throw new Error("Dynamic import() expressions are not supported in k6 scripts");
  }
  if (path.includes("\0") || path.includes("\\"))
    throw new Error(`Invalid module specifier ${JSON.stringify(path)}`);
  // TS suites commonly import Options without an explicit "type" modifier.
  if (path === "k6" || path.startsWith("k6/"))
    return { path, external: true, sideEffects: path !== "k6/options" };
  const remote = namespace === "jslib";
  if (!remote && kind !== "import-statement") {
    throw new Error("Dynamic require() calls are not supported in local k6 scripts");
  }
  const relativePath = path.startsWith("./") || path.startsWith("../");
  if (path.startsWith("https://") || (remote && (relativePath || path.startsWith("/")))) {
    return { namespace: "jslib", path: jslibUrl(path, remote ? pluginData : undefined) };
  }
  if (!remote && relativePath) {
    const local = withinRoot(root, resolve(root, dirname(importer), path));
    loader(local);
    return { namespace: "local", path: local };
  }
  throw new Error(
    `Unsupported module '${path}'. Use k6, a relative module or https://jslib.k6.io/`,
  );
}

function moduleError(error: unknown) {
  return { errors: [{ text: error instanceof Error ? error.message : String(error) }] };
}

export async function bundleScript(filePath: string, signal: AbortSignal) {
  const directory = await realpath(dirname(resolve(filePath)));
  const root = await projectRoot(directory);
  const entry = withinRoot(root, resolve(directory, basename(filePath)));
  const source = await readModule(root, entry, true, signal);
  if (Buffer.byteLength(source) > MAX_SCRIPT_BYTES) return source; // preflight reports the size limit
  const loadRemote = createJslibLoader(signal);
  let needsBundle = false;
  // Isolate absWorkingDir to an empty scratch folder so esbuild glob dynamic imports never scan CWD.
  const emptyWorkDir = await mkdtemp(resolve(tmpdir(), "havoc-esbuild-"));
  try {
    const result = await build({
      absWorkingDir: emptyWorkDir,
      entryPoints: ["havoc-entry"],
      bundle: true,
      write: false,
      format: "esm",
      platform: "neutral",
      target: "es2022",
      logLevel: "silent",
      logOverride: { "unsupported-dynamic-import": "error", "unsupported-require-call": "error" },
      tsconfigRaw: { compilerOptions: { verbatimModuleSyntax: true } },
      plugins: [
        {
          name: "havoc",
          setup(builder) {
            builder.onResolve({ filter: /.*/ }, (args) => {
              if (args.kind === "entry-point") return { namespace: "local", path: entry };
              try {
                const resolved = resolveImport(root, args);
                if (!resolved.external) needsBundle = true;
                return resolved;
              } catch (error) {
                return moduleError(error);
              }
            });
            builder.onLoad({ filter: /.*/, namespace: "file" }, () =>
              moduleError(
                new Error("Dynamic import() expressions are not supported in k6 scripts"),
              ),
            );
            builder.onLoad({ filter: /.*/, namespace: "local" }, async ({ path }) => {
              if (path === entry)
                return { contents: source, loader: /\.m?js$/i.test(path) ? "js" : "ts" };
              return readModule(root, path, false, signal)
                .then((contents) => ({ contents, loader: loader(path) }))
                .catch(moduleError);
            });
            builder.onLoad({ filter: /.*/, namespace: "jslib" }, ({ path }) =>
              loadRemote(path).catch(moduleError),
            );
          },
        },
      ],
    });
    return needsBundle ? result.outputFiles[0]!.text : source;
  } finally {
    await rm(emptyWorkDir, { recursive: true, force: true });
  }
}
