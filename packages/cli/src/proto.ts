import { constants } from "node:fs";
import { lstat, open, realpath } from "node:fs/promises";
import { basename, dirname, isAbsolute, posix, relative, resolve, sep } from "node:path";
import { MAX_PROTO_BUNDLE_BYTES, MAX_PROTO_FILES, extractGrpcProtoLoads } from "@charpy/contracts";

function normalizeSafeRelPath(raw: string, allowEmpty: boolean): string | null {
  if (raw.includes("\0") || raw.includes("\\")) return null;
  const trimmed = raw.trim();
  if (trimmed === "" || trimmed === ".") return allowEmpty ? "" : null;
  if (trimmed.startsWith("/")) return null;
  const parts = trimmed.split("/").filter((s) => s.length > 0 && s !== ".");
  if (parts.some((s) => s === "..")) return null;
  if (parts.length === 0) return allowEmpty ? "" : null;
  return parts.join("/");
}

function hasProtoExtension(filePath: string): boolean {
  const name = basename(filePath);
  return name.endsWith(".proto") && name.length > ".proto".length;
}

function isProtoRelPath(relPath: string): boolean {
  const name = posix.basename(relPath);
  return name.endsWith(".proto") && name.length > ".proto".length;
}

function isPathWithinDir(baseDir: string, targetPath: string): boolean {
  const rel = relative(baseDir, targetPath);
  return rel !== "" && rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}

function isPathAtOrWithinDir(baseDir: string, targetPath: string): boolean {
  const rel = relative(baseDir, targetPath);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

function isWellKnownGoogleProto(importPath: string): boolean {
  return importPath.startsWith("google/protobuf/");
}

function getErrnoCode(err: unknown): string | undefined {
  return typeof err === "object" && err !== null && "code" in err && typeof err.code === "string"
    ? err.code
    : undefined;
}

type ProtoToken =
  | { kind: "ident"; value: string }
  | { kind: "string"; value: string }
  | { kind: "punct"; value: string };

function tokenizeProto(source: string): ProtoToken[] {
  const tokens: ProtoToken[] = [];
  let i = 0;
  const n = source.length;
  while (i < n) {
    const ch = source[i]!;
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n" || ch === "\f" || ch === "\v") {
      i += 1;
      continue;
    }
    if (ch === "/" && source[i + 1] === "/") {
      i += 2;
      while (i < n && source[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && source[i + 1] === "*") {
      i += 2;
      while (i < n && !(source[i] === "*" && source[i + 1] === "/")) i += 1;
      i = Math.min(i + 2, n);
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i += 1;
      let val = "";
      while (i < n && source[i] !== quote) {
        if (source[i] === "\\" && i + 1 < n) {
          val += source[i + 1]!;
          i += 2;
        } else {
          val += source[i]!;
          i += 1;
        }
      }
      if (i < n && source[i] === quote) i += 1;
      tokens.push({ kind: "string", value: val });
      continue;
    }
    if ((ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || ch === "_") {
      const start = i;
      i += 1;
      while (i < n) {
        const c = source[i]!;
        const isIdent =
          (c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || (c >= "0" && c <= "9") || c === "_";
        if (!isIdent) break;
        i += 1;
      }
      tokens.push({ kind: "ident", value: source.slice(start, i) });
      continue;
    }
    tokens.push({ kind: "punct", value: ch });
    i += 1;
  }
  return tokens;
}

function parseProtoImports(source: string): string[] {
  const tokens = tokenizeProto(source);
  const out: string[] = [];
  let braceDepth = 0;
  let atStatementStart = true;

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i]!;
    if (tok.kind === "punct") {
      if (tok.value === "{") {
        braceDepth += 1;
        atStatementStart = false;
      } else if (tok.value === "}") {
        if (braceDepth > 0) braceDepth -= 1;
        if (braceDepth === 0) atStatementStart = true;
      } else if (tok.value === ";") {
        if (braceDepth === 0) atStatementStart = true;
      } else if (braceDepth === 0) {
        atStatementStart = false;
      }
      continue;
    }

    if (braceDepth === 0 && atStatementStart) {
      if (tok.kind === "ident" && tok.value === "import") {
        let j = i + 1;
        const next = tokens[j];
        if (next?.kind === "ident" && (next.value === "public" || next.value === "weak")) {
          j += 1;
        }
        const pathTok = tokens[j];
        const semiTok = tokens[j + 1];
        if (pathTok?.kind === "string" && semiTok?.kind === "punct" && semiTok.value === ";") {
          const dep = pathTok.value.trim();
          if (dep) out.push(dep);
          i = j + 1;
          atStatementStart = true;
          continue;
        }
      }
      atStatementStart = false;
    }
  }
  return out;
}

export type ProtoBundleResult =
  | { ok: true; protoFiles: Record<string, string> | undefined }
  | { ok: false; error: string };

type ReadCandidateResult =
  | { status: "found"; key: string; content: string }
  | { status: "missing" }
  | { status: "rejected"; error: string };

/**
 * Resolves and bundles local `.proto` files referenced by static `client.load(importPaths, ...files)`
 * calls relative to the script's real directory. Rejects non-`.proto` files, path traversal, and
 * symlinks escaping the script directory before reading, and enforces bundle size limits.
 */
export async function bundleLocalProtoFiles(
  scriptPath: string,
  source: string,
  env: Record<string, string> = {},
): Promise<ProtoBundleResult> {
  const { loads, hasDynamicLoad } = extractGrpcProtoLoads(source, env, basename(scriptPath).trim());
  if (hasDynamicLoad) {
    return {
      ok: false,
      error:
        "Dynamic client.load() arguments cannot be bundled automatically. Pass static relative .proto paths within the script directory or connect with { reflect: true }.",
    };
  }
  if (loads.length === 0) {
    return { ok: true, protoFiles: undefined };
  }

  let realBaseDir: string;
  try {
    realBaseDir = await realpath(dirname(resolve(scriptPath)));
  } catch (err) {
    return {
      ok: false,
      error: `Could not resolve script directory for .proto bundling: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const protoFiles: Record<string, string> = {};
  const encoder = new TextEncoder();
  let totalBytes = 0;

  async function validateImportDir(relImportDir: string): Promise<string | null> {
    if (!relImportDir) return null;
    const dirPath = resolve(realBaseDir, relImportDir);
    if (!isPathAtOrWithinDir(realBaseDir, dirPath)) {
      return `Unsafe gRPC proto import path '${relImportDir}': resolves outside the script directory`;
    }
    try {
      const realDir = await realpath(dirPath);
      if (!isPathAtOrWithinDir(realBaseDir, realDir)) {
        return `Unsafe gRPC proto import path '${relImportDir}': symlink resolves outside the script directory`;
      }
    } catch (err) {
      const code = getErrnoCode(err);
      if (code === "ENOENT" || code === "ENOTDIR") {
        // Check if the import path itself is a dangling symlink before treating as missing.
        try {
          const st = await lstat(dirPath);
          if (st.isSymbolicLink()) {
            return `Unsafe gRPC proto import path '${relImportDir}': dangling symlink`;
          }
        } catch {
          // Directory truly absent; another import path in client.load may satisfy the file.
        }
        return null;
      }
      return `Cannot inspect gRPC proto import path '${relImportDir}': ${err instanceof Error ? err.message : String(err)}`;
    }
    return null;
  }

  async function tryReadCandidate(
    relImportDir: string,
    relFile: string,
  ): Promise<ReadCandidateResult> {
    const key = relImportDir ? posix.join(relImportDir, relFile) : relFile;
    if (Object.prototype.hasOwnProperty.call(protoFiles, key)) {
      return { status: "found", key, content: protoFiles[key]! };
    }
    if (!isProtoRelPath(key)) {
      return {
        status: "rejected",
        error: `Unsafe gRPC proto file path '${key}': only .proto files are allowed`,
      };
    }

    const fullPath = resolve(realBaseDir, key);
    if (!isPathWithinDir(realBaseDir, fullPath)) {
      return {
        status: "rejected",
        error: `Unsafe gRPC proto file path '${key}': resolves outside the script directory`,
      };
    }

    let entryStat;
    try {
      entryStat = await lstat(fullPath);
    } catch (err) {
      const code = getErrnoCode(err);
      if (code === "ENOENT" || code === "ENOTDIR") {
        return { status: "missing" };
      }
      return {
        status: "rejected",
        error: `Cannot inspect gRPC proto file '${key}': ${err instanceof Error ? err.message : String(err)}`,
      };
    }

    let realFullPath: string;
    try {
      realFullPath = await realpath(fullPath);
    } catch (err) {
      if (entryStat.isSymbolicLink()) {
        return {
          status: "rejected",
          error: `Unsafe gRPC proto symlink '${key}': target could not be resolved within the script directory`,
        };
      }
      const code = getErrnoCode(err);
      if (code === "ENOENT" || code === "ENOTDIR") {
        return { status: "missing" };
      }
      return {
        status: "rejected",
        error: `Cannot resolve gRPC proto file '${key}': ${err instanceof Error ? err.message : String(err)}`,
      };
    }

    if (!isPathWithinDir(realBaseDir, realFullPath)) {
      return {
        status: "rejected",
        error: `Unsafe gRPC proto file '${key}': symlink resolves outside the script directory`,
      };
    }
    if (!hasProtoExtension(realFullPath)) {
      return {
        status: "rejected",
        error: `Unsafe gRPC proto file '${key}': resolved target must be a .proto file`,
      };
    }

    try {
      const targetStat = await lstat(realFullPath);
      if (!targetStat.isFile()) {
        return {
          status: "rejected",
          error: `Unsafe gRPC proto file '${key}': target must be a regular .proto file`,
        };
      }
      if (totalBytes + targetStat.size > MAX_PROTO_BUNDLE_BYTES) {
        return {
          status: "rejected",
          error: `Bundled .proto files exceed maximum total size of ${MAX_PROTO_BUNDLE_BYTES} bytes`,
        };
      }
    } catch (err) {
      return {
        status: "rejected",
        error: `Cannot inspect gRPC proto file '${key}': ${err instanceof Error ? err.message : String(err)}`,
      };
    }

    const openFlags =
      constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);
    let handle;
    try {
      handle = await open(realFullPath, openFlags);
      const st = await handle.stat();
      if (!st.isFile()) {
        return {
          status: "rejected",
          error: `Unsafe gRPC proto file '${key}': target must be a regular .proto file`,
        };
      }
      if (totalBytes + st.size > MAX_PROTO_BUNDLE_BYTES) {
        return {
          status: "rejected",
          error: `Bundled .proto files exceed maximum total size of ${MAX_PROTO_BUNDLE_BYTES} bytes`,
        };
      }
      const content = await handle.readFile({ encoding: "utf8" });
      return { status: "found", key, content };
    } catch (err) {
      return {
        status: "rejected",
        error: `Cannot read gRPC proto file '${key}': ${err instanceof Error ? err.message : String(err)}`,
      };
    } finally {
      await handle?.close();
    }
  }

  for (const load of loads) {
    const normalizedDirs: string[] = [];
    const rawDirs = load.importPaths.length > 0 ? load.importPaths : [""];
    for (const dir of rawDirs) {
      const safeDir = normalizeSafeRelPath(dir, true);
      if (safeDir === null) {
        return {
          ok: false,
          error: `Unsafe gRPC proto import path '${dir}': must stay within the script directory without '..' or leading '/'`,
        };
      }
      const dirErr = await validateImportDir(safeDir);
      if (dirErr) {
        return { ok: false, error: dirErr };
      }
      normalizedDirs.push(safeDir);
    }

    const queue: string[] = [];
    const visitedInLoad = new Set<string>();
    for (const file of load.files) {
      const safeFile = normalizeSafeRelPath(file, false);
      if (safeFile === null) {
        return {
          ok: false,
          error: `Unsafe gRPC proto file path '${file}': must be a relative path without '..' or leading '/'`,
        };
      }
      if (!isProtoRelPath(safeFile)) {
        return {
          ok: false,
          error: `Unsafe gRPC proto file path '${file}': only .proto files are allowed`,
        };
      }
      queue.push(safeFile);
    }

    while (queue.length > 0) {
      const current = queue.shift()!;
      if (visitedInLoad.has(current) || isWellKnownGoogleProto(current)) continue;
      visitedInLoad.add(current);

      let loaded: { key: string; content: string } | null = null;
      for (const dir of normalizedDirs) {
        const candidate = await tryReadCandidate(dir, current);
        if (candidate.status === "rejected") {
          return { ok: false, error: candidate.error };
        }
        if (candidate.status === "found") {
          loaded = { key: candidate.key, content: candidate.content };
          break;
        }
      }
      if (!loaded) {
        return {
          ok: false,
          error: `Could not locate local .proto file '${current}' in import paths [${normalizedDirs.map((d) => d || ".").join(", ")}]`,
        };
      }

      if (!Object.prototype.hasOwnProperty.call(protoFiles, loaded.key)) {
        if (Object.keys(protoFiles).length >= MAX_PROTO_FILES) {
          return {
            ok: false,
            error: `Bundled .proto files exceed maximum of ${MAX_PROTO_FILES} files`,
          };
        }
        totalBytes += encoder.encode(loaded.content).byteLength;
        if (totalBytes > MAX_PROTO_BUNDLE_BYTES) {
          return {
            ok: false,
            error: `Bundled .proto files exceed maximum total size of ${MAX_PROTO_BUNDLE_BYTES} bytes`,
          };
        }
        protoFiles[loaded.key] = loaded.content;
      }

      for (const dep of parseProtoImports(loaded.content)) {
        if (isWellKnownGoogleProto(dep)) continue;
        const safeDep = normalizeSafeRelPath(dep, false);
        if (safeDep === null) {
          return {
            ok: false,
            error: `Unsafe transitive .proto import '${dep}' in '${loaded.key}'`,
          };
        }
        if (!isProtoRelPath(safeDep)) {
          return {
            ok: false,
            error: `Unsafe transitive .proto import '${dep}' in '${loaded.key}': only .proto files are allowed`,
          };
        }
        if (!visitedInLoad.has(safeDep)) {
          queue.push(safeDep);
        }
      }
    }
  }

  return {
    ok: true,
    protoFiles: Object.keys(protoFiles).length > 0 ? protoFiles : undefined,
  };
}
