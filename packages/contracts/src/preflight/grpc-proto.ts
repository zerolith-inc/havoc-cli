import * as Result from "effect/Result";
import { evalStaticValue, resolveStaticArrayElements } from "./evaluator.js";
import { readModule } from "./module.js";
import { parseScript } from "./parser.js";
import { type AstNode, type Scope, unwrapChain } from "./scope.js";
import { walkScript } from "./walk.js";

export interface GrpcProtoLoadSpec {
  importPaths: string[];
  files: string[];
}

export interface GrpcProtoLoadExtraction {
  loads: GrpcProtoLoadSpec[];
  hasDynamicLoad: boolean;
}

/**
 * Extracts static `client.load(importPaths, ...protoFiles)` invocations from a k6 script
 * without executing user code. Used by the CLI to bundle local `.proto` files safely before
 * uploading a run to Havoc (runners never read arbitrary files from disk).
 */
export function extractGrpcProtoLoads(
  script: string,
  env: Record<string, string> = {},
  scriptName?: string,
): GrpcProtoLoadExtraction {
  const parsed = parseScript(script, scriptName);
  if (Result.isFailure(parsed)) {
    return { loads: [], hasDynamicLoad: false };
  }
  const mod = readModule(parsed.success.ast, env);
  const loads: GrpcProtoLoadSpec[] = [];
  let hasDynamicLoad = false;

  function evalStringList(expr: AstNode | null | undefined, scope: Scope): string[] | null {
    const unwrapped = unwrapChain(expr);
    if (!unwrapped) return [];
    const val = evalStaticValue(unwrapped, scope, env);
    if (val.kind === "primitive" && (val.value === null || val.value === undefined)) {
      return [];
    }
    if (val.kind !== "node" || val.node.type !== "ArrayExpression") return null;
    const resolved = resolveStaticArrayElements(val.node, val.scope, env, 0);
    if (!resolved.ok) return null;
    const out: string[] = [];
    for (const item of resolved.elements) {
      const itemVal = evalStaticValue(item.node, item.scope, env);
      if (itemVal.kind !== "primitive" || typeof itemVal.value !== "string") {
        return null;
      }
      out.push(itemVal.value);
    }
    return out;
  }

  function inspect(node: AstNode, scope: Scope): void {
    if (node.type !== "CallExpression") return;
    if (!mod.grpcBindings.hasGrpcImport) return;
    const grpcCall = mod.grpcBindings.classifyCall(node, scope);
    if (grpcCall.kind === "unsupported") {
      if (grpcCall.couldBeLoad) {
        hasDynamicLoad = true;
      }
      return;
    }
    if (grpcCall.kind !== "load") return;

    const args = (node.arguments as AstNode[]) ?? [];
    const importPaths = evalStringList(args[0], scope);
    if (importPaths === null) {
      hasDynamicLoad = true;
      return;
    }

    const files: string[] = [];
    for (let i = 1; i < args.length; i++) {
      const arg = args[i];
      if (!arg || arg.type === "SpreadElement") {
        hasDynamicLoad = true;
        return;
      }
      const val = evalStaticValue(arg, scope, env);
      if (val.kind !== "primitive" || typeof val.value !== "string") {
        hasDynamicLoad = true;
        return;
      }
      files.push(val.value);
    }
    loads.push({ importPaths, files });
  }

  walkScript(mod, inspect, () => false);
  return { loads, hasDynamicLoad };
}
