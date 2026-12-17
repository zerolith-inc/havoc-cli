import * as Result from "effect/Result";
import type { ScriptModule } from "./module.js";
import { type AstNode, type Scope, MAX_EVAL_DEPTH } from "./scope.js";
import { evalStaticValue } from "./evaluator.js";
import type { ScopedNode } from "./option-properties.js";

type StaticThresholdKey =
  | { kind: "exact"; value: string }
  | { kind: "partial"; value: string }
  | null;

type AbortOnFailState = "true" | "false" | "unknown" | "absent";

function hasTagBraces(key: string): boolean {
  return key.includes("{") || key.includes("}");
}

function extractThresholdKey(
  prop: AstNode,
  scope: Scope,
  env: Record<string, string>,
  depth: number,
): StaticThresholdKey {
  const key = prop.key as AstNode | undefined;
  if (!key) return null;
  if (!prop.computed) {
    if (key.type === "Identifier" && typeof key.name === "string") {
      return { kind: "exact", value: key.name };
    }
    if (
      key.type === "Literal" &&
      (typeof key.value === "string" || typeof key.value === "number")
    ) {
      return { kind: "exact", value: String(key.value) };
    }
    return null;
  }
  const evaluated = evalStaticValue(key, scope, env, depth + 1);
  if (
    evaluated.kind === "primitive" &&
    (typeof evaluated.value === "string" || typeof evaluated.value === "number")
  ) {
    return { kind: "exact", value: String(evaluated.value) };
  }
  if (evaluated.kind === "partialString") {
    return { kind: "partial", value: evaluated.value };
  }
  return null;
}

function resolveThresholdEntries(
  objNode: AstNode,
  scope: Scope,
  env: Record<string, string>,
  mutatedNodes: ReadonlySet<AstNode>,
  depth: number,
): { taggedKey: string | null; entries: Map<string, ScopedNode>; hadDynamicWrite: boolean } {
  const entries = new Map<string, ScopedNode>();
  if (depth > MAX_EVAL_DEPTH || mutatedNodes.has(objNode)) {
    return { taggedKey: null, entries, hadDynamicWrite: true };
  }
  let taggedKey: string | null = null;
  let hadDynamicWrite = false;
  for (const prop of (objNode.properties as AstNode[]) ?? []) {
    if (prop.type === "SpreadElement") {
      const spreadVal = evalStaticValue(
        prop.argument as AstNode | undefined,
        scope,
        env,
        depth + 1,
      );
      if (
        spreadVal.kind === "node" &&
        spreadVal.node.type === "ObjectExpression" &&
        !mutatedNodes.has(spreadVal.node)
      ) {
        const nested = resolveThresholdEntries(
          spreadVal.node,
          spreadVal.scope,
          env,
          mutatedNodes,
          depth + 1,
        );
        if (nested.taggedKey !== null && taggedKey === null) {
          taggedKey = nested.taggedKey;
        }
        if (nested.hadDynamicWrite) {
          entries.clear();
          hadDynamicWrite = true;
        }
        for (const [k, v] of nested.entries) {
          entries.set(k, v);
        }
      } else {
        // A later dynamic spread may overwrite earlier entries' values, though it cannot remove keys.
        entries.clear();
        hadDynamicWrite = true;
      }
    } else if (prop.type === "Property") {
      const key = extractThresholdKey(prop, scope, env, depth);
      if (key === null) {
        entries.clear();
        hadDynamicWrite = true;
      } else {
        if (hasTagBraces(key.value) && taggedKey === null) {
          taggedKey = key.value;
        }
        if (key.kind === "exact") {
          entries.set(key.value, { node: prop.value as AstNode, scope });
        } else {
          entries.clear();
          hadDynamicWrite = true;
        }
      }
    }
  }
  return { taggedKey, entries, hadDynamicWrite };
}

function collectStaticThresholdSpecs(
  arrNode: AstNode,
  scope: Scope,
  env: Record<string, string>,
  mutatedNodes: ReadonlySet<AstNode>,
  depth: number,
): ScopedNode[] {
  if (depth > MAX_EVAL_DEPTH || mutatedNodes.has(arrNode)) return [];
  const specs: ScopedNode[] = [];
  for (const elem of (arrNode.elements as (AstNode | null)[]) ?? []) {
    if (!elem) continue;
    if (elem.type === "SpreadElement") {
      const spreadVal = evalStaticValue(
        elem.argument as AstNode | undefined,
        scope,
        env,
        depth + 1,
      );
      if (
        spreadVal.kind === "node" &&
        spreadVal.node.type === "ArrayExpression" &&
        !mutatedNodes.has(spreadVal.node)
      ) {
        specs.push(
          ...collectStaticThresholdSpecs(
            spreadVal.node,
            spreadVal.scope,
            env,
            mutatedNodes,
            depth + 1,
          ),
        );
      }
    } else {
      specs.push({ node: elem, scope });
    }
  }
  return specs;
}

function resolveAbortOnFail(
  objNode: AstNode,
  scope: Scope,
  env: Record<string, string>,
  mutatedNodes: ReadonlySet<AstNode>,
  depth: number,
): AbortOnFailState {
  if (depth > MAX_EVAL_DEPTH || mutatedNodes.has(objNode)) return "unknown";
  let state: AbortOnFailState = "absent";
  for (const prop of (objNode.properties as AstNode[]) ?? []) {
    if (prop.type === "SpreadElement") {
      const spreadVal = evalStaticValue(
        prop.argument as AstNode | undefined,
        scope,
        env,
        depth + 1,
      );
      if (
        spreadVal.kind === "node" &&
        spreadVal.node.type === "ObjectExpression" &&
        !mutatedNodes.has(spreadVal.node)
      ) {
        const nested = resolveAbortOnFail(
          spreadVal.node,
          spreadVal.scope,
          env,
          mutatedNodes,
          depth + 1,
        );
        if (nested !== "absent") {
          state = nested;
        }
      } else {
        state = "unknown";
      }
    } else if (prop.type === "Property") {
      const key = extractThresholdKey(prop, scope, env, depth);
      if (key === null || key.kind === "partial") {
        state = "unknown";
      } else if (key.value === "abortOnFail") {
        const val = evalStaticValue(prop.value as AstNode, scope, env, depth + 1);
        if (val.kind === "primitive") {
          state = val.value === true ? "true" : "false";
        } else {
          state = "unknown";
        }
      }
    }
  }
  return state;
}

export function validateStaticThresholds(
  thresholdsProp: ScopedNode | undefined,
  env: ScriptModule["env"],
  mutatedNodes: ReadonlySet<AstNode>,
) {
  if (!thresholdsProp) return Result.succeed(undefined);
  const val = evalStaticValue(thresholdsProp.node, thresholdsProp.scope, env);
  if (val.kind !== "node" || val.node.type !== "ObjectExpression") {
    return Result.succeed(undefined);
  }
  if (mutatedNodes.has(val.node)) {
    return Result.succeed(undefined);
  }
  const { taggedKey, entries } = resolveThresholdEntries(val.node, val.scope, env, mutatedNodes, 0);
  if (taggedKey !== null) {
    return Result.fail(
      `Tagged threshold '${taggedKey}' is not supported; Havoc evaluates thresholds across all samples without per-tag filtering`,
    );
  }
  for (const [metricName, entry] of entries) {
    const entryVal = evalStaticValue(entry.node, entry.scope, env);
    if (entryVal.kind !== "node" || entryVal.node.type !== "ArrayExpression") continue;
    for (const spec of collectStaticThresholdSpecs(
      entryVal.node,
      entryVal.scope,
      env,
      mutatedNodes,
      0,
    )) {
      const specVal = evalStaticValue(spec.node, spec.scope, env);
      if (specVal.kind === "node" && specVal.node.type === "ObjectExpression") {
        if (resolveAbortOnFail(specVal.node, specVal.scope, env, mutatedNodes, 0) === "true") {
          return Result.fail(
            `Threshold on '${metricName}' sets abortOnFail: true, which is not supported`,
          );
        }
      }
    }
  }
  return Result.succeed(undefined);
}
