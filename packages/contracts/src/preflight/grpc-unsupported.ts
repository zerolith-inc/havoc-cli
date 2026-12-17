import * as Result from "effect/Result";
import {
  evalStaticValue,
  getMemberKey,
  getStaticPropName,
  resolveStaticObjectProps,
} from "./evaluator.js";
import { type ScriptModule } from "./module.js";
import { type AstNode, type Scope, MAX_EVAL_DEPTH, isGrpcNamespace, unwrapChain } from "./scope.js";
import { walkScript } from "./walk.js";

function extractEffectiveTlsProperty(
  objNode: AstNode,
  scope: Scope,
  env: Record<string, string>,
  depth: number,
): { node: AstNode; scope: Scope } | null {
  if (depth > MAX_EVAL_DEPTH) return null;
  let tlsEntry: { node: AstNode; scope: Scope } | null = null;
  for (const prop of (objNode.properties as AstNode[]) ?? []) {
    if (prop.type === "SpreadElement") {
      const spreadVal = evalStaticValue(
        prop.argument as AstNode | undefined,
        scope,
        env,
        depth + 1,
      );
      if (spreadVal.kind === "node" && spreadVal.node.type === "ObjectExpression") {
        const nested = extractEffectiveTlsProperty(spreadVal.node, spreadVal.scope, env, depth + 1);
        if (nested !== null) {
          tlsEntry = nested;
        } else {
          const propsRes = resolveStaticObjectProps(
            spreadVal.node,
            spreadVal.scope,
            env,
            depth + 1,
          );
          if (!propsRes.ok || propsRes.props.has("tls")) {
            tlsEntry = propsRes.ok ? (propsRes.props.get("tls") ?? null) : null;
          }
        }
      } else {
        // An unknown later spread could override `tls` to `undefined`.
        tlsEntry = null;
      }
    } else if (prop.type === "Property") {
      const name = getStaticPropName(prop, scope, env, depth);
      if (name === "tls") {
        tlsEntry = { node: prop.value as AstNode, scope };
      } else if (name === null) {
        tlsEntry = null;
      }
    }
  }
  return tlsEntry;
}

function hasStaticNonNullishTlsOption(
  paramsArg: AstNode | undefined,
  scope: Scope,
  env: Record<string, string>,
): boolean {
  const unwrapped = unwrapChain(paramsArg);
  if (!unwrapped || unwrapped.type === "SpreadElement") return false;
  const evaluated = evalStaticValue(unwrapped, scope, env);
  if (evaluated.kind !== "node" || evaluated.node.type !== "ObjectExpression") {
    return false;
  }
  const tlsEntry = extractEffectiveTlsProperty(evaluated.node, evaluated.scope, env, 0);
  if (!tlsEntry) return false;
  const tlsVal = evalStaticValue(tlsEntry.node, tlsEntry.scope, env);
  if (tlsVal.kind === "node" || tlsVal.kind === "partialString") {
    return true;
  }
  if (tlsVal.kind === "primitive") {
    return tlsVal.value !== null && tlsVal.value !== undefined;
  }
  return false;
}

/**
 * Rejects statically identifiable uses of unsupported `k6/net/grpc` APIs
 * (`client.loadProtoset()`, `client.healthCheck()`, `grpc.Stream`, and custom
 * client certificates via `client.connect(..., { tls })`) without flagging
 * shadowed bindings, non-gRPC objects, unused imports, or nullish/unknown `tls`.
 */
export function checkUnsupportedGrpc(script: ScriptModule): Result.Result<void, string> {
  if (!script.grpcBindings.hasGrpcImport) return Result.succeed(undefined);
  const { env, mutated, rootScope } = script;
  const streamCtors = new WeakMap<Scope, Map<string, boolean>>();

  function getScopeStreamMap(scope: Scope): Map<string, boolean> {
    let map = streamCtors.get(scope);
    if (!map) {
      map = new Map();
      streamCtors.set(scope, map);
    }
    return map;
  }

  function isGrpcStreamCtor(scope: Scope | null, name: string): boolean {
    let cur = scope;
    while (cur) {
      const found = streamCtors.get(cur)?.get(name);
      if (found !== undefined) return found;
      if (cur.bindings.has(name)) return false;
      cur = cur.parent;
    }
    return false;
  }

  function bindStreamAliases(declStmt: AstNode, scope: Scope): void {
    const isConst = declStmt.kind === "const";
    for (const decl of (declStmt.declarations as AstNode[]) ?? []) {
      const id = decl.id as AstNode | undefined;
      const init = unwrapChain(decl.init as AstNode | undefined);
      if (!id) continue;
      if (id.type === "Identifier" && typeof id.name === "string") {
        const name = id.name;
        const immutable = isConst || !mutated.has(name);
        if (!init || !immutable) continue;
        if (init.type === "Identifier" && typeof init.name === "string") {
          if (isGrpcStreamCtor(scope, init.name)) {
            getScopeStreamMap(scope).set(name, true);
          }
        } else if (init.type === "MemberExpression") {
          const obj = unwrapChain(init.object as AstNode | undefined);
          if (
            obj?.type === "Identifier" &&
            typeof obj.name === "string" &&
            isGrpcNamespace(scope, obj.name) &&
            getMemberKey(init, scope, env, 0) === "Stream"
          ) {
            getScopeStreamMap(scope).set(name, true);
          }
        }
      } else if (
        id.type === "ObjectPattern" &&
        init?.type === "Identifier" &&
        typeof init.name === "string" &&
        isGrpcNamespace(scope, init.name)
      ) {
        for (const prop of (id.properties as AstNode[]) ?? []) {
          if (prop.type !== "Property") continue;
          if (getStaticPropName(prop, scope, env, 0) !== "Stream") continue;
          const target = prop.value as AstNode | undefined;
          if (
            target?.type === "Identifier" &&
            typeof target.name === "string" &&
            (isConst || !mutated.has(target.name))
          ) {
            getScopeStreamMap(scope).set(target.name, true);
          }
        }
      }
    }
  }

  // Register hoisted `import { Stream } from "k6/net/grpc"` bindings first.
  for (const stmt of script.body) {
    if (stmt.type !== "ImportDeclaration") continue;
    const source = stmt.source as AstNode | undefined;
    const moduleName =
      source?.type === "Literal" && typeof source.value === "string" ? source.value : "";
    if (moduleName !== "k6/net/grpc") continue;
    for (const spec of (stmt.specifiers as AstNode[]) ?? []) {
      if (spec.type !== "ImportSpecifier") continue;
      const local = spec.local as AstNode | undefined;
      if (!local || local.type !== "Identifier" || typeof local.name !== "string") continue;
      const imported = spec.imported as AstNode | undefined;
      const importedName =
        imported?.type === "Identifier"
          ? String(imported.name)
          : imported?.type === "Literal" && typeof imported.value === "string"
            ? imported.value
            : "";
      if (importedName === "Stream") {
        getScopeStreamMap(rootScope).set(local.name, true);
      }
    }
  }

  // Register top-level Stream aliases (including those declared after functions).
  for (const stmt of script.body) {
    if (stmt.type === "VariableDeclaration") {
      bindStreamAliases(stmt, rootScope);
    } else if (stmt.type === "ExportNamedDeclaration") {
      const decl = stmt.declaration as AstNode | null;
      if (decl?.type === "VariableDeclaration") {
        bindStreamAliases(decl, rootScope);
      }
    }
  }

  let error: string | null = null;

  function isGrpcStreamCallee(callee: AstNode | null, scope: Scope): boolean {
    if (!callee) return false;
    if (callee.type === "Identifier" && typeof callee.name === "string") {
      return isGrpcStreamCtor(scope, callee.name);
    }
    if (callee.type === "MemberExpression") {
      const obj = unwrapChain(callee.object as AstNode | undefined);
      return (
        obj?.type === "Identifier" &&
        typeof obj.name === "string" &&
        isGrpcNamespace(scope, obj.name) &&
        getMemberKey(callee, scope, env, 0) === "Stream"
      );
    }
    return false;
  }

  function inspect(node: AstNode, scope: Scope): void {
    if (node.type === "VariableDeclaration" && scope !== rootScope) {
      bindStreamAliases(node, scope);
      return;
    }
    if (
      (node.type === "ClassDeclaration" || node.type === "FunctionDeclaration") &&
      scope !== rootScope
    ) {
      const id = node.id as AstNode | undefined;
      if (id?.type === "Identifier" && typeof id.name === "string") {
        getScopeStreamMap(scope).set(id.name, false);
      }
      return;
    }

    if (node.type === "NewExpression") {
      const callee = unwrapChain(node.callee as AstNode | undefined);
      if (isGrpcStreamCallee(callee, scope)) {
        error =
          "k6/net/grpc Stream (streaming RPCs) is not supported on Havoc; use unary client.invoke() or client.asyncInvoke().";
      }
      return;
    }

    if (node.type !== "CallExpression") return;
    const callee = unwrapChain(node.callee as AstNode | undefined);
    if (!callee) return;

    if (isGrpcStreamCallee(callee, scope)) {
      error =
        "k6/net/grpc Stream (streaming RPCs) is not supported on Havoc; use unary client.invoke() or client.asyncInvoke().";
      return;
    }

    const call = script.grpcBindings.classifyCall(node, scope);
    if (call.kind !== "connect" && call.kind !== "other_client_method") return;
    const method = call.kind === "connect" ? "connect" : call.method;
    if (method === "loadProtoset") {
      error =
        "client.loadProtoset() is not supported on Havoc because host filesystem access is disabled; use client.load() with bundled .proto files or connect with { reflect: true }.";
      return;
    }
    if (method === "healthCheck") {
      error = "client.healthCheck() is not supported on Havoc; use unary client.invoke() instead.";
      return;
    }
    if (method === "connect") {
      const args = (node.arguments as AstNode[]) ?? [];
      if (
        args.length >= 2 &&
        args[0]?.type !== "SpreadElement" &&
        hasStaticNonNullishTlsOption(args[1], scope, env)
      ) {
        error =
          "Custom client TLS certificates (params.tls) in client.connect() are not supported on Havoc.";
      }
    }
  }

  walkScript(script, inspect, () => error !== null);
  return error ? Result.fail(error) : Result.succeed(undefined);
}
