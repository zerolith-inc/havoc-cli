import * as Result from "effect/Result";
import { evalStaticValue, getStaticPropName, resolveStaticObjectProps } from "./evaluator.js";
import { type ScriptModule } from "./module.js";
import { type AstNode, type Scope, MAX_EVAL_DEPTH, unwrapChain } from "./scope.js";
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
 * (`client.loadProtoset()`, `client.healthCheck()`, and custom client
 * certificates via `client.connect(..., { tls })`) without flagging shadowed
 * bindings, non-gRPC objects, unused imports, or nullish/unknown `tls`.
 */
export function checkUnsupportedGrpc(script: ScriptModule): Result.Result<void, string> {
  if (!script.grpcBindings.hasGrpcImport) return Result.succeed(undefined);
  const { env } = script;
  let error: string | null = null;

  function inspect(node: AstNode, scope: Scope): void {
    if (node.type !== "CallExpression") return;
    const callee = unwrapChain(node.callee as AstNode | undefined);
    if (!callee) return;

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
