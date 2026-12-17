import * as Result from "effect/Result";
import {
  type AstNode,
  type Scope,
  MAX_EVAL_DEPTH,
  SINGLE_URL_HTTP_METHODS,
  unwrapChain,
  lookupBinding,
  lookupHttpMethod,
  isWsConnect,
  isWsNamespace,
  isHttpNamespace,
} from "./scope.js";
import {
  evalStaticValue,
  getMemberKey,
  resolveStaticArrayElements,
  resolveStaticObjectProps,
  getStaticPropName,
} from "./evaluator.js";
import { type ScriptModule } from "./module.js";
import { parseGrpcTarget } from "./grpc-target.js";
import { normalizeHostname, checkTargetHostnameSsrf } from "./hosts.js";
import { walkScript } from "./walk.js";

export interface TargetPreflightError {
  code: "ssrf_blocked_target" | "validation_error";
  message: string;
}

export function readTargets(
  script: ScriptModule,
): Result.Result<
  { targetHostnames: string[]; hasUnresolvedDynamicUrl: boolean },
  TargetPreflightError
> {
  const { env } = script;

  // Walk AST to extract HTTP(S)/WS(S) request destinations only (ignoring headers/body strings)
  const hostSet = new Set<string>();
  let hasUnresolvedDynamicUrl = false;
  let ssrfError: string | null = null;
  let validationError: string | null = null;

  function inspectGrpcTarget(candidate: string, isStatic: boolean): void {
    const parsed = parseGrpcTarget(candidate);
    if (!parsed.ok) {
      if (isStatic) {
        if (!validationError) validationError = parsed.error;
      } else {
        hasUnresolvedDynamicUrl = true;
      }
      return;
    }
    const { host } = parsed.target;
    if (!host || host.includes("__dynamic__")) {
      hasUnresolvedDynamicUrl = true;
      return;
    }
    const err = checkTargetHostnameSsrf(host, { allowIpLiterals: true });
    if (err) {
      if (!ssrfError) ssrfError = err;
      return;
    }
    hostSet.add(host);
  }

  function checkGrpcAddressExpr(expr: AstNode | null | undefined, scope: Scope, depth = 0): void {
    if (ssrfError) return;
    const unwrapped = unwrapChain(expr);
    if (!unwrapped || unwrapped.type === "SpreadElement" || depth > MAX_EVAL_DEPTH) {
      hasUnresolvedDynamicUrl = true;
      return;
    }
    const evaluated = evalStaticValue(unwrapped, scope, env);
    if (evaluated.kind === "primitive") {
      if (typeof evaluated.value === "string") {
        inspectGrpcTarget(evaluated.value, true);
      } else {
        hasUnresolvedDynamicUrl = true;
      }
      return;
    }
    if (evaluated.kind === "partialString") {
      inspectGrpcTarget(evaluated.value, false);
      return;
    }
    if (unwrapped.type === "ConditionalExpression") {
      checkGrpcAddressExpr(unwrapped.consequent as AstNode | undefined, scope, depth + 1);
      checkGrpcAddressExpr(unwrapped.alternate as AstNode | undefined, scope, depth + 1);
      return;
    }
    if (unwrapped.type === "MemberExpression" && unwrapped.computed === true) {
      const objVal = evalStaticValue(unwrapped.object as AstNode | undefined, scope, env);
      if (objVal.kind === "node" && objVal.node.type === "ArrayExpression") {
        const arrRes = resolveStaticArrayElements(objVal.node, objVal.scope, env, 0);
        if (arrRes.ok && arrRes.elements.length > 0) {
          for (const item of arrRes.elements) {
            checkGrpcAddressExpr(item.node, item.scope, depth + 1);
          }
          return;
        }
      }
    }
    hasUnresolvedDynamicUrl = true;
  }

  function checkGrpcCallAddressArg(args: AstNode[], argIndex: number, scope: Scope): void {
    for (let i = 0; i <= argIndex && i < args.length; i++) {
      if (args[i]?.type === "SpreadElement") {
        hasUnresolvedDynamicUrl = true;
        return;
      }
    }
    checkGrpcAddressExpr(args[argIndex], scope);
  }

  function inspectTargetUrl(candidate: string): void {
    const trimmed = candidate.trim();
    if (!/^(https?|wss?):\/\//i.test(trimmed)) {
      hasUnresolvedDynamicUrl = true;
      return;
    }
    try {
      const parsed = new URL(trimmed);
      const host = normalizeHostname(parsed.hostname);
      if (!host || host.includes("__dynamic__")) {
        hasUnresolvedDynamicUrl = true;
        return;
      }
      const err = checkTargetHostnameSsrf(host, { allowIpLiterals: true });
      if (err) {
        if (!ssrfError) ssrfError = err;
        return;
      }
      hostSet.add(host);
    } catch {
      hasUnresolvedDynamicUrl = true;
    }
  }

  function checkUrlExpr(expr: AstNode | null | undefined, scope: Scope, depth = 0): void {
    if (ssrfError) return;
    const unwrapped = unwrapChain(expr);
    if (!unwrapped || unwrapped.type === "SpreadElement" || depth > MAX_EVAL_DEPTH) {
      hasUnresolvedDynamicUrl = true;
      return;
    }

    const evaluated = evalStaticValue(unwrapped, scope, env);
    if (evaluated.kind === "primitive") {
      if (typeof evaluated.value === "string") {
        inspectTargetUrl(evaluated.value);
      } else {
        hasUnresolvedDynamicUrl = true;
      }
      return;
    }
    if (evaluated.kind === "partialString") {
      inspectTargetUrl(evaluated.value);
      return;
    }

    // Dynamic conditional: inspect both branches so static branches stay verified and SSRF-checked
    if (unwrapped.type === "ConditionalExpression") {
      checkUrlExpr(unwrapped.consequent as AstNode | undefined, scope, depth + 1);
      checkUrlExpr(unwrapped.alternate as AstNode | undefined, scope, depth + 1);
      return;
    }

    // Indexing a static array of URLs with a dynamic index (e.g. `URLS[__ITER % URLS.length]`)
    if (unwrapped.type === "MemberExpression" && unwrapped.computed === true) {
      const objVal = evalStaticValue(unwrapped.object as AstNode | undefined, scope, env);
      if (objVal.kind === "node" && objVal.node.type === "ArrayExpression") {
        const arrRes = resolveStaticArrayElements(objVal.node, objVal.scope, env, 0);
        if (arrRes.ok && arrRes.elements.length > 0) {
          for (const item of arrRes.elements) {
            checkUrlExpr(item.node, item.scope, depth + 1);
          }
          return;
        }
      }
    }

    hasUnresolvedDynamicUrl = true;
  }

  function checkBatchEntry(entry: AstNode | null | undefined, scope: Scope, depth = 0): void {
    if (ssrfError) return;
    const unwrapped = unwrapChain(entry);
    if (!unwrapped || unwrapped.type === "SpreadElement" || depth > MAX_EVAL_DEPTH) {
      hasUnresolvedDynamicUrl = true;
      return;
    }

    const evaluated = evalStaticValue(unwrapped, scope, env);
    if (evaluated.kind === "node" && evaluated.node.type === "ArrayExpression") {
      const elems = (evaluated.node.elements as (AstNode | null)[]) ?? [];
      if (elems[0]?.type === "SpreadElement" || elems[1]?.type === "SpreadElement") {
        hasUnresolvedDynamicUrl = true;
        return;
      }
      checkUrlExpr(elems[1], evaluated.scope, depth + 1);
      return;
    }

    if (evaluated.kind === "node" && evaluated.node.type === "ObjectExpression") {
      const propsRes = resolveStaticObjectProps(evaluated.node, evaluated.scope, env, 0);
      if (propsRes.ok) {
        const urlProp = propsRes.props.get("url");
        if (urlProp) {
          checkUrlExpr(urlProp.node, urlProp.scope, depth + 1);
        } else {
          hasUnresolvedDynamicUrl = true;
        }
      } else {
        hasUnresolvedDynamicUrl = true;
        for (const p of (evaluated.node.properties as AstNode[]) ?? []) {
          if (p.type === "Property" && getStaticPropName(p, evaluated.scope, env, 0) === "url") {
            checkUrlExpr(p.value as AstNode | undefined, evaluated.scope, depth + 1);
          }
        }
      }
      return;
    }

    checkUrlExpr(unwrapped, scope, depth + 1);
  }

  function checkBatchArg(batchArg: AstNode | null | undefined, scope: Scope, depth = 0): void {
    if (ssrfError) return;
    const unwrapped = unwrapChain(batchArg);
    if (!unwrapped || unwrapped.type === "SpreadElement" || depth > MAX_EVAL_DEPTH) {
      hasUnresolvedDynamicUrl = true;
      return;
    }
    const evaluated = evalStaticValue(unwrapped, scope, env);
    if (evaluated.kind !== "node") {
      hasUnresolvedDynamicUrl = true;
      return;
    }
    if (evaluated.node.type === "ArrayExpression") {
      for (const el of (evaluated.node.elements as (AstNode | null)[]) ?? []) {
        if (!el) {
          hasUnresolvedDynamicUrl = true;
        } else if (el.type === "SpreadElement") {
          const spreadVal = evalStaticValue(
            el.argument as AstNode | undefined,
            evaluated.scope,
            env,
          );
          if (spreadVal.kind === "node" && spreadVal.node.type === "ArrayExpression") {
            checkBatchArg(spreadVal.node, spreadVal.scope, depth + 1);
          } else {
            hasUnresolvedDynamicUrl = true;
          }
        } else {
          checkBatchEntry(el, evaluated.scope, depth + 1);
        }
      }
      return;
    }
    if (evaluated.node.type === "ObjectExpression") {
      for (const p of (evaluated.node.properties as AstNode[]) ?? []) {
        if (p.type === "Property") {
          checkBatchEntry(p.value as AstNode | undefined, evaluated.scope, depth + 1);
        } else if (p.type === "SpreadElement") {
          const spreadVal = evalStaticValue(
            p.argument as AstNode | undefined,
            evaluated.scope,
            env,
          );
          if (spreadVal.kind === "node" && spreadVal.node.type === "ObjectExpression") {
            checkBatchArg(spreadVal.node, spreadVal.scope, depth + 1);
          } else {
            hasUnresolvedDynamicUrl = true;
          }
        } else {
          hasUnresolvedDynamicUrl = true;
        }
      }
      return;
    }
    hasUnresolvedDynamicUrl = true;
  }

  function checkCallUrlArg(args: AstNode[], urlArgIndex: number, scope: Scope): void {
    for (let i = 0; i <= urlArgIndex && i < args.length; i++) {
      if (args[i]?.type === "SpreadElement") {
        hasUnresolvedDynamicUrl = true;
        return;
      }
    }
    checkUrlExpr(args[urlArgIndex], scope);
  }

  function inspectCallExpression(n: AstNode, scope: Scope): void {
    const callee = unwrapChain(n.callee as AstNode | undefined);
    if (!callee) return;
    const args = (n.arguments as AstNode[]) ?? [];

    if (script.grpcBindings.hasGrpcImport) {
      const grpcCall = script.grpcBindings.classifyCall(n, scope);
      if (grpcCall.kind === "connect") {
        checkGrpcCallAddressArg(args, 0, scope);
        return;
      }
      if (grpcCall.kind === "unsupported") {
        if (!validationError) validationError = grpcCall.message;
        return;
      }
      if (grpcCall.kind === "load" || grpcCall.kind === "other_client_method") {
        return;
      }
    }

    if (callee.type === "Identifier" && typeof callee.name === "string") {
      const httpMethod = lookupHttpMethod(scope, callee.name);
      if (httpMethod !== null) {
        if (httpMethod === "batch" || httpMethod === "asyncBatch") {
          checkBatchArg(args[0], scope);
        } else {
          const urlArgIndex = httpMethod === "request" || httpMethod === "asyncRequest" ? 1 : 0;
          checkCallUrlArg(args, urlArgIndex, scope);
        }
        return;
      }
      if (isWsConnect(scope, callee.name)) {
        checkCallUrlArg(args, 0, scope);
        return;
      }
      if (callee.name === "fetch" && lookupBinding(scope, "fetch") === undefined) {
        checkCallUrlArg(args, 0, scope);
        return;
      }
      if (
        callee.name === "__charpy_http_req" &&
        lookupBinding(scope, "__charpy_http_req") === undefined
      ) {
        checkCallUrlArg(args, 1, scope);
        return;
      }
      if (
        callee.name === "__charpy_grpc_connect" &&
        lookupBinding(scope, "__charpy_grpc_connect") === undefined
      ) {
        checkGrpcCallAddressArg(args, 1, scope);
        return;
      }
      return;
    }

    if (callee.type === "MemberExpression") {
      const obj = unwrapChain(callee.object as AstNode | undefined);
      if (!obj || obj.type !== "Identifier" || typeof obj.name !== "string") return;

      if (isHttpNamespace(scope, obj.name)) {
        const method = getMemberKey(callee, scope, env, 0);
        if (method === null) {
          hasUnresolvedDynamicUrl = true;
          return;
        }
        if (method === "batch" || method === "asyncBatch") {
          checkBatchArg(args[0], scope);
        } else if (method === "request" || method === "asyncRequest") {
          checkCallUrlArg(args, 1, scope);
        } else if (SINGLE_URL_HTTP_METHODS.has(method)) {
          checkCallUrlArg(args, 0, scope);
        }
        return;
      }

      if (isWsNamespace(scope, obj.name)) {
        const method = getMemberKey(callee, scope, env, 0);
        if (method === null) {
          hasUnresolvedDynamicUrl = true;
        } else if (method === "connect") {
          checkCallUrlArg(args, 0, scope);
        }
        return;
      }

      if (
        (obj.name === "globalThis" || obj.name === "self" || obj.name === "window") &&
        lookupBinding(scope, obj.name) === undefined
      ) {
        const method = getMemberKey(callee, scope, env, 0);
        if (method === "__charpy_http_req") {
          checkCallUrlArg(args, 1, scope);
        } else if (method === "__charpy_grpc_connect") {
          checkGrpcCallAddressArg(args, 1, scope);
        } else if (method === "fetch") {
          checkCallUrlArg(args, 0, scope);
        }
      }
    }
  }

  function inspectRequest(n: AstNode, scope: Scope) {
    if (n.type === "CallExpression") {
      inspectCallExpression(n, scope);
    } else if (n.type === "NewExpression") {
      const callee = unwrapChain(n.callee as AstNode | undefined);
      if (
        callee?.type === "Identifier" &&
        callee.name === "WebSocket" &&
        lookupBinding(scope, "WebSocket") === undefined
      ) {
        checkCallUrlArg((n.arguments as AstNode[]) ?? [], 0, scope);
      }
    }
  }

  // Also check explicit env values that look like URLs for SSRF immediately
  for (const val of Object.values(env)) {
    if (/^(https?|wss?):\/\//i.test(val.trim())) {
      try {
        const u = new URL(val.trim());
        const err = checkTargetHostnameSsrf(u.hostname, { allowIpLiterals: true });
        if (err) {
          return Result.fail<TargetPreflightError>({ code: "ssrf_blocked_target", message: err });
        }
      } catch {
        // non-URL env string
      }
    }
  }

  walkScript(script, inspectRequest, () => ssrfError !== null);
  if (ssrfError) {
    return Result.fail<TargetPreflightError>({ code: "ssrf_blocked_target", message: ssrfError });
  }
  if (validationError) {
    return Result.fail<TargetPreflightError>({
      code: "validation_error",
      message: validationError,
    });
  }
  return Result.succeed({ targetHostnames: [...hostSet], hasUnresolvedDynamicUrl });
}
