import {
  type AstNode,
  type Scope,
  type HttpMethodKind,
  ALL_HTTP_METHODS,
  lookupBinding,
  lookupHttpMethod,
  shadowIdentifier,
  shadowPattern,
  isHttpNamespace,
  isWsNamespace,
  isWsConnect,
  isGrpcNamespace,
  unwrapChain,
} from "./scope.js";
import {
  evalStaticValue,
  getMemberKey,
  getStaticPropName,
  resolveStaticObjectProps,
} from "./evaluator.js";

function resolveHttpMethodFromMember(
  node: AstNode,
  scope: Scope,
  env: Record<string, string>,
): HttpMethodKind | null {
  if (node.type !== "MemberExpression") return null;
  const obj = node.object as AstNode | undefined;
  if (!obj || obj.type !== "Identifier" || typeof obj.name !== "string") return null;
  if (!isHttpNamespace(scope, obj.name)) return null;
  const method = getMemberKey(node, scope, env, 0);
  if (method !== null && ALL_HTTP_METHODS.has(method)) {
    return method as HttpMethodKind;
  }
  return null;
}

export function bindVariableDeclaration(
  declStmt: AstNode,
  scope: Scope,
  env: Record<string, string>,
  mutated: Set<string>,
): void {
  const isConst = declStmt.kind === "const";
  for (const decl of (declStmt.declarations as AstNode[]) ?? []) {
    const id = decl.id as AstNode | undefined;
    const init = unwrapChain(decl.init as AstNode | undefined);
    if (!id) continue;

    if (id.type === "Identifier" && typeof id.name === "string") {
      const name = id.name;
      const immutable = isConst || !mutated.has(name);
      shadowIdentifier(scope, name);
      if (!init || !immutable) continue;

      if (init.type === "Identifier" && typeof init.name === "string") {
        if (isHttpNamespace(scope, init.name)) {
          scope.httpNamespaces.set(name, true);
          continue;
        }
        const m = lookupHttpMethod(scope, init.name);
        if (m !== null) {
          scope.httpMethods.set(name, m);
          continue;
        }
        if (isWsNamespace(scope, init.name)) {
          scope.wsNamespaces.set(name, true);
          continue;
        }
        if (isWsConnect(scope, init.name)) {
          scope.wsConnectNames.set(name, true);
          continue;
        }
        if (isGrpcNamespace(scope, init.name)) {
          scope.grpcNamespaces.set(name, true);
          continue;
        }
      }

      if (init.type === "MemberExpression") {
        const httpMethod = resolveHttpMethodFromMember(init, scope, env);
        if (httpMethod !== null) {
          scope.httpMethods.set(name, httpMethod);
          continue;
        }
        const mObj = init.object as AstNode | undefined;
        if (
          mObj?.type === "Identifier" &&
          typeof mObj.name === "string" &&
          isWsNamespace(scope, mObj.name) &&
          getMemberKey(init, scope, env, 0) === "connect"
        ) {
          scope.wsConnectNames.set(name, true);
          continue;
        }
      }

      scope.bindings.set(name, evalStaticValue(init, scope, env));
    } else if (id.type === "ObjectPattern") {
      shadowPattern(id, scope);
      if (!init) continue;

      // Destructuring from __ENV: `const { VUS = "50", DURATION = "30s" } = __ENV;`
      if (
        init.type === "Identifier" &&
        init.name === "__ENV" &&
        lookupBinding(scope, "__ENV") === undefined
      ) {
        for (const prop of (id.properties as AstNode[]) ?? []) {
          if (prop.type !== "Property") continue;
          const key = getStaticPropName(prop, scope, env, 0);
          if (key === null) continue;
          const rawVal = Object.prototype.hasOwnProperty.call(env, key) ? env[key] : undefined;
          const target = prop.value as AstNode | undefined;
          if (target?.type === "Identifier" && typeof target.name === "string") {
            if (isConst || !mutated.has(target.name)) {
              scope.bindings.set(target.name, { kind: "primitive", value: rawVal });
            }
          } else if (target?.type === "AssignmentPattern") {
            const left = target.left as AstNode | undefined;
            if (
              left?.type === "Identifier" &&
              typeof left.name === "string" &&
              (isConst || !mutated.has(left.name))
            ) {
              scope.bindings.set(
                left.name,
                rawVal !== undefined
                  ? { kind: "primitive", value: rawVal }
                  : evalStaticValue(target.right as AstNode | undefined, scope, env),
              );
            }
          }
        }
        continue;
      }

      // Destructuring from http namespace: `const { get, post: p, batch } = http;`
      if (
        init.type === "Identifier" &&
        typeof init.name === "string" &&
        isHttpNamespace(scope, init.name)
      ) {
        for (const prop of (id.properties as AstNode[]) ?? []) {
          if (prop.type !== "Property") continue;
          const key = getStaticPropName(prop, scope, env, 0);
          if (key === null || !ALL_HTTP_METHODS.has(key)) continue;
          const target = prop.value as AstNode | undefined;
          if (
            target?.type === "Identifier" &&
            typeof target.name === "string" &&
            (isConst || !mutated.has(target.name))
          ) {
            scope.httpMethods.set(target.name, key as HttpMethodKind);
          }
        }
        continue;
      }

      // Destructuring from ws namespace: `const { connect } = ws;`
      if (
        init.type === "Identifier" &&
        typeof init.name === "string" &&
        isWsNamespace(scope, init.name)
      ) {
        for (const prop of (id.properties as AstNode[]) ?? []) {
          if (prop.type !== "Property") continue;
          const key = getStaticPropName(prop, scope, env, 0);
          if (key !== "connect") continue;
          const target = prop.value as AstNode | undefined;
          if (
            target?.type === "Identifier" &&
            typeof target.name === "string" &&
            (isConst || !mutated.has(target.name))
          ) {
            scope.wsConnectNames.set(target.name, true);
          }
        }
        continue;
      }

      // Destructuring from a static object expression: `const { vus, duration } = CFG;`
      const initVal = evalStaticValue(init, scope, env);
      if (initVal.kind === "node" && initVal.node.type === "ObjectExpression") {
        const propsRes = resolveStaticObjectProps(initVal.node, initVal.scope, env, 0);
        if (!propsRes.ok) continue;
        for (const prop of (id.properties as AstNode[]) ?? []) {
          if (prop.type !== "Property") continue;
          const key = getStaticPropName(prop, scope, env, 0);
          if (key === null) continue;
          const entry = propsRes.props.get(key);
          const resolved = entry
            ? evalStaticValue(entry.node, entry.scope, env)
            : ({ kind: "primitive", value: undefined } as const);
          const target = prop.value as AstNode | undefined;
          if (
            target?.type === "Identifier" &&
            typeof target.name === "string" &&
            (isConst || !mutated.has(target.name))
          ) {
            scope.bindings.set(target.name, resolved);
          } else if (target?.type === "AssignmentPattern") {
            const left = target.left as AstNode | undefined;
            if (
              left?.type === "Identifier" &&
              typeof left.name === "string" &&
              (isConst || !mutated.has(left.name))
            ) {
              const isUndef = resolved.kind === "primitive" && resolved.value === undefined;
              scope.bindings.set(
                left.name,
                isUndef
                  ? evalStaticValue(target.right as AstNode | undefined, scope, env)
                  : resolved,
              );
            }
          }
        }
      }
    } else {
      shadowPattern(id, scope);
    }
  }
}
