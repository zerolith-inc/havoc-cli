import {
  evalStaticValue,
  getMemberKey,
  resolveStaticArrayElements,
  resolveStaticObjectProps,
} from "./evaluator.js";
import {
  createScope,
  isWebSocketConstructor,
  isWebSocketNamespace,
  isWsConnect,
  isWsNamespace,
  lookupBinding,
  MAX_EVAL_DEPTH,
  unwrapChain,
  type AstNode,
  type Scope,
} from "./scope.js";

type Ref = { node: AstNode; scope: Scope };
type Binding =
  | "namespace"
  | "modern"
  | "connect"
  | "constructor"
  | "poll"
  | "enqueue"
  | "global"
  | Ref;

function globalBinding(name: string): Binding[] {
  switch (name) {
    case "window":
    case "globalThis":
    case "self":
      return ["global"];
    case "WebSocket":
      return ["constructor"];
    case "__charpy_ws_connect":
      return ["connect"];
    case "__charpy_ws_poll":
      return ["poll"];
    case "__charpy_ws_enqueue":
      return ["enqueue"];
    default:
      return [];
  }
}

// Defer resolution until all assignments are known. A helper may be declared
// before the variable holding the socket API is assigned by the entry point.
export function socketTargets(
  env: Record<string, string>,
  checkUrl: (expr: AstNode | undefined, scope: Scope) => void,
) {
  const bindings = new Map<Scope, Map<string, Ref[]>>();
  const writes = new Map<AstNode, Map<string, Ref>>();
  const pushes = new Map<AstNode, Ref[]>();
  const callScopes = new Map<AstNode, Scope>();

  // Resolve computed keys at the access site. The scope can be rebound before
  // the second pass classifies a call or follows a destructured alias.
  const keys = new Map<AstNode, string | null>();
  function memberKey(node: AstNode, scope: Scope) {
    const known = keys.get(node);
    if (known !== undefined) return known;
    const key = getMemberKey(node, scope, env, 0);
    if (node.computed) keys.set(node, key);
    return key;
  }

  function owner(scope: Scope, name: string): Scope {
    while (scope.parent) {
      if (scope.bindings.has(name) || bindings.get(scope)?.has(name)) break;
      scope = scope.parent;
    }
    return scope;
  }

  function bind(scope: Scope, name: string, ref: Ref) {
    const vars = bindings.get(scope) ?? new Map<string, Ref[]>();
    const refs = vars.get(name) ?? [];
    refs.push(ref);
    vars.set(name, refs);
    bindings.set(scope, vars);
  }

  function collect(node: AstNode, scope: Scope) {
    if (node.type === "MemberExpression" && node.computed) memberKey(node, scope);
    if (node.type === "ClassDeclaration" || node.type === "FunctionDeclaration") {
      const id = node.id as AstNode | undefined;
      if (id) bind(scope, String(id.name), { node, scope });
    }
    if (node.type === "VariableDeclarator" && node.init) {
      const id = node.id as AstNode;
      const init = node.init as AstNode;
      if (id.type === "Identifier") bind(scope, String(id.name), { node: init, scope });
      if (id.type === "ObjectPattern")
        for (const prop of id.properties as AstNode[]) {
          const target = prop.value as AstNode | undefined;
          if (target?.type !== "Identifier") continue;
          const member = {
            ...prop,
            type: "MemberExpression",
            object: init,
            property: prop.key,
            computed: prop.computed || (prop.key as AstNode).type === "Literal",
          };
          memberKey(member, scope);
          bind(scope, String(target.name), { node: member, scope });
        }
    }
    if (node.type === "AssignmentExpression") {
      const left = node.left as AstNode;
      const ref = { node: node.right as AstNode, scope };
      if (left.type === "Identifier") bind(owner(scope, String(left.name)), String(left.name), ref);
      if (left.type === "MemberExpression") {
        const obj = evalStaticValue(left.object as AstNode, scope, env);
        const key = memberKey(left, scope);
        if (obj.kind === "node" && key !== null) {
          const fields = writes.get(obj.node) ?? new Map<string, Ref>();
          fields.set(key, ref);
          writes.set(obj.node, fields);
        }
      }
    }
    if (node.type !== "NewExpression" && node.type !== "CallExpression") return;
    callScopes.set(node, scope);
    const fn = node.callee as AstNode;
    if (fn.type === "MemberExpression" && memberKey(fn, scope) === "push") {
      const arr = evalStaticValue(fn.object as AstNode, scope, env);
      if (arr.kind === "node" && arr.node.type === "ArrayExpression") {
        const items = pushes.get(arr.node) ?? [];
        for (const item of node.arguments as AstNode[]) items.push({ node: item, scope });
        pushes.set(arr.node, items);
      }
    }
  }

  function field(ref: Ref, key: string): Ref | undefined {
    const { node, scope } = ref;
    const write = writes.get(node)?.get(key);
    if (write) return write;
    if (node.type === "ArrayExpression") {
      const arr = resolveStaticArrayElements(node, scope, env, 0);
      return arr.ok ? arr.elements[Number(key)] : undefined;
    }
    if (node.type !== "ObjectExpression") return;
    const props = resolveStaticObjectProps(node, scope, env, 0);
    return props.ok ? props.props.get(key) : undefined;
  }

  const cache = new Map<AstNode, Binding[]>();
  function resolve(expr: AstNode | undefined, scope: Scope, depth = 0): Binding[] {
    const n = unwrapChain(expr);
    if (!n || depth > MAX_EVAL_DEPTH) return [];
    const known = cache.get(n);
    if (known) return known;
    cache.set(n, []);
    const values = classify(n, scope, depth + 1);
    const unique = [...new Set(values)];
    cache.set(n, unique);
    return unique;
  }

  function classify(n: AstNode, scope: Scope, depth: number): Binding[] {
    if (n.type === "Identifier") {
      const name = String(n.name);
      const local = owner(scope, name);
      const defs = bindings.get(local)?.get(name);
      if (defs) return defs.flatMap((ref) => resolve(ref.node, ref.scope, depth));
      if (isWsNamespace(scope, name)) return ["namespace"];
      if (isWebSocketNamespace(scope, name)) return ["modern"];
      if (isWsConnect(scope, name)) return ["connect"];
      if (isWebSocketConstructor(scope, name)) return ["constructor"];
      return lookupBinding(scope, name) === undefined ? globalBinding(name) : [];
    }
    if (n.type === "MemberExpression") {
      const key = memberKey(n, scope);
      const result: Binding[] = [];
      for (const obj of resolve(n.object as AstNode, scope, depth)) {
        if (key === null) {
          if (obj === "namespace" || obj === "modern") checkUrl(undefined, scope);
        } else if (obj === "global") result.push(...globalBinding(key));
        else if (obj === "namespace" && key === "connect") result.push("connect");
        else if (obj === "modern" && key === "WebSocket") result.push("constructor");
        else if (typeof obj === "object") {
          const prop = field(obj, key);
          if (prop) result.push(...resolve(prop.node, prop.scope, depth));
        }
      }
      return result;
    }
    if (n.type === "CallExpression") {
      const fn = n.callee as AstNode;
      const obj = fn.object as AstNode | undefined;
      if (
        fn.type === "MemberExpression" &&
        obj?.name === "Object" &&
        lookupBinding(scope, "Object") === undefined &&
        memberKey(fn, scope) === "freeze"
      )
        return resolve((n.arguments as AstNode[])[0], scope, depth);
    }
    if (
      ["ArrayExpression", "ObjectExpression", "ClassDeclaration", "ClassExpression"].includes(
        n.type,
      )
    )
      return [{ node: n, scope }];
    return [];
  }

  function constructorUrl(binding: Binding, args: AstNode[], scope: Scope, depth = 0): void {
    if (binding === "constructor") return checkUrl(args[0], scope);
    if (typeof binding !== "object" || !binding.node.superClass || depth > MAX_EVAL_DEPTH) return;
    const parents = resolve(binding.node.superClass as AstNode, binding.scope);
    const members = (binding.node.body as AstNode).body as AstNode[];
    const ctor = members.find((m) => m.kind === "constructor")?.value as AstNode | undefined;
    if (!ctor) {
      for (const parent of parents) constructorUrl(parent, args, scope, depth + 1);
      return;
    }
    const local = createScope(binding.scope);
    for (const [i, param] of (ctor.params as AstNode[]).entries()) {
      if (param.type === "Identifier")
        local.bindings.set(String(param.name), evalStaticValue(args[i], scope, env));
    }
    for (const stmt of (ctor.body as AstNode).body as AstNode[]) {
      const call = stmt.expression as AstNode | undefined;
      if (call?.type === "CallExpression" && (call.callee as AstNode).type === "Super") {
        for (const parent of parents)
          constructorUrl(parent, call.arguments as AstNode[], local, depth + 1);
      }
    }
  }

  function command(expr: AstNode | undefined, scope: Scope): void {
    const value = evalStaticValue(expr, scope, env);
    if (value.kind !== "node") return checkUrl(undefined, scope);
    const op = field(value, "op");
    const kind = op && evalStaticValue(op.node, op.scope, env);
    if (kind?.kind !== "primitive") return checkUrl(undefined, scope);
    if (kind.value === "start_connect") {
      const url = field(value, "url");
      checkUrl(url?.node, url?.scope ?? scope);
    }
  }

  function inspect(node: AstNode, scope: Scope) {
    const args = node.arguments as AstNode[];
    for (const binding of resolve(node.callee as AstNode, callScopes.get(node) ?? scope)) {
      if (node.type === "NewExpression") constructorUrl(binding, args, scope);
      else if (binding === "connect") checkUrl(args[0], scope);
      else if (binding === "enqueue") command(args[0], scope);
      else if (binding === "poll") {
        const arr = evalStaticValue(args[0], scope, env);
        if (arr.kind !== "node" || arr.node.type !== "ArrayExpression") {
          checkUrl(undefined, scope);
          continue;
        }
        const items = resolveStaticArrayElements(arr.node, arr.scope, env, 0);
        if (!items.ok) checkUrl(undefined, scope);
        else
          for (const item of [...items.elements, ...(pushes.get(arr.node) ?? [])])
            command(item.node, item.scope);
      }
    }
  }
  return { collect, inspect };
}
