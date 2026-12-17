import {
  type AstNode,
  type Scope,
  type StaticValue,
  UNKNOWN_VALUE,
  MAX_EVAL_DEPTH,
  lookupBinding,
  unwrapChain,
} from "./scope.js";
import { evalBuiltinCall } from "./builtins.js";

export function getStaticPropName(
  prop: AstNode,
  scope: Scope,
  env: Record<string, string>,
  depth: number,
): string | null {
  const key = prop.key as AstNode | undefined;
  if (!key) return null;
  if (!prop.computed) {
    if (key.type === "Identifier" && typeof key.name === "string") return key.name;
    if (
      key.type === "Literal" &&
      (typeof key.value === "string" || typeof key.value === "number")
    ) {
      return String(key.value);
    }
    return null;
  }
  const evaluated = evalStaticValue(key, scope, env, depth + 1);
  if (
    evaluated.kind === "primitive" &&
    (typeof evaluated.value === "string" || typeof evaluated.value === "number")
  ) {
    return String(evaluated.value);
  }
  return null;
}

export function getMemberKey(
  node: AstNode,
  scope: Scope,
  env: Record<string, string>,
  depth: number,
): string | null {
  const prop = node.property as AstNode | undefined;
  if (!prop) return null;
  if (!node.computed) {
    return prop.type === "Identifier" && typeof prop.name === "string" ? prop.name : null;
  }
  const evaluated = evalStaticValue(prop, scope, env, depth + 1);
  if (
    evaluated.kind === "primitive" &&
    (typeof evaluated.value === "string" || typeof evaluated.value === "number")
  ) {
    return String(evaluated.value);
  }
  return null;
}

export function resolveStaticObjectProps(
  objNode: AstNode,
  scope: Scope,
  env: Record<string, string>,
  depth: number,
):
  | { ok: true; props: Map<string, { node: AstNode; scope: Scope }> }
  | { ok: false; reason: string } {
  if (depth > MAX_EVAL_DEPTH) {
    return { ok: false, reason: "nesting depth exceeded" };
  }
  const props = new Map<string, { node: AstNode; scope: Scope }>();
  for (const prop of (objNode.properties as AstNode[]) ?? []) {
    if (prop.type === "SpreadElement") {
      const spreadVal = evalStaticValue(
        prop.argument as AstNode | undefined,
        scope,
        env,
        depth + 1,
      );
      if (spreadVal.kind !== "node" || spreadVal.node.type !== "ObjectExpression") {
        return { ok: false, reason: "dynamic spread expression" };
      }
      const nested = resolveStaticObjectProps(spreadVal.node, spreadVal.scope, env, depth + 1);
      if (!nested.ok) return nested;
      for (const [k, v] of nested.props) {
        props.set(k, v);
      }
    } else if (prop.type === "Property") {
      const name = getStaticPropName(prop, scope, env, depth);
      if (name === null) {
        return { ok: false, reason: "dynamic computed property key" };
      }
      props.set(name, { node: prop.value as AstNode, scope });
    } else {
      return { ok: false, reason: `unsupported property node '${prop.type}'` };
    }
  }
  return { ok: true, props };
}

export function resolveStaticArrayElements(
  arrNode: AstNode,
  scope: Scope,
  env: Record<string, string>,
  depth: number,
): { ok: true; elements: Array<{ node: AstNode; scope: Scope }> } | { ok: false; reason: string } {
  if (depth > MAX_EVAL_DEPTH) {
    return { ok: false, reason: "nesting depth exceeded" };
  }
  const elements: Array<{ node: AstNode; scope: Scope }> = [];
  for (const elem of (arrNode.elements as (AstNode | null)[]) ?? []) {
    if (!elem) {
      return { ok: false, reason: "sparse array entry" };
    }
    if (elem.type === "SpreadElement") {
      const spreadVal = evalStaticValue(
        elem.argument as AstNode | undefined,
        scope,
        env,
        depth + 1,
      );
      if (spreadVal.kind !== "node" || spreadVal.node.type !== "ArrayExpression") {
        return { ok: false, reason: "dynamic spread expression" };
      }
      const nested = resolveStaticArrayElements(spreadVal.node, spreadVal.scope, env, depth + 1);
      if (!nested.ok) return nested;
      elements.push(...nested.elements);
    } else {
      elements.push({ node: elem, scope });
    }
  }
  return { ok: true, elements };
}

export function evalStaticValue(
  rawNode: AstNode | null | undefined,
  scope: Scope,
  env: Record<string, string>,
  depth = 0,
): StaticValue {
  const node = unwrapChain(rawNode);
  if (!node || depth > MAX_EVAL_DEPTH) return UNKNOWN_VALUE;

  if (node.type === "Literal") {
    const v = node.value;
    if (typeof v === "string" || typeof v === "number" || typeof v === "boolean" || v === null) {
      return { kind: "primitive", value: v };
    }
    return UNKNOWN_VALUE;
  }

  if (node.type === "Identifier" && typeof node.name === "string") {
    const bound = lookupBinding(scope, node.name);
    if (bound !== undefined) return bound;
    if (node.name === "undefined") return { kind: "primitive", value: undefined };
    if (node.name === "NaN") return { kind: "primitive", value: Number.NaN };
    if (node.name === "Infinity") return { kind: "primitive", value: Number.POSITIVE_INFINITY };
    return UNKNOWN_VALUE;
  }

  if (node.type === "ObjectExpression" || node.type === "ArrayExpression") {
    return { kind: "node", node, scope };
  }

  if (node.type === "MemberExpression") {
    const obj = node.object as AstNode | undefined;
    if (
      obj?.type === "Identifier" &&
      obj.name === "__ENV" &&
      lookupBinding(scope, "__ENV") === undefined
    ) {
      const key = getMemberKey(node, scope, env, depth);
      if (key === null) return UNKNOWN_VALUE;
      const val = Object.prototype.hasOwnProperty.call(env, key) ? env[key] : undefined;
      return { kind: "primitive", value: val };
    }

    const objVal = evalStaticValue(obj, scope, env, depth + 1);
    if (
      objVal.kind === "primitive" &&
      (objVal.value === null || objVal.value === undefined) &&
      node.optional === true
    ) {
      return { kind: "primitive", value: undefined };
    }

    const key = getMemberKey(node, scope, env, depth);
    if (key === null) return UNKNOWN_VALUE;

    if (objVal.kind === "node" && objVal.node.type === "ObjectExpression") {
      const current = scope.objectProperties?.get(objVal.node);
      const propsRes = current
        ? { ok: true, props: current }
        : resolveStaticObjectProps(objVal.node, objVal.scope, env, depth + 1);
      if (!propsRes.ok) return UNKNOWN_VALUE;
      const entry = propsRes.props.get(key);
      if (!entry) return { kind: "primitive", value: undefined };
      return evalStaticValue(entry.node, entry.scope, env, depth + 1);
    }

    if (objVal.kind === "node" && objVal.node.type === "ArrayExpression") {
      const arrRes = resolveStaticArrayElements(objVal.node, objVal.scope, env, depth + 1);
      if (!arrRes.ok) return UNKNOWN_VALUE;
      if (key === "length") return { kind: "primitive", value: arrRes.elements.length };
      if (/^\d+$/.test(key)) {
        const idx = Number(key);
        const item = arrRes.elements[idx];
        return item
          ? evalStaticValue(item.node, item.scope, env, depth + 1)
          : { kind: "primitive", value: undefined };
      }
    }

    return UNKNOWN_VALUE;
  }

  if (node.type === "UnaryExpression") {
    const op = node.operator;
    if (op === "void") return { kind: "primitive", value: undefined };
    const arg = evalStaticValue(node.argument as AstNode | undefined, scope, env, depth + 1);
    if (arg.kind !== "primitive") {
      if (op === "!" && arg.kind === "node") return { kind: "primitive", value: false };
      return UNKNOWN_VALUE;
    }
    if (op === "+") return { kind: "primitive", value: Number(arg.value) };
    if (op === "-") return { kind: "primitive", value: -Number(arg.value) };
    if (op === "!") return { kind: "primitive", value: !arg.value };
    if (op === "typeof") return { kind: "primitive", value: typeof arg.value };
    return UNKNOWN_VALUE;
  }

  if (node.type === "LogicalExpression") {
    const left = evalStaticValue(node.left as AstNode | undefined, scope, env, depth + 1);
    const op = node.operator;
    if (op === "||") {
      if (left.kind === "node") return left;
      if (left.kind === "primitive") {
        return left.value
          ? left
          : evalStaticValue(node.right as AstNode | undefined, scope, env, depth + 1);
      }
      return UNKNOWN_VALUE;
    }
    if (op === "??") {
      if (left.kind === "node") return left;
      if (left.kind === "primitive") {
        return left.value !== null && left.value !== undefined
          ? left
          : evalStaticValue(node.right as AstNode | undefined, scope, env, depth + 1);
      }
      return UNKNOWN_VALUE;
    }
    if (op === "&&") {
      if (left.kind === "node") {
        return evalStaticValue(node.right as AstNode | undefined, scope, env, depth + 1);
      }
      if (left.kind === "primitive") {
        return left.value
          ? evalStaticValue(node.right as AstNode | undefined, scope, env, depth + 1)
          : left;
      }
      return UNKNOWN_VALUE;
    }
    return UNKNOWN_VALUE;
  }

  if (node.type === "ConditionalExpression") {
    const test = evalStaticValue(node.test as AstNode | undefined, scope, env, depth + 1);
    if (test.kind === "node") {
      return evalStaticValue(node.consequent as AstNode | undefined, scope, env, depth + 1);
    }
    if (test.kind === "primitive") {
      return evalStaticValue(
        (test.value ? node.consequent : node.alternate) as AstNode | undefined,
        scope,
        env,
        depth + 1,
      );
    }
    return UNKNOWN_VALUE;
  }

  if (node.type === "TemplateLiteral") {
    const quasis = (node.quasis as AstNode[]) ?? [];
    const expressions = (node.expressions as AstNode[]) ?? [];
    let acc = "";
    let hasDynamic = false;
    for (let i = 0; i < quasis.length; i++) {
      acc += (quasis[i]?.value as { cooked?: string; raw?: string } | undefined)?.cooked ?? "";
      if (i < expressions.length) {
        const res = evalStaticValue(expressions[i], scope, env, depth + 1);
        if (res.kind === "primitive") {
          acc += String(res.value);
        } else if (res.kind === "partialString") {
          acc += res.value;
          hasDynamic = true;
        } else {
          acc += "__DYNAMIC__";
          hasDynamic = true;
        }
      }
    }
    return hasDynamic ? { kind: "partialString", value: acc } : { kind: "primitive", value: acc };
  }

  if (node.type === "BinaryExpression") {
    const left = evalStaticValue(node.left as AstNode | undefined, scope, env, depth + 1);
    const right = evalStaticValue(node.right as AstNode | undefined, scope, env, depth + 1);
    const op = node.operator;

    if (op === "+") {
      if (left.kind === "primitive" && right.kind === "primitive") {
        if (typeof left.value === "string" || typeof right.value === "string") {
          return { kind: "primitive", value: String(left.value) + String(right.value) };
        }
        return { kind: "primitive", value: Number(left.value) + Number(right.value) };
      }
      const leftStr =
        left.kind === "primitive" && typeof left.value === "string"
          ? left.value
          : left.kind === "partialString"
            ? left.value
            : null;
      const rightStr =
        right.kind === "primitive" && typeof right.value === "string"
          ? right.value
          : right.kind === "partialString"
            ? right.value
            : null;
      if (leftStr !== null || rightStr !== null) {
        const lPart = leftStr ?? (left.kind === "primitive" ? String(left.value) : "__DYNAMIC__");
        const rPart =
          rightStr ?? (right.kind === "primitive" ? String(right.value) : "__DYNAMIC__");
        return { kind: "partialString", value: lPart + rPart };
      }
      return UNKNOWN_VALUE;
    }

    if (left.kind !== "primitive" || right.kind !== "primitive") return UNKNOWN_VALUE;
    const lv = left.value;
    const rv = right.value;

    if (op === "-") return { kind: "primitive", value: Number(lv) - Number(rv) };
    if (op === "*") return { kind: "primitive", value: Number(lv) * Number(rv) };
    if (op === "/") return { kind: "primitive", value: Number(lv) / Number(rv) };
    if (op === "%") return { kind: "primitive", value: Number(lv) % Number(rv) };
    if (op === "**") return { kind: "primitive", value: Number(lv) ** Number(rv) };
    if (op === "===") return { kind: "primitive", value: lv === rv };
    if (op === "!==") return { kind: "primitive", value: lv !== rv };
    if (op === "==") return { kind: "primitive", value: lv == rv };
    if (op === "!=") return { kind: "primitive", value: lv != rv };
    const bothStrings = typeof lv === "string" && typeof rv === "string";
    const l = bothStrings ? lv : Number(lv);
    const r = bothStrings ? rv : Number(rv);
    if (op === "<") return { kind: "primitive", value: l < r };
    if (op === "<=") return { kind: "primitive", value: l <= r };
    if (op === ">") return { kind: "primitive", value: l > r };
    if (op === ">=") return { kind: "primitive", value: l >= r };
    return UNKNOWN_VALUE;
  }

  if (node.type === "CallExpression") {
    const callee = unwrapChain(node.callee as AstNode | undefined);
    if (!callee) return UNKNOWN_VALUE;
    const args = (node.arguments as AstNode[]) ?? [];
    return evalBuiltinCall(
      callee,
      args,
      scope,
      (expression) => evalStaticValue(expression, scope, env, depth + 1),
      () => getMemberKey(callee, scope, env, depth),
    );
  }

  return UNKNOWN_VALUE;
}
