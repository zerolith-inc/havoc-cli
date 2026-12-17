import {
  type AstNode,
  type Scope,
  type StaticValue,
  UNKNOWN_VALUE,
  lookupBinding,
} from "./scope.js";

export function evalBuiltinCall(
  callee: AstNode,
  args: AstNode[],
  scope: Scope,
  evaluate: (expression: AstNode | undefined) => StaticValue,
  memberKey: () => string | null,
): StaticValue {
  if (args.some((a) => a.type === "SpreadElement")) return UNKNOWN_VALUE;
  const evalArg = (idx: number): StaticValue =>
    idx < args.length ? evaluate(args[idx]) : { kind: "primitive", value: undefined };

  if (callee.type === "Identifier" && typeof callee.name === "string") {
    if (lookupBinding(scope, callee.name) !== undefined) return UNKNOWN_VALUE;
    const name = callee.name;
    if (name === "Number") {
      if (args.length === 0) return { kind: "primitive", value: 0 };
      const a0 = evalArg(0);
      return a0.kind === "primitive"
        ? { kind: "primitive", value: Number(a0.value) }
        : UNKNOWN_VALUE;
    }
    if (name === "String") {
      if (args.length === 0) return { kind: "primitive", value: "" };
      const a0 = evalArg(0);
      return a0.kind === "primitive"
        ? { kind: "primitive", value: String(a0.value) }
        : UNKNOWN_VALUE;
    }
    if (name === "Boolean") {
      if (args.length === 0) return { kind: "primitive", value: false };
      const a0 = evalArg(0);
      if (a0.kind === "primitive") return { kind: "primitive", value: Boolean(a0.value) };
      if (a0.kind === "node") return { kind: "primitive", value: true };
      return UNKNOWN_VALUE;
    }
    if (name === "parseInt") {
      const a0 = evalArg(0);
      const a1 = evalArg(1);
      if (a0.kind !== "primitive" || a1.kind !== "primitive") return UNKNOWN_VALUE;
      const radix = a1.value === undefined ? undefined : Number(a1.value);
      return { kind: "primitive", value: Number.parseInt(String(a0.value), radix) };
    }
    if (name === "parseFloat") {
      const a0 = evalArg(0);
      return a0.kind === "primitive"
        ? { kind: "primitive", value: Number.parseFloat(String(a0.value)) }
        : UNKNOWN_VALUE;
    }
    if (name === "isNaN") {
      const a0 = evalArg(0);
      return a0.kind === "primitive"
        ? { kind: "primitive", value: Number.isNaN(Number(a0.value)) }
        : UNKNOWN_VALUE;
    }
    if (name === "isFinite") {
      const a0 = evalArg(0);
      return a0.kind === "primitive"
        ? { kind: "primitive", value: Number.isFinite(Number(a0.value)) }
        : UNKNOWN_VALUE;
    }
    return UNKNOWN_VALUE;
  }

  if (callee.type === "MemberExpression") {
    const obj = callee.object as AstNode | undefined;
    const method = memberKey();
    if (!obj || method === null) return UNKNOWN_VALUE;

    if (
      obj.type === "Identifier" &&
      obj.name === "Number" &&
      lookupBinding(scope, "Number") === undefined
    ) {
      const a0 = evalArg(0);
      if (a0.kind !== "primitive") return UNKNOWN_VALUE;
      if (method === "parseInt") {
        const a1 = evalArg(1);
        if (a1.kind !== "primitive") return UNKNOWN_VALUE;
        const radix = a1.value === undefined ? undefined : Number(a1.value);
        return { kind: "primitive", value: Number.parseInt(String(a0.value), radix) };
      }
      if (method === "parseFloat") {
        return { kind: "primitive", value: Number.parseFloat(String(a0.value)) };
      }
      if (method === "isNaN") {
        return { kind: "primitive", value: Number.isNaN(a0.value) };
      }
      if (method === "isFinite") {
        return { kind: "primitive", value: Number.isFinite(a0.value) };
      }
      if (method === "isInteger") {
        return { kind: "primitive", value: Number.isInteger(a0.value) };
      }
      return UNKNOWN_VALUE;
    }

    if (
      obj.type === "Identifier" &&
      obj.name === "Math" &&
      lookupBinding(scope, "Math") === undefined
    ) {
      const nums: number[] = [];
      for (let i = 0; i < args.length; i++) {
        const a = evalArg(i);
        if (a.kind !== "primitive") return UNKNOWN_VALUE;
        nums.push(Number(a.value));
      }
      const n0 = nums[0] ?? Number.NaN;
      if (method === "floor") return { kind: "primitive", value: Math.floor(n0) };
      if (method === "ceil") return { kind: "primitive", value: Math.ceil(n0) };
      if (method === "round") return { kind: "primitive", value: Math.round(n0) };
      if (method === "trunc") return { kind: "primitive", value: Math.trunc(n0) };
      if (method === "abs") return { kind: "primitive", value: Math.abs(n0) };
      if (method === "max") return { kind: "primitive", value: Math.max(...nums) };
      if (method === "min") return { kind: "primitive", value: Math.min(...nums) };
      return UNKNOWN_VALUE;
    }

    const recv = evaluate(obj);
    if (recv.kind === "primitive" && typeof recv.value === "string") {
      if (method === "trim") return { kind: "primitive", value: recv.value.trim() };
      if (method === "trimStart") return { kind: "primitive", value: recv.value.trimStart() };
      if (method === "trimEnd") return { kind: "primitive", value: recv.value.trimEnd() };
      if (method === "toLowerCase") return { kind: "primitive", value: recv.value.toLowerCase() };
      if (method === "toUpperCase") return { kind: "primitive", value: recv.value.toUpperCase() };
      if (method === "replace") {
        const a0 = evalArg(0);
        const a1 = evalArg(1);
        if (
          a0.kind === "primitive" &&
          a1.kind === "primitive" &&
          typeof a0.value === "string" &&
          typeof a1.value === "string"
        ) {
          return { kind: "primitive", value: recv.value.replace(a0.value, a1.value) };
        }
      }
    }
  }

  return UNKNOWN_VALUE;
}
