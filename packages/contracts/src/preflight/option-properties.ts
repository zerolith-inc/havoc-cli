import * as Result from "effect/Result";
import type { ScriptModule } from "./module.js";
import {
  type AstNode,
  type Scope,
  createScope,
  lookupBinding,
  shadowPattern,
  MAX_EVAL_DEPTH,
} from "./scope.js";
import {
  evalStaticValue,
  getMemberKey,
  resolveStaticArrayElements,
  resolveStaticObjectProps,
} from "./evaluator.js";
import { walkScript } from "./walk.js";

export type ScopedNode = { node: AstNode; scope: Scope };

export function optionProperties(script: ScriptModule) {
  const { hasOptionsExport, optionsExportNode, rootScope, env, body } = script;
  if (!hasOptionsExport) {
    return Result.succeed({
      props: new Map<string, ScopedNode>(),
      mutatedNodes: new Set<AstNode>(),
    });
  }
  if (!optionsExportNode) {
    return Result.fail("export const options must be initialized to an options object");
  }
  const optVal = evalStaticValue(optionsExportNode, rootScope, env);
  const isNullish =
    optVal.kind === "primitive" && (optVal.value === null || optVal.value === undefined);
  if (isNullish) {
    return Result.succeed({
      props: new Map<string, ScopedNode>(),
      mutatedNodes: new Set<AstNode>(),
    });
  }
  if (optVal.kind !== "node" || optVal.node.type !== "ObjectExpression") {
    return Result.fail(
      "Unsupported dynamic export for options; export a statically analyzable options object",
    );
  }
  const resolvedProps = resolveStaticObjectProps(optVal.node, optVal.scope, env, 0);
  if (!resolvedProps.ok) {
    return Result.fail(`Unsupported options property (${resolvedProps.reason})`);
  }

  const optionsObject = optVal.node;
  const optionsMap = resolvedProps.props;
  const changed = new Set<AstNode>();
  const direct = new Set(body);
  const skipped = new Set<AstNode>();
  let valid = true;
  // Limit total analysis work even when recursive helpers branch into many calls.
  let remainingNodes = MAX_EVAL_DEPTH * script.ast.end;
  const calls: { callee: AstNode; args: AstNode[]; scope: Scope; element?: ScopedNode }[] = [];
  function arrayElements(node: AstNode | undefined, scope: Scope) {
    const value = evalStaticValue(node, scope, env);
    if (value.kind !== "node" || value.node.type !== "ArrayExpression") return;
    const entries = resolveStaticArrayElements(value.node, value.scope, env, 0);
    // An originally empty array may now run the loop. Inspect its body with unknown bindings.
    if (entries.ok && (entries.elements.length || !changed.has(value.node)))
      return entries.elements;
  }
  const functions = new Set([
    "FunctionDeclaration",
    "FunctionExpression",
    "ArrowFunctionExpression",
  ]);

  // Resolve calls after walking their enclosing block, including hoisted declarations.
  function inspectHelper({ callee, args, scope, element }: (typeof calls)[number]) {
    const helper =
      callee.type === "Identifier"
        ? lookupBinding(scope, String(callee.name))
        : { kind: "node" as const, node: callee, scope };
    if (helper?.kind !== "node" || !functions.has(helper.node.type)) return;
    const local = createScope(helper.scope);

    for (const [index, param] of (helper.node.params as AstNode[]).entries()) {
      shadowPattern(param, local);
      const target = param.type === "AssignmentPattern" ? (param.left as AstNode) : param;
      const item = index === 0 ? element : undefined;
      let arg = item
        ? evalStaticValue(item.node, item.scope, env)
        : evalStaticValue(args[index], scope, env);
      if (
        param.type === "AssignmentPattern" &&
        ((!item && !args[index]) || (arg.kind === "primitive" && arg.value === undefined))
      )
        arg = evalStaticValue(param.right as AstNode, local, env);
      if (arg.kind !== "node") continue;
      if (target.type !== "Identifier") {
        if (arg.node === optionsObject) valid = false;
        continue;
      }
      local.bindings.set(String(target.name), arg);
    }
    walkScript(
      { ...script, ast: helper.node.body as AstNode, rootScope: local },
      inspect,
      () => !valid,
    );
  }

  // Only expressions reached unconditionally during initialization can set a known value.
  function inspect(node: AstNode, scope: Scope) {
    if (--remainingNodes < 0) {
      valid = false;
      return false;
    }
    if (skipped.has(node)) return false;
    if (node.type === "ForOfStatement") {
      const left = node.left as AstNode;
      const binding =
        left.type === "VariableDeclaration"
          ? ((left.declarations as AstNode[])[0]?.id as AstNode)
          : left;
      const entries = arrayElements(node.right as AstNode, scope);
      if (entries && binding?.type === "Identifier") {
        for (const element of entries) {
          if (!valid) break;
          const local = createScope(scope);
          local.bindings.set(
            String(binding.name),
            evalStaticValue(element.node, element.scope, env),
          );
          walkScript(
            { ...script, ast: node.body as AstNode, rootScope: local },
            inspect,
            () => !valid,
          );
        }
        return false;
      }
    }
    if (node.type === "FunctionDeclaration" && node.id) {
      scope.bindings.set(String((node.id as AstNode).name), { kind: "node", node, scope });
    }
    if (functions.has(node.type)) return false;
    if (node.type === "VariableDeclarator") {
      const id = node.id as AstNode;
      const init = node.init as AstNode | null;
      if (id.type === "Identifier" && init && functions.has(init.type))
        scope.bindings.set(String(id.name), { kind: "node", node: init, scope });
    }
    if (direct.has(node)) {
      if (node.type === "BlockStatement") {
        for (const child of node.body as AstNode[]) direct.add(child);
      } else if (node.type === "IfStatement") {
        const condition = evalStaticValue(node.test as AstNode, scope, env);
        if (condition.kind === "primitive") {
          const yes = node.consequent as AstNode;
          const no = node.alternate as AstNode | null;
          (condition.value ? direct : skipped).add(yes);
          if (no) (condition.value ? skipped : direct).add(no);
        }
      } else if (node.type === "ExpressionStatement") direct.add(node.expression as AstNode);
    }
    if (
      ["CallExpression", "AssignmentExpression", "UpdateExpression", "UnaryExpression"].includes(
        node.type,
      )
    )
      valid = applyWrite(node, scope, direct.has(node));
  }

  // RHS expressions see the values before the assignment, including self-references.
  function capture({ node, scope }: ScopedNode, before = new Map(optionsMap)): ScopedNode {
    const value = evalStaticValue(node, scope, env);
    if (value.kind === "primitive" && value.value !== undefined)
      return {
        node: { type: "Literal", start: node.start, end: node.end, value: value.value },
        scope,
      };
    const snapshot = createScope(scope);
    snapshot.objectProperties = new Map([[optionsObject, before]]);
    return { node, scope: snapshot };
  }

  function applyWrite(expr: AstNode, scope: Scope, known: boolean): boolean {
    if (expr.type === "CallExpression") {
      const callee = expr.callee as AstNode;
      if (callee.type === "Identifier" || functions.has(callee.type)) {
        calls.push({ callee, args: expr.arguments as AstNode[], scope });
        return true;
      }
      const obj = callee.object as AstNode | undefined;
      if (callee.type === "MemberExpression") {
        const object = evalStaticValue(obj, scope, env);
        const key = getMemberKey(callee, scope, env, 0);
        const entries =
          key && ["forEach", "map", "flatMap", "filter", "find", "some", "every"].includes(key)
            ? arrayElements(obj, scope)
            : undefined;
        for (const callback of expr.arguments as AstNode[]) {
          if (!functions.has(callback.type) && callback.type !== "Identifier") continue;
          if (entries) {
            if ((remainingNodes -= entries.length) < 0) return false;
            for (const element of entries)
              calls.push({ callee: callback, args: [], scope, element });
          } else calls.push({ callee: callback, args: [], scope });
        }
        if (object.kind === "node" && object.node.type === "ObjectExpression" && key !== null) {
          const props = resolveStaticObjectProps(object.node, object.scope, env, 0);
          const method = props.ok && props.props.get(key);
          if (method && functions.has(method.node.type))
            calls.push({ callee: method.node, args: expr.arguments as AstNode[], scope });
        }
        if (
          object.kind === "node" &&
          object.node.type === "ArrayExpression" &&
          (key === null ||
            [
              "push",
              "pop",
              "shift",
              "unshift",
              "splice",
              "sort",
              "reverse",
              "fill",
              "copyWithin",
            ].includes(key))
        )
          changed.add(object.node);
      }
      if (
        callee.type !== "MemberExpression" ||
        obj?.type !== "Identifier" ||
        obj.name !== "Object" ||
        lookupBinding(scope, "Object") !== undefined ||
        getMemberKey(callee, scope, env, 0) !== "assign"
      )
        return true;
      const [target, ...sources] = expr.arguments as AstNode[];
      const receiver = evalStaticValue(target, scope, env);
      if (receiver.kind !== "node") return true;
      if (receiver.node !== optionsObject) {
        changed.add(receiver.node);
        return true;
      }
      const before = new Map(optionsMap);
      const writes = new Map<string, ScopedNode>();
      for (const source of sources) {
        const value = evalStaticValue(source, scope, env);
        if (value.kind === "primitive" && value.value == null) continue;
        if (!known || value.kind !== "node" || value.node.type !== "ObjectExpression") return false;
        const props = resolveStaticObjectProps(value.node, value.scope, env, 0);
        if (!props.ok) return false;
        for (const [key, prop] of props.props) writes.set(key, capture(prop, before));
      }
      for (const [key, prop] of writes) optionsMap.set(key, prop);
      return true;
    }
    const deleting = expr.type === "UnaryExpression" && expr.operator === "delete";
    const left = (expr.type === "UpdateExpression" || deleting ? expr.argument : expr.left) as
      | AstNode
      | undefined;
    return checkTarget(left, expr, scope, known, deleting);
  }

  function checkTarget(
    left: AstNode | undefined,
    expr: AstNode,
    scope: Scope,
    known: boolean,
    deleting: boolean,
  ): boolean {
    if (left?.type === "ObjectPattern")
      return (left.properties as AstNode[]).every((prop) =>
        checkTarget((prop.value ?? prop.argument) as AstNode, expr, scope, false, deleting),
      );
    if (left?.type === "ArrayPattern")
      return (left.elements as AstNode[]).every((item) =>
        checkTarget(item, expr, scope, false, deleting),
      );
    if (left?.type === "AssignmentPattern" || left?.type === "RestElement")
      return checkTarget((left.left ?? left.argument) as AstNode, expr, scope, false, deleting);
    if (left?.type === "Identifier" && left.name === "options") {
      for (
        let current: Scope | null = scope;
        current && current !== rootScope;
        current = current.parent
      ) {
        if (current.bindings.has("options")) return true;
      }
      return false;
    }
    if (left?.type !== "MemberExpression") return true;
    const base = left.object as AstNode;
    const receiver = evalStaticValue(base, scope, env);
    if (receiver.kind === "unknown" && base.type === "MemberExpression") {
      const container = evalStaticValue(base.object as AstNode, scope, env);
      if (container.kind === "node" && container.node.type === "ArrayExpression")
        changed.add(container.node);
    }
    if (receiver.kind === "node") changed.add(receiver.node);
    if (receiver.kind !== "node" || receiver.node !== optionsObject) return true;
    const key = getMemberKey(left, scope, env, 0);
    if (key === null) return false;
    if (key === "thresholds") {
      if (!known || deleting || expr.operator !== "=") {
        optionsMap.delete(key);
      } else {
        optionsMap.set(key, capture({ node: expr.right as AstNode, scope }));
      }
      return true;
    }
    if (!["vus", "iterations", "duration", "stages", "scenarios"].includes(key)) return true;
    if (!known) return false;
    if (deleting) {
      optionsMap.delete(key);
      return true;
    }
    if (expr.operator !== "=") return false;
    optionsMap.set(key, capture({ node: expr.right as AstNode, scope }));
    return true;
  }
  const initScope = createScope(rootScope);
  initScope.objectProperties = new Map([[optionsObject, optionsMap]]);
  walkScript({ ...script, rootScope: initScope }, inspect, () => !valid);
  for (const call of calls) {
    if (!valid) break;
    inspectHelper(call);
  }
  const stages = optionsMap.get("stages");
  const array = stages && evalStaticValue(stages.node, stages.scope, env);
  if (array?.kind === "node" && array.node.type === "ArrayExpression") {
    const entries = resolveStaticArrayElements(array.node, array.scope, env, 0);
    if (
      changed.has(array.node) ||
      (entries.ok &&
        entries.elements.some(({ node, scope }) => {
          const stage = evalStaticValue(node, scope, env);
          return stage.kind === "node" && changed.has(stage.node);
        }))
    )
      valid = false;
  }
  if (!valid) {
    return Result.fail("Cannot resolve dynamic load options during initialization");
  }

  return Result.succeed({ props: optionsMap, mutatedNodes: changed });
}
