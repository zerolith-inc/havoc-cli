import { type AstNode, type Scope, createScope, shadowPattern } from "./scope.js";
import { type ScriptModule } from "./module.js";
import { bindVariableDeclaration } from "./bindings.js";

export function walkScript(
  { ast, rootScope, env, mutated }: ScriptModule,
  inspect: (node: AstNode, scope: Scope) => void | false,
  stopped: () => boolean,
): void {
  function walkChildren(n: AstNode, scope: Scope): void {
    for (const key of Object.keys(n)) {
      if (key === "type" || key === "start" || key === "end") continue;
      const child = n[key];
      if (Array.isArray(child)) {
        for (const item of child) walk(item, scope);
      } else if (child && typeof child === "object") {
        walk(child, scope);
      }
    }
  }

  function walk(node: unknown, scope: Scope): void {
    if (stopped() || !node || typeof node !== "object") return;
    const n = node as AstNode;
    if (typeof n.type !== "string") return;

    if (inspect(n, scope) === false) return;

    if (n.type === "Program") {
      for (const stmt of (n.body as AstNode[]) ?? []) {
        walk(stmt, scope);
      }
      return;
    }

    if (n.type === "BlockStatement") {
      const blockScope = createScope(scope);
      for (const stmt of (n.body as AstNode[]) ?? []) {
        if (stmt.type === "VariableDeclaration") {
          bindVariableDeclaration(stmt, blockScope, env, mutated);
        }
        walk(stmt, blockScope);
      }
      return;
    }

    if (
      n.type === "FunctionDeclaration" ||
      n.type === "FunctionExpression" ||
      n.type === "ArrowFunctionExpression"
    ) {
      const fnScope = createScope(scope);
      if (n.type === "FunctionExpression" && n.id) {
        shadowPattern(n.id as AstNode, fnScope);
      }
      for (const param of (n.params as AstNode[]) ?? []) {
        shadowPattern(param, fnScope);
      }
      walk(n.body, fnScope);
      return;
    }

    if (n.type === "ForStatement") {
      const forScope = createScope(scope);
      const init = n.init as AstNode | undefined;
      if (init?.type === "VariableDeclaration") {
        bindVariableDeclaration(init, forScope, env, mutated);
      }
      walk(n.init, forScope);
      walk(n.test, forScope);
      walk(n.update, forScope);
      walk(n.body, forScope);
      return;
    }

    if (n.type === "ForInStatement" || n.type === "ForOfStatement") {
      const forScope = createScope(scope);
      const left = n.left as AstNode | undefined;
      if (left?.type === "VariableDeclaration") {
        for (const d of (left.declarations as AstNode[]) ?? []) {
          shadowPattern(d.id as AstNode | undefined, forScope);
        }
      } else {
        shadowPattern(left, forScope);
      }
      walk(n.right, scope);
      walk(n.body, forScope);
      return;
    }

    if (n.type === "CatchClause") {
      const catchScope = createScope(scope);
      shadowPattern(n.param as AstNode | undefined, catchScope);
      walk(n.body, catchScope);
      return;
    }

    if (n.type === "SwitchCase") {
      const caseScope = createScope(scope);
      walk(n.test, scope);
      for (const stmt of (n.consequent as AstNode[]) ?? []) {
        if (stmt.type === "VariableDeclaration") {
          bindVariableDeclaration(stmt, caseScope, env, mutated);
        }
        walk(stmt, caseScope);
      }
      return;
    }

    walkChildren(n, scope);
  }
  walk(ast, rootScope);
}
