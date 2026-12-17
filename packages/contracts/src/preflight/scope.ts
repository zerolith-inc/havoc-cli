export interface AstNode {
  type: string;
  start: number;
  end: number;
  [key: string]: unknown;
}

export type HttpMethodKind =
  | "get"
  | "post"
  | "put"
  | "patch"
  | "del"
  | "head"
  | "options"
  | "request"
  | "asyncRequest"
  | "batch"
  | "asyncBatch";

export const SINGLE_URL_HTTP_METHODS = new Set<string>([
  "get",
  "post",
  "put",
  "patch",
  "del",
  "head",
  "options",
]);

export const ALL_HTTP_METHODS = new Set<string>([
  ...SINGLE_URL_HTTP_METHODS,
  "request",
  "asyncRequest",
  "batch",
  "asyncBatch",
]);

export type StaticPrimitive = string | number | boolean | null | undefined;
export type StaticValue =
  | { kind: "primitive"; value: StaticPrimitive }
  | { kind: "partialString"; value: string }
  | { kind: "node"; node: AstNode; scope: Scope }
  | { kind: "unknown" };

export interface Scope {
  parent: Scope | null;
  objectProperties?: Map<AstNode, Map<string, { node: AstNode; scope: Scope }>>;
  bindings: Map<string, StaticValue>;
  httpNamespaces: Map<string, boolean>;
  httpMethods: Map<string, HttpMethodKind | null>;
  wsNamespaces: Map<string, boolean>;
  wsConnectNames: Map<string, boolean>;
  grpcNamespaces: Map<string, boolean>;
  webSocketNamespaces: Map<string, boolean>;
  webSocketConstructors: Map<string, boolean>;
}

export const UNKNOWN_VALUE: StaticValue = { kind: "unknown" };
export const MAX_EVAL_DEPTH = 32;

export function createScope(parent: Scope | null): Scope {
  return {
    parent,
    objectProperties: parent?.objectProperties,
    bindings: new Map(),
    httpNamespaces: new Map(),
    httpMethods: new Map(),
    wsNamespaces: new Map(),
    wsConnectNames: new Map(),
    grpcNamespaces: new Map(),
    webSocketNamespaces: new Map(),
    webSocketConstructors: new Map(),
  };
}

export function lookupBinding(scope: Scope | null, name: string): StaticValue | undefined {
  let cur = scope;
  while (cur) {
    const found = cur.bindings.get(name);
    if (found !== undefined) return found;
    cur = cur.parent;
  }
  return undefined;
}

export function isHttpNamespace(scope: Scope | null, name: string): boolean {
  let cur = scope;
  while (cur) {
    const found = cur.httpNamespaces.get(name);
    if (found !== undefined) return found;
    cur = cur.parent;
  }
  return false;
}

export function lookupHttpMethod(scope: Scope | null, name: string): HttpMethodKind | null {
  let cur = scope;
  while (cur) {
    const found = cur.httpMethods.get(name);
    if (found !== undefined) return found;
    cur = cur.parent;
  }
  return null;
}

export function isWsNamespace(scope: Scope | null, name: string): boolean {
  let cur = scope;
  while (cur) {
    const found = cur.wsNamespaces.get(name);
    if (found !== undefined) return found;
    cur = cur.parent;
  }
  return false;
}

export function isWsConnect(scope: Scope | null, name: string): boolean {
  let cur = scope;
  while (cur) {
    const found = cur.wsConnectNames.get(name);
    if (found !== undefined) return found;
    cur = cur.parent;
  }
  return false;
}

export function isGrpcNamespace(scope: Scope | null, name: string): boolean {
  let cur = scope;
  while (cur) {
    const found = cur.grpcNamespaces.get(name);
    if (found !== undefined) return found;
    cur = cur.parent;
  }
  return false;
}

export function isWebSocketNamespace(scope: Scope | null, name: string): boolean {
  let cur = scope;
  while (cur) {
    const found = cur.webSocketNamespaces.get(name);
    if (found !== undefined) return found;
    cur = cur.parent;
  }
  return false;
}

export function isWebSocketConstructor(scope: Scope | null, name: string): boolean {
  let cur = scope;
  while (cur) {
    const found = cur.webSocketConstructors.get(name);
    if (found !== undefined) return found;
    cur = cur.parent;
  }
  return false;
}

export function shadowIdentifier(scope: Scope, name: string): void {
  scope.bindings.set(name, UNKNOWN_VALUE);
  scope.httpNamespaces.set(name, false);
  scope.httpMethods.set(name, null);
  scope.wsNamespaces.set(name, false);
  scope.wsConnectNames.set(name, false);
  scope.grpcNamespaces.set(name, false);
  scope.webSocketNamespaces.set(name, false);
  scope.webSocketConstructors.set(name, false);
}

function collectPatternIdentifiers(pattern: AstNode | null | undefined, out: Set<string>): void {
  if (!pattern) return;
  if (pattern.type === "Identifier" && typeof pattern.name === "string") {
    out.add(pattern.name);
  } else if (pattern.type === "AssignmentPattern") {
    collectPatternIdentifiers(pattern.left as AstNode | undefined, out);
  } else if (pattern.type === "RestElement") {
    collectPatternIdentifiers(pattern.argument as AstNode | undefined, out);
  } else if (pattern.type === "ArrayPattern") {
    for (const elem of (pattern.elements as (AstNode | null)[]) ?? []) {
      collectPatternIdentifiers(elem, out);
    }
  } else if (pattern.type === "ObjectPattern") {
    for (const prop of (pattern.properties as AstNode[]) ?? []) {
      if (prop.type === "RestElement") {
        collectPatternIdentifiers(prop.argument as AstNode | undefined, out);
      } else if (prop.type === "Property") {
        collectPatternIdentifiers(prop.value as AstNode | undefined, out);
      }
    }
  }
}

export function shadowPattern(pattern: AstNode | null | undefined, scope: Scope): void {
  const names = new Set<string>();
  collectPatternIdentifiers(pattern, names);
  for (const name of names) {
    shadowIdentifier(scope, name);
  }
}

export function collectMutatedIdentifiers(ast: AstNode): Set<string> {
  const mutated = new Set<string>();
  function visit(node: unknown): void {
    if (!node || typeof node !== "object") return;
    const n = node as AstNode;
    if (typeof n.type !== "string") return;

    if (n.type === "AssignmentExpression") {
      collectPatternIdentifiers(n.left as AstNode | undefined, mutated);
    } else if (n.type === "UpdateExpression") {
      collectPatternIdentifiers(n.argument as AstNode | undefined, mutated);
    } else if (n.type === "ForInStatement" || n.type === "ForOfStatement") {
      const left = n.left as AstNode | undefined;
      if (left?.type === "VariableDeclaration") {
        for (const decl of (left.declarations as AstNode[]) ?? []) {
          collectPatternIdentifiers(decl.id as AstNode | undefined, mutated);
        }
      } else {
        collectPatternIdentifiers(left, mutated);
      }
    }

    for (const key of Object.keys(n)) {
      if (key === "type" || key === "start" || key === "end") continue;
      const child = n[key];
      if (Array.isArray(child)) {
        for (const item of child) visit(item);
      } else if (child && typeof child === "object") {
        visit(child);
      }
    }
  }
  visit(ast);
  return mutated;
}

export function unwrapChain(node: AstNode | null | undefined): AstNode | null {
  if (!node) return null;
  return node.type === "ChainExpression"
    ? ((node.expression as AstNode | undefined) ?? null)
    : node;
}
