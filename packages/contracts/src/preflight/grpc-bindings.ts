import { type AstNode, type Scope, unwrapChain } from "./scope.js";
import { getMemberKey } from "./evaluator.js";

export type GrpcCallClassification =
  | { kind: "none" }
  | { kind: "connect" }
  | { kind: "load" }
  | { kind: "other_client_method"; method: string }
  | { kind: "unsupported"; message: string; couldBeLoad: boolean };

export interface GrpcBindingResolver {
  readonly hasGrpcImport: boolean;
  classifyCall(callNode: AstNode, scope: Scope): GrpcCallClassification;
}

const NO_GRPC_BINDINGS: GrpcBindingResolver = {
  hasGrpcImport: false,
  classifyCall: () => ({ kind: "none" }),
};

const GRPC_CLIENT_METHODS = new Set(["connect", "invoke", "asyncInvoke", "close", "load"]);
const GRPC_TARGETED_METHODS = new Set(["connect", "invoke", "close", "load"]);
const FUNCTION_INVOKE_METHODS = new Set(["call", "apply", "bind"]);
const BENIGN_GLOBAL_CALLEES = new Set(["check", "Boolean", "String", "Number"]);
const OBJECT_IDENTITY_METHODS = new Set(["freeze", "seal", "preventExtensions"]);
const BENIGN_MEMBER_CALLEES: Record<string, Set<string>> = {
  console: new Set(["log", "info", "warn", "error", "debug", "trace"]),
  Object: new Set(["freeze", "seal", "preventExtensions", "isFrozen", "isSealed", "isExtensible"]),
  Array: new Set(["isArray"]),
};

type SymId = number;
type FnId = number;
type ClassId = number;
type ObjKey = string; // "obj:<id>" | "arr:<id>" | "cls_inst:<id>" | "cls_stat:<id>" | "sym:<id>" | "global"

type GrpcKind =
  | "ns"
  | "ctor"
  | "stream_ctor"
  | "client"
  | "method:connect"
  | "method:invoke"
  | "method:asyncInvoke"
  | "method:close"
  | "method:load";

function hasEscapableGrpcKind(grpc: ReadonlySet<GrpcKind>): boolean {
  for (const k of grpc) {
    if (k !== "stream_ctor") return true;
  }
  return false;
}

interface SlotVal {
  grpc: Set<GrpcKind>;
  objs: Set<ObjKey>;
  classes: Set<ClassId>;
  instances: Set<ClassId>;
  fns: Set<FnId>;
  hasNonGrpc: boolean;
  unresolved: boolean;
}

function emptySlot(): SlotVal {
  return {
    grpc: new Set(),
    objs: new Set(),
    classes: new Set(),
    instances: new Set(),
    fns: new Set(),
    hasNonGrpc: false,
    unresolved: false,
  };
}

function mergeSlot(dst: SlotVal, src: SlotVal): boolean {
  let changed = false;
  for (const k of src.grpc) {
    if (!dst.grpc.has(k)) {
      dst.grpc.add(k);
      changed = true;
    }
  }
  for (const o of src.objs) {
    if (!dst.objs.has(o)) {
      dst.objs.add(o);
      changed = true;
    }
  }
  for (const c of src.classes) {
    if (!dst.classes.has(c)) {
      dst.classes.add(c);
      changed = true;
    }
  }
  for (const i of src.instances) {
    if (!dst.instances.has(i)) {
      dst.instances.add(i);
      changed = true;
    }
  }
  for (const f of src.fns) {
    if (!dst.fns.has(f)) {
      dst.fns.add(f);
      changed = true;
    }
  }
  if (src.hasNonGrpc && !dst.hasNonGrpc) {
    dst.hasNonGrpc = true;
    changed = true;
  }
  if (src.unresolved && !dst.unresolved) {
    dst.unresolved = true;
    changed = true;
  }
  return changed;
}

type ThisContext =
  | { kind: "class_instance"; cls: ClassId }
  | { kind: "class_static"; cls: ClassId }
  | { kind: "object_lit"; obj: ObjKey }
  | { kind: "unknown" };

type ExprSource =
  | { kind: "nullish" }
  | { kind: "known_non_grpc" }
  | { kind: "unresolved" }
  | { kind: "sym"; sym: SymId }
  | { kind: "global_obj" }
  | { kind: "obj_lit"; obj: ObjKey }
  | { kind: "arr_lit"; obj: ObjKey }
  | { kind: "class_def"; cls: ClassId }
  | { kind: "fn_lit"; fn: FnId }
  | { kind: "this"; ctx: ThisContext }
  | { kind: "super"; ctx: ThisContext }
  | { kind: "member"; base: ExprSource; prop: string; baseSym: SymId | null }
  | { kind: "dyn_member"; base: ExprSource }
  | { kind: "arr_elem"; base: ExprSource }
  | { kind: "new"; callee: ExprSource }
  | { kind: "call"; callee: ExprSource }
  | { kind: "union"; parts: ExprSource[] };

type SlotTarget =
  | { kind: "sym"; sym: SymId }
  | { kind: "prop"; obj: ObjKey; prop: string }
  | { kind: "arr_elem"; obj: ObjKey }
  | { kind: "fn_ret"; fn: FnId };

interface LexScope {
  parent: LexScope | null;
  isFunctionScope: boolean;
  symbols: Map<string, SymId>;
}

function getStaticLiteralKey(node: AstNode | null | undefined, computed: boolean): string | null {
  if (!node) return null;
  if (!computed) {
    if (node.type === "Identifier" && typeof node.name === "string") return node.name;
    if (node.type === "PrivateIdentifier" && typeof node.name === "string") {
      return `#${node.name}`;
    }
    if (
      node.type === "Literal" &&
      (typeof node.value === "string" || typeof node.value === "number")
    ) {
      return String(node.value);
    }
    return null;
  }
  if (
    node.type === "Literal" &&
    (typeof node.value === "string" || typeof node.value === "number")
  ) {
    return String(node.value);
  }
  if (node.type === "TemplateLiteral") {
    const exprs = (node.expressions as AstNode[]) ?? [];
    const quasis = (node.quasis as AstNode[]) ?? [];
    if (exprs.length === 0 && quasis.length === 1) {
      const val = (quasis[0]?.value as { cooked?: string | null } | undefined)?.cooked;
      return typeof val === "string" ? val : null;
    }
  }
  return null;
}

function getImportedName(spec: AstNode): string {
  const imported = spec.imported as AstNode | undefined;
  if (imported?.type === "Identifier" && typeof imported.name === "string") {
    return imported.name;
  }
  if (imported?.type === "Literal" && typeof imported.value === "string") {
    return imported.value;
  }
  return "";
}

function newScope(parent: LexScope | null, isFunctionScope: boolean): LexScope {
  return { parent, isFunctionScope, symbols: new Map() };
}

function nearestFnScope(scope: LexScope): LexScope {
  let cur: LexScope = scope;
  while (!cur.isFunctionScope && cur.parent) {
    cur = cur.parent;
  }
  return cur;
}

function lookupLexSym(scope: LexScope, name: string): SymId | null {
  let cur: LexScope | null = scope;
  while (cur) {
    const s = cur.symbols.get(name);
    if (s !== undefined) return s;
    cur = cur.parent;
  }
  return null;
}

function hasGrpcImportDecl(ast: AstNode): boolean {
  const body = (ast.body as AstNode[]) ?? [];
  for (const stmt of body) {
    if (stmt.type === "ImportDeclaration") {
      const source = stmt.source as AstNode | undefined;
      if (source?.type === "Literal" && source.value === "k6/net/grpc") {
        return true;
      }
    }
  }
  return false;
}

export function analyzeGrpcBindings(
  ast: AstNode,
  env: Record<string, string>,
): GrpcBindingResolver {
  if (!hasGrpcImportDecl(ast)) {
    return NO_GRPC_BINDINGS;
  }

  let nextSymId: SymId = 1;
  let nextFnId: FnId = 1;
  let nextClassId: ClassId = 1;
  let nextObjId = 1;

  const nodeToSym = new Map<AstNode, SymId>();
  const fnNodeToId = new Map<AstNode, FnId>();
  const classNodeToId = new Map<AstNode, ClassId>();
  const objNodeToKey = new Map<AstNode, ObjKey>();
  const fnParams = new Map<FnId, Map<number, AstNode>>();
  const classCtors = new Map<ClassId, FnId>();
  const grpcClientSubclasses = new Set<ClassId>();
  const ambiguousGrpcSubclasses = new Set<ClassId>();
  const classSuperClasses = new Map<ClassId, Set<ClassId>>();
  const classSuperIsGrpc = new Set<ClassId>();
  const nonGrpcNamespaceSyms = new Set<SymId>();
  const benignCalleeSyms = new Set<SymId>();
  const benignK6NsSyms = new Set<SymId>();
  const methodFnNodes = new Set<AstNode>();
  const symSlots = new Map<SymId, SlotVal>();
  const propSlots = new Map<string, SlotVal>(); // `${obj}\0${prop}`
  const arrElemSlots = new Map<ObjKey, SlotVal>();
  const fnRetSlots = new Map<FnId, SlotVal>();

  function getSymSlot(sym: SymId): SlotVal {
    let s = symSlots.get(sym);
    if (!s) {
      s = emptySlot();
      symSlots.set(sym, s);
    }
    return s;
  }
  function getPropSlot(obj: ObjKey, prop: string): SlotVal {
    const key = `${obj}\0${prop}`;
    let s = propSlots.get(key);
    if (!s) {
      s = emptySlot();
      propSlots.set(key, s);
    }
    return s;
  }
  function getArrElemSlot(obj: ObjKey): SlotVal {
    let s = arrElemSlots.get(obj);
    if (!s) {
      s = emptySlot();
      arrElemSlots.set(obj, s);
    }
    return s;
  }
  function getFnRetSlot(fn: FnId): SlotVal {
    let s = fnRetSlots.get(fn);
    if (!s) {
      s = emptySlot();
      fnRetSlots.set(fn, s);
    }
    return s;
  }
  function getTargetSlot(target: SlotTarget): SlotVal {
    switch (target.kind) {
      case "sym":
        return getSymSlot(target.sym);
      case "prop":
        return getPropSlot(target.obj, target.prop);
      case "arr_elem":
        return getArrElemSlot(target.obj);
      case "fn_ret":
        return getFnRetSlot(target.fn);
    }
  }

  // --- Pass 1: Lexical scope and symbol resolution ---
  function declareSym(scope: LexScope, id: AstNode | null | undefined): SymId | null {
    if (!id || id.type !== "Identifier" || typeof id.name !== "string") return null;
    let sym = scope.symbols.get(id.name);
    if (sym === undefined) {
      sym = nextSymId++;
      scope.symbols.set(id.name, sym);
    }
    nodeToSym.set(id, sym);
    return sym;
  }
  function declarePattern(scope: LexScope, pat: AstNode | null | undefined): void {
    if (!pat) return;
    if (pat.type === "Identifier") {
      declareSym(scope, pat);
    } else if (pat.type === "AssignmentPattern") {
      declarePattern(scope, pat.left as AstNode | undefined);
    } else if (pat.type === "RestElement") {
      declarePattern(scope, pat.argument as AstNode | undefined);
    } else if (pat.type === "ArrayPattern") {
      for (const el of (pat.elements as (AstNode | null)[]) ?? []) {
        declarePattern(scope, el);
      }
    } else if (pat.type === "ObjectPattern") {
      for (const p of (pat.properties as AstNode[]) ?? []) {
        if (p.type === "RestElement") {
          declarePattern(scope, p.argument as AstNode | undefined);
        } else if (p.type === "Property") {
          declarePattern(scope, p.value as AstNode | undefined);
        }
      }
    }
  }
  function hoistVars(node: unknown, fnScope: LexScope): void {
    if (!node || typeof node !== "object") return;
    const n = node as AstNode;
    if (typeof n.type !== "string") return;
    if (
      n.type === "FunctionDeclaration" ||
      n.type === "FunctionExpression" ||
      n.type === "ArrowFunctionExpression" ||
      n.type === "StaticBlock"
    ) {
      return;
    }
    if (n.type === "VariableDeclaration" && n.kind === "var") {
      for (const d of (n.declarations as AstNode[]) ?? []) {
        declarePattern(fnScope, d.id as AstNode | undefined);
      }
    }
    for (const key of Object.keys(n)) {
      if (key === "type" || key === "start" || key === "end") continue;
      const child = n[key];
      if (Array.isArray(child)) {
        for (const item of child) hoistVars(item, fnScope);
      } else if (child && typeof child === "object") {
        hoistVars(child, fnScope);
      }
    }
  }

  function declareStatementList(stmts: AstNode[], scope: LexScope): void {
    const fnScope = nearestFnScope(scope);
    for (const stmt of stmts) {
      if (stmt.type === "ImportDeclaration") {
        const source = stmt.source as AstNode | undefined;
        const modName =
          source?.type === "Literal" && typeof source.value === "string" ? source.value : "";
        for (const spec of (stmt.specifiers as AstNode[]) ?? []) {
          const sym = declareSym(scope, spec.local as AstNode | undefined);
          if (sym === null) continue;
          if (modName === "k6/net/grpc") {
            if (
              spec.type === "ImportDefaultSpecifier" ||
              spec.type === "ImportNamespaceSpecifier"
            ) {
              getSymSlot(sym).grpc.add("ns");
            } else if (spec.type === "ImportSpecifier") {
              const imp = getImportedName(spec);
              if (imp === "default") getSymSlot(sym).grpc.add("ns");
              else if (imp === "Client") getSymSlot(sym).grpc.add("ctor");
              else if (imp === "Stream") getSymSlot(sym).grpc.add("stream_ctor");
              else getSymSlot(sym).hasNonGrpc = true;
            }
          } else if (modName === "k6/http" || modName === "k6/ws") {
            nonGrpcNamespaceSyms.add(sym);
            getSymSlot(sym).hasNonGrpc = true;
          } else if (modName === "k6") {
            if (
              spec.type === "ImportDefaultSpecifier" ||
              spec.type === "ImportNamespaceSpecifier"
            ) {
              benignK6NsSyms.add(sym);
            } else if (spec.type === "ImportSpecifier" && getImportedName(spec) === "check") {
              benignCalleeSyms.add(sym);
            }
            getSymSlot(sym).hasNonGrpc = true;
          } else {
            getSymSlot(sym).hasNonGrpc = true;
          }
        }
      } else if (stmt.type === "FunctionDeclaration") {
        declareSym(scope, stmt.id as AstNode | undefined);
      } else if (stmt.type === "ClassDeclaration") {
        declareSym(scope, stmt.id as AstNode | undefined);
      } else if (stmt.type === "VariableDeclaration") {
        const targetScope = stmt.kind === "var" ? fnScope : scope;
        for (const d of (stmt.declarations as AstNode[]) ?? []) {
          declarePattern(targetScope, d.id as AstNode | undefined);
        }
      } else if (stmt.type === "ExportNamedDeclaration") {
        const decl = stmt.declaration as AstNode | null | undefined;
        if (decl) declareStatementList([decl], scope);
      } else if (stmt.type === "ExportDefaultDeclaration") {
        const decl = stmt.declaration as AstNode | null | undefined;
        if (decl && (decl.type === "FunctionDeclaration" || decl.type === "ClassDeclaration")) {
          declareSym(scope, decl.id as AstNode | undefined);
        }
      }
    }
  }

  function resolvePatternRefs(pat: AstNode | null | undefined, scope: LexScope): void {
    if (!pat) return;
    if (pat.type === "AssignmentPattern") {
      resolvePatternRefs(pat.left as AstNode | undefined, scope);
      resolveRefs(pat.right, scope);
    } else if (pat.type === "RestElement") {
      resolvePatternRefs(pat.argument as AstNode | undefined, scope);
    } else if (pat.type === "ArrayPattern") {
      for (const el of (pat.elements as (AstNode | null)[]) ?? []) {
        resolvePatternRefs(el, scope);
      }
    } else if (pat.type === "ObjectPattern") {
      for (const p of (pat.properties as AstNode[]) ?? []) {
        if (p.type === "RestElement") {
          resolvePatternRefs(p.argument as AstNode | undefined, scope);
        } else if (p.type === "Property") {
          if (p.computed) resolveRefs(p.key, scope);
          resolvePatternRefs(p.value as AstNode | undefined, scope);
        }
      }
    }
  }

  function resolveRefs(node: unknown, scope: LexScope): void {
    if (!node || typeof node !== "object") return;
    const n = node as AstNode;
    if (typeof n.type !== "string") return;

    if (n.type === "Program") {
      const body = (n.body as AstNode[]) ?? [];
      for (const stmt of body) hoistVars(stmt, scope);
      declareStatementList(body, scope);
      for (const stmt of body) resolveRefs(stmt, scope);
      return;
    }

    if (n.type === "ImportDeclaration") return;

    if (n.type === "Identifier" && typeof n.name === "string") {
      if (!nodeToSym.has(n)) {
        const sym = lookupLexSym(scope, n.name);
        if (sym !== null) nodeToSym.set(n, sym);
      }
      return;
    }

    if (n.type === "BlockStatement") {
      const blockScope = newScope(scope, false);
      const body = (n.body as AstNode[]) ?? [];
      declareStatementList(body, blockScope);
      for (const stmt of body) resolveRefs(stmt, blockScope);
      return;
    }

    if (n.type === "VariableDeclaration") {
      for (const d of (n.declarations as AstNode[]) ?? []) {
        resolvePatternRefs(d.id as AstNode | undefined, scope);
        resolveRefs(d.init, scope);
      }
      return;
    }

    if (
      n.type === "FunctionDeclaration" ||
      n.type === "FunctionExpression" ||
      n.type === "ArrowFunctionExpression"
    ) {
      const fnId = nextFnId++;
      fnNodeToId.set(n, fnId);
      const fnScope = newScope(scope, true);
      if (n.type === "FunctionExpression" && n.id) {
        declareSym(fnScope, n.id as AstNode);
      }
      const paramsMap = new Map<number, AstNode>();
      const params = (n.params as AstNode[]) ?? [];
      for (let i = 0; i < params.length; i++) {
        const param = params[i]!;
        declarePattern(fnScope, param);
        paramsMap.set(i, param);
      }
      fnParams.set(fnId, paramsMap);
      for (const param of params) {
        resolvePatternRefs(param, fnScope);
      }
      const body = n.body as AstNode | undefined;
      if (body?.type === "BlockStatement") {
        const stmts = (body.body as AstNode[]) ?? [];
        for (const stmt of stmts) hoistVars(stmt, fnScope);
        declareStatementList(stmts, fnScope);
        for (const stmt of stmts) resolveRefs(stmt, fnScope);
      } else {
        resolveRefs(body, fnScope);
      }
      return;
    }

    if (n.type === "ClassDeclaration" || n.type === "ClassExpression") {
      const clsId = nextClassId++;
      classNodeToId.set(n, clsId);
      resolveRefs(n.superClass, scope);
      const clsScope = n.type === "ClassExpression" && n.id ? newScope(scope, false) : scope;
      if (n.type === "ClassExpression" && n.id) {
        declareSym(clsScope, n.id as AstNode);
      }
      const classBody = n.body as AstNode | undefined;
      for (const elem of (classBody?.body as AstNode[]) ?? []) {
        if (elem.type === "StaticBlock") {
          const sbScope = newScope(clsScope, true);
          const stmts = (elem.body as AstNode[]) ?? [];
          for (const stmt of stmts) hoistVars(stmt, sbScope);
          declareStatementList(stmts, sbScope);
          for (const stmt of stmts) resolveRefs(stmt, sbScope);
        } else {
          if (elem.computed) resolveRefs(elem.key, clsScope);
          resolveRefs(elem.value, clsScope);
        }
      }
      return;
    }

    if (n.type === "MemberExpression") {
      resolveRefs(n.object, scope);
      if (n.computed) resolveRefs(n.property, scope);
      return;
    }

    if (n.type === "Property") {
      if (n.computed) resolveRefs(n.key, scope);
      resolveRefs(n.value, scope);
      return;
    }

    if (n.type === "ObjectExpression") {
      objNodeToKey.set(n, `obj:${nextObjId++}`);
      for (const p of (n.properties as AstNode[]) ?? []) {
        resolveRefs(p, scope);
      }
      return;
    }

    if (n.type === "ArrayExpression") {
      objNodeToKey.set(n, `arr:${nextObjId++}`);
      for (const el of (n.elements as (AstNode | null)[]) ?? []) {
        resolveRefs(el, scope);
      }
      return;
    }

    if (n.type === "ForStatement") {
      const forScope = newScope(scope, false);
      const init = n.init as AstNode | undefined;
      if (init?.type === "VariableDeclaration") {
        declareStatementList([init], forScope);
      }
      resolveRefs(n.init, forScope);
      resolveRefs(n.test, forScope);
      resolveRefs(n.update, forScope);
      resolveRefs(n.body, forScope);
      return;
    }

    if (n.type === "ForInStatement" || n.type === "ForOfStatement") {
      const forScope = newScope(scope, false);
      const left = n.left as AstNode | undefined;
      if (left?.type === "VariableDeclaration") {
        declareStatementList([left], forScope);
      }
      resolveRefs(n.right, scope);
      resolveRefs(n.left, forScope);
      resolveRefs(n.body, forScope);
      return;
    }

    if (n.type === "CatchClause") {
      const catchScope = newScope(scope, false);
      declarePattern(catchScope, n.param as AstNode | undefined);
      resolvePatternRefs(n.param as AstNode | undefined, catchScope);
      const body = n.body as AstNode | undefined;
      if (body?.type === "BlockStatement") {
        const stmts = (body.body as AstNode[]) ?? [];
        declareStatementList(stmts, catchScope);
        for (const stmt of stmts) resolveRefs(stmt, catchScope);
      }
      return;
    }

    if (n.type === "SwitchStatement") {
      resolveRefs(n.discriminant, scope);
      const swScope = newScope(scope, false);
      const cases = (n.cases as AstNode[]) ?? [];
      for (const c of cases) {
        declareStatementList((c.consequent as AstNode[]) ?? [], swScope);
      }
      for (const c of cases) {
        resolveRefs(c.test, swScope);
        for (const stmt of (c.consequent as AstNode[]) ?? []) {
          resolveRefs(stmt, swScope);
        }
      }
      return;
    }

    if (n.type === "LabeledStatement") {
      resolveRefs(n.body, scope);
      return;
    }
    if (n.type === "BreakStatement" || n.type === "ContinueStatement") {
      return;
    }

    if (n.type === "ExportNamedDeclaration") {
      resolveRefs(n.declaration, scope);
      return;
    }
    if (n.type === "ExportDefaultDeclaration") {
      resolveRefs(n.declaration, scope);
      return;
    }

    for (const key of Object.keys(n)) {
      if (key === "type" || key === "start" || key === "end") continue;
      const child = n[key];
      if (Array.isArray(child)) {
        for (const item of child) resolveRefs(item, scope);
      } else if (child && typeof child === "object") {
        resolveRefs(child, scope);
      }
    }
  }

  const rootLexScope = newScope(null, true);
  resolveRefs(ast, rootLexScope);

  // --- Pass 2: Build flow graph ---
  const flowEdges: Array<{ src: ExprSource; dst: SlotTarget }> = [];
  const propWrites: Array<{
    base: ExprSource;
    baseSym: SymId | null;
    prop: string;
    src: ExprSource;
  }> = [];
  const dynPropWrites: ExprSource[] = [];
  const dynMemberBases: ExprSource[] = [];
  const objSpreads: Array<{ dst: ObjKey; src: ExprSource }> = [];
  const arrSpreads: Array<{ dst: ObjKey; src: ExprSource }> = [];
  const classInherits: Array<{ derived: ClassId; superExpr: ExprSource }> = [];
  const callArgFlows: Array<{
    callNode: AstNode;
    calleeExpr: ExprSource;
    calleeNode: AstNode;
    args: ExprSource[];
    isNew: boolean;
  }> = [];
  const arrayPushFlows: Array<{ arrBase: ExprSource; args: ExprSource[] }> = [];
  const arrayEachFlows: Array<{ arrBase: ExprSource; cbExpr: ExprSource }> = [];
  const callNodeThisCtx = new Map<AstNode, ThisContext>();

  const fnStack: FnId[] = [];
  const thisStack: ThisContext[] = [{ kind: "unknown" }];

  function curThis(): ThisContext {
    return thisStack[thisStack.length - 1] ?? { kind: "unknown" };
  }

  function getObjectIdentityArg(callNode: AstNode): AstNode | null {
    const callee = unwrapChain(callNode.callee as AstNode | undefined);
    if (!callee || callee.type !== "MemberExpression") return null;
    const obj = unwrapChain(callee.object as AstNode | undefined);
    if (
      !obj ||
      obj.type !== "Identifier" ||
      obj.name !== "Object" ||
      nodeToSym.get(obj) !== undefined
    ) {
      return null;
    }
    const prop = getStaticLiteralKey(
      callee.property as AstNode | undefined,
      Boolean(callee.computed),
    );
    if (prop === null || !OBJECT_IDENTITY_METHODS.has(prop)) return null;
    const args = (callNode.arguments as AstNode[]) ?? [];
    const first = args[0];
    if (!first || first.type === "SpreadElement") return null;
    return first;
  }

  function exprToSource(raw: AstNode | null | undefined): ExprSource {
    const n = unwrapChain(raw);
    if (!n) return { kind: "nullish" };
    switch (n.type) {
      case "Literal":
        return n.value === null ? { kind: "nullish" } : { kind: "known_non_grpc" };
      case "TemplateLiteral":
        return { kind: "known_non_grpc" };
      case "Identifier": {
        const sym = nodeToSym.get(n);
        if (sym !== undefined) return { kind: "sym", sym };
        if (n.name === "undefined") return { kind: "nullish" };
        if (n.name === "globalThis" || n.name === "self" || n.name === "window") {
          return { kind: "global_obj" };
        }
        if (n.name === "http" || n.name === "ws") {
          return { kind: "known_non_grpc" };
        }
        return { kind: "unresolved" };
      }
      case "ThisExpression":
        return { kind: "this", ctx: curThis() };
      case "Super":
        return { kind: "super", ctx: curThis() };
      case "ObjectExpression": {
        const obj = objNodeToKey.get(n);
        return obj ? { kind: "obj_lit", obj } : { kind: "known_non_grpc" };
      }
      case "ArrayExpression": {
        const obj = objNodeToKey.get(n);
        return obj ? { kind: "arr_lit", obj } : { kind: "known_non_grpc" };
      }
      case "ClassExpression":
      case "ClassDeclaration": {
        const cls = classNodeToId.get(n);
        return cls !== undefined ? { kind: "class_def", cls } : { kind: "known_non_grpc" };
      }
      case "FunctionExpression":
      case "ArrowFunctionExpression":
      case "FunctionDeclaration": {
        const fn = fnNodeToId.get(n);
        return fn !== undefined ? { kind: "fn_lit", fn } : { kind: "known_non_grpc" };
      }
      case "MemberExpression": {
        const objNode = unwrapChain(n.object as AstNode | undefined);
        const base = exprToSource(objNode);
        const baseSym = objNode?.type === "Identifier" ? (nodeToSym.get(objNode) ?? null) : null;
        const prop = getStaticLiteralKey(n.property as AstNode | undefined, Boolean(n.computed));
        if (prop !== null) {
          return { kind: "member", base, prop, baseSym };
        }
        dynMemberBases.push(base);
        return { kind: "dyn_member", base };
      }
      case "NewExpression":
        return { kind: "new", callee: exprToSource(n.callee as AstNode | undefined) };
      case "CallExpression": {
        const identityArg = getObjectIdentityArg(n);
        if (identityArg) return exprToSource(identityArg);
        return { kind: "call", callee: exprToSource(n.callee as AstNode | undefined) };
      }
      case "ConditionalExpression":
        return {
          kind: "union",
          parts: [
            exprToSource(n.consequent as AstNode | undefined),
            exprToSource(n.alternate as AstNode | undefined),
          ],
        };
      case "LogicalExpression":
        if (n.operator === "&&") {
          return exprToSource(n.right as AstNode | undefined);
        }
        return {
          kind: "union",
          parts: [
            exprToSource(n.left as AstNode | undefined),
            exprToSource(n.right as AstNode | undefined),
          ],
        };
      case "AssignmentExpression":
        return exprToSource(n.right as AstNode | undefined);
      case "SequenceExpression": {
        const exprs = (n.expressions as AstNode[]) ?? [];
        return exprToSource(exprs[exprs.length - 1]);
      }
      case "AwaitExpression":
        return exprToSource(n.argument as AstNode | undefined);
      case "UnaryExpression":
        return n.operator === "void" ? { kind: "nullish" } : { kind: "known_non_grpc" };
      case "BinaryExpression":
      case "UpdateExpression":
        return { kind: "known_non_grpc" };
      default:
        return { kind: "unresolved" };
    }
  }

  function bindPatternFlow(pat: AstNode | null | undefined, src: ExprSource): void {
    if (!pat) return;
    if (pat.type === "Identifier") {
      const sym = nodeToSym.get(pat);
      if (sym !== undefined) {
        flowEdges.push({ src, dst: { kind: "sym", sym } });
      }
    } else if (pat.type === "AssignmentPattern") {
      bindPatternFlow(pat.left as AstNode | undefined, {
        kind: "union",
        parts: [src, exprToSource(pat.right as AstNode | undefined)],
      });
    } else if (pat.type === "ObjectPattern") {
      for (const p of (pat.properties as AstNode[]) ?? []) {
        if (p.type === "Property") {
          const prop = getStaticLiteralKey(p.key as AstNode | undefined, Boolean(p.computed));
          if (prop !== null) {
            bindPatternFlow(p.value as AstNode | undefined, {
              kind: "member",
              base: src,
              prop,
              baseSym: src.kind === "sym" ? src.sym : null,
            });
          }
        } else if (p.type === "RestElement") {
          bindPatternFlow(p.argument as AstNode | undefined, src);
        }
      }
    } else if (pat.type === "ArrayPattern") {
      const elems = (pat.elements as (AstNode | null)[]) ?? [];
      for (let i = 0; i < elems.length; i++) {
        const el = elems[i];
        if (!el) continue;
        if (el.type === "RestElement") {
          bindPatternFlow(el.argument as AstNode | undefined, src);
        } else {
          bindPatternFlow(el, {
            kind: "member",
            base: src,
            prop: String(i),
            baseSym: src.kind === "sym" ? src.sym : null,
          });
        }
      }
    }
  }

  function collect(node: unknown): void {
    if (!node || typeof node !== "object") return;
    const n = node as AstNode;
    if (typeof n.type !== "string") return;

    if (n.type === "VariableDeclarator") {
      if (n.init) {
        bindPatternFlow(n.id as AstNode | undefined, exprToSource(n.init as AstNode));
      }
      collect(n.id);
      collect(n.init);
      return;
    }

    if (n.type === "AssignmentExpression") {
      const left = unwrapChain(n.left as AstNode | undefined);
      const rightSrc = exprToSource(n.right as AstNode | undefined);
      if (left) {
        if (
          left.type === "Identifier" ||
          left.type === "ObjectPattern" ||
          left.type === "ArrayPattern"
        ) {
          bindPatternFlow(left, rightSrc);
        } else if (left.type === "MemberExpression") {
          const objNode = unwrapChain(left.object as AstNode | undefined);
          const base = exprToSource(objNode);
          const baseSym = objNode?.type === "Identifier" ? (nodeToSym.get(objNode) ?? null) : null;
          const prop = getStaticLiteralKey(
            left.property as AstNode | undefined,
            Boolean(left.computed),
          );
          if (prop !== null) {
            propWrites.push({ base, baseSym, prop, src: rightSrc });
          } else {
            dynPropWrites.push(rightSrc);
          }
        }
      }
      collect(n.left);
      collect(n.right);
      return;
    }

    if (n.type === "ObjectExpression") {
      const objKey = objNodeToKey.get(n)!;
      for (const prop of (n.properties as AstNode[]) ?? []) {
        if (prop.type === "SpreadElement") {
          objSpreads.push({ dst: objKey, src: exprToSource(prop.argument as AstNode | undefined) });
          collect(prop.argument);
          continue;
        }
        if (prop.type !== "Property") continue;
        const propName = getStaticLiteralKey(
          prop.key as AstNode | undefined,
          Boolean(prop.computed),
        );
        const val = prop.value as AstNode | undefined;
        if (prop.computed) collect(prop.key);
        if (prop.kind === "get" && val && fnNodeToId.has(val)) {
          const getterFn = fnNodeToId.get(val)!;
          if (propName !== null) {
            flowEdges.push({
              src: { kind: "call", callee: { kind: "fn_lit", fn: getterFn } },
              dst: { kind: "prop", obj: objKey, prop: propName },
            });
          }
          thisStack.push({ kind: "object_lit", obj: objKey });
          methodFnNodes.add(val);
          collect(val);
          thisStack.pop();
        } else if ((prop.method || prop.kind === "set") && val) {
          if (prop.method && propName !== null) {
            flowEdges.push({
              src: exprToSource(val),
              dst: { kind: "prop", obj: objKey, prop: propName },
            });
          }
          thisStack.push({ kind: "object_lit", obj: objKey });
          methodFnNodes.add(val);
          collect(val);
          thisStack.pop();
        } else {
          const src = exprToSource(val);
          if (propName !== null) {
            flowEdges.push({ src, dst: { kind: "prop", obj: objKey, prop: propName } });
          } else {
            dynPropWrites.push(src);
          }
          collect(val);
        }
      }
      return;
    }

    if (n.type === "ArrayExpression") {
      const arrKey = objNodeToKey.get(n)!;
      const elems = (n.elements as (AstNode | null)[]) ?? [];
      for (let i = 0; i < elems.length; i++) {
        const el = elems[i];
        if (!el) continue;
        if (el.type === "SpreadElement") {
          arrSpreads.push({ dst: arrKey, src: exprToSource(el.argument as AstNode | undefined) });
          collect(el.argument);
        } else {
          const src = exprToSource(el);
          flowEdges.push({ src, dst: { kind: "prop", obj: arrKey, prop: String(i) } });
          flowEdges.push({ src, dst: { kind: "arr_elem", obj: arrKey } });
          collect(el);
        }
      }
      return;
    }

    if (n.type === "ClassDeclaration" || n.type === "ClassExpression") {
      const clsId = classNodeToId.get(n)!;
      if (n.id) {
        const clsSym = nodeToSym.get(n.id as AstNode);
        if (clsSym !== undefined) {
          flowEdges.push({
            src: { kind: "class_def", cls: clsId },
            dst: { kind: "sym", sym: clsSym },
          });
        }
      }
      if (n.superClass) {
        classInherits.push({ derived: clsId, superExpr: exprToSource(n.superClass as AstNode) });
        collect(n.superClass);
      }
      const classBody = n.body as AstNode | undefined;
      for (const elem of (classBody?.body as AstNode[]) ?? []) {
        const isStatic = Boolean(elem.static);
        const targetObj: ObjKey = isStatic ? `cls_stat:${clsId}` : `cls_inst:${clsId}`;
        const elemThis: ThisContext = isStatic
          ? { kind: "class_static", cls: clsId }
          : { kind: "class_instance", cls: clsId };
        if (elem.type === "PropertyDefinition") {
          if (elem.computed) collect(elem.key);
          if (elem.value) {
            thisStack.push(elemThis);
            const src = exprToSource(elem.value as AstNode);
            const propName = getStaticLiteralKey(
              elem.key as AstNode | undefined,
              Boolean(elem.computed),
            );
            if (propName !== null) {
              flowEdges.push({ src, dst: { kind: "prop", obj: targetObj, prop: propName } });
            } else {
              dynPropWrites.push(src);
            }
            collect(elem.value);
            thisStack.pop();
          }
        } else if (elem.type === "MethodDefinition") {
          if (elem.computed) collect(elem.key);
          const val = elem.value as AstNode | undefined;
          const fnId = val ? fnNodeToId.get(val) : undefined;
          const propName = getStaticLiteralKey(
            elem.key as AstNode | undefined,
            Boolean(elem.computed),
          );
          if (elem.kind === "constructor" && fnId !== undefined) {
            classCtors.set(clsId, fnId);
          } else if (elem.kind === "get" && fnId !== undefined && propName !== null) {
            flowEdges.push({
              src: { kind: "call", callee: { kind: "fn_lit", fn: fnId } },
              dst: { kind: "prop", obj: targetObj, prop: propName },
            });
          } else if (elem.kind === "method" && fnId !== undefined && propName !== null) {
            flowEdges.push({
              src: { kind: "fn_lit", fn: fnId },
              dst: { kind: "prop", obj: targetObj, prop: propName },
            });
          }
          if (val) {
            thisStack.push(elemThis);
            methodFnNodes.add(val);
            collect(val);
            thisStack.pop();
          }
        } else if (elem.type === "StaticBlock") {
          thisStack.push({ kind: "class_static", cls: clsId });
          for (const stmt of (elem.body as AstNode[]) ?? []) collect(stmt);
          thisStack.pop();
        }
      }
      return;
    }

    if (
      n.type === "FunctionDeclaration" ||
      n.type === "FunctionExpression" ||
      n.type === "ArrowFunctionExpression"
    ) {
      const fnId = fnNodeToId.get(n)!;
      if (n.type === "FunctionDeclaration" || n.type === "FunctionExpression") {
        if (n.id) {
          const sym = nodeToSym.get(n.id as AstNode);
          if (sym !== undefined) {
            flowEdges.push({ src: { kind: "fn_lit", fn: fnId }, dst: { kind: "sym", sym } });
          }
        }
      }
      fnStack.push(fnId);
      const isArrow = n.type === "ArrowFunctionExpression";
      const pushedUnknownThis = !isArrow && !methodFnNodes.has(n);
      if (pushedUnknownThis) {
        thisStack.push({ kind: "unknown" });
      }
      for (const param of (n.params as AstNode[]) ?? []) {
        if (param.type === "AssignmentPattern") {
          bindPatternFlow(
            param.left as AstNode | undefined,
            exprToSource(param.right as AstNode | undefined),
          );
        }
        collect(param);
      }
      if (isArrow && n.expression) {
        flowEdges.push({
          src: exprToSource(n.body as AstNode | undefined),
          dst: { kind: "fn_ret", fn: fnId },
        });
      }
      collect(n.body);
      if (pushedUnknownThis) {
        thisStack.pop();
      }
      fnStack.pop();
      return;
    }

    if (n.type === "ReturnStatement") {
      const curFn = fnStack[fnStack.length - 1];
      if (curFn !== undefined && n.argument) {
        flowEdges.push({
          src: exprToSource(n.argument as AstNode),
          dst: { kind: "fn_ret", fn: curFn },
        });
      }
      collect(n.argument);
      return;
    }

    if (n.type === "ForOfStatement") {
      const left = n.left as AstNode | undefined;
      const elemSrc: ExprSource = {
        kind: "arr_elem",
        base: exprToSource(n.right as AstNode | undefined),
      };
      if (left?.type === "VariableDeclaration") {
        for (const d of (left.declarations as AstNode[]) ?? []) {
          bindPatternFlow(d.id as AstNode | undefined, elemSrc);
        }
      } else {
        bindPatternFlow(left, elemSrc);
      }
      collect(n.right);
      collect(n.body);
      return;
    }

    if (n.type === "CallExpression" || n.type === "NewExpression") {
      callNodeThisCtx.set(n, curThis());
      const calleeNode = unwrapChain(n.callee as AstNode | undefined);
      const rawArgs = (n.arguments as AstNode[]) ?? [];
      const argSources = rawArgs.map((arg) =>
        arg.type === "SpreadElement"
          ? ({ kind: "arr_elem", base: exprToSource(arg.argument as AstNode | undefined) } as const)
          : exprToSource(arg),
      );
      if (calleeNode) {
        const calleeExpr = exprToSource(calleeNode);
        callArgFlows.push({
          callNode: n,
          calleeExpr,
          calleeNode,
          args: argSources,
          isNew: n.type === "NewExpression",
        });
        if (n.type === "CallExpression" && calleeNode.type === "MemberExpression") {
          const mName = getStaticLiteralKey(
            calleeNode.property as AstNode | undefined,
            Boolean(calleeNode.computed),
          );
          if (mName === "push" || mName === "unshift") {
            arrayPushFlows.push({
              arrBase: exprToSource(calleeNode.object as AstNode | undefined),
              args: argSources,
            });
          } else if ((mName === "forEach" || mName === "map") && argSources[0]) {
            arrayEachFlows.push({
              arrBase: exprToSource(calleeNode.object as AstNode | undefined),
              cbExpr: argSources[0],
            });
          }
        }
      }
      collect(n.callee);
      for (const arg of rawArgs) collect(arg);
      return;
    }

    for (const key of Object.keys(n)) {
      if (key === "type" || key === "start" || key === "end") continue;
      const child = n[key];
      if (Array.isArray(child)) {
        for (const item of child) collect(item);
      } else if (child && typeof child === "object") {
        collect(child);
      }
    }
  }

  collect(ast);

  // --- Pass 3: Fixed-point evaluation ---
  function evalSource(src: ExprSource): SlotVal {
    switch (src.kind) {
      case "nullish":
        return emptySlot();
      case "known_non_grpc": {
        const v = emptySlot();
        v.hasNonGrpc = true;
        return v;
      }
      case "unresolved": {
        const v = emptySlot();
        v.hasNonGrpc = true;
        v.unresolved = true;
        return v;
      }
      case "sym": {
        const s = symSlots.get(src.sym);
        if (!s) return emptySlot();
        const copy = emptySlot();
        mergeSlot(copy, s);
        return copy;
      }
      case "global_obj": {
        const v = emptySlot();
        v.objs.add("global");
        v.hasNonGrpc = true;
        return v;
      }
      case "obj_lit":
      case "arr_lit": {
        const v = emptySlot();
        v.objs.add(src.obj);
        v.hasNonGrpc = true;
        return v;
      }
      case "class_def": {
        const v = emptySlot();
        v.classes.add(src.cls);
        v.objs.add(`cls_stat:${src.cls}`);
        if (grpcClientSubclasses.has(src.cls)) {
          v.grpc.add("ctor");
        }
        return v;
      }
      case "fn_lit": {
        const v = emptySlot();
        v.fns.add(src.fn);
        v.hasNonGrpc = true;
        return v;
      }
      case "this": {
        const v = emptySlot();
        if (src.ctx.kind === "class_instance") {
          v.instances.add(src.ctx.cls);
          v.objs.add(`cls_inst:${src.ctx.cls}`);
          if (grpcClientSubclasses.has(src.ctx.cls)) {
            v.grpc.add("client");
          }
        } else if (src.ctx.kind === "class_static") {
          v.classes.add(src.ctx.cls);
          v.objs.add(`cls_stat:${src.ctx.cls}`);
          if (grpcClientSubclasses.has(src.ctx.cls)) {
            v.grpc.add("ctor");
          }
        } else if (src.ctx.kind === "object_lit") {
          v.objs.add(src.ctx.obj);
          v.hasNonGrpc = true;
        } else {
          v.hasNonGrpc = true;
          v.unresolved = true;
        }
        return v;
      }
      case "super": {
        const v = emptySlot();
        if (src.ctx.kind === "class_instance") {
          if (classSuperIsGrpc.has(src.ctx.cls)) {
            v.grpc.add("client");
          }
          const bases = classSuperClasses.get(src.ctx.cls);
          if (bases) {
            for (const base of bases) {
              v.instances.add(base);
              v.objs.add(`cls_inst:${base}`);
            }
          }
          if (v.grpc.size === 0 && v.instances.size === 0) {
            v.hasNonGrpc = true;
            v.unresolved = true;
          }
        } else if (src.ctx.kind === "class_static") {
          if (classSuperIsGrpc.has(src.ctx.cls)) {
            v.grpc.add("ctor");
          }
          const bases = classSuperClasses.get(src.ctx.cls);
          if (bases) {
            for (const base of bases) {
              v.classes.add(base);
              v.objs.add(`cls_stat:${base}`);
            }
          }
          if (v.grpc.size === 0 && v.classes.size === 0) {
            v.hasNonGrpc = true;
            v.unresolved = true;
          }
        } else {
          v.hasNonGrpc = true;
          v.unresolved = true;
        }
        return v;
      }
      case "member": {
        const baseVal = evalSource(src.base);
        const out = emptySlot();
        if (baseVal.grpc.has("ns")) {
          if (src.prop === "Client") out.grpc.add("ctor");
          else if (src.prop === "Stream") out.grpc.add("stream_ctor");
        }
        if (baseVal.grpc.has("client") && GRPC_CLIENT_METHODS.has(src.prop)) {
          out.grpc.add(`method:${src.prop}` as GrpcKind);
        }
        let foundKnownProp = false;
        for (const obj of baseVal.objs) {
          const p = propSlots.get(`${obj}\0${src.prop}`);
          if (p) {
            mergeSlot(out, p);
            foundKnownProp = true;
          }
        }
        if (src.baseSym !== null) {
          const p = propSlots.get(`sym:${src.baseSym}\0${src.prop}`);
          if (p) {
            mergeSlot(out, p);
            foundKnownProp = true;
          }
        }
        if (!foundKnownProp && out.grpc.size === 0) {
          if (baseVal.unresolved) {
            out.hasNonGrpc = true;
            out.unresolved = true;
          }
        }
        return out;
      }
      case "dyn_member": {
        const baseVal = evalSource(src.base);
        const out = emptySlot();
        let foundArr = false;
        for (const obj of baseVal.objs) {
          if (obj.startsWith("arr:")) {
            const elem = arrElemSlots.get(obj);
            if (elem) mergeSlot(out, elem);
            foundArr = true;
          }
        }
        if (!foundArr) {
          out.hasNonGrpc = true;
          out.unresolved = true;
        }
        return out;
      }
      case "arr_elem": {
        const baseVal = evalSource(src.base);
        const out = emptySlot();
        let foundArr = false;
        for (const obj of baseVal.objs) {
          if (obj.startsWith("arr:")) {
            const elem = arrElemSlots.get(obj);
            if (elem) mergeSlot(out, elem);
            foundArr = true;
          }
        }
        if (!foundArr) {
          out.hasNonGrpc = true;
          out.unresolved = true;
        }
        return out;
      }
      case "new": {
        const cVal = evalSource(src.callee);
        const out = emptySlot();
        if (cVal.grpc.has("ctor")) {
          out.grpc.add("client");
        }
        for (const cls of cVal.classes) {
          out.instances.add(cls);
          out.objs.add(`cls_inst:${cls}`);
          if (grpcClientSubclasses.has(cls)) {
            out.grpc.add("client");
          }
        }
        if (cVal.hasNonGrpc || (out.grpc.size === 0 && out.instances.size === 0)) {
          out.hasNonGrpc = true;
          out.unresolved = cVal.unresolved;
        }
        return out;
      }
      case "call": {
        const cVal = evalSource(src.callee);
        const out = emptySlot();
        if (cVal.fns.size > 0) {
          for (const fn of cVal.fns) {
            const ret = fnRetSlots.get(fn);
            if (ret) mergeSlot(out, ret);
          }
        } else {
          out.hasNonGrpc = true;
          out.unresolved = true;
        }
        return out;
      }
      case "union": {
        const out = emptySlot();
        for (const part of src.parts) {
          mergeSlot(out, evalSource(part));
        }
        return out;
      }
    }
  }

  for (let iter = 0; iter < 64; iter++) {
    let changed = false;

    for (const edge of flowEdges) {
      const val = evalSource(edge.src);
      if (mergeSlot(getTargetSlot(edge.dst), val)) changed = true;
    }

    for (const pw of propWrites) {
      const baseVal = evalSource(pw.base);
      const rhsVal = evalSource(pw.src);
      if (baseVal.objs.size > 0) {
        for (const obj of baseVal.objs) {
          if (mergeSlot(getPropSlot(obj, pw.prop), rhsVal)) changed = true;
        }
      } else if (pw.baseSym !== null) {
        if (mergeSlot(getPropSlot(`sym:${pw.baseSym}`, pw.prop), rhsVal)) changed = true;
      }
    }

    for (const sp of objSpreads) {
      const srcVal = evalSource(sp.src);
      for (const srcObj of srcVal.objs) {
        const prefix = `${srcObj}\0`;
        const entries = Array.from(propSlots.entries());
        for (const [k, v] of entries) {
          if (k.startsWith(prefix)) {
            const propName = k.slice(prefix.length);
            if (mergeSlot(getPropSlot(sp.dst, propName), v)) changed = true;
          }
        }
      }
    }

    for (const sp of arrSpreads) {
      const srcVal = evalSource(sp.src);
      for (const srcObj of srcVal.objs) {
        const elem = arrElemSlots.get(srcObj);
        if (elem && mergeSlot(getArrElemSlot(sp.dst), elem)) changed = true;
      }
    }

    for (const inh of classInherits) {
      const supVal = evalSource(inh.superExpr);
      let supIsGrpc = supVal.grpc.has("ctor");
      if (!supIsGrpc) {
        for (const baseCls of supVal.classes) {
          if (grpcClientSubclasses.has(baseCls)) {
            supIsGrpc = true;
            break;
          }
        }
      }
      if (supIsGrpc) {
        if (!grpcClientSubclasses.has(inh.derived)) {
          grpcClientSubclasses.add(inh.derived);
          changed = true;
        }
        if (!classSuperIsGrpc.has(inh.derived)) {
          classSuperIsGrpc.add(inh.derived);
          changed = true;
        }
      }
      for (const baseCls of supVal.classes) {
        let superSet = classSuperClasses.get(inh.derived);
        if (!superSet) {
          superSet = new Set();
          classSuperClasses.set(inh.derived, superSet);
        }
        if (!superSet.has(baseCls)) {
          superSet.add(baseCls);
          changed = true;
        }
        for (const prefix of [`cls_inst:${baseCls}\0`, `cls_stat:${baseCls}\0`]) {
          const dstObj = prefix.startsWith("cls_inst:")
            ? `cls_inst:${inh.derived}`
            : `cls_stat:${inh.derived}`;
          const entries = Array.from(propSlots.entries());
          for (const [k, v] of entries) {
            if (k.startsWith(prefix)) {
              const propName = k.slice(prefix.length);
              if (mergeSlot(getPropSlot(dstObj, propName), v)) changed = true;
            }
          }
        }
      }
    }

    for (const push of arrayPushFlows) {
      const baseVal = evalSource(push.arrBase);
      for (const obj of baseVal.objs) {
        if (!obj.startsWith("arr:")) continue;
        for (const arg of push.args) {
          if (mergeSlot(getArrElemSlot(obj), evalSource(arg))) changed = true;
        }
      }
    }

    for (const each of arrayEachFlows) {
      const baseVal = evalSource(each.arrBase);
      const cbVal = evalSource(each.cbExpr);
      for (const obj of baseVal.objs) {
        if (!obj.startsWith("arr:")) continue;
        const elem = arrElemSlots.get(obj);
        if (!elem) continue;
        for (const fn of cbVal.fns) {
          const param0 = fnParams.get(fn)?.get(0);
          if (param0?.type === "Identifier") {
            const pSym = nodeToSym.get(param0);
            if (pSym !== undefined && mergeSlot(getSymSlot(pSym), elem)) changed = true;
          }
        }
      }
    }

    for (const call of callArgFlows) {
      const cVal = evalSource(call.calleeExpr);
      const targetFns: FnId[] = [];
      if (call.isNew) {
        for (const cls of cVal.classes) {
          const ctor = classCtors.get(cls);
          if (ctor !== undefined) targetFns.push(ctor);
        }
      } else {
        for (const fn of cVal.fns) targetFns.push(fn);
      }
      for (const fn of targetFns) {
        const params = fnParams.get(fn);
        if (!params) continue;
        for (let i = 0; i < call.args.length; i++) {
          const paramPat = params.get(i);
          if (!paramPat) continue;
          const argVal = evalSource(call.args[i]!);
          if (paramPat.type === "Identifier") {
            const pSym = nodeToSym.get(paramPat);
            if (pSym !== undefined && mergeSlot(getSymSlot(pSym), argVal)) changed = true;
          } else if (
            paramPat.type === "AssignmentPattern" &&
            (paramPat.left as AstNode)?.type === "Identifier"
          ) {
            const pSym = nodeToSym.get(paramPat.left as AstNode);
            if (pSym !== undefined && mergeSlot(getSymSlot(pSym), argVal)) changed = true;
          }
        }
      }
    }

    if (!changed) break;
  }

  function slotHasNonGrpc(val: SlotVal): boolean {
    if (val.hasNonGrpc) return true;
    for (const cls of val.instances) {
      if (!grpcClientSubclasses.has(cls) || ambiguousGrpcSubclasses.has(cls)) {
        return true;
      }
    }
    for (const cls of val.classes) {
      if (!grpcClientSubclasses.has(cls) || ambiguousGrpcSubclasses.has(cls)) {
        return true;
      }
    }
    return false;
  }

  for (let iter = 0; iter < 64; iter++) {
    let changed = false;
    for (const inh of classInherits) {
      if (grpcClientSubclasses.has(inh.derived) && !ambiguousGrpcSubclasses.has(inh.derived)) {
        const supVal = evalSource(inh.superExpr);
        if (slotHasNonGrpc(supVal)) {
          ambiguousGrpcSubclasses.add(inh.derived);
          changed = true;
        }
      }
    }
    if (!changed) break;
  }

  // --- Pass 4: Escape detection ---
  function containsGrpcDeep(val: SlotVal): boolean {
    if (hasEscapableGrpcKind(val.grpc)) return true;
    const visitedObjs = new Set<ObjKey>();
    const visitedFns = new Set<FnId>();
    const queueObjs = [...val.objs];
    const queueFns = [...val.fns];

    while (queueObjs.length > 0 || queueFns.length > 0) {
      const obj = queueObjs.pop();
      if (obj !== undefined) {
        if (visitedObjs.has(obj)) continue;
        visitedObjs.add(obj);
        const elem = arrElemSlots.get(obj);
        if (elem) {
          if (hasEscapableGrpcKind(elem.grpc)) return true;
          for (const o of elem.objs) if (!visitedObjs.has(o)) queueObjs.push(o);
          for (const f of elem.fns) if (!visitedFns.has(f)) queueFns.push(f);
        }
        const prefix = `${obj}\0`;
        for (const [k, v] of propSlots) {
          if (!k.startsWith(prefix)) continue;
          if (hasEscapableGrpcKind(v.grpc)) return true;
          for (const o of v.objs) if (!visitedObjs.has(o)) queueObjs.push(o);
          for (const f of v.fns) if (!visitedFns.has(f)) queueFns.push(f);
        }
        continue;
      }
      const fn = queueFns.pop();
      if (fn !== undefined) {
        if (visitedFns.has(fn)) continue;
        visitedFns.add(fn);
        const ret = fnRetSlots.get(fn);
        if (ret) {
          if (hasEscapableGrpcKind(ret.grpc)) return true;
          for (const o of ret.objs) if (!visitedObjs.has(o)) queueObjs.push(o);
          for (const f of ret.fns) if (!visitedFns.has(f)) queueFns.push(f);
        }
      }
    }
    return false;
  }

  function isBenignCallee(callNode: AstNode, calleeNode: AstNode): boolean {
    if (calleeNode.type === "Identifier" && typeof calleeNode.name === "string") {
      const sym = nodeToSym.get(calleeNode);
      if (sym !== undefined) return benignCalleeSyms.has(sym);
      return BENIGN_GLOBAL_CALLEES.has(calleeNode.name);
    }
    if (calleeNode.type === "MemberExpression") {
      const obj = unwrapChain(calleeNode.object as AstNode | undefined);
      const prop = getStaticLiteralKey(
        calleeNode.property as AstNode | undefined,
        Boolean(calleeNode.computed),
      );
      if (obj?.type === "Identifier" && typeof obj.name === "string" && prop !== null) {
        const sym = nodeToSym.get(obj);
        if (sym !== undefined) {
          return benignK6NsSyms.has(sym) && prop === "check";
        }
        if (obj.name === "Object" && OBJECT_IDENTITY_METHODS.has(prop)) {
          const args = (callNode.arguments as AstNode[]) ?? [];
          return !args[0] || args[0].type !== "SpreadElement";
        }
        return BENIGN_MEMBER_CALLEES[obj.name]?.has(prop) ?? false;
      }
    }
    return false;
  }

  let grpcEscaped = false;
  for (const base of dynMemberBases) {
    const val = evalSource(base);
    if (val.grpc.has("ns") || val.grpc.has("ctor")) {
      grpcEscaped = true;
      break;
    }
  }
  if (!grpcEscaped) {
    for (const rhs of dynPropWrites) {
      if (containsGrpcDeep(evalSource(rhs))) {
        grpcEscaped = true;
        break;
      }
    }
  }
  if (!grpcEscaped) {
    for (const call of callArgFlows) {
      if (call.args.length === 0) continue;
      if (!call.args.some((arg) => containsGrpcDeep(evalSource(arg)))) continue;
      const cVal = evalSource(call.calleeExpr);
      const isPureStreamCtor =
        cVal.grpc.has("stream_ctor") && !slotHasNonGrpc(cVal) && !hasEscapableGrpcKind(cVal.grpc);
      const streamArgsSafe =
        isPureStreamCtor && !call.args.slice(1).some((arg) => containsGrpcDeep(evalSource(arg)));
      if (call.isNew) {
        if (cVal.grpc.has("ctor") || cVal.classes.size > 0 || streamArgsSafe) continue;
        grpcEscaped = true;
        break;
      }
      if (cVal.fns.size > 0 || isBenignCallee(call.callNode, call.calleeNode) || streamArgsSafe) {
        continue;
      }
      if (
        call.calleeNode.type === "MemberExpression" &&
        ["push", "unshift", "forEach", "map"].includes(
          getStaticLiteralKey(
            call.calleeNode.property as AstNode | undefined,
            Boolean(call.calleeNode.computed),
          ) ?? "",
        )
      ) {
        const arrVal = evalSource(exprToSource(call.calleeNode.object as AstNode | undefined));
        if ([...arrVal.objs].some((o) => o.startsWith("arr:"))) continue;
      }
      grpcEscaped = true;
      break;
    }
  }

  function evalWithContext(raw: AstNode | null | undefined, thisCtx: ThisContext): SlotVal {
    thisStack.push(thisCtx);
    try {
      return evalSource(exprToSource(raw));
    } finally {
      thisStack.pop();
    }
  }

  function isKnownNonGrpcReceiver(obj: AstNode | null, objVal: SlotVal): boolean {
    if (!obj) return false;
    if (obj.type === "Identifier") {
      const sym = nodeToSym.get(obj);
      if (sym !== undefined && nonGrpcNamespaceSyms.has(sym)) return true;
      if (sym === undefined && (obj.name === "http" || obj.name === "ws")) return true;
    }
    return !objVal.unresolved && slotHasNonGrpc(objVal) && objVal.grpc.size === 0;
  }

  function classifyCall(callNode: AstNode, scope: Scope): GrpcCallClassification {
    const callee = unwrapChain(callNode.callee as AstNode | undefined);
    if (!callee) return { kind: "none" };
    const thisCtx = callNodeThisCtx.get(callNode) ?? { kind: "unknown" };

    if (callee.type === "MemberExpression") {
      const obj = unwrapChain(callee.object as AstNode | undefined);
      const objVal = evalWithContext(obj, thisCtx);
      const staticProp = getStaticLiteralKey(
        callee.property as AstNode | undefined,
        Boolean(callee.computed),
      );
      const propName = staticProp ?? (callee.computed ? getMemberKey(callee, scope, env, 0) : null);

      for (const gk of objVal.grpc) {
        if (gk.startsWith("method:")) {
          const methodName = gk.slice("method:".length);
          if (propName === null || FUNCTION_INVOKE_METHODS.has(propName)) {
            return {
              kind: "unsupported",
              message: `Unsupported indirect invocation of k6/net/grpc Client.${methodName}() via .${propName ?? "[dynamic]"}(); call client.${methodName}() directly`,
              couldBeLoad: methodName === "load",
            };
          }
        }
      }

      if (objVal.grpc.has("client")) {
        if (propName === null) {
          return {
            kind: "unsupported",
            message:
              "Unsupported dynamic method call on k6/net/grpc Client; use static connect(), invoke(), asyncInvoke(), close(), or load() calls",
            couldBeLoad: true,
          };
        }
        if (slotHasNonGrpc(objVal) && GRPC_CLIENT_METHODS.has(propName)) {
          return {
            kind: "unsupported",
            message: `Unsupported ambiguous k6/net/grpc Client receiver for .${propName}(); keep grpc.Client references separate from non-gRPC objects`,
            couldBeLoad: propName === "load",
          };
        }
        if (propName === "connect") return { kind: "connect" };
        if (propName === "load") return { kind: "load" };
        if (
          GRPC_CLIENT_METHODS.has(propName) ||
          propName === "healthCheck" ||
          propName === "loadProtoset"
        ) {
          return { kind: "other_client_method", method: propName };
        }
        return { kind: "none" };
      }

      if (
        grpcEscaped &&
        propName !== null &&
        GRPC_TARGETED_METHODS.has(propName) &&
        !isKnownNonGrpcReceiver(obj, objVal)
      ) {
        return {
          kind: "unsupported",
          message: `Unsupported indirect k6/net/grpc Client reference for .${propName}(): Havoc could not statically resolve the receiver; bind grpc.Client directly to a variable, object/class property, or factory function`,
          couldBeLoad: propName === "load",
        };
      }

      return { kind: "none" };
    }

    const calleeVal = evalWithContext(callee, thisCtx);
    for (const gk of calleeVal.grpc) {
      if (gk.startsWith("method:")) {
        const methodName = gk.slice("method:".length);
        if (slotHasNonGrpc(calleeVal)) {
          return {
            kind: "unsupported",
            message: `Unsupported ambiguous k6/net/grpc Client method binding for ${methodName}()`,
            couldBeLoad: methodName === "load",
          };
        }
        if (methodName === "connect") return { kind: "connect" };
        if (methodName === "load") return { kind: "load" };
        return { kind: "other_client_method", method: methodName };
      }
    }

    return { kind: "none" };
  }

  return {
    hasGrpcImport: true,
    classifyCall,
  };
}
