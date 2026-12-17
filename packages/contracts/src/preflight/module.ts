import {
  type AstNode,
  type HttpMethodKind,
  ALL_HTTP_METHODS,
  collectMutatedIdentifiers,
  createScope,
  shadowIdentifier,
} from "./scope.js";
import { bindVariableDeclaration } from "./bindings.js";
import { analyzeGrpcBindings } from "./grpc-bindings.js";

export function readModule(ast: AstNode, env: Record<string, string>) {
  const mutated = collectMutatedIdentifiers(ast);
  const rootScope = createScope(null);
  rootScope.httpNamespaces.set("http", true);
  rootScope.wsNamespaces.set("ws", true);

  const body = (ast.body as AstNode[]) ?? [];
  let hasDefaultExport = false;
  let hasOptionsExport = false;
  let optionsExportNode: AstNode | null = null;

  for (const stmt of body) {
    if (stmt.type === "ImportDeclaration") {
      const source = stmt.source as AstNode | undefined;
      const moduleName =
        source?.type === "Literal" && typeof source.value === "string" ? source.value : "";
      for (const spec of (stmt.specifiers as AstNode[]) ?? []) {
        const local = spec.local as AstNode | undefined;
        if (!local || local.type !== "Identifier" || typeof local.name !== "string") continue;
        shadowIdentifier(rootScope, local.name);
        if (moduleName === "k6/http") {
          if (spec.type === "ImportDefaultSpecifier" || spec.type === "ImportNamespaceSpecifier") {
            rootScope.httpNamespaces.set(local.name, true);
          } else if (spec.type === "ImportSpecifier") {
            const imported = spec.imported as AstNode | undefined;
            const importedName =
              imported?.type === "Identifier"
                ? String(imported.name)
                : imported?.type === "Literal" && typeof imported.value === "string"
                  ? imported.value
                  : "";
            if (ALL_HTTP_METHODS.has(importedName)) {
              rootScope.httpMethods.set(local.name, importedName as HttpMethodKind);
            }
          }
        } else if (moduleName === "k6/ws") {
          if (spec.type === "ImportDefaultSpecifier" || spec.type === "ImportNamespaceSpecifier") {
            rootScope.wsNamespaces.set(local.name, true);
          } else if (spec.type === "ImportSpecifier") {
            const imported = spec.imported as AstNode | undefined;
            const importedName =
              imported?.type === "Identifier"
                ? String(imported.name)
                : imported?.type === "Literal" && typeof imported.value === "string"
                  ? imported.value
                  : "";
            if (importedName === "default") {
              rootScope.wsNamespaces.set(local.name, true);
            } else if (importedName === "connect") {
              rootScope.wsConnectNames.set(local.name, true);
            }
          }
        } else if (moduleName === "k6/net/grpc") {
          if (spec.type === "ImportDefaultSpecifier" || spec.type === "ImportNamespaceSpecifier") {
            rootScope.grpcNamespaces.set(local.name, true);
          } else if (spec.type === "ImportSpecifier") {
            const imported = spec.imported as AstNode | undefined;
            const importedName =
              imported?.type === "Identifier"
                ? String(imported.name)
                : imported?.type === "Literal" && typeof imported.value === "string"
                  ? imported.value
                  : "";
            if (importedName === "default") {
              rootScope.grpcNamespaces.set(local.name, true);
            }
          }
        } else if (moduleName === "k6/websockets") {
          if (spec.type === "ImportDefaultSpecifier" || spec.type === "ImportNamespaceSpecifier") {
            rootScope.webSocketNamespaces.set(local.name, true);
          } else if (spec.type === "ImportSpecifier") {
            const imported = spec.imported as AstNode | undefined;
            const importedName =
              imported?.type === "Identifier"
                ? String(imported.name)
                : imported?.type === "Literal" && typeof imported.value === "string"
                  ? imported.value
                  : "";
            if (importedName === "default") {
              rootScope.webSocketNamespaces.set(local.name, true);
            } else if (importedName === "WebSocket") {
              rootScope.webSocketConstructors.set(local.name, true);
            }
          }
        }
      }
    } else if (stmt.type === "VariableDeclaration") {
      bindVariableDeclaration(stmt, rootScope, env, mutated);
    } else if (stmt.type === "ExportDefaultDeclaration") {
      hasDefaultExport = true;
    } else if (stmt.type === "ExportNamedDeclaration") {
      const specs = (stmt.specifiers as AstNode[]) ?? [];
      for (const sp of specs) {
        const exported = sp.exported as AstNode | undefined;
        const exportedName =
          exported?.type === "Identifier"
            ? String(exported.name)
            : exported?.type === "Literal" && typeof exported.value === "string"
              ? exported.value
              : null;
        if (exportedName === "default") {
          hasDefaultExport = true;
        } else if (exportedName === "options") {
          hasOptionsExport = true;
          optionsExportNode = (sp.local as AstNode | undefined) ?? null;
        }
      }
      const decl = stmt.declaration as AstNode | null;
      if (decl?.type === "VariableDeclaration") {
        bindVariableDeclaration(decl, rootScope, env, mutated);
        for (const d of (decl.declarations as AstNode[]) ?? []) {
          const id = d.id as AstNode | undefined;
          if (id?.type === "Identifier" && id.name === "options") {
            hasOptionsExport = true;
            optionsExportNode = (d.init as AstNode | undefined) ?? null;
          }
        }
      }
    }
  }

  const grpcBindings = analyzeGrpcBindings(ast, env);

  return {
    ast,
    env,
    rootScope,
    body,
    mutated,
    hasDefaultExport,
    hasOptionsExport,
    optionsExportNode,
    grpcBindings,
  };
}
export type ScriptModule = ReturnType<typeof readModule>;
