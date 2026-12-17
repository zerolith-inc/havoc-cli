import * as acorn from "acorn";
import { transform } from "sucrase";
import * as Result from "effect/Result";
import { type AstNode } from "./scope.js";

const ENGINE_MODULES = new Set([
  "k6",
  "k6/http",
  "k6/metrics",
  "k6/data",
  "k6/encoding",
  "k6/crypto",
  "k6/execution",
  "k6/net/grpc",
  "k6/timers",
  "k6/ws",
  "k6/websockets",
  "__user_script__.js",
]);

function syntaxError(language: string, err: unknown): string {
  return language + " syntax error: " + (err instanceof Error ? err.message : String(err));
}

export function parseScript(script: string, scriptName = "script.ts") {
  return Result.gen(function* () {
    const isJavaScript = /\.m?js$/i.test(scriptName);
    const transpiledJs = yield* Result.try({
      try: () =>
        isJavaScript
          ? script
          : transform(script, { transforms: ["typescript"], disableESTransforms: true }).code,
      catch: (err) => syntaxError("TypeScript", err),
    });
    const ast = yield* Result.try({
      try: () =>
        acorn.parse(transpiledJs, {
          ecmaVersion: "latest",
          sourceType: "module",
        }),
      catch: (err) => syntaxError("JavaScript", err),
    });
    for (const statement of ast.body) {
      if (!("source" in statement)) continue;
      const moduleName = statement.source?.value;
      if (typeof moduleName === "string" && !ENGINE_MODULES.has(moduleName)) {
        return yield* Result.fail(`Unsupported module ${JSON.stringify(moduleName)}`);
      }
    }
    return { transpiledJs, ast: ast as unknown as AstNode };
  });
}
