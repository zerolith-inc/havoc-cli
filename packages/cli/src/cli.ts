import { CLI_EXIT_UNVERIFIED_DOMAIN_CAP } from "@charpy/contracts";
import { Effect, type Cause } from "effect";
import { loginCommand, logoutCommand } from "./auth.js";
import { domainsCommand } from "./domains.js";
import { HavocClientError } from "./errors.js";
import { parseCliFlags, resolveClientConfig } from "./flags.js";
import { defaultIo, printUsage, type CliIo } from "./io.js";
import { keysCommand } from "./keys.js";
import { runLocalStdioMcpProxy } from "./mcp-stdio.js";
import { scriptCommand } from "./script.js";

export type { CliIo } from "./io.js";
export { exitCodeForRun, type RunExitInput } from "./run.js";

function dispatch(argv: readonly string[], io: CliIo) {
  return Effect.gen(function* () {
    const flags = yield* Effect.try(() => parseCliFlags(argv));
    const cmd = flags.positionals[0];
    if (!cmd || flags.help) {
      printUsage(io);
      return flags.help ? 0 : 1;
    }
    switch (cmd) {
      case "login":
        return yield* loginCommand(flags, io);
      case "logout":
        return yield* logoutCommand(flags, io);
      case "check":
      case "run":
        return yield* scriptCommand(cmd, flags, io);
      case "domains":
        return yield* domainsCommand(flags, io);
      case "keys":
        return yield* keysCommand(flags, io);
      case "mcp": {
        const config = yield* resolveClientConfig(flags);
        yield* Effect.tryPromise(() => runLocalStdioMcpProxy(config));
        return 0;
      }
      default:
        io.stderr(`Unknown command '${cmd}'. Run 'havoc --help' for usage.\n`);
        return 1;
    }
  });
}

function reportFailure(error: HavocClientError | Cause.UnknownError, io: CliIo): number {
  if (error instanceof HavocClientError) {
    io.stderr(`Error [${error.code}]: ${error.message}\n`);
    return error.code === "unverified_domain_cap_exceeded" ? CLI_EXIT_UNVERIFIED_DOMAIN_CAP : 1;
  }
  const cause = error.cause;
  io.stderr(`Error: ${cause instanceof Error ? cause.message : String(cause)}\n`);
  return 1;
}

export function runCli(argv: readonly string[], io: CliIo = defaultIo): Promise<number> {
  return Effect.runPromise(
    dispatch(argv, io).pipe(
      Effect.match({
        onSuccess: (code) => code,
        onFailure: (error) => reportFailure(error, io),
      }),
    ),
  );
}
