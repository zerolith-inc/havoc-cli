import { Effect } from "effect";
import { apiCreateKey, apiListKeys, apiRevokeKey } from "./client.js";
import { resolveClientConfig, type ParsedFlags } from "./flags.js";
import type { CliIo } from "./io.js";

export function keysCommand(flags: ParsedFlags, io: CliIo) {
  return Effect.gen(function* () {
    const sub = flags.positionals[1] ?? "list";
    const config = yield* resolveClientConfig(flags);

    if (sub === "list") {
      const { keys } = yield* apiListKeys(config);
      if (flags.json) {
        io.stdout(`${JSON.stringify({ keys }, null, 2)}\n`);
        return 0;
      }
      for (const k of keys) {
        io.stdout(`${k.id.padEnd(24)} ${k.name.padEnd(20)} ${k.start}... (${k.createdAt})\n`);
      }
      return 0;
    }

    if (sub === "create") {
      const name = flags.positionals[2];
      if (!name) {
        io.stderr("Error: Provide a key name: havoc keys create <name>\n");
        return 1;
      }
      const created = yield* apiCreateKey(config, {
        name,
        expiresInDays: flags.expiresDays,
      });
      if (flags.json) {
        io.stdout(`${JSON.stringify(created, null, 2)}\n`);
        return 0;
      }
      io.stdout([`Created API key '${created.name}' (${created.id}):`, created.key, ""].join("\n"));
      return 0;
    }

    if (sub === "revoke") {
      const keyId = flags.positionals[2];
      if (!keyId) {
        io.stderr("Error: Provide a key ID: havoc keys revoke <id>\n");
        return 1;
      }
      yield* apiRevokeKey(config, keyId);
      if (flags.json) {
        io.stdout(`${JSON.stringify({ ok: true, id: keyId }, null, 2)}\n`);
        return 0;
      }
      io.stdout(`Revoked API key '${keyId}'.\n`);
      return 0;
    }

    io.stderr(`Unknown keys subcommand '${sub}'. Use list, create, or revoke.\n`);
    return 1;
  });
}
