import { DomainVerificationMethodSchema } from "@charpy/contracts";
import { Effect } from "effect";
import { apiAddDomain, apiListDomains, apiVerifyDomain } from "./client.js";
import { resolveClientConfig, type ParsedFlags } from "./flags.js";
import type { CliIo } from "./io.js";

export function domainsCommand(flags: ParsedFlags, io: CliIo) {
  return Effect.gen(function* () {
    const sub = flags.positionals[1] ?? "list";
    const config = yield* resolveClientConfig(flags);

    if (sub === "list") {
      const { domains } = yield* apiListDomains(config);
      if (flags.json) {
        io.stdout(`${JSON.stringify({ domains }, null, 2)}\n`);
        return 0;
      }
      if (domains.length === 0) {
        io.stdout("No domains registered.\n");
        return 0;
      }
      for (const d of domains) {
        io.stdout(`${d.hostname.padEnd(30)} ${d.status.padEnd(10)} ${d.verificationToken}\n`);
      }
      return 0;
    }

    if (sub === "add") {
      const host = flags.positionals[2];
      if (!host) {
        io.stderr("Error: Provide a hostname: havoc domains add <hostname>\n");
        return 1;
      }
      const dom = yield* apiAddDomain(config, host);
      if (flags.json) {
        io.stdout(`${JSON.stringify(dom, null, 2)}\n`);
        return 0;
      }
      io.stdout(
        [
          `Domain: ${dom.hostname} (${dom.status})`,
          `Token:  ${dom.verificationToken}`,
          `  1) DNS TXT:     ${dom.instructions.dnsTxtHost} -> ${dom.instructions.dnsTxtValue}`,
          `  2) Well-Known:  ${dom.instructions.wellKnownUrl}`,
          `  3) HTTP Header: ${dom.instructions.headerName}: ${dom.instructions.headerValue}`,
          `Then run: havoc domains verify ${dom.hostname}`,
          "",
        ].join("\n"),
      );
      return 0;
    }

    if (sub === "verify") {
      const host = flags.positionals[2];
      if (!host) {
        io.stderr("Error: Provide a hostname or domain ID: havoc domains verify <hostname>\n");
        return 1;
      }
      let parsedMethod: ReturnType<typeof DomainVerificationMethodSchema.parse> | undefined;
      if (flags.method !== undefined) {
        const methodRes = DomainVerificationMethodSchema.safeParse(flags.method);
        if (!methodRes.success) {
          io.stderr(
            `Error: Invalid --method '${flags.method}'. Expected dns_txt, http_well_known, or http_header.\n`,
          );
          return 1;
        }
        parsedMethod = methodRes.data;
      }
      const verified = yield* apiVerifyDomain(config, host, parsedMethod);
      if (flags.json) {
        io.stdout(`${JSON.stringify(verified, null, 2)}\n`);
        return 0;
      }
      io.stdout(
        `Domain ${verified.hostname} is ${verified.status} (method: ${verified.verifiedMethod ?? "n/a"}).\n`,
      );
      return 0;
    }

    io.stderr(`Unknown domains subcommand '${sub}'. Use list, add, or verify.\n`);
    return 1;
  });
}
