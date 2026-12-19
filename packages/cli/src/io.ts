export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
}

export const defaultIo: CliIo = {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
};

export function printUsage(io: CliIo): void {
  io.stdout(
    [
      "Usage: havoc <command> [options]",
      "",
      "Commands:",
      "  login [--no-browser] [--api-url URL] [--json]",
      "  logout [--api-url URL] [--json]",
      "  check <script.js|ts> [--vus N] [--duration 30s] [--env K=V] [--json]",
      "  run <script.js|ts> [--vus N] [--duration 30s] [--region REG] [--env K=V] [--watch|--no-watch] [--json]",
      "  domains list | add <host> | verify <host> [--method dns_txt|http_well_known|http_header]",
      "  keys list | create <name> [--expires-days N] | revoke <id>",
      "  mcp",
      "",
      "Authentication:",
      "  Run 'havoc login' to authenticate in your browser via OAuth device flow.",
      "  For CI or non-interactive use, pass --api-key or set HAVOC_API_KEY (overrides stored login).",
      "  'havoc check' requires no credentials and downloads any jslib.k6.io imports.",
      "",
    ].join("\n"),
  );
}
