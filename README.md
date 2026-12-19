# havoc-run

Command-line client (`havoc`) and local stdio MCP server for Havoc (`https://havoc.run`), a k6-compatible cloud load testing service.

## Install with Node.js 22 or newer

```sh
npm install -g havoc-run
```

## Sign in with OAuth

Sign in from your terminal using your browser:

```sh
havoc login
```

`havoc login` opens `https://havoc.run/device` with a one-time verification code and stores your session token per API origin in `~/.config/havoc/credentials.json` (`0600` permissions).

On SSH, containers, or headless environments, pass `--no-browser` (or run directly in a headless shell) to print the verification URL and code:

```sh
havoc login --no-browser
```

Revoke your CLI session and remove local credentials:

```sh
havoc logout
```

## Local preflight

Run `havoc check` without logging in or setting any credentials. It checks syntax, imports, target hostnames, unverified domain caps, and estimated cost locally without contacting test targets.

```sh
havoc check ./load-test.ts --json
```

Both `check` and `run` bundle relative `.js`, `.mjs`, `.ts` and `.json` imports. Local imports must stay inside the nearest directory containing `.git` or `package.json`, or the entry script directory if neither exists. gRPC `client.load()` paths remain relative to the entry script directory, including calls in imported helpers.

Scripts importing `https://jslib.k6.io/` require network access. Havoc downloads those modules during preflight. Other remote hosts, Node.js builtins and npm imports are unsupported. The bundled script must fit within 512 KiB.

## Commands

### Run a load test

Submit a k6 JavaScript or TypeScript file and stream 1 Hz telemetry:

```sh
havoc run ./load-test.ts --vus 250 --duration 2m
```

Exit codes match `k6` for CI pipelines:

- `0`: Run completed and all thresholds passed.
- `99`: Run completed and one or more thresholds failed.
- `108`: Unverified target domain cap (25 VUs / 60s) exceeded.
- `1`: Preflight error, authentication failure, or runtime error.

Pass `--json` to emit the final `TestRunRecord` JSON object to stdout.

### Manage verified domains

Unverified targets are capped at 25 VUs and 60 seconds. Verify ownership via DNS TXT (`_havoc-challenge.<hostname>`), `/.well-known/havoc-verify.txt`, or the `X-Havoc-Verify` response header to unlock up to 50,000 VUs:

```sh
havoc domains add api.example.com
havoc domains verify api.example.com
havoc domains list
```

### Manage API keys

```sh
havoc keys list
havoc keys create github-actions --expires-days 90
havoc keys revoke <key-id>
```

### Local stdio MCP server

After `havoc login`, forward local MCP tool calls over stdio to `https://api.havoc.run/mcp`:

```sh
havoc mcp
```

Configure in an MCP client:

```json
{
  "mcpServers": {
    "havoc": {
      "command": "havoc",
      "args": ["mcp"]
    }
  }
}
```

## CI and non-interactive authentication

For GitHub Actions or other non-interactive environments, create an API key with `havoc keys create <name>` (or at https://havoc.run/console/keys) and pass `--api-key` or set `HAVOC_API_KEY`:

```sh
export HAVOC_API_KEY="chp_live_..."
havoc run ./load-test.ts --json
```

Credential priority:

1. `--api-key <key>`
2. `HAVOC_API_KEY` environment variable
3. Stored OAuth session from `havoc login`

## License

MIT
