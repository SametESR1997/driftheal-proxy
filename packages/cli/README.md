# DriftHeal CLI

`driftheal` is the Node.js 26+ command-line client for a DriftHeal Proxy instance. It is a separately buildable package in this repository and uses the public JSON API. The root application remains private.

## Build and install from this repository

```bash
pnpm install --frozen-lockfile
pnpm run build:cli
npm install --global ./packages/cli
```

## Authentication

Create an API token in **Settings → API tokens** and grant only the scopes required by your commands. The raw token is shown once. Sign in interactively:

```bash
driftheal auth login --api-url https://driftheal-proxy.onrender.com
```

The token prompt does not echo input. For automation, set `DRIFTHEAL_API_TOKEN` in the process environment. Interactive credentials are stored in `~/.config/driftheal/config.json`; on Unix the file is created with mode `0600`. It contains the raw API token, so protect it like a password. `driftheal auth logout` removes the local credentials file.

## Commands

```text
driftheal auth login|logout|whoami

driftheal endpoints list|get <id>|create|update <id>|delete <id> [--data <json>]
driftheal events list [--endpointId <id>] [--status <status>] [--limit <n>]
driftheal events get <id>
driftheal events replay <id>
driftheal rules list

driftheal rules test <id> --data <json>
driftheal rules approve|reject <id>
driftheal rules revoke <id>
driftheal schema infer <endpoint-id> --data '{"samples":[...]}'
driftheal schema validate --data '{"schema":{},"payload":{}}'
driftheal tunnel open <endpoint-id> --target http://127.0.0.1:8080/path
```

Use `--api-url URL` to select a server, `--data JSON` for command input, `--json` for stable English JSON fields, and `--no-color` for scripts and pipes. `--lang` accepts `en`, `de`, `pt-BR`, `ja`, `fr`, or `es`; without it the CLI uses the system locale with English fallback.

Exit codes are `0` for success, `1` for invalid schema input, `2` for command/configuration errors, `3` for authentication errors, and `4` for API errors.

## Local WSS tunnel

Create an endpoint configured for CLI tunnel delivery and an API token with the `tunnels:open` scope. On the machine running the local handler:

```bash
driftheal auth login --api-url https://driftheal-proxy.onrender.com
driftheal tunnel open <endpoint-id> --target http://127.0.0.1:8080/hooks
```

The CLI opens WSS to that public DriftHeal instance. The target must be HTTP or HTTPS on `localhost`, `127.0.0.1`, or `[::1]`. Webhook payloads cannot change the target. The session expires after one hour; the CLI handles reconnect attempts while the command remains running. The server's normal durable queue, lease, retry, and dead-letter behavior applies when a connection is unavailable.

See the [provider guide](../../docs/providers-guide.md#8-cli-tunnel-to-a-local-service) for endpoint setup and the [architecture guide](../../docs/architecture.md#cli-and-tunnel-boundaries) for the security boundary.
