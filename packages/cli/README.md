# DriftHeal CLI

`driftheal` is a Node.js 26+ command line client for a DriftHeal Proxy instance. The CLI is a separate npm package; the application at the repository root remains private.

## Install from a checkout

```sh
pnpm run build:cli
npm install --global ./packages/cli
```

## Sign in

Create an API token in **Settings → API tokens**. The token is displayed only once. Then run:

```sh
driftheal auth login --api-url https://driftheal-proxy.onrender.com
```

The CLI asks for the token without echoing it. `DRIFTHEAL_API_TOKEN` can be used for non-interactive setup. Credentials are stored in `~/.config/driftheal/config.json` with mode `0600` on Unix. The file contains the raw token, so protect it like a password. `auth logout` removes the local file.

## Commands

```text
driftheal auth whoami [--json]
driftheal endpoints list|get <id>|create|update <id>|delete <id> [--data <json>]
driftheal events list [--endpointId <id>] [--status <status>] [--limit <n>]
driftheal events get <id>
driftheal events replay <id>
driftheal rules list
driftheal rules test <id> --data <json>
driftheal rules approve|reject <id>
driftheal schema infer <endpoint-id> --data '{"samples":[...]}'
driftheal schema validate --data '{"schema":{},"payload":{}}'
```

`--json` emits stable English JSON keys. `--lang` accepts `en`, `de`, `pt-BR`, `ja`, `fr`, or `es`; otherwise the system locale is used. `--no-color` is accepted for scripts and pipes. Exit codes are `0` for success, `1` for invalid schema input, `2` for command/configuration errors, `3` for authentication errors, and `4` for API errors.

For a tunnel, create an endpoint with delivery mode CLI tunnel, create an API token with the tunnels:open scope, sign in, and run driftheal tunnel open <endpoint-id> --target http://127.0.0.1:8080/hooks on a machine that can reach the local service. The target must use HTTP or HTTPS with localhost, 127.0.0.1, or [::1]. The CLI connects to the DriftHeal server over WSS, forwards payloads to that exact local URL, reconnects when the tunnel session expires, and never accepts a destination URL from a webhook payload.
