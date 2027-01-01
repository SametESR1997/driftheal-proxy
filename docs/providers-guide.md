# Provider Setup and Verification Guide

Use the public HTTPS URL of your DriftHeal Proxy instance, or your own self-hosted instance. Never paste API keys, signing secrets, or database URLs into chat or commit them to Git.

## 1. Custom JSON

1. In **Endpoints**, create a Custom JSON endpoint.
2. Set a destination URL and a strong verification secret.
3. Copy the endpoint's `/w/<endpoint-id>` proxy URL.
4. Infer and approve a Golden Schema from a representative payload.
5. Send a signed request:

```bash
curl -X POST "https://driftheal-proxy.onrender.com/w/<endpoint-id>" \
  -H "Content-Type: application/json" \
  -H "X-Webhook-Secret: <your-secret>" \
  -d '{"id":"ord_2","total_amount":99}'
```

6. Review `drift_detected` events, test and approve an appropriate rule, then replay the event.

## 2. Stripe (test mode)

1. Create a Stripe endpoint using its webhook signing secret (`whsec_...`).
2. Add the DriftHeal proxy URL in Stripe's **Developers → Webhooks** settings.
3. Subscribe to the event types you need and send a test event.
4. DriftHeal verifies Stripe's `v1` HMAC-SHA256 over `timestamp.rawBody` with a 300-second tolerance before parsing the body. Previous signing keys can be used during key rotation.

## 3. Shopify

1. Create a Shopify endpoint using the app client secret.
2. Set the webhook topic destination to the DriftHeal proxy URL.
3. Trigger a test notification from Shopify Admin.
4. DriftHeal checks `X-Shopify-Hmac-SHA256` (base64 HMAC-SHA256 over the exact request bytes) and returns `202` after the event is durable.

## 4. Standard Webhooks

Choose exactly one verification algorithm for each endpoint: HMAC-SHA256 `v1` (`whsec_...`) or Ed25519 `v2a` (`whpk_...`) with the sender's endpoint ID. A `v2a` endpoint rejects `v1` signatures and vice versa. During key rotation, the current and previous keys must use the same algorithm.

DriftHeal verifies `webhook-id`, Unix-seconds `webhook-timestamp`, and `webhook-signature` over exact body bytes. `webhook-id` is the endpoint-scoped idempotency key. Reusing it with different raw bytes returns `409 idempotency_conflict`.

## 5. n8n

1. Create an n8n endpoint with a shared secret.
2. Configure an HTTP Request node with `POST`, the DriftHeal proxy URL, JSON body, and either `X-Webhook-Secret` or Bearer Auth.
3. Include a stable event ID when the sender supports it so retries can deduplicate.

## 6. Make

1. Create a Make endpoint.
2. In the HTTP module, store the exact secret/header value (including `Bearer ` when used) in a keychain entry configured **In the header**.
3. Keep a stable event identifier in the payload for idempotency.

## 7. Zapier

1. Create a Zapier endpoint with a shared secret header or Basic Auth.
2. Set `X-Webhook-Secret`, or configure Basic Auth using the username and password values.
3. Include a unique event identifier when possible.

## 8. CLI tunnel to a local service

1. Create an endpoint with delivery target kind **CLI tunnel**.
2. Create a scoped API token that includes `tunnels:open`.
3. Install/build the CLI as described in [packages/cli/README.md](../packages/cli/README.md).
4. Run the CLI on a machine that can reach the local service:

```bash
driftheal auth login --api-url https://driftheal-proxy.onrender.com
driftheal tunnel open <endpoint-id> --target http://127.0.0.1:8080/hooks
```

The CLI uses WSS to connect outward to that public DriftHeal instance. It forwards events only to the exact loopback URL supplied on the command line. The webhook sender cannot supply the local target. If the connection drops, the durable worker lease and retry policy handle recovery.

## Optional Telegram drift alerts and approvals

Set `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `TELEGRAM_WEBHOOK_SECRET`, `TELEGRAM_OWNER_ID`, and `PUBLIC_BASE_URL`. `TELEGRAM_OWNER_ID` scopes alerts and approval callbacks to one account. Register the callback URL with Telegram:

```bash
curl -X POST "https://api.telegram.org/bot<BOT_TOKEN>/setWebhook" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://driftheal-proxy.onrender.com/webhooks/telegram","secret_token":"<TELEGRAM_WEBHOOK_SECRET>"}'
```

Telegram messages contain masked drift information. They are not translated outside the six supported product locales.

## Optional AI drift suggestions

Set `AI_API_URL`, `AI_API_KEY`, and `AI_MODEL` for an OpenAI-compatible endpoint. DriftHeal sends masked data, checks the generated rule in the bounded JSONata worker pool, and saves successful suggestions as proposals for human review. AI rules are not auto-approved.

## Optional Turnstile and password reset email

- `TURNSTILE_SITE_KEY` and `TURNSTILE_SECRET_KEY` enable Cloudflare verification on registration, login, and forgot-password requests. Verification fails closed on missing or unverifiable tokens.
- `BREVO_API_KEY`, `BREVO_TEMPLATE_ID`, `MAIL_FROM_EMAIL`, and `MAIL_FROM_NAME` enable password-reset delivery. Email content remains English. If using a configured Brevo template, update it separately using [`brevo-password-reset-template.html`](brevo-password-reset-template.html).
