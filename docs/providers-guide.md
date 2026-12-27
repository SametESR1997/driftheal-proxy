# Provider Verification Guide (Live Render HTTPS)

Use your live Render URL (`https://driftheal-proxy.onrender.com`, or your own host URL when self-hosting) to connect and verify each webhook provider. Never paste API keys, signing secrets, or database URLs into chat or Git.

## 1. Custom JSON

1. Open the DriftHeal dashboard and go to **Endpoints**.
2. Create a **Custom JSON** endpoint:
   - **Target URL**: `https://httpbin.org/post` (or your real destination URL)
   - **Verification secret**: a strong random string
3. Copy the generated proxy URL (`/w/<endpoint-id>`).
4. Under **Suggest Golden Schema**, paste `{"id":"ord_1","totalAmount":42}`, click **Suggest schema**, then **Approve schema**.
5. Send a drifted payload:

```bash
curl -X POST "https://driftheal-proxy.onrender.com/w/<endpoint-id>" \
  -H "Content-Type: application/json" \
  -H "X-Webhook-Secret: <your-secret>" \
  -d '{"id":"ord_2","total_amount":99}'
```

6. Open **Events** (`drift_detected`), go to **Rules** to test and approve the rule, then click **Replay** on the event and verify it becomes `delivered`.

## 2. Stripe (Test Mode)

1. In DriftHeal, create a **Stripe** endpoint with your Stripe webhook signing secret (`whsec_...`).
2. In Stripe Dashboard → **Developers → Webhooks** (Test mode), add your DriftHeal proxy URL.
3. Subscribe to `payment_intent.succeeded` and send a test event.
4. DriftHeal verifies `Stripe-Signature` (`v1` HMAC-SHA256 over `timestamp.rawBody`, ignores `v0`, enforces 300 s tolerance) before parsing JSON.

## 3. Shopify

1. In DriftHeal, create a **Shopify** endpoint with your Shopify app client secret.
2. Point your Shopify webhook topic (e.g., `orders/create`) to the DriftHeal proxy URL.
3. Trigger a test notification in Shopify Admin.
4. DriftHeal verifies `X-Shopify-Hmac-SHA256` (base64 HMAC-SHA256 over exact raw bytes) and returns `202` quickly before delivering asynchronously.

## 4. Standard Webhooks

Choose exactly one algorithm for each endpoint: HMAC-SHA256 `v1` using `whsec_...`, or Ed25519 `v2a` using `whpk_...` and the sender-assigned endpoint ID. During rotation, set the current and previous key from the same algorithm; a `v2a` endpoint rejects `v1` signatures and vice versa. Keep the sender's signing key and endpoint ID in its provider configuration, not in the payload.

DriftHeal verifies `webhook-id`, the Unix-seconds `webhook-timestamp`, and `webhook-signature` over the exact body bytes before parsing. `webhook-id` becomes the endpoint-scoped idempotency key. Reusing it with a different body returns `409 idempotency_conflict`.

## 5. n8n

## 4. n8n

1. Create an **n8n** endpoint in DriftHeal with a shared secret.
2. In your n8n **HTTP Request** node, set **Method** to `POST`, **URL** to the DriftHeal proxy URL, and configure **Header Auth** (`X-Webhook-Secret`) or **Bearer Auth**.
3. Send JSON body with a stable `id` field so retries deduplicate cleanly.

## 6. Make

1. Create a **Make** endpoint in DriftHeal.
2. In Make's HTTP module, store the **exact** header value (including any `Bearer ` prefix) in an **API key** keychain entry placed **In the header**.
3. Remember: Make static credentials authenticate the sender, not the payload body — always include an `id` field for idempotency.

## 7. Zapier (Webhooks by Zapier)

1. Create a **Zapier** endpoint in DriftHeal (shared secret header or Basic Auth).
2. In the Zap action, set **Headers → `X-Webhook-Secret`** to match your secret, or use **Basic Auth** formatted as `username|password` (pipe separator).
3. Include a unique `id` field in the Zap payload for deduplication.

## Optional: Telegram Drift Alerts & Safe Approval

Set these environment variables in Render to receive masked alerts with inline **Approve** / **Reject** buttons:

- `TELEGRAM_BOT_TOKEN`
- `TELEGRAM_CHAT_ID`
- `TELEGRAM_WEBHOOK_SECRET` (random string verified via `X-Telegram-Bot-Api-Secret-Token`)
- `PUBLIC_BASE_URL` (your Render URL)

Register your webhook with Telegram:

```bash
curl -X POST "https://api.telegram.org/bot<BOT_TOKEN>/setWebhook" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://driftheal-proxy.onrender.com/webhooks/telegram","secret_token":"<TELEGRAM_WEBHOOK_SECRET>"}'
```

## Optional: AI Drift Suggestions (Safe Mode)

Set these environment variables in Render to enable AI-proposed JSONata rules (masked payloads only, always sandbox-tested and saved as `proposed`):

- `AI_API_URL` (OpenAI-compatible `/v1/chat/completions` endpoint)
- `AI_API_KEY`
- `AI_MODEL`
