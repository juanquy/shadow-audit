# ShadowAudit Cloudflare Worker License Issuer

Edge-native Stripe Webhook receiver and Ed25519 `SA2` license key issuer deployed to **`sai.freshbeats.ai`**.

---

## Features

- **Zero-Server Overhead**: Runs at Cloudflare Edge with global sub-10ms response times.
- **Collision-Proof Multi-Tenant Filter**: Checks Stripe Price IDs against the ShadowAudit whitelist; transactions for other products (like *Universal Data Refinery*) are ignored cleanly with `200 OK`.
- **Pure WebCrypto Ed25519**: Generates authentic `SA2.<b64_payload>.<signature>` licenses natively in V8 using `crypto.subtle`.
- **Automated Customer Emailing**: Integrates with Resend or Postmark to email the license key immediately upon checkout.

---

## 2-Minute Deployment

### Option 1: Via Cloudflare Dashboard (No Terminal Required)

1. Open [dash.cloudflare.com](https://dash.cloudflare.com).
2. Go to **Workers & Pages** > **Create application** > **Create Worker**.
3. Name it: `shadow-audit-license-issuer` and click **Deploy**.
4. Click **Edit code** and paste the entire contents of [`deploy/cloudflare/worker.js`](./worker.js). Click **Deploy**.
5. Go to **Settings** > **Triggers** > **Custom Domains**:
   - Click **Add Custom Domain** and enter: `sai.freshbeats.ai`.
6. Go to **Settings** > **Variables and Secrets**:
   - `VENDOR_ED25519_PRIVKEY` = base64 Ed25519 seed (**required**; vendor custody only, never commit)
   - `STRIPE_WEBHOOK_SECRET` = `whsec_<YOUR_SECRET>` (**required**; stored encrypted in Cloudflare Secrets)
   - `STRIPE_SECRET_KEY` = `sk_live_<YOUR_KEY>` (your Stripe secret key)
   - `RESEND_API_KEY` (optional) = `re_<YOUR_KEY>` (for automated emails)

> The Worker fails closed (HTTP 503) if `VENDOR_ED25519_PRIVKEY` or `STRIPE_WEBHOOK_SECRET` is missing.
> There is no built-in fallback signing key.

---

### Option 2: Via Wrangler CLI

```bash
cd deploy/cloudflare
npx wrangler deploy
```

Set your secrets via Wrangler:
```bash
npx wrangler secret put VENDOR_ED25519_PRIVKEY
npx wrangler secret put STRIPE_WEBHOOK_SECRET
npx wrangler secret put STRIPE_SECRET_KEY
```

---

## Testing Your Webhook

Send a health check:
```bash
curl https://sai.freshbeats.ai/health
```

Expected response:
```json
{
  "service": "ShadowAudit License Issuer",
  "status": "ONLINE",
  "domain": "sai.freshbeats.ai",
  "version": "2.0.0"
}
```
