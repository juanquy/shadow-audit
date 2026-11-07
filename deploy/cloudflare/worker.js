// ==============================================================================
// ShadowAudit Cloudflare Worker - Stripe Webhook & Ed25519 License Issuer
// Domain: sai.freshbeats.ai
// ==============================================================================

// Whitelisted ShadowAudit Stripe Price IDs -> Seat & Tier Matrix
const SHADOW_AUDIT_PRICES = {
  "price_1UVchN2aItc9d3fF11u52LWV": { tier: "startup", seats: 25 },
  "price_1UVcia2aItc9d3fFVTV1g7F9": { tier: "growth", seats: 100 },
  "price_1UVcjP2aItc9d3fFkLozVGGL": { tier: "enterprise", seats: 500 },
};

// The Ed25519 signing key is supplied ONLY via the Worker secret VENDOR_ED25519_PRIVKEY.
// There is deliberately no fallback key: if the secret is missing, issuance fails closed.

// Constant-time string comparison to avoid timing side channels on signature checks.
function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// ------------------------------------------------------------------------------
// Helper: URL-safe Base64 Encoding
// ------------------------------------------------------------------------------
function base64UrlEncode(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function base64UrlDecode(str) {
  str = str.replace(/-/g, "+").replace(/_/g, "/");
  while (str.length % 4) str += "=";
  const binary = atob(str);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

// ------------------------------------------------------------------------------
// 1. Stripe Webhook Signature Verification (HMAC-SHA256)
// ------------------------------------------------------------------------------
async function verifyStripeSignature(rawBody, sigHeader, webhookSecret) {
  if (!sigHeader || !webhookSecret) return false;

  const parts = sigHeader.split(",").reduce((acc, item) => {
    const [k, v] = item.split("=");
    if (k && v) acc[k.trim()] = v.trim();
    return acc;
  }, {});

  const timestamp = parts["t"];
  const expectedSig = parts["v1"];
  if (!timestamp || !expectedSig) return false;

  // Protect against replay attacks (5 minute tolerance)
  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - parseInt(timestamp, 10)) > 300) return false;

  const encoder = new TextEncoder();
  const payloadToSign = encoder.encode(`${timestamp}.${rawBody}`);

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(webhookSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signatureBuffer = await crypto.subtle.sign("HMAC", key, payloadToSign);
  const hashArray = Array.from(new Uint8Array(signatureBuffer));
  const computedHex = hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");

  return timingSafeEqual(computedHex, expectedSig);
}

// ------------------------------------------------------------------------------
// 2. Ed25519 Asymmetric License Generation (SA2)
// ------------------------------------------------------------------------------
async function generateEd25519LicenseKey(companyName, tier, seats, expiresAtIso, privKeyB64) {
  const encoder = new TextEncoder();

  // Create license payload
  const companyBytes = encoder.encode(companyName);
  const companyHashBuf = await crypto.subtle.digest("SHA-256", companyBytes);
  const hashHex = Array.from(new Uint8Array(companyHashBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  const licId = `lic_${hashHex.slice(0, 12)}`;

  const payload = {
    company: companyName,
    exp: expiresAtIso,
    lic_id: licId,
    seats: seats,
    tier: tier,
  };

  const payloadJson = JSON.stringify(payload);
  const b64Payload = base64UrlEncode(encoder.encode(payloadJson));
  const messageToSign = encoder.encode(`SA2.${b64Payload}`);

  // Import raw 32-byte Ed25519 seed into PKCS#8 envelope
  if (!privKeyB64) {
    throw new Error("VENDOR_ED25519_PRIVKEY secret is not configured");
  }
  const rawSeed = base64UrlDecode(privKeyB64);
  const pkcs8Prefix = new Uint8Array([
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
    0x04, 0x22, 0x04, 0x20,
  ]);
  const pkcs8Bytes = new Uint8Array(pkcs8Prefix.length + rawSeed.length);
  pkcs8Bytes.set(pkcs8Prefix, 0);
  pkcs8Bytes.set(rawSeed, pkcs8Prefix.length);

  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    pkcs8Bytes,
    { name: "Ed25519" },
    false,
    ["sign"]
  );

  const sigBuffer = await crypto.subtle.sign({ name: "Ed25519" }, privateKey, messageToSign);
  const b64Signature = base64UrlEncode(sigBuffer);

  return `SA2.${b64Payload}.${b64Signature}`;
}

// ------------------------------------------------------------------------------
// 3. Worker Request Handler
// ------------------------------------------------------------------------------
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Health check endpoint
    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/health")) {
      return new Response(
        JSON.stringify({
          service: "ShadowAudit License Issuer",
          status: "ONLINE",
          domain: "sai.freshbeats.ai",
          version: "2.0.0",
        }),
        { headers: { "Content-Type": "application/json" } }
      );
    }

    // Stripe Webhook Endpoint
    if (request.method === "POST" && (url.pathname === "/api/stripe/webhook" || url.pathname === "/webhook")) {
      const rawBody = await request.text();
      const sigHeader = request.headers.get("Stripe-Signature");
      const webhookSecret = env.STRIPE_WEBHOOK_SECRET;

      // Fail closed: never process unsigned webhooks or issue with a missing signing key.
      if (!webhookSecret || !env.VENDOR_ED25519_PRIVKEY) {
        console.error("Worker misconfigured: STRIPE_WEBHOOK_SECRET or VENDOR_ED25519_PRIVKEY missing");
        return new Response(JSON.stringify({ error: "License issuer not configured" }), {
          status: 503,
          headers: { "Content-Type": "application/json" },
        });
      }

      // Verify Stripe signature
      const isValid = await verifyStripeSignature(rawBody, sigHeader, webhookSecret);
      if (!isValid) {
        return new Response(JSON.stringify({ error: "Invalid Stripe signature" }), {
          status: 400,
          headers: { "Content-Type": "application/json" },
        });
      }

      let event;
      try {
        event = JSON.parse(rawBody);
      } catch (err) {
        return new Response(JSON.stringify({ error: "Invalid JSON" }), { status: 400 });
      }

      // Handle checkout.session.completed or invoice.payment_succeeded
      if (event.type === "checkout.session.completed" || event.type === "invoice.payment_succeeded") {
        const obj = event.data.object;
        const customerEmail = obj.customer_details?.email || obj.customer_email || "customer@example.com";
        const companyName =
          obj.custom_fields?.find((f) => f.key === "company")?.text?.value ||
          obj.customer_details?.name ||
          obj.customer_name ||
          customerEmail.split("@")[1] ||
          "Enterprise Customer";

        // Query session or invoice line items to identify the purchased price_id
        let priceId = obj.metadata?.price_id || null;
        if (!priceId && obj.line_items && obj.line_items.data?.length > 0) {
          priceId = obj.line_items.data[0].price?.id;
        }
        if (!priceId && obj.lines && obj.lines.data?.length > 0) {
          priceId = obj.lines.data[0].price?.id || obj.lines.data[0].plan?.id;
        }

        // If line_items was not expanded on a checkout session, retrieve from Stripe API
        if (!priceId && event.type === "checkout.session.completed" && env.STRIPE_SECRET_KEY && obj.id) {
          try {
            const resp = await fetch(`https://api.stripe.com/v1/checkout/sessions/${obj.id}/line_items`, {
              headers: { Authorization: `Bearer ${env.STRIPE_SECRET_KEY}` },
            });
            if (resp.ok) {
              const items = await resp.json();
              priceId = items.data?.[0]?.price?.id;
            }
          } catch (e) {
            console.error("Failed to fetch session line items:", e);
          }
        }

        // Filter: Whitelist check
        const tierInfo = SHADOW_AUDIT_PRICES[priceId];
        if (!tierInfo) {
          // Non-ShadowAudit purchase (e.g. Universal Data Refinery) -> Ignore safely
          return new Response(
            JSON.stringify({
              status: "ignored",
              reason: "Price ID does not belong to ShadowAudit",
              priceId: priceId,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }

        // Calculate expiration date (35 days from now for 30-day renewal buffer)
        const expiryDate = new Date();
        expiryDate.setDate(expiryDate.getDate() + 35);
        const expiresAtIso = expiryDate.toISOString();

        // Generate Ed25519 SA2 License Key
        const licenseKey = await generateEd25519LicenseKey(
          companyName,
          tierInfo.tier,
          tierInfo.seats,
          expiresAtIso,
          env.VENDOR_ED25519_PRIVKEY
        );

        console.log(`[LICENSE ISSUED] Org: ${companyName} | Tier: ${tierInfo.tier} | Event: ${obj.id}`);

        // Store in Cloudflare KV if bound
        if (env.LICENSES_KV) {
          await env.LICENSES_KV.put(
            `license:${obj.id}`,
            JSON.stringify({
              company: companyName,
              email: customerEmail,
              tier: tierInfo.tier,
              seats: tierInfo.seats,
              expires_at: expiresAtIso,
              license_key: licenseKey,
              created_at: new Date().toISOString(),
            })
          );
        }

        // Send email via Resend if API key is present
        if (env.RESEND_API_KEY) {
          try {
            await fetch("https://api.resend.com/emails", {
              method: "POST",
              headers: {
                Authorization: `Bearer ${env.RESEND_API_KEY}`,
                "Content-Type": "application/json",
              },
              body: JSON.stringify({
                from: "ShadowAudit Security <licenses@freshbeats.ai>",
                to: [customerEmail],
                subject: `Your ShadowAudit ${tierInfo.tier.toUpperCase()} License Key`,
                text: `Welcome to ShadowAudit!\n\nYour license key for ${companyName} (${tierInfo.seats} endpoints) is:\n\n${licenseKey}\n\nTo activate your fleet, run:\nshadow-audit license activate "${licenseKey}"\n\nOr pass directly during consolidation:\nshadow-audit consolidate --dir ./fleet_audits --license "${licenseKey}"\n\nDocs: https://github.com/virgee-llc/shadow-audit`,
              }),
            });
          } catch (mailErr) {
            console.error("Failed to send transactional email:", mailErr);
          }
        }

        return new Response(
          JSON.stringify({
            status: "success",
            issued_to: companyName,
            tier: tierInfo.tier,
            seats: tierInfo.seats,
            license_key: licenseKey,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }

      return new Response(JSON.stringify({ status: "acknowledged", event: event.type }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    return new Response("Not Found", { status: 404 });
  },
};
