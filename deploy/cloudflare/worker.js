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
// 2b. Outbound Email Adapter (Ported from UDR: Larksuite SMTP over TLS + Resend)
// ------------------------------------------------------------------------------
function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function extractEmailAddress(input) {
  const match = String(input).match(/<([^>]+)>/);
  return match ? match[1].trim() : String(input).trim();
}

function stringToBase64(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function chunkBase64(b64, chunkSize = 76) {
  const chunks = [];
  for (let i = 0; i < b64.length; i += chunkSize) {
    chunks.push(b64.slice(i, i + chunkSize));
  }
  return chunks.join("\r\n");
}

function renderLicenseEmailHtml({ companyName, tier, seats, expiresAtIso, licenseKey }) {
  const safeCompany = escapeHtml(companyName);
  const safeTier = escapeHtml(String(tier).toUpperCase());
  const safeSeats = escapeHtml(String(seats));
  const safeExp = escapeHtml(expiresAtIso.split("T")[0]);
  const safeKey = escapeHtml(licenseKey);

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Your ShadowAudit License Key</title>
</head>
<body style="margin: 0; padding: 0; background-color: #0d1117; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; color: #e6edf3;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background-color: #0d1117; padding: 40px 16px;">
    <tr>
      <td align="center">
        <table role="presentation" width="100%" style="max-width: 580px; background-color: #161b22; border: 1px solid #30363d; border-radius: 12px; overflow: hidden; padding: 32px;" cellspacing="0" cellpadding="0" border="0">
          <tr>
            <td style="padding-bottom: 20px; border-bottom: 1px solid #21262d;">
              <span style="font-size: 20px; font-weight: 700; color: #38bdf8; letter-spacing: -0.5px;">ShadowAudit Enterprise Governance</span>
            </td>
          </tr>
          <tr>
            <td style="padding-top: 24px; padding-bottom: 12px;">
              <h1 style="margin: 0; font-size: 22px; font-weight: 600; color: #ffffff;">Your ${safeTier} License Key is Ready</h1>
            </td>
          </tr>
          <tr>
            <td style="padding-bottom: 20px; font-size: 15px; line-height: 1.6; color: #8b949e;">
              <p style="margin: 0 0 12px 0;">Welcome to ShadowAudit! Your offline Ed25519 cryptographic license for <strong style="color: #ffffff;">${safeCompany}</strong> (${safeSeats} endpoints, valid through ${safeExp}) has been issued:</p>
            </td>
          </tr>
          <tr>
            <td style="padding-bottom: 24px;">
              <div style="background-color: #090c10; border: 1px solid #30363d; border-radius: 8px; padding: 14px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; color: #38bdf8; word-break: break-all;">${safeKey}</div>
            </td>
          </tr>
          <tr>
            <td style="padding-bottom: 24px; font-size: 14px; line-height: 1.6; color: #8b949e; border-top: 1px solid #21262d; padding-top: 20px;">
              <p style="margin: 0 0 8px 0; color: #ffffff; font-weight: 600;">Quick Activation (Central Appliance / CLI):</p>
              <div style="background-color: #090c10; border: 1px solid #21262d; border-radius: 6px; padding: 10px 12px; font-family: ui-monospace, monospace; font-size: 12px; color: #e6edf3; word-break: break-all;">shadow-audit license activate "${safeKey}"</div>
            </td>
          </tr>
          <tr>
            <td style="font-size: 12px; line-height: 1.4; color: #6e7681;">
              <p style="margin: 0;">Documentation &amp; MDM Packages: <a href="https://github.com/virgee-llc/shadow-audit" style="color: #58a6ff;">github.com/virgee-llc/shadow-audit</a></p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>`;
}

async function sendSmtpEmail({ host, port, user, pass, from, to, subject, html }) {
  const fromAddress = extractEmailAddress(from || `ShadowAudit Security <${user}>`);
  const toAddress = extractEmailAddress(to);
  const domain = fromAddress.split("@")[1] || "freshbeats.ai";

  let socket = null;
  let reader = null;
  let writer = null;

  try {
    const cf = await import("cloudflare:sockets");
    socket = cf.connect(
      { hostname: host || "smtp.larksuite.com", port: Number(port || 465) },
      { secureTransport: "on", allowHalfOpen: false }
    );

    reader = socket.readable.getReader();
    writer = socket.writable.getWriter();

    const encoder = new TextEncoder();
    const decoder = new TextDecoder();
    let buffer = "";

    const readReply = async () => {
      while (true) {
        const lines = buffer.split("\r\n");
        for (let i = 0; i < lines.length - 1; i++) {
          const line = lines[i];
          const match = line.match(/^(\d{3})([ -])(.*)$/);
          if (match && match[2] === " ") {
            buffer = lines.slice(i + 1).join("\r\n");
            return {
              code: parseInt(match[1], 10),
              text: lines.slice(0, i + 1).join("\n"),
            };
          }
        }
        const { value, done } = await reader.read();
        if (done) {
          throw new Error(`SMTP connection closed prematurely. Buffer: ${buffer}`);
        }
        buffer += decoder.decode(value, { stream: true });
      }
    };

    const writeCommand = async (cmd) => {
      await writer.write(encoder.encode(cmd + "\r\n"));
    };

    const banner = await readReply();
    if (banner.code >= 400) throw new Error(`SMTP banner rejected: ${banner.text}`);

    await writeCommand(`EHLO ${domain}`);
    const ehlo = await readReply();
    if (ehlo.code >= 400) throw new Error(`EHLO failed: ${ehlo.text}`);

    await writeCommand("AUTH LOGIN");
    const auth1 = await readReply();
    if (auth1.code !== 334) throw new Error(`AUTH LOGIN failed: ${auth1.text}`);

    await writeCommand(stringToBase64(user));
    const auth2 = await readReply();
    if (auth2.code !== 334) throw new Error(`AUTH user rejected: ${auth2.text}`);

    await writeCommand(stringToBase64(pass));
    const authRes = await readReply();
    if (authRes.code !== 235) throw new Error(`SMTP auth failed: ${authRes.text}`);

    await writeCommand(`MAIL FROM:<${fromAddress}>`);
    const mailFrom = await readReply();
    if (mailFrom.code >= 400) throw new Error(`MAIL FROM rejected: ${mailFrom.text}`);

    await writeCommand(`RCPT TO:<${toAddress}>`);
    const rcptTo = await readReply();
    if (rcptTo.code >= 400) throw new Error(`RCPT TO rejected: ${rcptTo.text}`);

    await writeCommand("DATA");
    const dataPrompt = await readReply();
    if (dataPrompt.code !== 354) throw new Error(`DATA rejected: ${dataPrompt.text}`);

    const dateStr = new Date().toUTCString();
    const messageId = `<sa_${Date.now()}_${Math.random().toString(36).slice(2, 9)}@${domain}>`;
    const base64Body = chunkBase64(stringToBase64(html));

    const headers = [
      `From: ${from || `ShadowAudit Security <${user}>`}`,
      `To: <${toAddress}>`,
      `Subject: ${subject}`,
      `Date: ${dateStr}`,
      `Message-ID: ${messageId}`,
      "MIME-Version: 1.0",
      "Content-Type: text/html; charset=UTF-8",
      "Content-Transfer-Encoding: base64",
    ].join("\r\n");

    await writeCommand(`${headers}\r\n\r\n${base64Body}\r\n.`);
    const sendRes = await readReply();
    if (sendRes.code >= 400) throw new Error(`DATA payload rejected: ${sendRes.text}`);

    try {
      await writeCommand("QUIT");
      await readReply();
    } catch (_) {}

    return { success: true, id: messageId };
  } finally {
    try {
      if (reader) reader.releaseLock();
      if (writer) writer.releaseLock();
      if (socket) await socket.close();
    } catch (_) {}
  }
}

async function dispatchLicenseEmail(env, { to, companyName, tier, seats, expiresAtIso, licenseKey }) {
  const subject = `Your ShadowAudit ${String(tier).toUpperCase()} License Key`;
  const html = renderLicenseEmailHtml({ companyName, tier, seats, expiresAtIso, licenseKey });
  const from = env.EMAIL_FROM || "ShadowAudit Security <info@freshbeats.ai>";

  // Priority 1: Larksuite / Custom SMTP over TLS (same as UDR)
  if (env.SMTP_USER && env.SMTP_PASS && env.SMTP_USER.trim() !== "" && env.SMTP_PASS.trim() !== "") {
    return await sendSmtpEmail({
      host: env.SMTP_HOST || "smtp.larksuite.com",
      port: env.SMTP_PORT ? Number(env.SMTP_PORT) : 465,
      user: env.SMTP_USER.trim(),
      pass: env.SMTP_PASS.trim(),
      from,
      to,
      subject,
      html,
    });
  }

  // Priority 2: Resend API fallback
  if (env.RESEND_API_KEY && env.RESEND_API_KEY.trim() !== "") {
    const resp = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.RESEND_API_KEY.trim()}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from,
        to: [to],
        subject,
        html,
      }),
    });
    return { success: resp.ok };
  }

  return { success: false, error: "No SMTP or Resend credentials configured" };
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

        // Send transactional license email via Larksuite SMTP over TLS (UDR adapter) or Resend
        let emailSent = false;
        try {
          const emailRes = await dispatchLicenseEmail(env, {
            to: customerEmail,
            companyName,
            tier: tierInfo.tier,
            seats: tierInfo.seats,
            expiresAtIso,
            licenseKey,
          });
          emailSent = Boolean(emailRes?.success);
          if (!emailSent) {
            console.warn("License email dispatch not completed:", emailRes?.error);
          }
        } catch (mailErr) {
          console.error("Failed to send transactional email:", mailErr);
        }

        return new Response(
          JSON.stringify({
            status: "success",
            issued_to: companyName,
            tier: tierInfo.tier,
            seats: tierInfo.seats,
            email_sent: emailSent,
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
