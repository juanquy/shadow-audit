// ==============================================================================
// ShadowAudit Cloudflare Worker - Stripe Webhook & Ed25519 License Issuer
// Domain: sai.freshbeats.ai
// ==============================================================================

// Whitelisted ShadowAudit Stripe Price IDs -> Seat & Tier Matrix
// Optional `days` overrides auto-detected billing interval (month=35d, year=370d).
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
// 2c. Vendor Admin Portal Authentication & UI (/admin)
// ------------------------------------------------------------------------------
function isAdminAuthorized(request, env) {
  const secret = env.ADMIN_SECRET;
  if (!secret || secret.trim() === "") return false;

  const authHeader = request.headers.get("Authorization") || "";
  if (authHeader.startsWith("Bearer ")) {
    const token = authHeader.slice(7).trim();
    if (timingSafeEqual(token, secret.trim())) return true;
  }

  const xAdmin = (request.headers.get("X-Admin-Secret") || "").trim();
  if (xAdmin && timingSafeEqual(xAdmin, secret.trim())) return true;

  const url = new URL(request.url);
  const qKey = (url.searchParams.get("key") || "").trim();
  if (qKey && timingSafeEqual(qKey, secret.trim())) return true;

  return false;
}

async function listIssuedLicenses(env) {
  if (!env.LICENSES_KV) return [];
  const listed = await env.LICENSES_KV.list({ prefix: "license:", limit: 500 });
  const records = await Promise.all(
    listed.keys.map(async (k) => {
      try {
        const raw = await env.LICENSES_KV.get(k.name);
        if (!raw) return null;
        const parsed = JSON.parse(raw);
        return { kv_key: k.name, ...parsed };
      } catch (_) {
        return null;
      }
    })
  );
  return records
    .filter(Boolean)
    .sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")));
}

function renderAdminPortalHtml() {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>ShadowAudit — Vendor License Manager</title>
  <style>
    :root {
      --bg: #0b0e14;
      --card: #151922;
      --border: #242c3d;
      --text: #e6edf3;
      --muted: #8b949e;
      --blue: #38bdf8;
      --purple: #a78bfa;
      --green: #34d399;
      --amber: #fbbf24;
      --red: #f87171;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 2rem;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    .container { max-width: 1120px; margin: 0 auto; }
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 1rem;
      padding-bottom: 1.25rem;
      margin-bottom: 1.75rem;
      border-bottom: 1px solid var(--border);
    }
    header h1 { margin: 0; font-size: 1.55rem; display: flex; align-items: center; gap: 0.6rem; }
    header p { margin: 0.25rem 0 0; color: var(--muted); font-size: 0.88rem; }
    .auth-bar {
      display: flex;
      gap: 0.5rem;
      align-items: center;
      background: #111827;
      border: 1px solid var(--border);
      padding: 0.45rem 0.75rem;
      border-radius: 8px;
    }
    .auth-bar input {
      background: transparent;
      border: none;
      color: var(--blue);
      font-family: ui-monospace, monospace;
      font-size: 0.85rem;
      width: 220px;
      outline: none;
    }
    .stats-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
      gap: 1rem;
      margin-bottom: 1.75rem;
    }
    .stat-card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1rem 1.25rem;
    }
    .stat-card b { display: block; font-size: 1.75rem; line-height: 1.15; }
    .stat-card span { font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
    .panel {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 1.5rem;
      margin-bottom: 1.75rem;
    }
    .panel h2 { margin: 0 0 1rem; font-size: 1.15rem; }
    .form-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 1rem;
      margin-bottom: 1rem;
    }
    .field label {
      display: block;
      font-size: 0.75rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
      margin-bottom: 0.35rem;
      font-weight: 600;
    }
    .field input, .field select {
      width: 100%;
      background: #090c10;
      border: 1px solid var(--border);
      color: var(--text);
      padding: 0.6rem 0.75rem;
      border-radius: 6px;
      font-size: 0.9rem;
    }
    .preset-pills {
      display: flex;
      gap: 0.4rem;
      flex-wrap: wrap;
      margin-top: 0.4rem;
    }
    .pill-btn {
      background: #111827;
      border: 1px solid var(--border);
      color: var(--muted);
      padding: 0.2rem 0.55rem;
      border-radius: 999px;
      font-size: 0.72rem;
      cursor: pointer;
    }
    .pill-btn:hover { color: var(--text); border-color: var(--blue); }
    .btn {
      background: #0284c7;
      color: #fff;
      border: none;
      padding: 0.65rem 1.3rem;
      border-radius: 6px;
      font-weight: 600;
      font-size: 0.9rem;
      cursor: pointer;
    }
    .btn:hover { background: #0369a1; }
    .btn-sm {
      background: #1f2937;
      color: #e2e8f0;
      border: 1px solid #374151;
      padding: 0.28rem 0.6rem;
      border-radius: 4px;
      font-size: 0.75rem;
      cursor: pointer;
    }
    .btn-sm:hover { background: #374151; }
    .result-box {
      display: none;
      margin-top: 1rem;
      background: #090c10;
      border: 1px solid rgba(52, 211, 153, 0.4);
      border-radius: 8px;
      padding: 1rem;
    }
    .key-mono {
      font-family: ui-monospace, monospace;
      font-size: 0.8rem;
      color: var(--blue);
      word-break: break-all;
      background: #111827;
      padding: 0.65rem;
      border-radius: 6px;
      margin: 0.5rem 0;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.85rem;
    }
    th, td {
      text-align: left;
      padding: 0.7rem 0.85rem;
      border-bottom: 1px solid var(--border);
    }
    th {
      color: var(--muted);
      font-size: 0.72rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      background: #111827;
    }
    .badge {
      padding: 0.18rem 0.5rem;
      border-radius: 5px;
      font-size: 0.7rem;
      font-weight: 600;
      text-transform: uppercase;
    }
    .badge.beta { background: rgba(167, 139, 250, 0.15); color: var(--purple); border: 1px solid rgba(167, 139, 250, 0.3); }
    .badge.promo { background: rgba(251, 191, 36, 0.15); color: var(--amber); border: 1px solid rgba(251, 191, 36, 0.3); }
    .badge.stripe { background: rgba(52, 211, 153, 0.15); color: var(--green); border: 1px solid rgba(52, 211, 153, 0.3); }
    .badge.enterprise { background: rgba(56, 189, 248, 0.15); color: var(--blue); border: 1px solid rgba(56, 189, 248, 0.3); }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>🛡️ ShadowAudit — Vendor License Studio</h1>
        <p>Issue Beta, Promotional, &amp; Enterprise SA2 (Ed25519) licenses • Automatic Stripe Webhook remains active</p>
      </div>
      <div class="auth-bar">
        <span style="font-size: 0.78rem; color: var(--muted);">Admin Key:</span>
        <input id="admin-secret" type="password" placeholder="Paste ADMIN_SECRET..." />
        <button class="btn-sm" onclick="saveSecretAndLoad()">Unlock</button>
      </div>
    </header>

    <div class="stats-grid">
      <div class="stat-card">
        <b id="stat-beta" style="color: var(--purple);">0 / 25</b>
        <span>Beta Licenses Issued</span>
      </div>
      <div class="stat-card">
        <b id="stat-promo" style="color: var(--amber);">0</b>
        <span>Promotional / Comp</span>
      </div>
      <div class="stat-card">
        <b id="stat-stripe" style="color: var(--green);">0</b>
        <span>Paid Stripe Purchases</span>
      </div>
      <div class="stat-card">
        <b id="stat-total" style="color: var(--blue);">0</b>
        <span>Total Active Licenses</span>
      </div>
    </div>

    <div class="panel">
      <h2>✨ Issue New License (Beta / Promo / Direct Deal)</h2>
      <div class="form-grid">
        <div class="field">
          <label>Recipient Email</label>
          <input id="f-email" type="email" placeholder="tester@company.com" />
        </div>
        <div class="field">
          <label>Organization / Tester Name</label>
          <input id="f-company" type="text" placeholder="FreshBeats Beta Tester" />
        </div>
        <div class="field">
          <label>License Category</label>
          <select id="f-source" onchange="applyCategoryPreset()">
            <option value="beta">Beta Testing (Counts toward 25)</option>
            <option value="promo">Promotional / VIP Comp</option>
            <option value="enterprise">Direct B2B / Custom Deal</option>
          </select>
        </div>
        <div class="field">
          <label>Plan Tier</label>
          <select id="f-tier" onchange="syncSeatsWithTier()">
            <option value="startup">Startup (25 seats)</option>
            <option value="growth">Growth (100 seats)</option>
            <option value="enterprise">Enterprise (500 seats)</option>
            <option value="partner">Partner (999 seats)</option>
          </select>
        </div>
        <div class="field">
          <label>Endpoint Seat Limit</label>
          <input id="f-seats" type="number" value="25" min="1" max="50000" />
        </div>
        <div class="field">
          <label>Validity Duration (Days)</label>
          <input id="f-days" type="number" value="30" min="1" max="3650" />
          <div class="preset-pills">
            <button type="button" class="pill-btn" onclick="setDays(14)">14d Trial</button>
            <button type="button" class="pill-btn" onclick="setDays(30)">30d Beta</button>
            <button type="button" class="pill-btn" onclick="setDays(90)">90d Promo</button>
            <button type="button" class="pill-btn" onclick="setDays(365)">1 Year</button>
          </div>
        </div>
      </div>

      <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 1rem;">
        <label style="display: flex; align-items: center; gap: 0.5rem; font-size: 0.88rem; cursor: pointer;">
          <input id="f-send-email" type="checkbox" checked />
          <span>Automatically email license key via Larksuite SMTP (<code>info@freshbeats.ai</code>)</span>
        </label>
        <button class="btn" id="btn-issue" onclick="issueManualLicense()">🚀 Issue &amp; Deliver License</button>
      </div>

      <div class="result-box" id="issue-result">
        <div style="display: flex; justify-content: space-between; align-items: center;">
          <strong id="res-title" style="color: var(--green);">✓ License Minted</strong>
          <button class="btn-sm" onclick="copyText('res-key', this)">Copy Key</button>
        </div>
        <div class="key-mono" id="res-key"></div>
        <div id="res-meta" style="font-size: 0.8rem; color: var(--muted);"></div>
      </div>
    </div>

    <div class="panel">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 1rem;">
        <h2 style="margin: 0;">📜 Issued Licenses Ledger (Stripe + Manual)</h2>
        <button class="btn-sm" onclick="loadLedger()">↻ Refresh</button>
      </div>
      <div style="overflow-x: auto;">
        <table>
          <thead>
            <tr>
              <th>Issued</th>
              <th>Source</th>
              <th>Organization</th>
              <th>Recipient Email</th>
              <th>Tier / Seats</th>
              <th>Expires</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody id="ledger-body">
            <tr><td colspan="7" style="text-align: center; color: var(--muted);">Enter Admin Key above to view &amp; manage licenses.</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>

  <script>
    function getSecret() {
      const urlKey = new URLSearchParams(window.location.search).get("key");
      if (urlKey) {
        localStorage.setItem("sa_vendor_admin_secret", urlKey);
        window.history.replaceState({}, document.title, window.location.pathname);
      }
      const saved = localStorage.getItem("sa_vendor_admin_secret") || "";
      const input = document.getElementById("admin-secret");
      if (input && !input.value && saved) input.value = saved;
      return (input && input.value.trim()) || saved;
    }

    function saveSecretAndLoad() {
      const val = document.getElementById("admin-secret").value.trim();
      if (val) localStorage.setItem("sa_vendor_admin_secret", val);
      loadLedger();
    }

    function setDays(d) {
      document.getElementById("f-days").value = d;
    }

    function syncSeatsWithTier() {
      const t = document.getElementById("f-tier").value;
      const map = { startup: 25, growth: 100, enterprise: 500, partner: 999 };
      if (map[t]) document.getElementById("f-seats").value = map[t];
    }

    function applyCategoryPreset() {
      const src = document.getElementById("f-source").value;
      if (src === "beta") {
        document.getElementById("f-tier").value = "startup";
        document.getElementById("f-seats").value = 25;
        document.getElementById("f-days").value = 30;
      } else if (src === "promo") {
        document.getElementById("f-tier").value = "growth";
        document.getElementById("f-seats").value = 100;
        document.getElementById("f-days").value = 90;
      } else {
        document.getElementById("f-tier").value = "enterprise";
        document.getElementById("f-seats").value = 500;
        document.getElementById("f-days").value = 365;
      }
    }

    function copyText(id, btn) {
      const text = document.getElementById(id).textContent.trim();
      navigator.clipboard.writeText(text);
      const prev = btn.textContent;
      btn.textContent = "✓ Copied";
      setTimeout(() => { btn.textContent = prev; }, 1200);
    }

    function copyRawKey(key, btn) {
      navigator.clipboard.writeText(key);
      const prev = btn.textContent;
      btn.textContent = "✓ Copied";
      setTimeout(() => { btn.textContent = prev; }, 1200);
    }

    async function issueManualLicense() {
      const secret = getSecret();
      if (!secret) {
        alert("Please enter your ADMIN_SECRET in the top-right box first.");
        return;
      }
      const email = document.getElementById("f-email").value.trim();
      const company = document.getElementById("f-company").value.trim() || "FreshBeats Beta Tester";
      const source = document.getElementById("f-source").value;
      const tier = document.getElementById("f-tier").value;
      const seats = Number(document.getElementById("f-seats").value) || 25;
      const days = Number(document.getElementById("f-days").value) || 30;
      const sendEmail = document.getElementById("f-send-email").checked;

      if (sendEmail && !email) {
        alert("Please enter a recipient email address (or uncheck automatic email).");
        return;
      }

      const btn = document.getElementById("btn-issue");
      btn.disabled = true;
      btn.textContent = "Issuing...";

      try {
        const res = await fetch("/api/admin/issue", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": "Bearer " + secret,
          },
          body: JSON.stringify({ email, company, source, tier, seats, days, send_email: sendEmail }),
        });
        const data = await res.json();
        if (!res.ok) {
          alert("Error: " + (data.error || res.statusText));
          return;
        }
        const box = document.getElementById("issue-result");
        box.style.display = "block";
        document.getElementById("res-title").textContent =
          data.email_sent
            ? "✓ License Issued & Emailed to " + data.email
            : "✓ License Issued (Offline Key Ready)";
        document.getElementById("res-key").textContent = data.license_key;
        document.getElementById("res-meta").textContent =
          "Org: " + data.company + " | Tier: " + data.tier.toUpperCase() + " (" + data.seats + " seats) | Expires: " + data.expires_at.split("T")[0];
        loadLedger();
      } catch (e) {
        alert("Request failed: " + e.message);
      } finally {
        btn.disabled = false;
        btn.textContent = "🚀 Issue & Deliver License";
      }
    }

    async function resendLicenseEmail(kvKey, btn) {
      const secret = getSecret();
      const orig = btn.textContent;
      btn.textContent = "Sending...";
      btn.disabled = true;
      try {
        const res = await fetch("/api/admin/resend", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": "Bearer " + secret,
          },
          body: JSON.stringify({ kv_key: kvKey }),
        });
        const data = await res.json();
        btn.textContent = data.email_sent ? "✓ Sent!" : "Failed";
      } catch (_) {
        btn.textContent = "Error";
      } finally {
        setTimeout(() => {
          btn.textContent = orig;
          btn.disabled = false;
        }, 1800);
      }
    }

    async function revokeRecord(kvKey) {
      if (!confirm("Remove this license record from the ledger?")) return;
      const secret = getSecret();
      await fetch("/api/admin/delete", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": "Bearer " + secret,
        },
        body: JSON.stringify({ kv_key: kvKey }),
      });
      loadLedger();
    }

    async function loadLedger() {
      const secret = getSecret();
      if (!secret) return;
      const tbody = document.getElementById("ledger-body");
      try {
        const res = await fetch("/api/admin/licenses", {
          headers: { "Authorization": "Bearer " + secret },
        });
        if (res.status === 401) {
          tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--red);">Unauthorized: Invalid ADMIN_SECRET</td></tr>';
          return;
        }
        const data = await res.json();
        const items = data.licenses || [];

        const betaCount = items.filter(x => x.source === "beta").length;
        const promoCount = items.filter(x => x.source === "promo").length;
        const stripeCount = items.filter(x => !x.source || x.source === "stripe").length;

        document.getElementById("stat-beta").textContent = betaCount + " / 25";
        document.getElementById("stat-promo").textContent = String(promoCount);
        document.getElementById("stat-stripe").textContent = String(stripeCount);
        document.getElementById("stat-total").textContent = String(items.length);

        if (items.length === 0) {
          tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--muted);">No licenses recorded yet. Issue your first Beta or Promotional license above!</td></tr>';
          return;
        }

        tbody.innerHTML = "";
        items.forEach(item => {
          const tr = document.createElement("tr");
          const src = item.source || "stripe";
          const created = (item.created_at || "").split("T")[0] || "—";
          const exp = (item.expires_at || "").split("T")[0] || "—";
          tr.innerHTML =
            '<td style="font-family:monospace;color:var(--muted);">' + created + '</td>' +
            '<td><span class="badge ' + src + '">' + src + '</span></td>' +
            '<td><strong>' + escapeText(item.company || "") + '</strong></td>' +
            '<td>' + escapeText(item.email || "—") + '</td>' +
            '<td><code>' + escapeText((item.tier || "").toUpperCase()) + '</code> (' + (item.seats || 0) + ')</td>' +
            '<td style="font-family:monospace;">' + exp + '</td>' +
            '<td style="display:flex;gap:0.35rem;flex-wrap:wrap;">' +
              '<button class="btn-sm" data-key="' + escapeAttr(item.license_key || "") + '" onclick="copyRawKey(this.dataset.key, this)">Copy Key</button>' +
              (item.email ? '<button class="btn-sm" data-kv="' + escapeAttr(item.kv_key || "") + '" onclick="resendLicenseEmail(this.dataset.kv, this)">Resend Email</button>' : '') +
              '<button class="btn-sm" style="color:var(--red);" data-kv="' + escapeAttr(item.kv_key || "") + '" onclick="revokeRecord(this.dataset.kv)">Delete</button>' +
            '</td>';
          tbody.appendChild(tr);
        });
      } catch (e) {
        tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--red);">Failed to load ledger: ' + e.message + '</td></tr>';
      }
    }

    function escapeText(s) {
      return String(s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
    }
    function escapeAttr(s) {
      return escapeText(s);
    }

    loadLedger();
  </script>
</body>
</html>`;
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

    // Vendor Admin Portal UI (/admin)
    if (request.method === "GET" && (url.pathname === "/admin" || url.pathname === "/admin/")) {
      return new Response(renderAdminPortalHtml(), {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    }

    // Vendor Admin API: List all issued licenses
    if (request.method === "GET" && url.pathname === "/api/admin/licenses") {
      if (!isAdminAuthorized(request, env)) {
        return new Response(JSON.stringify({ error: "Unauthorized" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }
      const licenses = await listIssuedLicenses(env);
      return new Response(JSON.stringify({ licenses }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    // Vendor Admin API: Issue a manual Beta / Promotional / Enterprise license
    if (request.method === "POST" && url.pathname === "/api/admin/issue") {
      if (!isAdminAuthorized(request, env)) {
        return new Response(JSON.stringify({ error: "Unauthorized" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (!env.VENDOR_ED25519_PRIVKEY) {
        return new Response(JSON.stringify({ error: "VENDOR_ED25519_PRIVKEY missing" }), {
          status: 503,
          headers: { "Content-Type": "application/json" },
        });
      }

      let body = {};
      try {
        body = await request.json();
      } catch (_) {
        return new Response(JSON.stringify({ error: "Invalid JSON body" }), {
          status: 400,
          headers: { "Content-Type": "application/json" },
        });
      }

      const email = String(body.email || "").trim();
      const companyName = String(body.company || "FreshBeats Beta Tester").trim();
      const source = ["beta", "promo", "enterprise"].includes(body.source) ? body.source : "beta";
      const tier = ["startup", "growth", "enterprise", "partner"].includes(body.tier) ? body.tier : "startup";
      const seats = Math.max(1, Math.min(50000, parseInt(body.seats, 10) || 25));
      const days = Math.max(1, Math.min(3650, parseInt(body.days, 10) || 30));
      const sendEmail = body.send_email !== false;

      const expiryDate = new Date();
      expiryDate.setDate(expiryDate.getDate() + days);
      const expiresAtIso = expiryDate.toISOString();

      const licenseKey = await generateEd25519LicenseKey(
        companyName,
        tier,
        seats,
        expiresAtIso,
        env.VENDOR_ED25519_PRIVKEY
      );

      let emailSent = false;
      if (sendEmail && email) {
        try {
          const emailRes = await dispatchLicenseEmail(env, {
            to: email,
            companyName,
            tier,
            seats,
            expiresAtIso,
            licenseKey,
          });
          emailSent = Boolean(emailRes?.success);
        } catch (err) {
          console.error("Admin manual email dispatch error:", err);
        }
      }

      const recordId = `manual_${source}_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
      const record = {
        company: companyName,
        email,
        source,
        tier,
        seats,
        days,
        expires_at: expiresAtIso,
        license_key: licenseKey,
        email_sent: emailSent,
        created_at: new Date().toISOString(),
      };

      if (env.LICENSES_KV) {
        await env.LICENSES_KV.put(`license:${recordId}`, JSON.stringify(record));
      }

      return new Response(JSON.stringify({ status: "issued", kv_key: `license:${recordId}`, ...record }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    // Vendor Admin API: Resend email for an existing license record
    if (request.method === "POST" && url.pathname === "/api/admin/resend") {
      if (!isAdminAuthorized(request, env)) {
        return new Response(JSON.stringify({ error: "Unauthorized" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }
      const { kv_key } = await request.json().catch(() => ({}));
      if (!kv_key || !env.LICENSES_KV) {
        return new Response(JSON.stringify({ error: "Missing kv_key or KV binding" }), {
          status: 400,
          headers: { "Content-Type": "application/json" },
        });
      }
      const raw = await env.LICENSES_KV.get(kv_key);
      if (!raw) {
        return new Response(JSON.stringify({ error: "Record not found" }), {
          status: 404,
          headers: { "Content-Type": "application/json" },
        });
      }
      const rec = JSON.parse(raw);
      if (!rec.email) {
        return new Response(JSON.stringify({ error: "Record has no email address" }), {
          status: 400,
          headers: { "Content-Type": "application/json" },
        });
      }
      const emailRes = await dispatchLicenseEmail(env, {
        to: rec.email,
        companyName: rec.company,
        tier: rec.tier,
        seats: rec.seats,
        expiresAtIso: rec.expires_at,
        licenseKey: rec.license_key,
      });
      return new Response(JSON.stringify({ email_sent: Boolean(emailRes?.success) }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    // Vendor Admin API: Delete a record from the ledger
    if (request.method === "POST" && url.pathname === "/api/admin/delete") {
      if (!isAdminAuthorized(request, env)) {
        return new Response(JSON.stringify({ error: "Unauthorized" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }
      const { kv_key } = await request.json().catch(() => ({}));
      if (kv_key && env.LICENSES_KV) {
        await env.LICENSES_KV.delete(kv_key);
      }
      return new Response(JSON.stringify({ deleted: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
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

      // Handle checkout.session.completed, async_payment_succeeded, or invoice.payment_succeeded
      if (
        event.type === "checkout.session.completed" ||
        event.type === "checkout.session.async_payment_succeeded" ||
        event.type === "invoice.payment_succeeded"
      ) {
        const obj = event.data.object;

        // Defer async/unpaid checkout sessions until payment settles
        if (event.type === "checkout.session.completed" && obj.payment_status === "unpaid") {
          return new Response(
            JSON.stringify({ status: "pending_payment", session_id: obj.id }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }

        const customerEmail = obj.customer_details?.email || obj.customer_email || "customer@example.com";
        const companyName =
          obj.custom_fields?.find((f) => f.key === "company")?.text?.value ||
          obj.customer_details?.name ||
          obj.customer_name ||
          customerEmail.split("@")[1] ||
          "Enterprise Customer";

        // Query session or invoice line items to identify price_id & billing interval
        let priceId = obj.metadata?.price_id || null;
        let recurringInterval = null;
        if (obj.line_items && obj.line_items.data?.length > 0) {
          const item0 = obj.line_items.data[0];
          priceId = priceId || item0.price?.id;
          recurringInterval = item0.price?.recurring?.interval || null;
        }
        if (obj.lines && obj.lines.data?.length > 0) {
          const line0 = obj.lines.data[0];
          priceId = priceId || line0.price?.id || line0.plan?.id;
          recurringInterval = recurringInterval || line0.price?.recurring?.interval || line0.plan?.interval || null;
        }

        // If line_items was not expanded on a checkout session, retrieve from Stripe API
        if (
          (!priceId || !recurringInterval) &&
          (event.type === "checkout.session.completed" || event.type === "checkout.session.async_payment_succeeded") &&
          env.STRIPE_SECRET_KEY &&
          obj.id
        ) {
          try {
            const resp = await fetch(`https://api.stripe.com/v1/checkout/sessions/${obj.id}/line_items`, {
              headers: { Authorization: `Bearer ${env.STRIPE_SECRET_KEY}` },
            });
            if (resp.ok) {
              const items = await resp.json();
              const item0 = items.data?.[0];
              priceId = priceId || item0?.price?.id;
              recurringInterval = recurringInterval || item0?.price?.recurring?.interval || null;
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

        // Deduplicate initial checkout.session.completed + invoice.payment_succeeded pairs & retries
        const invoiceId =
          event.type === "invoice.payment_succeeded"
            ? obj.id
            : typeof obj.invoice === "string"
              ? obj.invoice
              : obj.invoice?.id || null;
        const dedupKey = invoiceId ? `dedup:invoice:${invoiceId}` : `dedup:session:${obj.id}`;

        if (env.LICENSES_KV) {
          const existingDedup = await env.LICENSES_KV.get(dedupKey);
          if (existingDedup) {
            return new Response(
              JSON.stringify({
                status: "deduplicated",
                dedup_key: dedupKey,
                event_type: event.type,
              }),
              { status: 200, headers: { "Content-Type": "application/json" } }
            );
          }
          // Record idempotency marker (kept 90 days) before issuing/emailing
          await env.LICENSES_KV.put(
            dedupKey,
            JSON.stringify({
              event_id: event.id || obj.id,
              event_type: event.type,
              issued_at: new Date().toISOString(),
            }),
            { expirationTtl: 90 * 86400 }
          );
        }

        // Calculate expiration date dynamically from explicit override or Stripe billing interval
        let validityDays = tierInfo.days || 35;
        if (!tierInfo.days && recurringInterval === "year") {
          validityDays = 370; // 365 days + 5-day renewal buffer
        } else if (!tierInfo.days && recurringInterval === "month") {
          validityDays = 35; // 30 days + 5-day renewal buffer
        }
        const expiryDate = new Date();
        expiryDate.setDate(expiryDate.getDate() + validityDays);
        const expiresAtIso = expiryDate.toISOString();

        // Generate Ed25519 SA2 License Key
        const licenseKey = await generateEd25519LicenseKey(
          companyName,
          tierInfo.tier,
          tierInfo.seats,
          expiresAtIso,
          env.VENDOR_ED25519_PRIVKEY
        );

        console.log(`[LICENSE ISSUED] Org: ${companyName} | Tier: ${tierInfo.tier} | Days: ${validityDays} | Event: ${obj.id}`);

        // Store in Cloudflare KV if bound
        if (env.LICENSES_KV) {
          await env.LICENSES_KV.put(
            `license:${obj.id}`,
            JSON.stringify({
              company: companyName,
              email: customerEmail,
              source: "stripe",
              tier: tierInfo.tier,
              seats: tierInfo.seats,
              days: validityDays,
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
