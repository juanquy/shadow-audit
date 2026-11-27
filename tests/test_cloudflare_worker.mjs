import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

import worker from "../deploy/cloudflare/worker.js";

// ---------------------------------------------------------------------------
// Helpers: In-memory Cloudflare KV mock, Ed25519 keypair, Stripe signature
// ---------------------------------------------------------------------------
function createMockKV() {
  const store = new Map();
  return {
    _store: store,
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async put(key, value) {
      store.set(key, String(value));
    },
    async delete(key) {
      store.delete(key);
    },
    async list({ prefix = "", limit = 1000 } = {}) {
      const keys = [];
      for (const name of store.keys()) {
        if (name.startsWith(prefix)) {
          keys.push({ name });
          if (keys.length >= limit) break;
        }
      }
      return { keys };
    },
  };
}

function generateTestEd25519Pair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" });
  // PKCS#8 Ed25519 private key DER ends with the 32-byte raw seed
  const rawSeed = pkcs8.subarray(pkcs8.length - 32);
  const privKeyB64Url = rawSeed.toString("base64url");
  return { publicKey, privKeyB64Url };
}

function verifySA2License(licenseKey, publicKey) {
  const parts = String(licenseKey).split(".");
  assert.equal(parts.length, 3, "SA2 key must have 3 dot-separated segments");
  assert.equal(parts[0], "SA2");

  const message = Buffer.from(`SA2.${parts[1]}`, "utf8");
  const signature = Buffer.from(parts[2], "base64url");
  const valid = crypto.verify(null, message, publicKey, signature);
  assert.equal(valid, true, "Ed25519 signature must verify against public key");

  const payloadJson = Buffer.from(parts[1], "base64url").toString("utf8");
  return JSON.parse(payloadJson);
}

function signStripeBody(rawBody, secret, timestampSec = Math.floor(Date.now() / 1000)) {
  const mac = crypto
    .createHmac("sha256", secret)
    .update(`${timestampSec}.${rawBody}`)
    .digest("hex");
  return `t=${timestampSec},v1=${mac}`;
}

function makeEnv(overrides = {}) {
  const { publicKey, privKeyB64Url } = generateTestEd25519Pair();
  const kv = createMockKV();
  const env = {
    LICENSES_KV: kv,
    STRIPE_WEBHOOK_SECRET: "whsec_test_secret_1234567890",
    VENDOR_ED25519_PRIVKEY: privKeyB64Url,
    ADMIN_SECRET: "adm_super_secret_token_999",
    ...overrides,
  };
  return { env, publicKey, kv };
}

// ---------------------------------------------------------------------------
// Test Suite
// ---------------------------------------------------------------------------
test("GET /health and GET /admin return expected responses", async () => {
  const { env } = makeEnv();

  const healthRes = await worker.fetch(new Request("https://sai.freshbeats.ai/health"), env);
  assert.equal(healthRes.status, 200);
  const healthJson = await healthRes.json();
  assert.equal(healthJson.status, "ONLINE");
  assert.equal(healthJson.domain, "sai.freshbeats.ai");

  const adminRes = await worker.fetch(new Request("https://sai.freshbeats.ai/admin"), env);
  assert.equal(adminRes.status, 200);
  assert.match(adminRes.headers.get("Content-Type") || "", /text\/html/);
  const html = await adminRes.text();
  assert.match(html, /ShadowAudit/);
});

test("POST /api/stripe/webhook fails closed (503) when secrets are missing", async () => {
  const { env } = makeEnv({ STRIPE_WEBHOOK_SECRET: "", VENDOR_ED25519_PRIVKEY: "" });
  const req = new Request("https://sai.freshbeats.ai/api/stripe/webhook", {
    method: "POST",
    body: JSON.stringify({ type: "checkout.session.completed", data: { object: {} } }),
  });
  const res = await worker.fetch(req, env);
  assert.equal(res.status, 503);
});

test("POST /api/stripe/webhook rejects missing, tampered, and expired signatures (400)", async () => {
  const { env } = makeEnv();
  const body = JSON.stringify({ id: "evt_1", type: "checkout.session.completed", data: { object: {} } });

  // Missing signature
  const resMissing = await worker.fetch(
    new Request("https://sai.freshbeats.ai/api/stripe/webhook", { method: "POST", body }),
    env
  );
  assert.equal(resMissing.status, 400);

  // Tampered signature
  const resTampered = await worker.fetch(
    new Request("https://sai.freshbeats.ai/api/stripe/webhook", {
      method: "POST",
      headers: { "Stripe-Signature": signStripeBody(body, "wrong_secret") },
      body,
    }),
    env
  );
  assert.equal(resTampered.status, 400);

  // Expired signature (> 5 minutes old)
  const expiredTs = Math.floor(Date.now() / 1000) - 600;
  const resExpired = await worker.fetch(
    new Request("https://sai.freshbeats.ai/api/stripe/webhook", {
      method: "POST",
      headers: { "Stripe-Signature": signStripeBody(body, env.STRIPE_WEBHOOK_SECRET, expiredTs) },
      body,
    }),
    env
  );
  assert.equal(resExpired.status, 400);
});

test("Stripe checkout issues valid Ed25519 monthly key and deduplicates companion invoice event", async () => {
  const { env, publicKey, kv } = makeEnv();

  const checkoutEvent = {
    id: "evt_checkout_1",
    type: "checkout.session.completed",
    data: {
      object: {
        id: "cs_test_1001",
        invoice: "in_shared_777",
        payment_status: "paid",
        customer_details: { email: "ciso@acme-corp.example", name: "Acme Corp" },
        line_items: {
          data: [
            {
              price: {
                id: "price_1UVcia2aItc9d3fFVTV1g7F9", // growth tier (100 seats)
                recurring: { interval: "month" },
              },
            },
          ],
        },
      },
    },
  };
  const checkoutBody = JSON.stringify(checkoutEvent);
  const checkoutRes = await worker.fetch(
    new Request("https://sai.freshbeats.ai/api/stripe/webhook", {
      method: "POST",
      headers: { "Stripe-Signature": signStripeBody(checkoutBody, env.STRIPE_WEBHOOK_SECRET) },
      body: checkoutBody,
    }),
    env
  );
  assert.equal(checkoutRes.status, 200);
  const checkoutJson = await checkoutRes.json();
  assert.equal(checkoutJson.status, "success");
  assert.equal(checkoutJson.tier, "growth");
  assert.equal(checkoutJson.seats, 100);
  assert.equal(checkoutJson.issued_to, "Acme Corp");

  // Cryptographically verify the Ed25519 SA2 license key
  const payload = verifySA2License(checkoutJson.license_key, publicKey);
  assert.equal(payload.company, "Acme Corp");
  assert.equal(payload.tier, "growth");
  assert.equal(payload.seats, 100);
  const daysUntilExp = (Date.parse(payload.exp) - Date.now()) / 86400000;
  assert.ok(daysUntilExp >= 33 && daysUntilExp <= 36, `Expected ~35 days, got ${daysUntilExp}`);

  // Companion invoice.payment_succeeded for the same invoice must be deduplicated
  const invoiceEvent = {
    id: "evt_invoice_1",
    type: "invoice.payment_succeeded",
    data: {
      object: {
        id: "in_shared_777",
        customer_email: "ciso@acme-corp.example",
        customer_name: "Acme Corp",
        lines: {
          data: [
            {
              price: {
                id: "price_1UVcia2aItc9d3fFVTV1g7F9",
                recurring: { interval: "month" },
              },
            },
          ],
        },
      },
    },
  };
  const invoiceBody = JSON.stringify(invoiceEvent);
  const invoiceRes = await worker.fetch(
    new Request("https://sai.freshbeats.ai/api/stripe/webhook", {
      method: "POST",
      headers: { "Stripe-Signature": signStripeBody(invoiceBody, env.STRIPE_WEBHOOK_SECRET) },
      body: invoiceBody,
    }),
    env
  );
  assert.equal(invoiceRes.status, 200);
  const invoiceJson = await invoiceRes.json();
  assert.equal(invoiceJson.status, "deduplicated");
  assert.equal(invoiceJson.dedup_key, "dedup:invoice:in_shared_777");

  // Ensure only 1 license record was persisted in KV
  const storedLicenses = [...kv._store.keys()].filter((k) => k.startsWith("license:"));
  assert.equal(storedLicenses.length, 1);
});

test("Stripe annual invoice issues ~370-day Enterprise license key", async () => {
  const { env, publicKey } = makeEnv();
  const event = {
    id: "evt_annual_1",
    type: "invoice.payment_succeeded",
    data: {
      object: {
        id: "in_annual_999",
        customer_email: "secops@globalbank.example",
        customer_name: "GlobalBank Holdings",
        lines: {
          data: [
            {
              price: {
                id: "price_1UVcjP2aItc9d3fFkLozVGGL", // enterprise tier (500 seats)
                recurring: { interval: "year" },
              },
            },
          ],
        },
      },
    },
  };
  const body = JSON.stringify(event);
  const res = await worker.fetch(
    new Request("https://sai.freshbeats.ai/api/stripe/webhook", {
      method: "POST",
      headers: { "Stripe-Signature": signStripeBody(body, env.STRIPE_WEBHOOK_SECRET) },
      body,
    }),
    env
  );
  assert.equal(res.status, 200);
  const json = await res.json();
  assert.equal(json.status, "success");
  assert.equal(json.tier, "enterprise");
  assert.equal(json.seats, 500);

  const payload = verifySA2License(json.license_key, publicKey);
  const daysUntilExp = (Date.parse(payload.exp) - Date.now()) / 86400000;
  assert.ok(daysUntilExp >= 368 && daysUntilExp <= 372, `Expected ~370 days, got ${daysUntilExp}`);
});

test("Stripe webhook ignores non-ShadowAudit Price IDs and defers unpaid checkout sessions", async () => {
  const { env } = makeEnv();

  // Unpaid async checkout -> pending_payment
  const unpaidEvent = {
    id: "evt_unpaid_1",
    type: "checkout.session.completed",
    data: {
      object: {
        id: "cs_unpaid_1",
        payment_status: "unpaid",
        metadata: { price_id: "price_1UVchN2aItc9d3fF11u52LWV" },
      },
    },
  };
  const unpaidBody = JSON.stringify(unpaidEvent);
  const unpaidRes = await worker.fetch(
    new Request("https://sai.freshbeats.ai/api/stripe/webhook", {
      method: "POST",
      headers: { "Stripe-Signature": signStripeBody(unpaidBody, env.STRIPE_WEBHOOK_SECRET) },
      body: unpaidBody,
    }),
    env
  );
  assert.equal(unpaidRes.status, 200);
  assert.equal((await unpaidRes.json()).status, "pending_payment");

  // Unknown product price -> ignored
  const otherProductEvent = {
    id: "evt_other_1",
    type: "checkout.session.completed",
    data: {
      object: {
        id: "cs_other_1",
        payment_status: "paid",
        metadata: { price_id: "price_unrelated_product_xyz" },
      },
    },
  };
  const otherBody = JSON.stringify(otherProductEvent);
  const otherRes = await worker.fetch(
    new Request("https://sai.freshbeats.ai/api/stripe/webhook", {
      method: "POST",
      headers: { "Stripe-Signature": signStripeBody(otherBody, env.STRIPE_WEBHOOK_SECRET) },
      body: otherBody,
    }),
    env
  );
  assert.equal(otherRes.status, 200);
  assert.equal((await otherRes.json()).status, "ignored");
});

test("Vendor Admin API enforces auth and supports issue, list, and delete lifecycle", async () => {
  const { env, publicKey } = makeEnv();

  // Unauthenticated access rejected with 401
  const unauthRes = await worker.fetch(
    new Request("https://sai.freshbeats.ai/api/admin/licenses"),
    env
  );
  assert.equal(unauthRes.status, 401);

  const authHeaders = {
    Authorization: `Bearer ${env.ADMIN_SECRET}`,
    "Content-Type": "application/json",
  };

  // Issue a manual beta license
  const issueRes = await worker.fetch(
    new Request("https://sai.freshbeats.ai/api/admin/issue", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        company: "Beta Tester Inc",
        email: "tester@beta.example",
        source: "beta",
        tier: "startup",
        seats: 25,
        days: 30,
        send_email: false,
      }),
    }),
    env
  );
  assert.equal(issueRes.status, 200);
  const issued = await issueRes.json();
  assert.equal(issued.status, "issued");
  const payload = verifySA2License(issued.license_key, publicKey);
  assert.equal(payload.company, "Beta Tester Inc");
  assert.equal(payload.tier, "startup");
  assert.equal(payload.seats, 25);

  // List licenses includes the issued record
  const listRes = await worker.fetch(
    new Request("https://sai.freshbeats.ai/api/admin/licenses", { headers: authHeaders }),
    env
  );
  assert.equal(listRes.status, 200);
  const listed = await listRes.json();
  assert.equal(listed.licenses.length, 1);
  assert.equal(listed.licenses[0].kv_key, issued.kv_key);

  // Delete record removes it from ledger
  const delRes = await worker.fetch(
    new Request("https://sai.freshbeats.ai/api/admin/delete", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ kv_key: issued.kv_key }),
    }),
    env
  );
  assert.equal(delRes.status, 200);
  assert.equal((await delRes.json()).deleted, true);

  const listAfter = await worker.fetch(
    new Request("https://sai.freshbeats.ai/api/admin/licenses", { headers: authHeaders }),
    env
  );
  assert.equal((await listAfter.json()).licenses.length, 0);
});
