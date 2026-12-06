
const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });

function getCookie(request, name) {
  const cookieHeader = request.headers.get("Cookie") || "";
  const prefix = `${name}=`;

  for (const part of cookieHeader.split(";")) {
    const value = part.trim();

    if (value.startsWith(prefix)) {
      return decodeURIComponent(value.slice(prefix.length));
    }
  }

  return "";
}

async function sha256Hex(value) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);

  return [...new Uint8Array(digest)]
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

function cashfreeBase(env) {
  return env.CASHFREE_ENV === "production"
    ? "https://api.cashfree.com/pg"
    : "https://sandbox.cashfree.com/pg";
}

function money(value) {
  const number = Number(value);

  return Number.isFinite(number)
    ? Math.round(number * 100)
    : NaN;
}

export async function onRequestGet({ request, env }) {
  try {
    if (!env.DB) {
      return json({
        success: false,
        message: "Database binding DB not found"
      }, 500);
    }

    if (
      !env.CASHFREE_APP_ID ||
      !env.CASHFREE_SECRET_KEY ||
      !env.CASHFREE_ENV
    ) {
      return json({
        success: false,
        message: "Cashfree configuration is incomplete"
      }, 500);
    }

    if (!["production", "sandbox"].includes(env.CASHFREE_ENV)) {
      return json({
        success: false,
        message: "CASHFREE_ENV must be production or sandbox"
      }, 500);
    }

    // ग्राहक लॉगिन जाँचें
    const token = getCookie(request, "store_customer_session");

    if (!token) {
      return json({
        success: false,
        message: "कृपया पहले ग्राहक लॉगिन करें"
      }, 401);
    }

    const tokenHash = await sha256Hex(token);

    const account = await env.DB.prepare(`
      SELECT
        a.id,
        a.customer_name,
        a.mobile,
        a.email
      FROM store_account_sessions s
      JOIN store_accounts a ON a.id = s.account_id
      WHERE s.token_hash = ?
        AND s.expires_at > datetime('now')
        AND a.status = 'active'
      LIMIT 1
    `).bind(tokenHash).first();

    if (!account) {
      return json({
        success: false,
        message: "लॉगिन समाप्त हो गया है। दोबारा लॉगिन करें।"
      }, 401);
    }

    // Cashfree Order ID प्राप्त करें
    const url = new URL(request.url);

    const cashfreeOrderId = String(
      url.searchParams.get("order_id") || ""
    ).trim();

    if (!cashfreeOrderId || cashfreeOrderId.length > 100) {
      return json({
        success: false,
        message: "Invalid order_id"
      }, 400);
    }

    // जाँचें कि ऑर्डर इसी ग्राहक का है
    const order = await env.DB.prepare(`
      SELECT
        id,
        order_number,
        customer_name,
        customer_email,
        customer_mobile,
        total_amount,
        payment_status,
        order_status,
        cashfree_order_id,
        cashfree_payment_id
      FROM store_orders
      WHERE cashfree_order_id = ?
        AND customer_mobile = ?
      LIMIT 1
    `).bind(cashfreeOrderId, account.mobile).first();

    if (!order) {
      return json({
        success: false,
        message: "यह ऑर्डर आपके अकाउंट से नहीं मिला"
      }, 404);
    }

    // पहले से सफल भुगतान को दोबारा अपडेट न करें
    if (order.payment_status === "paid") {
      return json({
        success: true,
        paid: true,
        message: "भुगतान पहले से सफल है",
        order_number: order.order_number,
        payment_status: "paid"
      });
    }

    // Cashfree से वास्तविक भुगतान स्थिति प्राप्त करें
    const response = await fetch(
      `${cashfreeBase(env)}/orders/${encodeURIComponent(cashfreeOrderId)}/payments`,
      {
        method: "GET",
        headers: {
          "x-client-id": env.CASHFREE_APP_ID,
          "x-client-secret": env.CASHFREE_SECRET_KEY,
          "x-api-version": "2025-01-01",
          "Accept": "application/json"
        }
      }
    );

    const responseText = await response.text();

    let payments;

    try {
      payments = responseText
        ? JSON.parse(responseText)
        : [];
    } catch {
      return json({
        success: false,
        message: "Cashfree से अमान्य जवाब मिला"
      }, 502);
    }

    if (!response.ok) {
      return json({
        success: false,
        message: "Cashfree payment status प्राप्त नहीं हो सका",
        provider_status: response.status
      }, 502);
    }

    if (!Array.isArray(payments)) {
      payments = payments?.data || [];
    }

    // SUCCESS भुगतान खोजें
    const successfulPayment = payments.find(payment =>
      String(payment.payment_status || "").toUpperCase() === "SUCCESS"
    );

    if (!successfulPayment) {
      const latestPayment = payments[0] || null;

      return json({
        success: true,
        paid: false,
        payment_status:
          latestPayment?.payment_status || "PENDING",
        message:
          "भुगतान अभी सफल नहीं हुआ है। कुछ देर बाद दोबारा जाँचें।",
        order_number: order.order_number
      });
    }

    // ऑर्डर और प्राप्त भुगतान की राशि मिलाएँ
    const expectedAmount = money(order.total_amount);

    const receivedAmount = money(
      successfulPayment.payment_amount
    );

    if (
      !Number.isFinite(expectedAmount) ||
      !Number.isFinite(receivedAmount) ||
      expectedAmount !== receivedAmount
    ) {
      return json({
        success: false,
        message:
          "भुगतान राशि ऑर्डर की राशि से मेल नहीं खाती। सहायता से संपर्क करें।"
      }, 409);
    }

    const paymentId = String(
      successfulPayment.cf_payment_id ||
      successfulPayment.payment_id ||
      ""
    );

    if (!paymentId) {
      return json({
        success: false,
        message: "Cashfree payment ID नहीं मिला"
      }, 502);
    }

    const now = new Date().toISOString();

    // सफल भुगतान पर ऑर्डर अपडेट करें
    const updateResult = await env.DB.prepare(`
      UPDATE store_orders
      SET
        payment_status = 'paid',
        order_status = CASE
          WHEN order_status = 'pending'
          THEN 'processing'
          ELSE order_status
        END,
        cashfree_payment_id = ?,
        updated_at = ?
      WHERE id = ?
        AND payment_status != 'paid'
    `).bind(
      paymentId,
      now,
      order.id
    ).run();

    // भुगतान का रिकॉर्ड सेव करें
    if ((updateResult.meta?.changes || 0) > 0) {
      await env.DB.prepare(`
        INSERT INTO store_payment_events
          (
            id,
            order_id,
            provider,
            provider_event_id,
            event_type,
            payment_status,
            amount,
            event_payload
          )
        VALUES (
          ?,
          ?,
          'cashfree',
          ?,
          'payment_verified',
          'SUCCESS',
          ?,
          ?
        )
      `).bind(
        crypto.randomUUID(),
        order.id,
        paymentId,
        Number(successfulPayment.payment_amount),
        JSON.stringify({
          cf_payment_id: paymentId,
          order_id: cashfreeOrderId,
          payment_status: successfulPayment.payment_status,
          payment_amount: successfulPayment.payment_amount,
          payment_currency:
            successfulPayment.payment_currency || "INR"
        })
      ).run();
    }

    return json({
      success: true,
      paid: true,
      payment_status: "paid",
      order_number: order.order_number,
      message: "भुगतान सफल हो गया है"
    });

  } catch (error) {
    return json({
      success: false,
      message: "Payment verification में तकनीकी समस्या आई",
      error: error?.message || "Unknown error"
    }, 500);
  }
}
