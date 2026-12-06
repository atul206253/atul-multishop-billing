
const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });

async function createHmacSignature(secret, message) {
  const encoder = new TextEncoder();

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(message)
  );

  return btoa(
    String.fromCharCode(...new Uint8Array(signature))
  );
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }

  if (a.length !== b.length) {
    return false;
  }

  let result = 0;

  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }

  return result === 0;
}

function money(value) {
  const number = Number(value);

  return Number.isFinite(number)
    ? Math.round(number * 100)
    : NaN;
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) {
      return json({
        success: false,
        message: "Database binding DB not found"
      }, 500);
    }

    if (!env.CASHFREE_SECRET_KEY) {
      return json({
        success: false,
        message: "Cashfree secret key not configured"
      }, 500);
    }

    // Raw body जरूरी है: signature इसी से verify होगी
    const rawBody = await request.text();

    const timestamp = request.headers.get(
      "x-webhook-timestamp"
    );

    const receivedSignature = request.headers.get(
      "x-webhook-signature"
    );

    if (!timestamp || !receivedSignature) {
      return json({
        success: false,
        message: "Webhook signature headers missing"
      }, 400);
    }

    // Cashfree webhook signature verify करें
    const expectedSignature = await createHmacSignature(
      env.CASHFREE_SECRET_KEY,
      timestamp + rawBody
    );

    if (!safeEqual(expectedSignature, receivedSignature)) {
      return json({
        success: false,
        message: "Invalid Cashfree webhook signature"
      }, 401);
    }

    let payload;

    try {
      payload = JSON.parse(rawBody);
    } catch {
      return json({
        success: false,
        message: "Invalid webhook JSON"
      }, 400);
    }

    const orderData = payload?.data?.order || {};
    const paymentData = payload?.data?.payment || {};

    const cashfreeOrderId = String(
      orderData.order_id || ""
    ).trim();

    const paymentId = String(
      paymentData.cf_payment_id || ""
    ).trim();

    const paymentStatus = String(
      paymentData.payment_status || ""
    ).toUpperCase();

    const paymentAmount = Number(
      paymentData.payment_amount
    );

    if (!cashfreeOrderId || !paymentId || !paymentStatus) {
      return json({
        success: false,
        message: "Required payment details missing"
      }, 400);
    }

    // अपने डेटाबेस में ऑर्डर खोजें
    const order = await env.DB.prepare(`
      SELECT
        id,
        order_number,
        total_amount,
        payment_status,
        order_status,
        cashfree_order_id,
        cashfree_payment_id
      FROM store_orders
      WHERE cashfree_order_id = ?
      LIMIT 1
    `).bind(cashfreeOrderId).first();

    if (!order) {
      // Cashfree retry कर सके, इसलिए unknown order को स्वीकार न करें
      return json({
        success: false,
        message: "Order not found"
      }, 404);
    }

    // सफल भुगतान की राशि का मिलान
    if (paymentStatus === "SUCCESS") {
      const expectedAmount = money(order.total_amount);
      const receivedAmount = money(paymentAmount);

      if (
        !Number.isFinite(expectedAmount) ||
        !Number.isFinite(receivedAmount) ||
        expectedAmount !== receivedAmount
      ) {
        return json({
          success: false,
          message: "Payment amount mismatch"
        }, 409);
      }

      // एक ही payment ID का रिकॉर्ड पहले से है या नहीं
      const existingEvent = await env.DB.prepare(`
        SELECT id
        FROM store_payment_events
        WHERE order_id = ?
          AND provider = 'cashfree'
          AND provider_event_id = ?
        LIMIT 1
      `).bind(order.id, paymentId).first();

      if (existingEvent && order.payment_status === "paid") {
        return json({
          success: true,
          message: "Webhook already processed"
        });
      }

      // ऑर्डर को paid करें; पहले से paid हो तो downgrade न करें
      await env.DB.prepare(`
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
        new Date().toISOString(),
        order.id
      ).run();

      // Payment event रिकॉर्ड करें
      if (!existingEvent) {
        await env.DB.prepare(`
          INSERT INTO store_payment_events (
            id,
            order_id,
            provider,
            provider_event_id,
            event_type,
            payment_status,
            amount,
            event_payload
          )
          VALUES (?, ?, 'cashfree', ?, ?, ?, ?, ?)
        `).bind(
          crypto.randomUUID(),
          order.id,
          paymentId,
          String(payload.type || "PAYMENT_SUCCESS_WEBHOOK"),
          paymentStatus,
          paymentAmount,
          rawBody
        ).run();
      }

      return json({
        success: true,
        message: "Payment successfully verified",
        order_number: order.order_number
      });
    }

    // अन्य payment status का event रिकॉर्ड करें
    const existingEvent = await env.DB.prepare(`
      SELECT id
      FROM store_payment_events
      WHERE order_id = ?
        AND provider = 'cashfree'
        AND provider_event_id = ?
        AND event_type = ?
      LIMIT 1
    `).bind(
      order.id,
      paymentId,
      String(payload.type || paymentStatus)
    ).first();

    if (!existingEvent) {
      await env.DB.prepare(`
        INSERT INTO store_payment_events (
          id,
          order_id,
          provider,
          provider_event_id,
          event_type,
          payment_status,
          amount,
          event_payload
        )
        VALUES (?, ?, 'cashfree', ?, ?, ?, ?, ?)
      `).bind(
        crypto.randomUUID(),
        order.id,
        paymentId,
        String(payload.type || paymentStatus),
        paymentStatus,
        Number.isFinite(paymentAmount) ? paymentAmount : null,
        rawBody
      ).run();
    }

    return json({
      success: true,
      message: "Webhook received",
      payment_status: paymentStatus
    });

  } catch (error) {
    return json({
      success: false,
      message: "Webhook processing failed",
      error: error?.message || "Unknown error"
    }, 500);
  }
}
