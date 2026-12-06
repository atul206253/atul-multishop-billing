
const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });

function toBase64(buffer) {
  let binary = "";

  for (const byte of new Uint8Array(buffer)) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary);
}

async function verifySignature(secret, timestamp, rawBody, signature) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    {
      name: "HMAC",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );

  const signedData = timestamp + rawBody;

  const signatureBuffer = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(signedData)
  );

  const expectedSignature = toBase64(signatureBuffer);

  if (expectedSignature.length !== signature.length) {
    return false;
  }

  let difference = 0;

  for (let i = 0; i < expectedSignature.length; i++) {
    difference |= expectedSignature.charCodeAt(i) ^
      signature.charCodeAt(i);
  }

  return difference === 0;
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) {
      return json({
        success: false,
        message: "Database connection उपलब्ध नहीं है।"
      }, 500);
    }

    if (!env.CASHFREE_SECRET_KEY) {
      return json({
        success: false,
        message: "Cashfree Secret Key उपलब्ध नहीं है।"
      }, 500);
    }

    // CASHFREE WEBHOOK HEADERS
    const signature = request.headers.get("x-webhook-signature");
    const timestamp = request.headers.get("x-webhook-timestamp");

    if (!signature || !timestamp) {
      return json({
        success: false,
        message: "Webhook Signature या Timestamp नहीं मिला।"
      }, 400);
    }

    // READ RAW BODY BEFORE JSON PARSING
    const rawBody = await request.text();

    if (!rawBody || rawBody.length > 1024 * 1024) {
      return json({
        success: false,
        message: "Webhook Request सही नहीं है।"
      }, 400);
    }

    // VERIFY CASHFREE SIGNATURE
    const validSignature = await verifySignature(
      env.CASHFREE_SECRET_KEY,
      timestamp,
      rawBody,
      signature
    );

    if (!validSignature) {
      return json({
        success: false,
        message: "Invalid Cashfree Webhook Signature।"
      }, 401);
    }

    // PARSE VERIFIED WEBHOOK
    let payload;

    try {
      payload = JSON.parse(rawBody);
    } catch {
      return json({
        success: false,
        message: "Webhook JSON सही नहीं है।"
      }, 400);
    }

    const data = payload.data || {};
    const orderData = data.order || {};
    const paymentData = data.payment || {};

    const cashfreeOrderId = String(
      orderData.order_id || data.order_id || ""
    ).trim();

    const paymentStatus = String(
      paymentData.payment_status || ""
    ).toUpperCase();

    const paymentId = String(
      paymentData.cf_payment_id || ""
    ).trim();

    const paymentAmount = Number(paymentData.payment_amount);

    const eventType = String(
      payload.type || "payment_event"
    ).slice(0, 100);

    if (!cashfreeOrderId) {
      return json({
        success: false,
        message: "Cashfree Order ID नहीं मिली।"
      }, 400);
    }

    // FIND LOCAL ORDER
    const order = await env.DB.prepare(`
      SELECT
        id,
        order_number,
        total_amount,
        payment_status,
        cashfree_order_id
      FROM store_orders
      WHERE cashfree_order_id = ?
      LIMIT 1
    `).bind(cashfreeOrderId).first();

    if (!order) {
      return json({
        success: false,
        message: "यह Order Database में नहीं मिला।"
      }, 404);
    }

    // ONLY SUCCESSFUL PAYMENT CAN MARK ORDER PAID
    if (paymentStatus !== "SUCCESS") {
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
        paymentId || null,
        eventType,
        paymentStatus || "unknown",
        Number.isFinite(paymentAmount) ? paymentAmount : null,
        rawBody.slice(0, 10000)
      ).run();

      return json({
        success: true,
        message: "Webhook प्राप्त हुआ। Payment सफल नहीं है, इसलिए Order अपडेट नहीं किया गया।"
      });
    }

    if (!paymentId || !Number.isFinite(paymentAmount)) {
      return json({
        success: false,
        message: "Successful Payment की जानकारी अधूरी है।"
      }, 400);
    }

    // VERIFY AMOUNT
    const expectedAmount = Number(order.total_amount);

    if (
      Math.round(paymentAmount * 100) !==
      Math.round(expectedAmount * 100)
    ) {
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
        VALUES (?, ?, 'cashfree', ?, 'amount_mismatch',
                'rejected', ?, ?)
      `).bind(
        crypto.randomUUID(),
        order.id,
        paymentId,
        paymentAmount,
        rawBody.slice(0, 10000)
      ).run();

      return json({
        success: true,
        message: "Payment Amount का मिलान नहीं हुआ। Order सुरक्षित रखा गया।"
      });
    }

    // CHECK DUPLICATE PAYMENT EVENT
    const existingEvent = await env.DB.prepare(`
      SELECT id
      FROM store_payment_events
      WHERE provider = 'cashfree'
        AND provider_event_id = ?
        AND event_type = 'payment_success'
      LIMIT 1
    `).bind(paymentId).first();

    if (existingEvent) {
      return json({
        success: true,
        message: "यह Payment Webhook पहले ही Process हो चुका है।"
      });
    }

    // RECORD SUCCESSFUL PAYMENT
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
      VALUES (?, ?, 'cashfree', ?, 'payment_success',
              'paid', ?, ?)
    `).bind(
      crypto.randomUUID(),
      order.id,
      paymentId,
      paymentAmount,
      rawBody.slice(0, 10000)
    ).run();

    // UPDATE ORDER
    await env.DB.prepare(`
      UPDATE store_orders
      SET payment_status = 'paid',
          order_status = 'processing',
          cashfree_payment_id = ?,
          updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
        AND payment_status != 'paid'
    `).bind(
      paymentId,
      order.id
    ).run();

    return json({
      success: true,
      message: "Cashfree Payment Webhook सफलतापूर्वक Process हो गया।",
      order_number: order.order_number,
      payment_status: "paid"
    });

  } catch (error) {
    return json({
      success: false,
      message: "Cashfree Webhook Process नहीं हो सका।",
      error: String(error.message || error)
    }, 500);
  }
}
