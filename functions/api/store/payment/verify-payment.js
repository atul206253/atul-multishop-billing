
const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";

  const item = cookie.split(";")
    .map(v => v.trim())
    .find(v => v.startsWith(name + "="));

  return item ? item.slice(name.length + 1) : null;
}

async function sha256(value) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );

  return Array.from(new Uint8Array(digest))
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

export async function onRequestGet({ request, env }) {
  try {
    if (!env.DB) {
      return json({
        success: false,
        message: "Database connection उपलब्ध नहीं है।"
      }, 500);
    }

    if (
      !env.CASHFREE_APP_ID ||
      !env.CASHFREE_SECRET_KEY ||
      !env.CASHFREE_ENV
    ) {
      return json({
        success: false,
        message: "Cashfree Configuration उपलब्ध नहीं है।"
      }, 500);
    }

    const environment = String(env.CASHFREE_ENV).toLowerCase();

    if (!["production", "sandbox"].includes(environment)) {
      return json({
        success: false,
        message: "Cashfree Environment सही नहीं है।"
      }, 500);
    }

    // CUSTOMER LOGIN CHECK
    const token = getCookie(request, "store_customer_session");

    if (!token || !/^[a-f0-9]{64}$/i.test(token)) {
      return json({
        success: false,
        message: "कृपया Customer Login करें।"
      }, 401);
    }

    const tokenHash = await sha256(token);

    const customer = await env.DB.prepare(`
      SELECT
        a.id,
        a.customer_name,
        a.mobile,
        a.role,
        a.status,
        s.expires_at
      FROM store_account_sessions s
      JOIN store_accounts a ON a.id = s.account_id
      WHERE s.token_hash = ?
      LIMIT 1
    `).bind(tokenHash).first();

    if (
      !customer ||
      !customer.expires_at ||
      new Date(customer.expires_at).getTime() <= Date.now() ||
      customer.role !== "customer" ||
      customer.status !== "active"
    ) {
      return json({
        success: false,
        message: "Customer Login समाप्त हो गया है। दोबारा Login करें।"
      }, 401);
    }

    // CASHFREE ORDER ID
    const url = new URL(request.url);
    const cashfreeOrderId = String(
      url.searchParams.get("order_id") || ""
    ).trim();

    if (
      !/^AJK_[a-f0-9]{32}$/i.test(cashfreeOrderId)
    ) {
      return json({
        success: false,
        message: "Order ID सही नहीं है।"
      }, 400);
    }

    // CHECK LOCAL ORDER AND CUSTOMER OWNERSHIP
    const order = await env.DB.prepare(`
      SELECT
        id,
        order_number,
        customer_name,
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
    `).bind(cashfreeOrderId, customer.mobile).first();

    if (!order) {
      return json({
        success: false,
        message: "यह Order आपके Account में नहीं मिला।"
      }, 404);
    }

    // ALREADY VERIFIED
    if (order.payment_status === "paid") {
      return json({
        success: true,
        paid: true,
        message: "Payment पहले से सफलतापूर्वक Verify हो चुका है।",
        order: {
          id: order.id,
          order_number: order.order_number,
          amount: Number(order.total_amount),
          payment_status: "paid",
          order_status: order.order_status
        }
      });
    }

    // CASHFREE PAYMENT STATUS API
    const cashfreeBaseUrl =
      environment === "production"
        ? "https://api.cashfree.com/pg"
        : "https://sandbox.cashfree.com/pg";

    const cashfreeResponse = await fetch(
      `${cashfreeBaseUrl}/orders/${encodeURIComponent(cashfreeOrderId)}/payments`,
      {
        method: "GET",
        headers: {
          "Accept": "application/json",
          "x-api-version": "2025-01-01",
          "x-client-id": env.CASHFREE_APP_ID,
          "x-client-secret": env.CASHFREE_SECRET_KEY
        }
      }
    );

    let payments;

    try {
      payments = await cashfreeResponse.json();
    } catch {
      payments = null;
    }

    if (!cashfreeResponse.ok || !Array.isArray(payments)) {
      return json({
        success: false,
        paid: false,
        message: "Cashfree से Payment Status प्राप्त नहीं हो सका।",
        retry: true
      }, 502);
    }

    // FIND SUCCESSFUL PAYMENT
    const successfulPayment = payments.find(payment =>
      String(payment.payment_status || "").toUpperCase() === "SUCCESS"
    );

    if (!successfulPayment) {
      const statuses = payments.map(payment =>
        String(payment.payment_status || "").toUpperCase()
      );

      const hasPending = statuses.some(status =>
        ["PENDING", "NOT_ATTEMPTED"].includes(status)
      );

      return json({
        success: true,
        paid: false,
        payment_status: hasPending ? "pending" : "not_success",
        message: hasPending
          ? "Payment अभी Pending है। कुछ देर बाद दोबारा जाँच करें।"
          : "Payment अभी सफल नहीं हुआ है।",
        retry: true
      });
    }

    // VERIFY PAYMENT AMOUNT
    const paidAmount = Number(successfulPayment.payment_amount);
    const orderAmount = Number(order.total_amount);

    if (
      !Number.isFinite(paidAmount) ||
      Math.round(paidAmount * 100) !== Math.round(orderAmount * 100)
    ) {
      return json({
        success: false,
        paid: false,
        message: "Payment Amount का मिलान नहीं हुआ। Order Verify नहीं किया गया।"
      }, 409);
    }

    const paymentId = String(
      successfulPayment.cf_payment_id || ""
    );

    if (!paymentId) {
      return json({
        success: false,
        paid: false,
        message: "Cashfree Payment ID उपलब्ध नहीं है।"
      }, 502);
    }

    // IDEMPOTENCY CHECK
    const existingEvent = await env.DB.prepare(`
      SELECT id
      FROM store_payment_events
      WHERE provider = 'cashfree'
        AND provider_event_id = ?
        AND event_type = 'payment_verified'
      LIMIT 1
    `).bind(paymentId).first();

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
        VALUES (?, ?, 'cashfree', ?, 'payment_verified',
                'paid', ?, ?)
      `).bind(
        crypto.randomUUID(),
        order.id,
        paymentId,
        paidAmount,
        JSON.stringify({
          cf_payment_id: paymentId,
          payment_status: "SUCCESS",
          payment_amount: paidAmount
        })
      ).run();
    }

    // UPDATE ORDER ONLY AFTER CASHFREE VERIFICATION
    await env.DB.prepare(`
      UPDATE store_orders
      SET payment_status = 'paid',
          order_status = 'processing',
          cashfree_payment_id = ?,
          updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
        AND payment_status != 'paid'
    `).bind(paymentId, order.id).run();

    return json({
      success: true,
      paid: true,
      message: "Payment सफलतापूर्वक Verify हो गया।",
      order: {
        id: order.id,
        order_number: order.order_number,
        amount: paidAmount,
        payment_id: paymentId,
        payment_status: "paid",
        order_status: "processing"
      }
    });

  } catch (error) {
    return json({
      success: false,
      message: "Payment Verification में समस्या हुई।",
      error: String(error.message || error)
    }, 500);
  }
}
