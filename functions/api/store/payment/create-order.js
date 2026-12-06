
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

function makeOrderId() {
  return "AJK_" + crypto.randomUUID().replace(/-/g, "");
}

function makeOrderNumber() {
  const date = new Date();
  const datePart = date.toISOString().slice(0, 10).replace(/-/g, "");
  const randomPart = crypto.randomUUID().slice(0, 8).toUpperCase();

  return `AJK${datePart}${randomPart}`;
}

export async function onRequestPost({ request, env }) {
  let localOrderId = null;

  try {
    // DATABASE CHECK
    if (!env.DB) {
      return json({
        success: false,
        message: "Database connection उपलब्ध नहीं है।"
      }, 500);
    }

    // CASHFREE SECRETS CHECK

console.log("CASHFREE CONFIG CHECK", {
  appId: !!env.CASHFREE_APP_ID,
  secretKey: !!env.CASHFREE_SECRET_KEY,
  environment: env.CASHFREE_ENV || "MISSING"
});


    
    if (
      !env.CASHFREE_APP_ID ||
      !env.CASHFREE_SECRET_KEY ||
      !env.CASHFREE_ENV
    ) {
      return json({
        success: false,
        message: "Cashfree Payment Configuration उपलब्ध नहीं है।"
      }, 500);
    }

    const environment = String(env.CASHFREE_ENV).toLowerCase();

    if (!["production", "sandbox"].includes(environment)) {
      return json({
        success: false,
        message: "CASHFREE_ENV में production या sandbox दर्ज करें।"
      }, 500);
    }

    // CUSTOMER LOGIN CHECK
    const token = getCookie(request, "store_customer_session");

    if (!token || !/^[a-f0-9]{64}$/i.test(token)) {
      return json({
        success: false,
        message: "Payment करने के लिए Customer Login करें।"
      }, 401);
    }

    const tokenHash = await sha256(token);

    const customer = await env.DB.prepare(`
      SELECT
        a.id,
        a.customer_name,
        a.mobile,
        a.email,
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

    // REQUEST BODY
    let body;

    try {
      body = await request.json();
    } catch {
      return json({
        success: false,
        message: "Request Data सही नहीं है।"
      }, 400);
    }

    if (!Array.isArray(body.items) || body.items.length === 0) {
      return json({
        success: false,
        message: "आपका Cart खाली है।"
      }, 400);
    }

    if (body.items.length > 30) {
      return json({
        success: false,
        message: "एक Order में अधिकतम 30 Products रख सकते हैं।"
      }, 400);
    }

    // VALIDATE AND COMBINE CART ITEMS
    const quantities = new Map();

    for (const item of body.items) {
      const productId = String(item.id || "").trim();
      const quantity = Number(item.qty);

      if (!productId || productId.length > 100) {
        return json({
          success: false,
          message: "Product ID सही नहीं है।"
        }, 400);
      }

      if (
        !Number.isInteger(quantity) ||
        quantity < 1 ||
        quantity > 10
      ) {
        return json({
          success: false,
          message: "Product Quantity 1 से 10 के बीच होनी चाहिए।"
        }, 400);
      }

      const previous = quantities.get(productId) || 0;
      const totalQuantity = previous + quantity;

      if (totalQuantity > 10) {
        return json({
          success: false,
          message: "एक Product की अधिकतम Quantity 10 हो सकती है।"
        }, 400);
      }

      quantities.set(productId, totalQuantity);
    }

    // FETCH REAL PRODUCTS AND PRICES FROM DATABASE
    const orderItems = [];
    let subtotal = 0;

    for (const [productId, quantity] of quantities.entries()) {
      const product = await env.DB.prepare(`
        SELECT
          id,
          name,
          product_type,
          price,
          file_key
        FROM store_products
        WHERE id = ?
          AND status = 'active'
        LIMIT 1
      `).bind(productId).first();

      if (!product) {
        return json({
          success: false,
          message: "Cart में कोई Product उपलब्ध नहीं है। Cart Refresh करके दोबारा कोशिश करें।"
        }, 400);
      }

      const price = Number(product.price);

      if (!Number.isFinite(price) || price < 0) {
        return json({
          success: false,
          message: "Product की कीमत सही नहीं है।"
        }, 400);
      }

      const totalPrice = Math.round(price * quantity * 100) / 100;

      subtotal = Math.round((subtotal + totalPrice) * 100) / 100;

      orderItems.push({
        id: crypto.randomUUID(),
        product_id: product.id,
        product_name: product.name,
        product_type: product.product_type,
        quantity,
        unit_price: price,
        total_price: totalPrice,
        file_key: product.file_key || null
      });
    }

    if (!Number.isFinite(subtotal) || subtotal < 1 || subtotal > 1000000) {
      return json({
        success: false,
        message: "Order Amount ₹1 से ₹10,00,000 के बीच होना चाहिए।"
      }, 400);
    }

    // CREATE LOCAL ORDER
    const cashfreeOrderId = makeOrderId();
    const orderNumber = makeOrderNumber();

    localOrderId = crypto.randomUUID();

    const totalAmount = Number(subtotal.toFixed(2));

    const statements = [
      env.DB.prepare(`
        INSERT INTO store_orders (
          id,
          order_number,
          customer_name,
          customer_email,
          customer_mobile,
          subtotal,
          total_amount,
          payment_method,
          payment_status,
          order_status,
          cashfree_order_id
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, 'cashfree', 'pending', 'pending', ?)
      `).bind(
        localOrderId,
        orderNumber,
        customer.customer_name,
        customer.email || null,
        customer.mobile,
        totalAmount,
        totalAmount,
        cashfreeOrderId
      )
    ];

    for (const item of orderItems) {
      statements.push(
        env.DB.prepare(`
          INSERT INTO store_order_items (
            id,
            order_id,
            product_id,
            product_name,
            product_type,
            quantity,
            unit_price,
            total_price,
            file_key
          )
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).bind(
          item.id,
          localOrderId,
          item.product_id,
          item.product_name,
          item.product_type,
          item.quantity,
          item.unit_price,
          item.total_price,
          item.file_key
        )
      );
    }

    await env.DB.batch(statements);

    // CASHFREE API
    const cashfreeUrl =
      environment === "production"
        ? "https://api.cashfree.com/pg/orders"
        : "https://sandbox.cashfree.com/pg/orders";

    const origin = new URL(request.url).origin;

    const returnUrl =
      `${origin}/online-store?payment_return=1&order_id=${encodeURIComponent(cashfreeOrderId)}`;

    const cashfreePayload = {
      order_id: cashfreeOrderId,
      order_amount: totalAmount,
      order_currency: "INR",

      customer_details: {
        customer_id: customer.id,
        customer_name: customer.customer_name,
        customer_phone: customer.mobile,
        ...(customer.email &&
          /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(customer.email)
            ? { customer_email: customer.email }
            : {})
      },

      order_meta: {
        return_url: returnUrl
      },

      order_note: `Atul Jan Seva Kendra Order ${orderNumber}`
    };

    const cashfreeResponse = await fetch(cashfreeUrl, {
      method: "POST",

      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "x-api-version": "2025-01-01",
        "x-client-id": env.CASHFREE_APP_ID,
        "x-client-secret": env.CASHFREE_SECRET_KEY,
        "x-idempotency-key": crypto.randomUUID()
      },

      body: JSON.stringify(cashfreePayload)
    });

    const cashfreeData = await cashfreeResponse.json();

    if (
      !cashfreeResponse.ok ||
      !cashfreeData.payment_session_id
    ) {
      await env.DB.prepare(`
        UPDATE store_orders
        SET payment_status = 'failed',
            order_status = 'failed',
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
      `).bind(localOrderId).run();

      await env.DB.prepare(`
        INSERT INTO store_payment_events (
          id,
          order_id,
          provider,
          event_type,
          payment_status,
          amount,
          event_payload
        )
        VALUES (?, ?, 'cashfree', 'order_creation_failed',
                'failed', ?, ?)
      `).bind(
        crypto.randomUUID(),
        localOrderId,
        totalAmount,
        JSON.stringify({
          status: cashfreeResponse.status,
          response: cashfreeData
        }).slice(0, 10000)
      ).run();

      return json({
        success: false,
        message: "Cashfree Payment Order नहीं बन सका। कृपया दोबारा कोशिश करें।"
      }, 502);
    }

    // SAVE CASHFREE RESPONSE EVENT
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
      VALUES (?, ?, 'cashfree', ?, 'order_created',
              'pending', ?, ?)
    `).bind(
      crypto.randomUUID(),
      localOrderId,
      cashfreeOrderId,
      totalAmount,
      JSON.stringify({
        cashfree_order_id: cashfreeOrderId,
        order_status: cashfreeData.order_status || "ACTIVE"
      })
    ).run();

    // SUCCESS
    return json({
      success: true,
      message: "Payment Order सफलतापूर्वक बन गया।",
      order: {
        id: localOrderId,
        order_number: orderNumber,
        cashfree_order_id: cashfreeOrderId,
        amount: totalAmount,
        currency: "INR",
        payment_session_id: cashfreeData.payment_session_id
      }
    });

  } catch (error) {
    return json({
      success: false,
      message: "Payment Order बनाने में समस्या हुई।",
      error: String(error.message || error)
    }, 500);
  }
}
