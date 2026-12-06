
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

  for (const part of cookieHeader.split(";")) {
    const index = part.indexOf("=");
    if (index === -1) continue;

    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();

    if (key === name) {
      return value;
    }
  }

  return "";
}

async function sha256(value) {
  const data = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", data);

  return Array.from(new Uint8Array(digest))
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

export async function onRequestGet({ request, env }) {
  try {
    if (!env.DB) {
      return json({
        success: false,
        message: "Database binding DB not found"
      }, 500);
    }

    // Customer Login Session
    const token = getCookie(request, "store_customer_session");

    if (!token) {
      return json({
        success: false,
        message: "कृपया पहले Customer Login करें।"
      }, 401);
    }

    const tokenHash = await sha256(token);

    // Session से Customer की पहचान
    const account = await env.DB.prepare(`
      SELECT
        a.id,
        a.customer_name,
        a.mobile,
        a.email
      FROM store_account_sessions s
      INNER JOIN store_accounts a
        ON a.id = s.account_id
      WHERE s.token_hash = ?
        AND datetime(s.expires_at) > datetime('now')
        AND a.role = 'customer'
        AND a.status = 'active'
      LIMIT 1
    `).bind(tokenHash).first();

    if (!account) {
      return json({
        success: false,
        message: "आपका Login Session समाप्त हो गया है। दोबारा Login करें।"
      }, 401);
    }

    // Customer के Order Statistics
    const stats = await env.DB.prepare(`
      SELECT
        COUNT(*) AS total_orders,

        SUM(
          CASE WHEN LOWER(payment_status) = 'paid'
          THEN 1 ELSE 0 END
        ) AS paid_orders,

        SUM(
          CASE WHEN LOWER(payment_status) = 'pending'
          THEN 1 ELSE 0 END
        ) AS pending_orders,

        SUM(
          CASE WHEN LOWER(payment_status) = 'failed'
          THEN 1 ELSE 0 END
        ) AS failed_orders,

        COALESCE(SUM(
          CASE WHEN LOWER(payment_status) = 'paid'
          THEN total_amount ELSE 0 END
        ), 0) AS total_purchase,

        COALESCE(SUM(
          CASE WHEN LOWER(payment_status) = 'pending'
          THEN total_amount ELSE 0 END
        ), 0) AS pending_amount

      FROM store_orders
      WHERE customer_mobile = ?
    `).bind(account.mobile).first();

    // Customer के Orders
    const ordersResult = await env.DB.prepare(`
      SELECT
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
        cashfree_order_id,
        cashfree_payment_id,
        created_at,
        updated_at
      FROM store_orders
      WHERE customer_mobile = ?
      ORDER BY created_at DESC
      LIMIT 100
    `).bind(account.mobile).all();

    const orders = ordersResult.results || [];
    const orderIds = orders.map(order => order.id);

    let items = [];
    let payments = [];

    if (orderIds.length) {
      const placeholders = orderIds.map(() => "?").join(",");

      // Order Items और Download URL
      const itemsResult = await env.DB.prepare(`
        SELECT
          id,
          order_id,
          product_name,
          product_type,
          quantity,
          unit_price,
          total_price,
          download_url
        FROM store_order_items
        WHERE order_id IN (${placeholders})
        ORDER BY rowid ASC
      `).bind(...orderIds).all();

      items = itemsResult.results || [];

      // Payment History
      const paymentsResult = await env.DB.prepare(`
        SELECT
          id,
          order_id,
          provider,
          provider_event_id,
          event_type,
          payment_status,
          amount,
          created_at
        FROM store_payment_events
        WHERE order_id IN (${placeholders})
        ORDER BY created_at DESC
      `).bind(...orderIds).all();

      payments = paymentsResult.results || [];
    }

    // Order के साथ Invoice Information
    const finalOrders = orders.map(order => {
      const orderItems = items.filter(
        item => item.order_id === order.id
      );

      const orderPayments = payments.filter(
        payment => payment.order_id === order.id
      );

      const isPaid =
        String(order.payment_status || "").toLowerCase() === "paid";

      return {
        ...order,

        items: orderItems,
        payments: orderPayments,

        invoice: {
          available: isPaid,
          invoice_number: isPaid
            ? `INV-${order.order_number}`
            : null,

          invoice_date: order.created_at,

          customer: {
            name: order.customer_name,
            mobile: order.customer_mobile,
            email: order.customer_email
          },

          subtotal: Number(order.subtotal || 0),
          total_amount: Number(order.total_amount || 0),

          payment_method: order.payment_method,
          payment_status: order.payment_status,

          items: isPaid ? orderItems : []
        }
      };
    });

    return json({
      success: true,

      customer: {
        id: account.id,
        name: account.customer_name,
        mobile: account.mobile,
        email: account.email
      },

      stats: {
        total_orders: Number(stats?.total_orders || 0),
        paid_orders: Number(stats?.paid_orders || 0),
        pending_orders: Number(stats?.pending_orders || 0),
        failed_orders: Number(stats?.failed_orders || 0),
        total_purchase: Number(stats?.total_purchase || 0),
        pending_amount: Number(stats?.pending_amount || 0)
      },

      orders: finalOrders,
      count: finalOrders.length
    });

  } catch (error) {
    return json({
      success: false,
      message: "आपकी Order History लोड नहीं हो सकी।",
      error: error?.message || "Unknown error"
    }, 500);
  }
}
