
const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });

export async function onRequestGet({ env }) {
  try {
    if (!env.DB) {
      return json({
        success: false,
        message: "Database binding DB not found"
      }, 500);
    }

    // सभी Orders के आंकड़े
    const stats = await env.DB.prepare(`
      SELECT
        COUNT(*) AS total_orders,
        SUM(CASE WHEN payment_status = 'paid' THEN 1 ELSE 0 END) AS paid_orders,
        SUM(CASE WHEN payment_status = 'pending' THEN 1 ELSE 0 END) AS pending_orders,
        SUM(CASE WHEN payment_status = 'failed' THEN 1 ELSE 0 END) AS failed_orders,
        COALESCE(SUM(
          CASE WHEN payment_status = 'paid'
          THEN total_amount ELSE 0 END
        ), 0) AS total_sales,
        COALESCE(SUM(
          CASE WHEN payment_status = 'pending'
          THEN total_amount ELSE 0 END
        ), 0) AS pending_amount
      FROM store_orders
    `).first();

    // कुल Registered Customers
    const customerStats = await env.DB.prepare(`
      SELECT COUNT(*) AS total_customers
      FROM store_accounts
      WHERE role = 'customer'
        AND status = 'active'
    `).first();

    // नवीनतम 200 Orders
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
      ORDER BY created_at DESC
      LIMIT 200
    `).all();

    const orders = ordersResult.results || [];
    const orderIds = orders.map(order => order.id);

    let items = [];
    let payments = [];

    // Order Items प्राप्त करें
    if (orderIds.length) {
      const placeholders = orderIds.map(() => "?").join(",");

      const itemsResult = await env.DB.prepare(`
        SELECT
          id,
          order_id,
          product_id,
          product_name,
          product_type,
          quantity,
          unit_price,
          total_price
        FROM store_order_items
        WHERE order_id IN (${placeholders})
        ORDER BY rowid ASC
      `).bind(...orderIds).all();

      items = itemsResult.results || [];

      // Payment History प्राप्त करें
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

    // प्रत्येक Order के साथ उसके Products और Payments जोड़ें
    const finalOrders = orders.map(order => ({
      ...order,

      items: items.filter(
        item => item.order_id === order.id
      ),

      payments: payments.filter(
        payment => payment.order_id === order.id
      )
    }));

    return json({
      success: true,

      stats: {
        total_orders: Number(stats?.total_orders || 0),
        paid_orders: Number(stats?.paid_orders || 0),
        pending_orders: Number(stats?.pending_orders || 0),
        failed_orders: Number(stats?.failed_orders || 0),
        total_sales: Number(stats?.total_sales || 0),
        pending_amount: Number(stats?.pending_amount || 0),
        total_customers: Number(customerStats?.total_customers || 0)
      },

      orders: finalOrders,

      count: finalOrders.length
    });

  } catch (error) {
    return json({
      success: false,
      message: "Orders और Payment History लोड नहीं हो सकी।",
      error: error?.message || "Unknown error"
    }, 500);
  }
}
