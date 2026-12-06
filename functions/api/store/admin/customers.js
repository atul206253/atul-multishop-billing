
const json = (data, status = 200) => {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
};

export async function onRequestGet({ env }) {
  try {
    if (!env.DB) {
      return json({
        success: false,
        message: "Database binding DB not found"
      }, 500);
    }

    // Registered Customers
    const customersResult = await env.DB.prepare(`
      SELECT
        id,
        customer_name,
        mobile,
        email,
        role,
        status,
        created_at
      FROM store_accounts
      WHERE role = 'customer'
      ORDER BY created_at DESC
    `).all();

    const customers = customersResult.results || [];

    // Customer Orders: Mobile Number से मिलान
    const ordersResult = await env.DB.prepare(`
      SELECT
        o.id,
        o.order_number,
        o.customer_name,
        o.customer_email,
        o.customer_mobile,
        o.subtotal,
        o.total_amount,
        o.payment_method,
        o.payment_status,
        o.order_status,
        o.cashfree_order_id,
        o.cashfree_payment_id,
        o.created_at,
        o.updated_at
      FROM store_orders o
      INNER JOIN store_accounts a
        ON TRIM(a.mobile) = TRIM(o.customer_mobile)
      WHERE a.role = 'customer'
      ORDER BY o.created_at DESC
    `).all();

    const orders = ordersResult.results || [];
    const orderIds = orders.map(order => order.id);

    let items = [];
    let payments = [];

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
          total_price,
          download_url
        FROM store_order_items
        WHERE order_id IN (${placeholders})
        ORDER BY rowid ASC
      `).bind(...orderIds).all();

      items = itemsResult.results || [];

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

    // Customer की Order History तैयार करें
    const finalCustomers = customers.map(customer => {
      const customerMobile = String(customer.mobile || "").trim();

      const customerOrders = orders
        .filter(order =>
          String(order.customer_mobile || "").trim() === customerMobile
        )
        .map(order => ({
          ...order,
          items: items.filter(
            item => item.order_id === order.id
          ),
          payments: payments.filter(
            payment => payment.order_id === order.id
          )
        }));

      const paidOrders = customerOrders.filter(order =>
        ["paid", "success"].includes(
          String(order.payment_status || "").toLowerCase()
        )
      );

      const pendingOrders = customerOrders.filter(order =>
        String(order.payment_status || "").toLowerCase() === "pending"
      );

      const failedOrders = customerOrders.filter(order =>
        String(order.payment_status || "").toLowerCase() === "failed"
      );

      const totalPurchase = paidOrders.reduce(
        (sum, order) => sum + Number(order.total_amount || 0),
        0
      );

      return {
        id: customer.id,
        customer_name: customer.customer_name,
        mobile: customer.mobile,
        email: customer.email,
        role: customer.role,
        status: customer.status,
        created_at: customer.created_at,

        stats: {
          total_orders: customerOrders.length,
          paid_orders: paidOrders.length,
          pending_orders: pendingOrders.length,
          failed_orders: failedOrders.length,
          total_purchase: totalPurchase
        },

        orders: customerOrders
      };
    });

    const totalPaidSales = finalCustomers.reduce(
      (sum, customer) =>
        sum + Number(customer.stats.total_purchase || 0),
      0
    );

    return json({
      success: true,

      stats: {
        total_customers: customers.length,

        active_customers: customers.filter(
          customer => customer.status === "active"
        ).length,

        blocked_customers: customers.filter(
          customer => customer.status !== "active"
        ).length,

        customers_with_orders: finalCustomers.filter(
          customer => customer.stats.total_orders > 0
        ).length,

        total_orders: orders.length,
        total_paid_sales: totalPaidSales
      },

      customers: finalCustomers,
      count: finalCustomers.length
    });

  } catch (error) {
    return json({
      success: false,
      message: "Customers और उनकी Order History लोड नहीं हो सकी।",
      error: error?.message || "Unknown error"
    }, 500);
  }
}
