
export async function onRequestGet({ env }) {
  try {
    if (!env.DB) {
      return Response.json({
        success: false,
        message: "Database binding DB not found"
      }, { status: 500 });
    }

    const tables = [
      "store_products",
      "store_banners",
      "store_settings",
      "store_orders",
      "store_order_items",
      "store_payment_events",
      "store_admins",
      "store_admin_sessions",
      "store_customers",
      "store_customer_sessions"
    ];

    const results = await env.DB.prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table'"
    ).all();

    const existing = new Set(
      (results.results || []).map(row => row.name)
    );

    const missing = tables.filter(name => !existing.has(name));

    return Response.json({
      success: missing.length === 0,
      message: missing.length === 0
        ? "Store database connected successfully"
        : "Some Store tables are missing",
      tables_found: tables.filter(name => existing.has(name)),
      missing_tables: missing
    });
  } catch (error) {
    return Response.json({
      success: false,
      message: "Database check failed",
      error: error.message
    }, { status: 500 });
  }
}
