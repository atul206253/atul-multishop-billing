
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
    const [productsResult, bannersResult, settingsResult] =
      await Promise.all([
        env.DB.prepare(`
          SELECT
            id,
            name,
            slug,
            category,
            product_type,
            description,
            price,
            old_price,
            image_url,
            status,
            sort_order
          FROM store_products
          WHERE status = 'active'
          ORDER BY sort_order ASC, created_at DESC
        `).all(),

        env.DB.prepare(`
          SELECT
            id,
            title,
            image_url,
            link_url,
            status,
            sort_order
          FROM store_banners
          WHERE status = 'active'
          ORDER BY sort_order ASC, created_at DESC
        `).all(),

        env.DB.prepare(`
          SELECT setting_key, setting_value
          FROM store_settings
        `).all()
      ]);

    const settings = {
      logo_url: "",
      store_name: "Atul Jan Seva Kendra",
      tagline: "Online Store – Your Work, Our Priority",
      contact_mobile: "7248855446",
      contact_email: "",
      address: "Akbarpur, Basrehar, Etawah, Uttar Pradesh"
    };

    for (const item of (settingsResult.results || [])) {
      if (Object.prototype.hasOwnProperty.call(settings, item.setting_key)) {
        settings[item.setting_key] = item.setting_value || "";
      }
    }

    return json({
      success: true,
      products: productsResult.results || [],
      banners: bannersResult.results || [],
      settings
    });

  } catch (error) {
    return json({
      success: false,
      message: "Store का डेटा लोड नहीं हो सका।",
      error: error.message
    }, 500);
  }
}
