
const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });

function makeId() {
  return crypto.randomUUID();
}

function makeSlug(value, id) {
  const slug = String(value || "product")
    .normalize("NFKD")
    .toLowerCase()
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 70);

  return `${slug || "product"}-${id.slice(0, 8)}`;
}

function validUrl(value) {
  if (!value) return null;

  try {
    const url = new URL(String(value).trim());

    if (url.protocol !== "https:" && url.protocol !== "http:") {
      return false;
    }

    return url.href;
  } catch {
    return false;
  }
}

function cleanText(value, maxLength = 5000) {
  return String(value ?? "").trim().slice(0, maxLength);
}

function validPrice(value, fieldName) {
  const number = Number(value ?? 0);

  if (!Number.isFinite(number) || number < 0) {
    throw new Error(`${fieldName} सही दर्ज करें।`);
  }

  return number;
}

export async function onRequestPost({ request, env }) {
  try {
    const body = await request.json();
    const action = cleanText(body.action, 50);

    // PRODUCT SAVE
    if (action === "product_save") {
      const name = cleanText(body.name, 200);
      const category = cleanText(body.category, 100) || "General";
      const productType = cleanText(body.product_type, 30) || "digital";
      const description = cleanText(body.description, 5000);
      const status = cleanText(body.status, 20) || "active";
      const imageUrl = validUrl(body.image_url);

      if (!name) {
        return json({ success: false, message: "Product का नाम जरूरी है।" }, 400);
      }

      if (!["digital", "service"].includes(productType)) {
        return json({ success: false, message: "Product type सही नहीं है।" }, 400);
      }

      if (!["active", "inactive"].includes(status)) {
        return json({ success: false, message: "Product status सही नहीं है।" }, 400);
      }

      if (imageUrl === false) {
        return json({ success: false, message: "Product image का URL सही नहीं है।" }, 400);
      }

      const price = validPrice(body.price, "Price");
      const oldPrice =
        body.old_price === "" || body.old_price === null ||
        body.old_price === undefined
          ? null
          : validPrice(body.old_price, "Old price");

      const sortOrder = Number(body.sort_order ?? 0);

      if (!Number.isInteger(sortOrder)) {
        return json({ success: false, message: "Sort order सही दर्ज करें।" }, 400);
      }

      const id = cleanText(body.id, 100) || makeId();

      const existing = await env.DB.prepare(
        "SELECT id FROM store_products WHERE id = ?"
      ).bind(id).first();

      const slug = makeSlug(name, id);

      if (existing) {
        await env.DB.prepare(`
          UPDATE store_products
          SET name = ?, slug = ?, category = ?, product_type = ?,
              description = ?, price = ?, old_price = ?, image_url = ?,
              status = ?, sort_order = ?, updated_at = CURRENT_TIMESTAMP
          WHERE id = ?
        `).bind(
          name, slug, category, productType,
          description, price, oldPrice, imageUrl,
          status, sortOrder, id
        ).run();

        return json({
          success: true,
          message: "Product सफलतापूर्वक अपडेट हो गया।",
          id
        });
      }

      await env.DB.prepare(`
        INSERT INTO store_products
        (id, name, slug, category, product_type, description,
         price, old_price, image_url, status, sort_order)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).bind(
        id, name, slug, category, productType, description,
        price, oldPrice, imageUrl, status, sortOrder
      ).run();

      return json({
        success: true,
        message: "नया Product सफलतापूर्वक सेव हो गया।",
        id
      });
    }

    // PRODUCT DELETE
    if (action === "product_delete") {
      const id = cleanText(body.id, 100);

      if (!id) {
        return json({ success: false, message: "Product ID नहीं मिली।" }, 400);
      }

      const result = await env.DB.prepare(
        "DELETE FROM store_products WHERE id = ?"
      ).bind(id).run();

      if (!result.meta?.changes) {
        return json({ success: false, message: "Product नहीं मिला।" }, 404);
      }

      return json({
        success: true,
        message: "Product डिलीट हो गया।"
      });
    }

    // BANNER SAVE
    if (action === "banner_save") {
      const title = cleanText(body.title, 200);
      const imageUrl = validUrl(body.image_url);
      const linkUrl = validUrl(body.link_url);
      const status = cleanText(body.status, 20) || "active";
      const sortOrder = Number(body.sort_order ?? 0);

      if (imageUrl === false) {
        return json({ success: false, message: "Banner image URL सही नहीं है।" }, 400);
      }

      if (linkUrl === false) {
        return json({ success: false, message: "Banner link URL सही नहीं है।" }, 400);
      }

      if (!imageUrl) {
        return json({ success: false, message: "Banner image URL जरूरी है।" }, 400);
      }

      if (!["active", "inactive"].includes(status)) {
        return json({ success: false, message: "Banner status सही नहीं है।" }, 400);
      }

      if (!Number.isInteger(sortOrder)) {
        return json({ success: false, message: "Banner sort order सही दर्ज करें।" }, 400);
      }

      const id = cleanText(body.id, 100) || makeId();

      const existing = await env.DB.prepare(
        "SELECT id FROM store_banners WHERE id = ?"
      ).bind(id).first();

      if (existing) {
        await env.DB.prepare(`
          UPDATE store_banners
          SET title = ?, image_url = ?, link_url = ?,
              status = ?, sort_order = ?
          WHERE id = ?
        `).bind(
          title, imageUrl, linkUrl, status, sortOrder, id
        ).run();

        return json({
          success: true,
          message: "Banner अपडेट हो गया।",
          id
        });
      }

      await env.DB.prepare(`
        INSERT INTO store_banners
        (id, title, image_url, link_url, status, sort_order)
        VALUES (?, ?, ?, ?, ?, ?)
      `).bind(
        id, title, imageUrl, linkUrl, status, sortOrder
      ).run();

      return json({
        success: true,
        message: "Banner सेव हो गया।",
        id
      });
    }

    // BANNER DELETE
    if (action === "banner_delete") {
      const id = cleanText(body.id, 100);

      if (!id) {
        return json({ success: false, message: "Banner ID नहीं मिली।" }, 400);
      }

      const result = await env.DB.prepare(
        "DELETE FROM store_banners WHERE id = ?"
      ).bind(id).run();

      if (!result.meta?.changes) {
        return json({ success: false, message: "Banner नहीं मिला।" }, 404);
      }

      return json({
        success: true,
        message: "Banner डिलीट हो गया।"
      });
    }

    // STORE SETTINGS SAVE
    if (action === "settings_save") {
      const allowedKeys = [
        "logo_url",
        "store_name",
        "tagline",
        "contact_mobile",
        "contact_email",
        "address"
      ];

      const settings = body.settings;

      if (!settings || typeof settings !== "object" || Array.isArray(settings)) {
        return json({ success: false, message: "Settings का डेटा सही नहीं है।" }, 400);
      }

      const statements = [];

      for (const key of allowedKeys) {
        if (settings[key] === undefined) continue;

        let value = cleanText(settings[key], 1000);

        if (key === "logo_url" && value) {
          value = validUrl(value);

          if (value === false) {
            return json({ success: false, message: "Logo URL सही नहीं है।" }, 400);
          }
        }

        statements.push(
          env.DB.prepare(`
            INSERT INTO store_settings
            (setting_key, setting_value, updated_at)
            VALUES (?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(setting_key)
            DO UPDATE SET
              setting_value = excluded.setting_value,
              updated_at = CURRENT_TIMESTAMP
          `).bind(key, value || "")
        );
      }

      if (statements.length) {
        await env.DB.batch(statements);
      }

      return json({
        success: true,
        message: "Store Settings सेव हो गईं।"
      });
    }

    return json({
      success: false,
      message: "Unknown action."
    }, 400);

  } catch (error) {
    return json({
      success: false,
      message: error.message || "Server error."
    }, 500);
  }
}
