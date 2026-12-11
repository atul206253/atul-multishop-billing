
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

function bytesToHex(bytes) {
  return Array.from(new Uint8Array(bytes))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

async function hashPassword(password, salt) {
  const encoder = new TextEncoder();

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const hash = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: 100000,
      hash: "SHA-256"
    },
    key,
    256
  );

  return bytesToHex(hash);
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
    if (!env.DB) {
      return json({
        success: false,
        message: "Database binding DB not found."
      }, 500);
    }

    const body = await request.json();
    const action = cleanText(body.action, 50);

    // CUSTOMER PASSWORD RESET
    if (action === "customer_password_reset") {
      const customerId = cleanText(body.customer_id, 100);
      const newPassword = String(body.new_password || "");

      if (!customerId) {
        return json({
          success: false,
          message: "Customer ID नहीं मिली।"
        }, 400);
      }

      if (newPassword.length < 8 || newPassword.length > 128) {
        return json({
          success: false,
          message: "Password कम से कम 8 और अधिकतम 128 अक्षरों का होना चाहिए।"
        }, 400);
      }

      const customer = await env.DB.prepare(`
        SELECT id, customer_name, mobile
        FROM store_accounts
        WHERE id = ? AND role = 'customer'
        LIMIT 1
      `).bind(customerId).first();

      if (!customer) {
        return json({
          success: false,
          message: "Customer Account नहीं मिला।"
        }, 404);
      }

      const salt = crypto.getRandomValues(new Uint8Array(16));
      const passwordSalt = bytesToHex(salt);
      const passwordHash = await hashPassword(newPassword, salt);

      await env.DB.batch([
        env.DB.prepare(`
          UPDATE store_accounts
          SET password_hash = ?, password_salt = ?
          WHERE id = ? AND role = 'customer'
        `).bind(passwordHash, passwordSalt, customerId),

        env.DB.prepare(`
          DELETE FROM store_account_sessions
          WHERE account_id = ?
        `).bind(customerId)
      ]);

      return json({
        success: true,
        message: "Customer का Password सफलतापूर्वक बदल दिया गया है। पुराने Login Sessions बंद कर दिए गए हैं।",
        customer_id: customerId
      });
    }

    // CUSTOMER BLOCK / UNBLOCK
    if (action === "customer_status") {
      const customerId = cleanText(body.customer_id, 100);
      const status = cleanText(body.status, 20).toLowerCase();

      if (!customerId) {
        return json({
          success: false,
          message: "Customer ID नहीं मिली।"
        }, 400);
      }

      if (!["active", "blocked"].includes(status)) {
        return json({
          success: false,
          message: "Customer Status सही नहीं है।"
        }, 400);
      }

      const customer = await env.DB.prepare(`
        SELECT id, customer_name, mobile, role, status
        FROM store_accounts
        WHERE id = ?
        LIMIT 1
      `).bind(customerId).first();

      if (!customer || customer.role !== "customer") {
        return json({
          success: false,
          message: "Customer Account नहीं मिला।"
        }, 404);
      }

      if (status === "blocked") {
        await env.DB.batch([
          env.DB.prepare(`
            UPDATE store_accounts
            SET status = 'blocked'
            WHERE id = ? AND role = 'customer'
          `).bind(customerId),

          env.DB.prepare(`
            DELETE FROM store_account_sessions
            WHERE account_id = ?
          `).bind(customerId)
        ]);

        return json({
          success: true,
          message: "Customer सफलतापूर्वक Block हो गया। उसके सभी पुराने Login Sessions भी बंद कर दिए गए हैं।",
          customer_id: customerId,
          status: "blocked"
        });
      }

      await env.DB.prepare(`
        UPDATE store_accounts
        SET status = 'active'
        WHERE id = ? AND role = 'customer'
      `).bind(customerId).run();

      return json({
        success: true,
        message: "Customer सफलतापूर्वक Unblock हो गया। अब वह Login कर सकता है।",
        customer_id: customerId,
        status: "active"
      });
    }

    // ORDER STATUS UPDATE (ADMIN)
    if (action === "order_status_update") {
      const orderId = cleanText(body.order_id, 100);
      const status = cleanText(body.status, 20).toLowerCase();

      if (!orderId) {
        return json({
          success: false,
          message: "Order ID नहीं मिली।"
        }, 400);
      }

      if (status !== "completed") {
        return json({
          success: false,
          message: "अभी केवल Completed Status सेट किया जा सकता है।"
        }, 400);
      }

      const order = await env.DB.prepare(`
        SELECT id, payment_status
        FROM store_orders
        WHERE id = ?
        LIMIT 1
      `).bind(orderId).first();

      if (!order) {
        return json({
          success: false,
          message: "Order नहीं मिला।"
        }, 404);
      }

      if (!["paid", "success"].includes(String(order.payment_status || "").toLowerCase())) {
        return json({
          success: false,
          message: "केवल सफल Payment वाले Order को Completed किया जा सकता है।"
        }, 400);
      }

      await env.DB.prepare(`
        UPDATE store_orders
        SET order_status = 'completed',
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
      `).bind(orderId).run();

      return json({
        success: true,
        message: "Order सफलतापूर्वक Completed कर दिया गया है।",
        order_status: "completed"
      });
    }

    // ORDER DOWNLOAD LINK SAVE
    if (action === "order_delivery_save") {
      const orderId = cleanText(body.order_id, 100);
      const itemId = cleanText(body.item_id, 100);
      const downloadUrl = validUrl(body.download_url);

      if (!orderId || !itemId) {
        return json({
          success: false,
          message: "Order ID या Product ID नहीं मिली।"
        }, 400);
      }

      if (!downloadUrl) {
        return json({
          success: false,
          message: "सही Download URL दर्ज करें।"
        }, 400);
      }

      if (downloadUrl === false) {
        return json({
          success: false,
          message: "Download URL केवल HTTP या HTTPS होना चाहिए।"
        }, 400);
      }

      const order = await env.DB.prepare(`
        SELECT id, payment_status
        FROM store_orders
        WHERE id = ?
        LIMIT 1
      `).bind(orderId).first();

      if (!order) {
        return json({
          success: false,
          message: "Order नहीं मिला।"
        }, 404);
      }

      if (order.payment_status !== "paid") {
        return json({
          success: false,
          message: "Download Link केवल सफल Payment वाले Order में जोड़ा जा सकता है।"
        }, 400);
      }

      const item = await env.DB.prepare(`
        SELECT id, order_id
        FROM store_order_items
        WHERE id = ? AND order_id = ?
        LIMIT 1
      `).bind(itemId, orderId).first();

      if (!item) {
        return json({
          success: false,
          message: "इस Order का Product नहीं मिला।"
        }, 404);
      }

      await env.DB.prepare(`
        UPDATE store_order_items
        SET download_url = ?
        WHERE id = ? AND order_id = ?
      `).bind(downloadUrl, itemId, orderId).run();

      const remaining = await env.DB.prepare(`
        SELECT COUNT(*) AS remaining
        FROM store_order_items
        WHERE order_id = ?
          AND product_type = 'digital'
          AND (download_url IS NULL OR TRIM(download_url) = '')
      `).bind(orderId).first();

      const remainingCount = Number(remaining?.remaining || 0);

      if (remainingCount === 0) {
        await env.DB.prepare(`
          UPDATE store_orders
          SET order_status = 'completed',
              updated_at = CURRENT_TIMESTAMP
          WHERE id = ?
        `).bind(orderId).run();
      } else {
        await env.DB.prepare(`
          UPDATE store_orders
          SET order_status = 'processing',
              updated_at = CURRENT_TIMESTAMP
          WHERE id = ?
        `).bind(orderId).run();
      }

      return json({
        success: true,
        message: remainingCount === 0
          ? "Download Link सेव हो गया। Order Completed कर दिया गया है।"
          : "Download Link सेव हो गया। बाकी Digital Products के Link जोड़ने पर Order Completed होगा।",
        order_status: remainingCount === 0 ? "completed" : "processing",
        remaining_downloads: remainingCount
      });
    }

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
      message: error?.message || "Server error."
    }, 500);
  }
}
