const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });

function normalizeMobile(value) {
  let mobile = String(value || "").replace(/\D/g, "");

  if (mobile.length === 12 && mobile.startsWith("91")) {
    mobile = mobile.slice(2);
  }

  return mobile;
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

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) {
      return json({
        success: false,
        message: "Database connection नहीं मिला।"
      }, 500);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({
        success: false,
        message: "Invalid request data."
      }, 400);
    }

    const name = String(body.name || body.customer_name || "").trim();
    const mobile = normalizeMobile(body.mobile);
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");

    // TERMS AND CONDITIONS CHECK
    if (body.terms_accepted !== true) {
      return json({
        success: false,
        message: "Registration के लिए Terms and Conditions स्वीकार करना जरूरी है।"
      }, 400);
    }

    if (name.length < 2 || name.length > 100) {
      return json({
        success: false,
        message: "कृपया अपना सही नाम दर्ज करें।"
      }, 400);
    }

    if (!/^[6-9]\d{9}$/.test(mobile)) {
      return json({
        success: false,
        message: "कृपया 10 अंकों का सही मोबाइल नंबर दर्ज करें।"
      }, 400);
    }

    if (email && (
      email.length > 150 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
    )) {
      return json({
        success: false,
        message: "कृपया सही Email Address दर्ज करें।"
      }, 400);
    }

    if (password.length < 8 || password.length > 128) {
      return json({
        success: false,
        message: "Password कम से कम 8 और अधिकतम 128 अक्षरों का होना चाहिए।"
      }, 400);
    }

    const existing = await env.DB.prepare(
      "SELECT id FROM store_accounts WHERE mobile = ? LIMIT 1"
    ).bind(mobile).first();

    if (existing) {
      return json({
        success: false,
        message: "इस मोबाइल नंबर से Account पहले से बना हुआ है। Login करें।"
      }, 409);
    }

    const salt = crypto.getRandomValues(new Uint8Array(16));
    const passwordSalt = bytesToHex(salt);
    const passwordHash = await hashPassword(password, salt);

    const accountId = crypto.randomUUID();

    await env.DB.prepare(`
      INSERT INTO store_accounts
      (id, customer_name, mobile, email, password_hash, password_salt, role, status)
      VALUES (?, ?, ?, ?, ?, ?, 'customer', 'active')
    `).bind(
      accountId,
      name,
      mobile,
      email,
      passwordHash,
      passwordSalt
    ).run();

    return json({
      success: true,
      message: "आपका Customer Account सफलतापूर्वक बन गया है। अब Login करें।",
      customer: {
        id: accountId,
        name,
        mobile,
        email
      }
    }, 201);

  } catch (error) {
    if (String(error.message || "").toLowerCase().includes("unique")) {
      return json({
        success: false,
        message: "इस मोबाइल नंबर से Account पहले से मौजूद है।"
      }, 409);
    }

    return json({
      success: false,
      message: "Registration में समस्या आई। कृपया दोबारा कोशिश करें।"
    }, 500);
  }
}
