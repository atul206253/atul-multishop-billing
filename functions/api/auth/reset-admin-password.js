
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
  if (mobile.startsWith("91") && mobile.length === 12) {
    mobile = mobile.slice(2);
  }
  return mobile;
}

function toBase64(bytes) {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: 100000,
      hash: "SHA-256"
    },
    key,
    256
  );

  return toBase64(new Uint8Array(bits));
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB || !env.ADMIN_PASSWORD_RESET_KEY) {
      return json({
        success: false,
        message: "Reset configuration missing."
      }, 500);
    }

    const origin = request.headers.get("Origin");
    if (origin && origin !== new URL(request.url).origin) {
      return json({ success: false, message: "Invalid origin." }, 403);
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ success: false, message: "Invalid request." }, 400);
    }

    const resetKey = String(body.reset_key || "");
    const mobile = normalizeMobile(body.mobile);
    const newPassword = String(body.new_password || "");

    if (resetKey !== env.ADMIN_PASSWORD_RESET_KEY) {
      return json({ success: false, message: "Reset Key गलत है।" }, 403);
    }

    if (!/^[6-9]\d{9}$/.test(mobile)) {
      return json({ success: false, message: "सही मोबाइल नंबर डालें।" }, 400);
    }

    if (newPassword.length < 8 || newPassword.length > 128) {
      return json({
        success: false,
        message: "Password 8 से 128 अक्षरों के बीच होना चाहिए।"
      }, 400);
    }

    const user = await env.DB.prepare(`
      SELECT id, mobile
      FROM users
      WHERE mobile = ? AND is_admin = 1 AND status = 'active'
      LIMIT 1
    `).bind(mobile).first();

    if (!user) {
      return json({
        success: false,
        message: "इस मोबाइल नंबर से Active Main Admin नहीं मिला।"
      }, 404);
    }

    const salt = crypto.getRandomValues(new Uint8Array(16));
    const passwordSalt = toBase64(salt);
    const passwordHash = await hashPassword(newPassword, salt);

    await env.DB.batch([
      env.DB.prepare(`
        UPDATE users
        SET password_hash = ?, password_salt = ?
        WHERE id = ? AND is_admin = 1
      `).bind(passwordHash, passwordSalt, user.id),

      env.DB.prepare(`
        DELETE FROM sessions
        WHERE user_id = ?
      `).bind(user.id)
    ]);

    return json({
      success: true,
      message: "Main Admin Password बदल गया है। पुराने Sessions बंद कर दिए गए हैं।"
    });

  } catch (error) {
    return json({
      success: false,
      message: "Password Reset में समस्या हुई।"
    }, 500);
  }
}
