
const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" }
  });

function toBase64(buffer) {
  return btoa(String.fromCharCode(...new Uint8Array(buffer)));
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

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: 150000,
      hash: "SHA-256"
    },
    key,
    256
  );

  return toBase64(bits);
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) {
      return json({ success: false, message: "Database not connected" }, 500);
    }

    if (!env.STORE_SETUP_KEY) {
      return json({ success: false, message: "Setup security key is not configured" }, 500);
    }

    const count = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM store_admins"
    ).first();

    if (Number(count?.total || 0) > 0) {
      return json({
        success: false,
        message: "Admin already exists. Public setup is disabled."
      }, 403);
    }

    const body = await request.json();

    const setupKey = String(body.setupKey || "");
    const username = String(body.username || "").trim().toLowerCase();
    const password = String(body.password || "");

    if (setupKey !== env.STORE_SETUP_KEY) {
      return json({ success: false, message: "Invalid setup security key" }, 401);
    }

    if (!/^[a-z0-9_]{4,30}$/.test(username)) {
      return json({
        success: false,
        message: "Username must be 4-30 characters (letters, numbers, underscore)"
      }, 400);
    }

    if (password.length < 12 || password.length > 128) {
      return json({
        success: false,
        message: "Password must be 12-128 characters"
      }, 400);
    }

    const salt = crypto.getRandomValues(new Uint8Array(16));
    const passwordHash = await hashPassword(password, salt);
    const storedHash = `pbkdf2_sha256$150000$${toBase64(salt)}$${passwordHash}`;

    const id = crypto.randomUUID();

    await env.DB.prepare(
      `INSERT INTO store_admins (id, username, password_hash, status)
       VALUES (?, ?, ?, 'active')`
    ).bind(id, username, storedHash).run();

    return json({
      success: true,
      message: "First Store Admin created successfully",
      username
    });
  } catch (error) {
    return json({
      success: false,
      message: "Admin setup failed",
      error: error.message
    }, 500);
  }
}
