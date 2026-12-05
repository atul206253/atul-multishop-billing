
const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...headers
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

async function hashPassword(password, saltHex) {
  const salt = new Uint8Array(
    saltHex.match(/.{2}/g).map(byte => parseInt(byte, 16))
  );

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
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

async function sha256(value) {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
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

    const mobile = normalizeMobile(body.mobile);
    const password = String(body.password || "");

    if (!/^[6-9]\d{9}$/.test(mobile)) {
      return json({
        success: false,
        message: "सही 10 अंकों का मोबाइल नंबर दर्ज करें।"
      }, 400);
    }

    if (!password || password.length > 128) {
      return json({
        success: false,
        message: "कृपया सही Password दर्ज करें।"
      }, 400);
    }

    const account = await env.DB.prepare(`
      SELECT id, customer_name, mobile, email,
             password_hash, password_salt, role, status
      FROM store_accounts
      WHERE mobile = ?
      LIMIT 1
    `).bind(mobile).first();

    if (!account) {
      return json({
        success: false,
        message: "मोबाइल नंबर या Password गलत है।"
      }, 401);
    }

    if (account.role !== "customer" || account.status !== "active") {
      return json({
        success: false,
        message: "यह Account अभी Login के लिए उपलब्ध नहीं है।"
      }, 403);
    }

    const passwordHash = await hashPassword(
      password,
      account.password_salt
    );

    if (passwordHash !== account.password_hash) {
      return json({
        success: false,
        message: "मोबाइल नंबर या Password गलत है।"
      }, 401);
    }

    // नया Login Session
    const tokenBytes = crypto.getRandomValues(new Uint8Array(32));
    const token = bytesToHex(tokenBytes);
    const tokenHash = await sha256(token);

    const sessionId = crypto.randomUUID();

    const expiresAt = new Date(
      Date.now() + 7 * 24 * 60 * 60 * 1000
    ).toISOString();

    await env.DB.prepare(`
      INSERT INTO store_account_sessions
      (id, account_id, token_hash, expires_at)
      VALUES (?, ?, ?, ?)
    `).bind(
      sessionId,
      account.id,
      tokenHash,
      expiresAt
    ).run();

    const cookie = [
      `store_customer_session=${token}`,
      "HttpOnly",
      "Secure",
      "SameSite=Lax",
      "Path=/",
      "Max-Age=604800"
    ].join("; ");

    return json({
      success: true,
      message: "Login सफल हुआ।",
      customer: {
        id: account.id,
        name: account.customer_name,
        mobile: account.mobile,
        email: account.email
      }
    }, 200, {
      "Set-Cookie": cookie
    });

  } catch (error) {
    return json({
      success: false,
      message: "Login में समस्या आई। कृपया दोबारा कोशिश करें।"
    }, 500);
  }
}
