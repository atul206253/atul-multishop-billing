
const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });

function getCookie(request, name) {
  const cookieHeader = request.headers.get("Cookie") || "";

  for (const item of cookieHeader.split(";")) {
    const parts = item.trim().split("=");
    const key = parts.shift();

    if (key === name) {
      return parts.join("=");
    }
  }

  return null;
}

async function sha256(value) {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );

  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function onRequestGet({ request, env }) {
  try {
    if (!env.DB) {
      return json({
        success: false,
        loggedIn: false,
        message: "Database connection नहीं मिला।"
      }, 500);
    }

    const token = getCookie(request, "store_customer_session");

    if (!token || !/^[a-f0-9]{64}$/i.test(token)) {
      return json({
        success: true,
        loggedIn: false,
        customer: null
      });
    }

    const tokenHash = await sha256(token);

    const session = await env.DB.prepare(`
      SELECT
        s.id AS session_id,
        s.expires_at,
        a.id,
        a.customer_name,
        a.mobile,
        a.email,
        a.role,
        a.status
      FROM store_account_sessions s
      JOIN store_accounts a ON a.id = s.account_id
      WHERE s.token_hash = ?
      LIMIT 1
    `).bind(tokenHash).first();

    if (
      !session ||
      !session.expires_at ||
      new Date(session.expires_at).getTime() <= Date.now() ||
      session.role !== "customer" ||
      session.status !== "active"
    ) {
      return json({
        success: true,
        loggedIn: false,
        customer: null
      });
    }

    return json({
      success: true,
      loggedIn: true,
      customer: {
        id: session.id,
        name: session.customer_name,
        mobile: session.mobile,
        email: session.email
      }
    });

  } catch (error) {
    return json({
      success: false,
      loggedIn: false,
      message: "Login Status जाँचने में समस्या आई।"
    }, 500);
  }
}
