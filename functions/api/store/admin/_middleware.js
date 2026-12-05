
const json = (data, status = 200) => {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
};

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  const item = cookie.split(";")
    .map(v => v.trim())
    .find(v => v.startsWith(name + "="));

  return item ? item.slice(name.length + 1) : null;
}

async function sha256(value) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );

  let binary = "";
  for (const byte of new Uint8Array(digest)) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary);
}

export async function onRequest(context) {
  try {
    const { request, env } = context;

    if (!env.DB) {
      return json({
        success: false,
        message: "Database binding नहीं मिला।"
      }, 500);
    }

    const token = getCookie(request, "session");

    if (!token) {
      return json({
        success: false,
        message: "कृपया Main Admin Login करें।"
      }, 401);
    }

    const tokenHash = await sha256(token);

    const session = await env.DB.prepare(`
      SELECT
        s.user_id,
        s.expires_at,
        u.name,
        u.mobile,
        u.is_admin,
        u.status
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ?
      LIMIT 1
    `).bind(tokenHash).first();

    if (
      !session ||
      !session.expires_at ||
      new Date(session.expires_at).getTime() <= Date.now() ||
      session.status !== "active"
    ) {
      return json({
        success: false,
        message: "Login समाप्त हो गया है। दोबारा Login करें।"
      }, 401);
    }

    if (Number(session.is_admin) !== 1) {
      return json({
        success: false,
        message: "केवल Main Admin को अनुमति है।"
      }, 403);
    }

    context.data.storeAdmin = {
      id: session.user_id,
      name: session.name,
      mobile: session.mobile
    };

    return await context.next();

  } catch (error) {
    return json({
      success: false,
      message: "Store Admin सुरक्षा जाँच में समस्या हुई।",
      error: String(error.message || error)
    }, 500);
  }
}
