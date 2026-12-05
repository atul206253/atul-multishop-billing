
const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Set-Cookie": "store_customer_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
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

export async function onRequestPost({ request, env }) {
  try {
    const token = getCookie(request, "store_customer_session");

    if (token && /^[a-f0-9]{64}$/i.test(token)) {
      const tokenHash = await sha256(token);

      await env.DB.prepare(`
        DELETE FROM store_account_sessions
        WHERE token_hash = ?
      `).bind(tokenHash).run();
    }

    return json({
      success: true,
      message: "आप सफलतापूर्वक Logout हो गए हैं।"
    });

  } catch (error) {
    return json({
      success: false,
      message: "Logout में समस्या आई। दोबारा कोशिश करें।"
    }, 500);
  }
}
