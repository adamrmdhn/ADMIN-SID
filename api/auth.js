const crypto = require("crypto");

const COOKIE = "sid_admin_session";
const SESSION_SECONDS = 8 *  60 * 60;

function secret() {
  return process.env.SESSION_SECRET || "";
}
function sign(value) {
  return crypto.createHmac("sha256", secret()).update(value).digest("hex");
}
function safeEqual(a, b) {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function makeToken() {
  const payload = Buffer.from(JSON.stringify({
    exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS,
    nonce: crypto.randomBytes(16).toString("hex")
  })).toString("base64url");
  return `${payload}.${sign(payload)}`;
}
function verifyToken(req) {
  if (!secret()) return false;
  const cookieHeader = req.headers.cookie || "";
  const entry = cookieHeader.split(";").map(x => x.trim()).find(x => x.startsWith(COOKIE + "="));
  if (!entry) return false;
  const token = decodeURIComponent(entry.slice(COOKIE.length + 1));
  const parts = token.split(".");
  if (parts.length !== 2 || !safeEqual(sign(parts[0]), parts[1])) return false;
  try {
    const data = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    return Number(data.exp) > Math.floor(Date.now() / 1000);
  } catch (_) { return false; }
}
function setCookie(res, value, maxAge) {
  res.setHeader("Set-Cookie",
    `${COOKIE}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`);
}
module.exports.verifyToken = verifyToken;

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  if (!secret() || !process.env.ADMIN_USERNAME || !process.env.ADMIN_PASSWORD) {
    return res.status(500).json({ ok: false, message: "Environment login belum lengkap." });
  }

  if (req.method === "GET") {
    return res.status(200).json({ authenticated: verifyToken(req) });
  }
  if (req.method !== "POST") return res.status(405).json({ message: "Method not allowed" });

  const { username, password } = req.body || {};
  if (!safeEqual(username || "", process.env.ADMIN_USERNAME) ||
      !safeEqual(password || "", process.env.ADMIN_PASSWORD)) {
    return res.status(401).json({ ok: false, message: "Username atau password salah." });
  }
  setCookie(res, makeToken(), SESSION_SECONDS);
  return res.status(200).json({ ok: true });
};
module.exports.verifyToken = verifyToken;
