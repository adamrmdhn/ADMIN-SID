const { verifyToken } = require("./auth");

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  if (!verifyToken(req)) return res.status(401).json({ message: "Sesi berakhir. Silakan login kembali." });
  if (req.method !== "POST") return res.status(405).json({ message: "Method not allowed" });

  const gasUrl = process.env.GAS_URL;
  const adminKey = process.env.SID_ADMIN_KEY;
  if (!gasUrl || !adminKey) return res.status(500).json({ message: "GAS_URL atau SID_ADMIN_KEY belum diatur di Vercel." });

  const body = req.body || {};
  const allowed = ["list", "update", "delete", "capabilities"];
  if (!allowed.includes(body.action)) return res.status(400).json({ message: "Action tidak diizinkan." });

  const outgoing = { ...body, key: adminKey };
  const payload = JSON.stringify(outgoing);
  if (Buffer.byteLength(payload, "utf8") > 4 * 1024 * 1024) {
    return res.status(413).json({ message: "Data terlalu besar. Unggah dokumen satu per satu dan pastikan ukuran total di bawah 4 MB." });
  }

  try {
    const response = await fetch(gasUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: payload,
      redirect: "follow"
    });
    const raw = await response.text();
    let data;
    try { data = JSON.parse(raw); }
    catch (_) { return res.status(502).json({ message: "Respons Apps Script bukan JSON.", detail: raw.slice(0, 500) }); }
    return res.status(response.ok ? 200 : response.status).json(data);
  } catch (err) {
    return res.status(502).json({ message: "Tidak dapat menghubungi Apps Script.", detail: err.message });
  }
};
