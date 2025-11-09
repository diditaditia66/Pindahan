(async () => {
  const fs = require('fs');
  const path = '/opt/cartenz-panel/server.cjs';
  let src = fs.readFileSync(path, 'utf8');

  // Jangan duplikasi kalau sudah pernah ditambah
  if (src.includes('app.get("/api/my"')) {
    process.exit(0);
  }

  // Sisipkan di bawah endpoint /api/accounts
  src = src.replace(
    /app\.get\("\/api\/accounts"[\s\S]*?\}\);\n/,
    (m) => m + `
// ==== MY (sementara sama seperti /api/accounts, agar my.html hidup) ====
app.get("/api/my", authRequired, async (req, res) => {
  try {
    const ssh = await listSSHAccounts().catch(() => []);
    const xr = parseXrayAccounts();
    // TODO: bila sudah ada pencatatan owner per akun, filter berdasarkan req.session.user.username
    res.json({ ssh, vmess: xr.vmess, vless: xr.vless, trojan: xr.trojan, ss: xr.ss });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
`
  );

  fs.writeFileSync(path, src);
})();
