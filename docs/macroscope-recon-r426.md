# Laporan r426 — Recon Macroscope (23 Des 2026)

Kata user 21:41 WIB. Recon pasif publik saja: policy
resmi (terverifikasi run bugbounty.fyi 18:47 WIB hari
ini) + docs publik dibaca, tanpa akun/hunting/submit/
email. Auto-refill tidak disentuh karena tidak ada akun
dibuat.

Program self-hosted: Critical >$1.000, High s/d $1.000,
Medium s/d $500, Low s/d $100, submit
security@macroscope.com. Scope: web apps, APIs, MCP
services, GitHub integrations, CLI + Murmur; repo publik
prassoai out of scope. Safe harbor good-faith parsial,
automated scanning ringan saja, akun/org/repo GitHub
sendiri tanpa test account, tanpa KYC (invoice + bank
transfer, tax form mungkin). Workspace baru $100 free
usage tanpa seat fee, tetapi Auto Refill ON default dan
overage bisa ditagih bila payment method terpasang —
matikan dulu sebelum hunting apa pun. AI/agent tidak
dinyatakan eksplisit di ringkasan policy terverifikasi.

Permukaan publik dari docs: MCP server
api.macroscope.com/mcp OAuth/API key workspace, REST API
scope macroscope:read/write/billing/admin, CLI sign-in
GitHub per developer, connected tools (GitHub app,
Linear/Jira mewarisi izin akun pengotorisasi, MCP
connectors workspace/personal OAuth 2.1). Source produk
tidak publik.

Skor bau terkalibrasi r362 (tool target-smell): raw 43,
adjusted **51,75**, confidence 0,65 — **watchlist**
tertinggi sejauh ini (di atas advact 44,5), digerakkan
scope fresh 23 Des + audit publik tidak ditemukan +
crowd rendah; reward kecil menahan nilai ekonomisnya.

Denominator 8 grup: 1 tested-negative pasif (policy +
docs publik), 7 unreachable tanpa akun/hunting (web app
workspace, REST API OAuth/API key, MCP server tools,
GitHub integration/app permissions, CLI auth/session,
connected tools Linear/Jira/MCP connectors, billing/
auto-refill flow). Kandidat 0, bukan honestly-empty,
tanpa ✓.

Hipotesis (belum teruji): scope escalation OAuth
read→write/billing, MCP tool invocation lintas workspace,
GitHub app installation IDOR antar-org, connected-tool
credential exposure ke anggota workspace, CLI token
storage/session fixation, prompt-injection via PR content
ke agent ber-tools (modify_pr/mcp). Semua butuh dua akun/
workspace sendiri + kata hunting.

Pre-flight: butuh (1) kata hunting user, (2) akun
workspace user + matikan Auto Refill sebelum payment
method apa pun, (3) keputusan risiko AI unstated.
Rekomendasi: watchlist prioritas permukaan fresh, reward
kecil — nilai di kecepatan, bukan plafon.

Metrik tidak berubah: recall 154/154, FP 12, suite
4.151, crossref 8/8, curriculum 8/8. Doc repo
`docs/macroscope-recon-r426.md`.
