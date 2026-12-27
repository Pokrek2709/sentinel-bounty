# Recon MoveRight — r454 (28 Des 2026)

Kata user 01:24 WIB. Recon saja: halaman
resmi + docs publik dibaca pasif, tanpa
hunting aktif/akun/request uji ke API/MCP/
auth/admin, tanpa submit/email.

Program terverifikasi ulang
moveright.app/resources/security/bug-bounty/
(update 22 Des 2026, Karve IT Ltd.): Critical
$1.000–2.500 (auth bypass/RCE/data skala),
High $250–1.000 (takeover, cross-tenant/
cross-zone, OAuth bypass berdampak user),
Medium $100–250 (secret terekspos tervalidasi,
stored XSS, CSRF state-changing), Low
$25–100. Payout USDC/USDT EVM atau bank CAD,
duplikat diakui tanpa bayar, ack 2 hari
kerja. Scope: moveright.app web/API /api/*
termasuk GraphQL, auth.moveright.app
FusionAuth OAuth 2.0, MCP server
moveright.app/api/mcp + OAuth flow + panduan
setup AI-assistant docs/api/, admin.
moveright.app + situs marketing, kredensial
klien terekspos yang memungkinkan serangan
di atas. Out: DoS/spam, social/physical,
pihak ketiga, header/cookie tanpa jalur
serangan, self-XSS/logout CSRF/clickjacking
tanpa dampak, scanner tanpa verifikasi
manual + PoC, non-produksi (moveright.dev)
yang tidak berdampak produksi. Safe harbor
good-faith eksplisit, akun/data sendiri,
stop-dokumentasi-lapor bila menyentuh data
pelanggan lain, disclosure terkoordinasi
90 hari, karyawan/kontraktor tidak eligible
area kerjanya. Submit support@moveright.app
subjek "Security Report", PoC bukan prosa,
jangan sertakan nilai secret mentah di email
awal (rujuk lokasi/client ID). AI/KYC/fee/
rate-limit numerik tidak dinyatakan.

Permukaan pasif docs/api/: empat panduan
MCP (Claude, ChatGPT, Grok Bot, Hermes),
semua OAuth 2.0 login browser (password/
magic link/passkey), syarat employee/admin
(customer tidak bisa MCP), sudah login
minimal sekali agar akun terhubung.
Claude/ChatGPT/Grok: klien publik PKCE,
client ID diterbitkan, secret kosong/
placeholder tidak dipakai, callback persis
terdaftar. Hermes beda: klien pra-registrasi
dengan client ID + client secret bersama
yang diterbitkan di panduan (nilai tidak
dicatat di sini), callback localhost:27890
persis, token di-cache lokal. Itu inkonsistensi
desain yang layak diuji tahap hunting
(PKCE ditegakkan untuk klien Hermes?
rotasi refresh? secret bisa dipakai
impersonasi klien di luar callback lokal?),
tetapi pasif saja dampaknya belum terbukti:
tetap butuh consent user + callback lokal
persis, dan penerbitan itu disengaja
panduan resmi. Bukan kandidat r237,
tidak divalidasi dengan memakai secret.

Changelog publik: migrasi FusionAuth +
MCP rilis Agu 2026 (metadata OAuth dipindah
ke moveright.app, email fallback introspeksi,
role mcp.access/*.*, email_verified wajib,
zone filter view_day_schedule/day_summary,
refresh-token TTL MCP 1 tahun). Des 2026:
hardening sign-in/guest/account-linking
23 Des (!2912) dan sign-in renewal 24 Des,
sesudah policy update 22 Des — permukaan
auth aktif berubah, sinyal segar dua arah
(perbaikan baru = area pernah rapuh +
sudah ditambal). Audit/SOC 2/pentest
terpublikasi tidak ditemukan pencarian ini.

Skor bau: adjusted tetap **44,5** (raw 32,
unknown 50x0,25), confidence naik 0,50 ke
0,60 — watchlist setara Gladia, di bawah
DZMM 46,5, di atas Boss Stash 43,5.

Denominator 6 grup: policy + 4 panduan MCP
+ changelog dibaca pasif; web/API/GraphQL,
auth FusionAuth, MCP server, admin
unreachable tanpa akun/kata hunting.
Kandidat **0**, bukan honestly-empty,
tanpa ✓.

Not checked: cross-zone/cross-tenant MCP
tools, OAuth redirect/PKCE/refresh tiap
klien, GraphQL authz, admin, duplikat
privat, aturan AI (tidak dinyatakan).

Langkah user: akun employee/admin MoveRight
sendiri (akun customer tidak cukup untuk
MCP) + kata hunting + keputusan risiko AI
unstated, atau target berikut.

Metrik tidak berubah: npm 18/20, Go 14/18,
recall 163/163, FP 12, suite 4.160,
crossref 8/8, payout $0.
