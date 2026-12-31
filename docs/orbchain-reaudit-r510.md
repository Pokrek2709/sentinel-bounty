# Laporan r510 — Re-audit OrbChain + celah skill (31 Des 2026)

Atas kata user 22:34 WIB "Re audit orbchain". Ulangi unauthenticated + plugin lokal, cek celah skill Sentinel. Tanpa login/submit/email/tx/dana. Kandidat **0**, bukan honestly-empty, tanpa ✓.

## Re-audit

- Unauthenticated sama-origin: `/dashboard/account`, `/balances`, `/admin/stats`, `/api-keys` semua 401 missing/invalid Authorization; CORS origin asing tanpa ACAO; HSTS+CSP ada; `.env`/`.git/config` 404; marker `/pay/...` 404 dan query homepage tidak terpantul. Publik sah: `/openapi.json`, `/v1/common/currencies`, `/v1/common/receipt-public-key` 200.
- Catatan rute: `api.orbchain.io` memutus koneksi tanpa respons dari sini, sedangkan API dashboard terbukti same-origin `orbchain.io/dashboard/...` — bukan kandidat, inkonsistensi rute untuk dicatat recon.
- SPA `/app` ~412 KB: 70 path dashboard/v1 terpetakan, 187 innerHTML, 0 eval/document.write/postMessage. Stored XSS terautentikasi tetap belum teruji.
- Plugin ZIP resmi 5/5 kini diaudit lokal (751 file PHP): WooCommerce 0.2.19, EDD **0.2.18** (naik dari 0.2.17 di r508), PMPro 0.2.17, Gravity Forms 0.2.14 + RCP 0.2.14 (dua terakhir baru ronde ini). Webhook HMAC-SHA512 `hash_equals`, secret/signature kosong fail-closed di kelimanya; PaidCheck + EventGuard konfirmasi API/order/track; tanpa eval/unserialize/shell/upload berbahaya di source sendiri; tanpa `wp_ajax_nopriv`/`register_rest_route` longgar.

## Celah skill yang ditemukan

1. Recon r504 mewajibkan daftar kebutuhan akun, tetapi belum mewajibkan verifikasi **rute login** (Turnstile/Google OAuth/password) dan **metode serah sesi** (takeover vs login tersimpan) sebelum hunting dijanjikan — OrbChain terblokir Cloudflare berulang r509 padahal dua akun siap.
2. Belum ada pencatatan **kedaluwarsa verifikasi email** akun test sebagai gerbang bertanggal (akun pertama OrbChain kedaluwarsa 1 Jan ~12:49 WIB).
3. Belum ada kewajiban **pin versi+hash artefak** dan cek drift saat re-audit — EDD berubah 0.2.17→0.2.18 dalam sehari tanpa penanda di list.
4. Recon belum mewajibkan pemetaan **base API aktual** (same-origin vs subdomain) — tebakan `api.` gagal, SPA yang membuktikan rute benar.

Usul perbaikan skill ronde berikut: tambah empat poin itu ke seksi recon-wajib r504. Belum diterapkan ronde ini.

## Belum teruji

IDOR/API key/webhook/stored XSS/CSRF/payout/MFA terautentikasi, integrasi WordPress live, choose-coin track nyata — gerbang login Cloudflare + sesi takeover. Skor ~58,25 dipertahankan.
