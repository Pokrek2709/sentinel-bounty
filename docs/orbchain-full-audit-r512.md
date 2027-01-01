# Laporan r512 — Full audit OrbChain permukaan terjangkau (1 Jan 2027)

Atas kata user 15:45 WIB "Coba lagi full audit orbchain", ditegaskan 15:46 WIB "Hunting 2 akun". Permukaan terautentikasi dua akun ditangani main chat lewat gerbang login/browser; ronde ini mengaudit permukaan terjangkau tanpa login. Tanpa submit/email/tx/dana. Kandidat **0**, bukan honestly-empty, tanpa ✓.

## Recon ulang (drift)

- Policy orbchain.io/security tidak berubah dari r507: private-beta, Critical $2.000–5.000, High $500–2.000, Medium $150–500, Low thanks/swag, submit security@orbchain.io, ack 48 jam, triage 5 hari kerja, disclosure 90 hari, safe harbor eksplisit good-faith, scope orbchain.io + subdomain + REST/webhook API + 5 plugin ZIP + dashboard SPA + /pay/:trackId; out: infra pihak ketiga, staging, DoS/social engineering, auto-scanner tanpa validasi. AI/automated tidak dinyatakan (user terima risiko AI 31 Des 2026). Signup gratis tanpa KYC/modal, fee 1% hanya settled volume; payout metode/KYC tidak dinyatakan.
- Gerbang r511: rute login terbukti dari SPA `/app` — `/dashboard/auth/login|signup|google|forgot-password|resend-verification|verify-email` + Turnstile di rute auth. Metode serah sesi: login browser cloud/takeover gagal Turnstile berulang 31 Des, verifikasi email akun pertama kedaluwarsa 1 Jan ~12:49 WIB tanpa kabar; resend-verification tersedia di SPA. Authenticated belum teruji dari ronde ini.
- Base API aktual same-origin `orbchain.io/dashboard/...` + `/v1/...` (openapi.json 21 path; tanpa security hanya currencies/prices/receipt-public-key + POST choose-coin).

## Unauthenticated

- `/dashboard/account|balances|admin/stats|api-keys` semua 401; CORS preflight origin asing tanpa ACAO; HSTS + CSP nonce/strict-dynamic + X-Frame + nosniff ada; `.env`/`.git/config` 404; marker XSS di query homepage dan `/pay/<marker>` tidak terpantul (404); publik sah currencies/receipt-public-key/openapi/security.txt 200.
- SPA `/app` ~412 KB: 187 innerHTML, 0 eval/document.write/postMessage. Stored XSS terautentikasi belum teruji.

## Plugin ZIP 5/5 (pin versi+hash SHA-256)

- WooCommerce **0.2.20** (drift naik dari 0.2.19 r510; changelog: order trash + lock stok oversell) `8cc35d0449aacc01076258e03d9fb491d69d17da255d437333e0cf3dcba474ac`
- EDD 0.2.18 `247cbc9ada867dd646f9ed08caeb589f77ddd4dde082c057a83b0f0c93389ac9`
- PMPro 0.2.17 `f0b59f56bf9753a623975cfe74ee3522a2ce0e00a1d64eea9b0363c2ad88e2b7`
- Gravity Forms 0.2.14 `5f25104beecefb3cf72a74761875f1de63355456fedf1bee0d6b3427b0df7760`
- RCP 0.2.14 `f3563b83bde07e28ce79f563a0f2c52473d425d8a0fc7003cbdf25ee5bcf7260`
- 751 file PHP: webhook HMAC-SHA512 verify fail-closed sebelum parse, PaidCheck/EventGuard konfirmasi API/order/track + lock + dedupe event_id, tanpa eval/unserialize/shell/upload berbahaya di source sendiri, tanpa `wp_ajax_nopriv`/`register_rest_route` longgar; superglobal hanya gerbang webhook/gateway ternonce.

## Belum teruji

IDOR lintas merchant dua akun, scope API key/IP allowlist, webhook live/replay/signature, stored XSS/CSRF terautentikasi, payout/MFA, choose-coin track nyata, integrasi WordPress live — menunggu sesi terautentikasi dua akun dari main chat. Skor ~58,25 dipertahankan.
