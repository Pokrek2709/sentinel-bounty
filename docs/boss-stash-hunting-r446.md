# Laporan r446 — Hunting Boss Stash permukaan unauthenticated (27 Des 2026)

Kata user 12:36 WIB "Hunting Boss Stash".
Manual, request terarah ~15, tanpa akun/wallet,
tanpa email/submit. Basis policy r445: safe
harbor full, scanning maks 10 req/detik, uji
hanya akun sendiri — nol request authenticated.

Denominator unauthenticated: homepage,
/bug-bounty, robots.txt, security.txt,
/developers/api, /agent, app.bossstash.com
(+loader JS, pola secret 0), api.bossstash.com/
dan /health, /merchant/invoices dan
/merchant/export tanpa key (401 "Missing API
key"), /checkout/<id tak ada>.json (404 generik),
downloads.bossstash.com/ (empty reply di root).
Header: HSTS preload, nosniff; app CSP ketat
frame-ancestors 'none', form-action 'none',
referrer no-referrer. CORS API `*` tanpa
allow-credentials, auth via API key header —
bukan kandidat.

Hasil **0 kandidat**. Bukan honestly-empty,
tanpa ✓ — 8 grup authenticated/device/source
tetap unreachable. Skor bau tetap 43,5.

Langkah user: buat sendiri wallet uji Boss
Stash (seed jangan ke chat) + merchant Boss
Pay test mode sendiri, kirim hanya konfirmasi
siap untuk hunting authenticated/IDOR tahap
berikut. Opsional minta akses source peneliti
via email security@bossstash.com.

Metrik tidak berubah: npm 18/20, Go 14/18,
recall 163/163, FP 12, suite 4.160, crossref
8/8. Doc repo `docs/boss-stash-hunting-r446.md`.
