# Recon OrbChain (r507, 31 Dec 2026)

Atas kata user 12:18 WIB "Recon OrbChain" + "Lanjutkan proses clone r507 tahap commit". Aturan recon-wajib r504. Read-only publik orbchain.io/security + /plugins + /faq, tanpa hunting/akun/submit/email/tx.

Policy terverifikasi resmi: private-beta, Critical $2.000–5.000, High $500–2.000, Medium $150–500, Low thanks/swag, submit security@orbchain.io, ack 48 jam, triage 5 hari kerja, disclosure terkoordinasi 90 hari. Scope orbchain.io + semua subdomain yang dioperasikan (status/docs/blog/api/pay/dashboard), REST + webhook API publik, plugin ZIP source penuh (WooCommerce/EDD/Gravity Forms/Paid Memberships Pro/Restrict Content Pro + PHP SDK), dashboard SPA + /pay/:trackId. Out: infra pihak ketiga, staging, DoS/social engineering/fisik, auto-scanner tanpa validasi, known issues. Safe harbor eksplisit untuk good-faith compliance. Akun sendiri saja, jangan gerakkan dana merchant nyata, data bukan milik sendiri hanya sebatas demonstrasi lalu stop.

AI/automated dan rate limit uji tidak dinyatakan eksplisit (hanya scanner tanpa validasi out) — hunting butuh terima risiko AI dari user. Signup email+password gratis tanpa KYC/dokumen/volume gate di https://orbchain.io/app, $0 signup/monthly/per-API-key, fee 1% hanya settled volume; metode/KYC payout bounty tidak dinyatakan. Tanpa modal untuk akun test/plugin lokal.

Kebutuhan hunting (aturan r504): kata user + terima risiko AI, 2 akun merchant test sendiri (email berbeda, role merchant biasa) untuk IDOR/horizontal priv-esc lintas merchant, API key scoped + webhook secret per akun, endpoint webhook HTTPS publik sendiri, plugin ZIP audit lokal. Wallet/modal tidak perlu untuk fase akun/API/plugin; jangan deposit/payout nyata tanpa kata user. TOTP opsional untuk uji MFA payout.

Skor adjusted ~58,25 conf 0,60 watchlist tinggi dipertahankan. Kandidat 0, bukan honestly-empty (semua permukaan terautentikasi/API/webhook/plugin//pay belum teruji), tanpa ✓.
