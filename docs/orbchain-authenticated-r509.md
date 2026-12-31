# Hunting OrbChain terautentikasi terblokir gerbang login (r509, 31 Dec 2026)

Atas kata user 19:42 WIB "Dua akun OrbChain siap, lanjut hunting terautentikasi" + "Lanjutkan proses clone r509". Recon r507 dan hunting unauthenticated/plugin lokal r508 selesai, kandidat 0. Tanpa submit/email/tx/dana, tanpa ✓.

Dicek ronde ini: Secure Vault tidak menyimpan login orbchain.io (metadata kosong), password tidak diminta lewat chat, dan worker ronde ini tidak punya sesi browser live/takeover. Login akun A/B, dashboard, API key, dan webhook terautentikasi belum teruji — gerbang akses, bukan hasil uji. Tidak ada permintaan terautentikasi dikirim, akun dibuat, atau data merchant disentuh.

Belum teruji: IDOR/horizontal priv-esc lintas merchant, scope API key + IP allowlist, webhook live/replay/signature, stored XSS/CSRF terautentikasi, payout/MFA, choose-coin track nyata milik sendiri, plugin Gravity Forms/RCP dan integrasi WordPress live. Kandidat **0**, bukan honestly-empty. Skor adjusted ~58,25 dipertahankan.

Langkah berikut: parent membuka https://orbchain.io/app di browser live, user takeover login akun pertama (verifikasi email akun pertama kedaluwarsa 1 Jan ~12:49 WIB), lalu akun kedua. Setelah sesi tersedia, hunting manual marker sendiri per akun dan uji akses silang; kandidat wajib gerbang r237.
