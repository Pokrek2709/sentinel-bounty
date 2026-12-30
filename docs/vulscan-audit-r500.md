# Laporan r500 — Lanjut audit Vulscan permukaan sisa (31 Des 2026)

Atas kata user 02:18 WIB "Lanjut audit". Manual unauthenticated, scope resmi hanya www.vulscan.com, tanpa scanner/bruteforce, tanpa akun, tanpa submit/email. Subdomain/API di luar scope tidak disentuh: content.vulscan.com dan learn.vulscan.com eksplisit out di policy.

Policy terverifikasi ulang live www.vulscan.com/vdp: Critical $1.337, High $733, Medium $337, Low $137 (minimum, cap $1.337), submit contact@vulscan.com, safe harbor full, disclosure minimal 90 hari, tes hanya akun test sendiri. Out of scope eksplisit termasuk clickjacking halaman tanpa aksi sensitif, CSRF form unauthenticated, serangan MITM, isu cipher SSL/TLS lemah, banner/version disclosure.

Diuji manual permukaan sisa www:
- Header / dan /vdp: 200 via Cloudflare, Cache-Control public max-age=0 must-revalidate; tanpa Set-Cookie (tidak ada sesi/cookie untuk diuji), tanpa HSTS/CSP/X-Frame-Options/X-Content-Type-Options/Referrer-Policy. Ketiadaan header ini bukan kandidat: clickjacking tanpa aksi sensitif dan MITM/TLS eksplisit out of scope, tidak ada form/aksi sensitif di halaman.
- HTTP: http://www.vulscan.com/ menjawab 200 dengan body identik HTTPS (sha256 sama), tanpa redirect ke HTTPS. Bukan kandidat terpisah: eksploitasinya butuh MITM, eksplisit out of scope; dicatat sebagai observasi hardening saja.
- TLS: koneksi HTTPS terverifikasi dari alat ini (sertifikat perantara egress sandbox, jadi detail sertifikat asal tidak diklaim); cipher lemah out of scope.
- Form/JS: 0 form di / dan /vdp. JS hanya Google Analytics + Facebook Pixel inline di kedua halaman, Bootstrap 5.1.3 bundle CDN di /vdp; tanpa bundle lokal, tanpa endpoint API yang dirujuk. Link hanya pgp-key.txt, /, css/main.css, mailto, dan CDN/font publik.
- Path in-scope wajar: /vdp, /pgp-key.txt, /img/favicon-32x32.png semua 200 sesuai fungsi; OPTIONS / menjawab 405 tanpa Allow/Access-Control-Allow-Origin.

Kandidat 0, bukan honestly-empty penuh, tanpa ✓, skor bau ~38 watchlist rendah. Tanpa submit/email. Gerbang r237 tidak terpicu karena tidak ada kandidat.

Not checked: subdomain/API out of scope (tidak disentuh), permukaan terauntentikasi (tidak ditemukan login publik/akun test), sertifikat asal di balik egress, duplikat privat.

Gerbang berikut: tutup dengan ✓ atas kata user, atau permukaan baru bila muncul.
