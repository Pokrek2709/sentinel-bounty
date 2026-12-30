# Laporan r499 — Hunting Vulscan (31 Des 2026)

Atas kata user 02:14 WIB "Hunting
Vulscan, terima risiko AI". Manual
unauthenticated, scope hanya
www.vulscan.com, tanpa scanner,
tanpa akun, tanpa submit/email.

Policy terverifikasi ulang live
vulscan.com/vdp: Critical $1.337,
High $733, Medium $337, Low $137
(minimum, cap $1.337), submit
contact@vulscan.com, safe harbor
full, disclosure minimal 90 hari,
tes hanya akun test sendiri.
Automated/AI tidak dinyatakan;
risiko AI diterima user.

Diuji manual:
- Homepage 200: logo + contact +
  PGP saja, tanpa form/login/link
  aplikasi.
- /vdp terbuka, sesuai policy.
- /.well-known/security.txt valid:
  contact, PGP, policy, expires
  2031.
- /robots.txt: content-signal
  saja, tanpa path tersembunyi.
- Reflected marker ?q= tidak
  terpantul.
- /sitemap.xml 404, path acak
  404 generik.

Kandidat 0, bukan honestly-empty
penuh, tanpa ✓, skor bau ~38
watchlist rendah. Tanpa
submit/email.

Not checked: endpoint/form
tersembunyi di luar permukaan
terlihat, permukaan
terauntentikasi (tidak ditemukan
login publik), header/TLS
(sebagian out of scope), duplikat
privat.

Gerbang berikut: tutup dengan ✓
atas kata user, atau permukaan
baru bila muncul.
