# Laporan r488 — Hunting FoxyCart unauthenticated (31 Des 2026)

Atas kata user 01:21 WIB "Hunting
FoxyCart, terima risiko AI". Risiko
AI diterima user; policy menolak
laporan AI/scanner tanpa verifikasi
manual, jadi temuan apa pun tetap
wajib PoC manual di akun/store
sendiri. Policy terverifikasi ulang
live foxy.io/security-contact: P1
$900–2.500, P2 $300–900, P3
$100–300, submit security@foxy.io,
scope admin.foxycart.com,
admin.foxy.io, auth.foxy.io,
api.foxycart.com, foxy-demo.
foxycart.com, store sendiri
*.foxycart.com, subdomain takeover;
merchant/www/wiki/pihak ketiga out.
Safe harbour full good-faith.
Scanner/high-volume fuzzing dilarang.

Diuji manual unauthenticated, tanpa
scanner/akun/transaksi, menghindari
known issues tanpa reward:
auth.foxy.io 404 generik tanpa data;
admin.foxycart.com dan foxy-demo
403 dari fetch alat ini (tidak
diulang/dibypass); api.foxycart.com
400 tanpa token; admin.foxy.io tanpa
teks terbaca. Reflected marker di
auth tidak terkonfirmasi terpantul
(fetch tanpa teks terbaca), jadi
tidak diklaim negatif penuh.
Tidak ada kebocoran/kandidat.

Kandidat 0, bukan honestly-empty,
tanpa ✓, skor ~42 watchlist.
Gerbang berikut: akun/store test
sendiri (dua store lintas-merchant)
untuk admin/auth/API/cart/HMAC/
customer portal terauntentikasi.
Tanpa submit/email.

Not checked: terauntentikasi, store
sendiri, API ber-token, duplikat
privat, reflected XSS terkonfirmasi.
