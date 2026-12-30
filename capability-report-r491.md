# Laporan r491 — Penutupan FoxyCart (31 Des 2026)

Atas kata user 01:33 WIB "Foxy
ceklis saja". Ronde administratif,
bukan hunting baru. FoxyCart
dipindah ke seksi Sudah dikerjakan
di bugbounty-list.md dengan ✓,
satu baris.

Ringkasan r487–r488: skor ~42
watchlist, kandidat 0. Recon r487
policy terverifikasi live foxy.io/
security-contact: P1 $900–2.500,
P2 $300–900, P3 $100–300, submit
security@foxy.io, scope admin/auth/
API/demo + store sendiri, safe
harbour full, scanner dilarang,
laporan AI tanpa verifikasi manual
ditolak. Hunting unauthenticated
r488 (risiko AI diterima user)
manual tanpa scanner/akun/transaksi:
auth 404 generik, admin + demo 403
dari fetch, API 400 tanpa token,
reflected marker tidak terkonfirmasi.

Sisa tidak dikejar: akun/store test
sendiri (dua store lintas-merchant)
untuk admin/auth/API/cart/HMAC/
customer portal terauntentikasi.
Penutupan bukan honestly-empty penuh.

Tanpa submit/email. Kandidat 0,
payout $0 dari program ini.

Not checked: terauntentikasi, store
sendiri, API ber-token, duplikat
privat, reflected XSS terkonfirmasi.
