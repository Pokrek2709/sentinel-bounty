# Laporan r485 — Hunting UUPAY (31 Des 2026)

Atas kata user 00:16 WIB "Hunting UUPAY,
terima risiko AI". Policy resmi
terverifikasi ulang live
uupay.com/announcements/security-update-20260722:
Critical $5.000–50.000+ USDT, High
$1.500–5.000, Medium $300–1.500, Low
$50–300, submit security@uupay.com,
scope *.uupay.com + api.uupay.com +
app iOS/Android + kontrak custody/
deposit/withdrawal, DoS/social/physical/
third-party out, safe harbor eksplisit.
Automated/AI/rate/test-account/KYC/modal
tidak dinyatakan; risiko AI diterima user.

Diuji manual unauthenticated, tanpa
scanner/akun/transaksi: uupay.com 200,
api.uupay.com 403, /login 404,
security.txt 404, robots.txt 200,
reflected marker ?q= tidak terpantul (0).
Tidak ada kebocoran/kandidat.

Kandidat 0, bukan honestly-empty, tanpa ✓,
skor ~44 watchlist. Gerbang berikut:
akun test user sendiri (KYC/modal payment
belum diputuskan) untuk IDOR/auth/API
terauntentikasi; mobile/kontrak belum.
Tanpa submit/email.

Not checked: terauntentikasi, mobile,
smart contract, duplikat privat.
