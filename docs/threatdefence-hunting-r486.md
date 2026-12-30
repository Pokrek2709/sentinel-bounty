# Laporan r486 — Hunting ThreatDefence (31 Des 2026)

Atas kata user 00:58 WIB "Hunting
Threatdefence". Risiko AI tidak
dinyatakan eksplisit oleh user;
dicatat apa adanya, tidak diklaim
diterima. Policy resmi terverifikasi
ulang live threatdefence.com/
vulnerability-disclosure: Platform
P1 $5.000/P2 $1.500/P3 $500/P4 $150,
Websites P1 $1.000/P2 $300/P3 $100/
P4 $50, multiplier kualitas 0,8x-1,2x,
submit form/email
security@threatdefence.com satu isu
per laporan bahasa Inggris + PoC,
scope platform termasuk sign-in/
aplikasi + website marketing publik,
customer/third-party out, safe harbor
full eksplisit, tes hanya akun
sendiri, laporan generic/automated/AI
tanpa validasi ditutup, scanner report
tidak eligible. Fee/deposit/KYC/modal
tidak dinyatakan.

Diuji manual unauthenticated, tanpa
scanner/akun/transaksi: homepage
terbuka, reflected marker ?q= tidak
terpantul (0), security.txt valid
(contact/policy, expires 2029).
Portal platform disebut di situs
publik; fetch portal tidak terjangkau
dari alat ini, tidak diulang.
Tidak ada kebocoran/kandidat.

Kandidat 0, bukan honestly-empty,
tanpa ✓, skor ~44 watchlist.
Gerbang berikut: akun platform user
sendiri (trial/demo) untuk IDOR/auth/
tenant terauntentikasi; keputusan
risiko AI belum dinyatakan.
Tanpa submit/email.

Not checked: terauntentikasi, portal
sign-in langsung, API, duplikat privat.
