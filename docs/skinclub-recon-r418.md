# Laporan r418 — Recon Skin.Club (23 Des 2026)

Kata user 12:51 WIB. Recon pasif saja: halaman resmi
Bugcrowd dibaca, tanpa akun, tanpa request ke aset
in-scope, tanpa hunting/testing/submit/email.

Program terverifikasi resmi
(bugcrowd.com/engagements/skinclub-public, transisi publik
diumumkan di brief): cash P1 $1.500–3.000, P2 $500–1.500
saja; P3/P4 poin, P5 informational tanpa cash/poin.
Scope verbatim: `skin.club`/`*.skin.club` (websites, API
endpoints, Wiki, Community), `cs2.club`/`*.cs2.club`
(product mirror), `sc-auth.net`/`*.sc-auth.net` dan
`usc-auth.net`/`*.usc-auth.net` (authentication services),
integrasi Steam sisi mereka (trade bot accounts, Steam API
keys, create/verify/credit trade offers). Domain lain di
luar daftar out of scope dan tidak eligible. Fokus:
Product APIs, Authentication, Account linking, Balances,
Game mechanics, Items, Withdrawals. Safe harbor eksplisit
(CFAA/DMCA/ToS waiver). Aturan: header
`X-Bug-Bounty:<bugcrowdusername>` di semua request, throttle
wajib, scanner/high-volume/DoS dilarang, laporan AI/low-effort
dan scanner-only ditolak, laporan wajib Steam account user
ID + role + langkah reproduksi, bug saldo/item demonstrasi
nilai terkecil akun sendiri dan hasil tidak boleh
ditarik/disimpan, produksi — jangan sentuh data user lain.
Kredensial: akun Steam dengan email @bugcrowdninja.com;
submit tanpa akun terkait email itu tidak eligible reward.
Tanpa fee/deposit/KYC/modal dinyatakan. Disclosure tidak
diizinkan. Catatan drift: report guidelines menyebut admin
panel, test environments, dan MobileBuddy (tanpa Steam ID),
tetapi ketiganya tidak ada di tabel target — status
in-scope-nya ambigu, jangan disentuh sebelum klarifikasi.

Permukaan publik: source produk tidak publik; yang publik
hanya validator provably-fair roll.skin.club (repo PHP
publik, metode HMAC-SHA512) — di luar fokus bernilai dan
tidak diaudit ronde ini. Stack dari tag brief: AWS, S3,
ReactJS.

Skor bau terkalibrasi r362: raw 32, adjusted **40,75**,
confidence 0,65 — **watchlist** (program fresh 1 hari, audit
none-published, hanya 2 band cash, maks $3.000). Di atas
Socket 35/GObugfree 36, di bawah advact 44,5 dan Porkbun 42.

Denominator 8 grup: 1 tested-negative pasif (brief resmi),
7 unreachable tanpa akun (product API, auth/account linking,
balances, game mechanics, items/withdrawals, Steam
integration, admin/test/MobileBuddy ambigu). Kandidat 0,
bukan honestly-empty, tanpa ✓.

Pre-flight hunting: butuh (1) akun Bugcrowd user untuk
username header + submit, (2) akun Steam user terdaftar
dengan email @bugcrowdninja.com (langkah user, eligibility),
(3) dua akun untuk uji antar-akun, (4) kata hunting user.
Tanpa deposit; saldo/item hanya nilai terkecil akun sendiri.
Rekomendasi: watchlist layak hunting manual dua akun setelah
langkah akun user; nilai hanya P1/P2.

Metrik tidak berubah: recall 154/154, FP 12, suite 4.151,
crossref 8/8, curriculum 8/8. Doc repo
`docs/skinclub-recon-r418.md`.
