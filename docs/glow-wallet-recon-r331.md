# r331 — Glow wallet recon/pre-flight, watchlist NO-GO

18 Des 2026. User "Coba recon glow" 20:34 WIB. Recon read-only:
tanpa install ekstensi, wallet dana, transaksi, akun, submit,
email, X.

## Program terverifikasi verbatim (glow.app/bug-bounty)

Reward s/d $250.000 diskresi tim (severity, likelihood,
responsibility, first-discoverer, report quality), tanpa tabel
severity. Scope: Glow iOS app, Android app, Safari extension
di iOS app, browser extension. Hanya dua kategori valid:
(1) bug yang membocorkan recovery phrase/secret key ke pihak
ketiga, (2) bug yang mengunci wallet tidak bisa pulih.
Penyerang tanpa akses fisik device terbuka; bukan kesalahan
user disengaja. Disclosure publik duluan = diskualifikasi.
Submit email security@glow.app. PII wajib bila dibayar.
Safe harbor, automated/AI, fee/deposit, testnet, rate limit:
tidak dinyatakan. Entitas Luma Labs, Inc. (App Store/Play/
terms, via Solana Compass).

## Source publik — kunci

Source aplikasi wallet (mobile + ekstensi) TIDAK publik.
GitHub publik hanya SDK developer glow-js
(@glow-xyz/glow-client 1.5.2, rilis 24 Okt 2026; glow-react)
dan glow-id-utils terarsip Des 2023 (Solana Compass, dicek
18 Des 2026). Tidak ada audit pihak ketiga terpublikasi yang
ditemukan di situs/docs. Aktivitas jarang: ekstensi Chrome
terakhir 25 Nov 2024, iOS rilis 13 Okt 2026 setelah >2 tahun
(Solana Compass). SDK dApp-side di luar scope program (scope
hanya app/ekstensi), jadi jalur seed/secret (storage,
enkripsi, message passing, origin check) tidak bisa direview
teks lokal — sweep/PoC 0 invokasi, bukan bukti bersih.
Satu-satunya permukaan baca-lokal: bundle ekstensi dari store
(unminify) — belum dilakukan, butuh kata user terpisah karena
mengunduh artefak ekstensi; install ke browser live dilarang
di ronde ini.

## Skor bau + pre-flight

Skor bau formal r282: 38/ceiling 83, confidence 0,55,
watchlist. Sinyal known: audit none-published (14/25),
perubahan rilis iOS major 66 hari lalu (11/15), reward
$250.000 crowd low 1 band diskresi (13/15). Unknown:
programAge, tvl, teamSize, configHygiene (45 bobot) —
fail-closed, tidak dikarang.

Pre-flight r288 NO-GO: PASS scope (2 kategori sempit jelas),
stop-conditions, sibling-ledger (seed-leak via dApp/origin/
clipboard/deep-link; wallet-locked via storage corruption).
FAIL verbatim-rules (safe harbor/AI/rate tidak dinyatakan),
enroll-own-accounts (tidak ada device terhubung, ekstensi
belum diinstall, wallet test belum ada), session-readiness
(kata hunting belum ada), rate-budget (tidak dinyatakan
program). Denominator 6 grup permukaan, 0 tested, 0 positif
— bukan honestly-empty: iOS app, Android app, Safari
extension, browser extension storage/enkripsi, dApp signing
message-passing, recovery/lockout flow.

## Rekomendasi

Watchlist, jangan dibuka sekarang: bar ekstrem (hanya
seed-leak/wallet-locked), source tertutup, device tidak ada,
reward diskresi tanpa safe harbor eksplisit. Nilai harapan
di bawah Hostinger (cross-tenant akun gratis) dan target
audit lokal. Bila user tetap mau: langkahnya unduh bundle
ekstensi resmi untuk review teks lokal (tanpa install),
atau device + wallet test kosong keputusan risiko user.
Modal tidak wajib dinyatakan; dana test tidak perlu untuk
kategori seed-leak.

Metrik tidak berubah: recall 44/44, FP 12, suite 3.916,
crossref 8/8. List diperbarui satu baris tanpa ✓ (recon).
