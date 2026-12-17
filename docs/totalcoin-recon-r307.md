# r307 — Totalcoin recon + pre-flight (tanpa hunting live)

Tanggal: 17 Desember 2026. Kata pengguna: "Apakah flexa dan totalcoin
juga modal?" Tidak ada akun, login, API, transaksi, scanner, X, submit,
atau email. Halaman resmi dibaca: `totalcoin.io/bug-bounty`,
`totalcoin.io/kyc`, `totalcoin.io/terms`. Totalcoin TIDAK diberi ✓.

## Program terverifikasi verbatim

- Submit bugbounty@totalcoin.io. Reward Low s/d $200, Medium s/d
  $500, High s/d $2.500, Critical s/d $30.000.
- Scope positif TIDAK dinyatakan. Satu-satunya batas scope verbatim:
  "the program does not apply for bugs found on our web portal
  (https://totalcoin.io). No rewards will be distributed for bugs
  found on the portal."
- Contoh Critical: authentication bypass, unauthorized asset
  transfer, manipulating funds balances. High: RCE, 2FA bypass,
  privilege escalation, membaca/mengubah data sensitif besar.
- Ineligible: social engineering, library pihak ketiga/open-source,
  physical access, DDoS, MITM, brute-force, spam, tidak
  reproducible, business logic errors, UX non-security.
- Payout: "Bounty payout is carried out in BTC or USDT to the
  internal Totalcoin platform address" — payout sendiri mensyaratkan
  akun/alamat internal platform.
- Safe harbor: TIDAK dinyatakan. Automated/AI: TIDAK dinyatakan.
  Rate limit: hanya disebut sebagai contoh Low bila berdampak.
  Enroll: tidak disebut. Testnet/sandbox/demo: tidak disebut di
  halaman program maupun terms/KYC yang dibaca.

## Modal: ya, plus KYC, plus scope kabur

- Produknya hosted wallet + exchange/P2P produksi. Terms: layanan
  butuh user account; verifikasi identitas bisa diminta untuk
  iklan, limit volume, sengketa, investigasi.
- KYC/AML resmi: identifikasi pemegang transaksi dengan scan ID/
  paspor, bank statement/utility bill, selfie/video dengan dokumen;
  level verifikasi sampai video wajah + dokumen. Akun pihak ketiga/
  bersama dilarang, jadi sibling test butuh dua identitas sah —
  bukan dua akun satu orang.
- Membuktikan kelas Critical yang dibayar (transfer aset tanpa
  otorisasi, manipulasi saldo) butuh saldo nyata di akun sendiri
  produksi. Tidak ada demo token/testnet gratis seperti WhiteBIT.
- Karena portal web eksplisit out dan scope positif tidak ditulis,
  permukaan yang tersisa diduga app/platform, tapi itu inferensi,
  bukan izin tertulis. Hunting tanpa klarifikasi scope tertulis
  berisiko reward hangus dan tanpa safe harbor.

Jadi Totalcoin paling berat dari empatnya: modal + KYC dua identitas
+ scope kabur + safe harbor tidak dinyatakan.

## Skor bau r282

Skor tercatat sebelumnya 13 insufficient data. Hitung ulang
fail-closed ronde ini: confidence 0,00, verdict skip insufficient
data — tidak ada sinyal yang cukup dikenal (umur program, audit,
perubahan, TVL, tim, crowd semua unknown). Angka 13 lama tidak
dipertahankan sebagai bukti; kesimpulan sama: jangan prioritaskan.

## Pre-flight r288: NO-GO

Gagal lebih banyak dari Flexa/Bullpen: scope (positif tidak
tertulis), verbatim-rules (safe harbor/automated/rate-limit
unknown), enroll-own-accounts (belum ada akun, KYC dua identitas),
session-readiness (kata hunting belum ada).

## Dokumen risiko r290 + perbandingan modal

- Bullpen: modal dua akun produksi, tanpa testnet, safe harbor
  bersyarat, skor 40.
- WhiteBIT: spot API gratis demo token tanpa KYC; permukaan berdana
  modal + KYC L1, skor 15.
- Flexa r306: web unauth tanpa modal, payment/Capacity modal +
  akun identitas, safe harbor eksplisit, skor 8 conf 0,40.
- Totalcoin r307: modal + KYC dua identitas, scope kabur, safe
  harbor tidak dinyatakan, insufficient data.

Rekomendasi: tetap-watchlist condong skip; jangan buka tanpa
klarifikasi scope tertulis dari Totalcoin dan keputusan risiko
eksplisit pengguna. Dari sisi modal saja WhiteBIT paling ringan,
dari nilai harapan Bullpen tetap tertinggi di antara kelas produksi.

Recall 43/43, FP 12, suite 3.796 tidak berubah (ronde recon).
