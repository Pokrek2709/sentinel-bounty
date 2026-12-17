# r305 — WhiteBIT recon + pre-flight (tanpa hunting live)

Tanggal: 17 Desember 2026. Kata pengguna: "Kalau whitebit?" setelah
Bullpen terbukti butuh modal. Tidak ada akun, login, API, transaksi,
scanner, X, submit, atau email. Hanya halaman publik resmi dibaca:
`whitebit.uk/terms/bug-bounty-policy`, `help.whitebit.com` Bug Bounty,
`docs.whitebit.com/faq` (dibaca 2026-12-17). WhiteBIT TIDAK diberi ✓.

## Program terverifikasi verbatim

- Scope policy UK: "Resources available for vulnerabilities
  detection: whitebit.uk: https://docs.whitebit.com/" — scope sempit/
  kabur, domain .com vs .uk tidak konsisten antar halaman resmi.
- Reward: RCE Critical s/d $10.000, manipulasi saldo High s/d
  $10.000, Medium s/d $2.000, Low s/d $500. Extreme s/d $1.000.000
  diskresi penuh WhiteBIT, kriteria tidak dirinci.
- Submit: security@whitebit.com (help) / security@whitebit.uk
  (policy UK) / HackenProof (partner resmi, reputasi 50 poin,
  434 submission, $38.401 terbayar — snippet platform).
- Safe harbor bersyarat: "we agree not to take legal action against
  the researchers ... in case they comply with the industry standards
  and responsible disclosure guidelines". Larangan: akses/modifikasi
  data bukan milik sendiri, disclosure publik = reward hangus,
  DoS/self-XSS/spam/social engineering tidak eligible.
- Automated/AI: TIDAK dinyatakan. Rate limit: TIDAK dinyatakan.
  Enroll: tidak ada mekanisme enroll disebut.
- Testnet: "WhiteBIT does not offer a public testnet or sandbox."
  Pengganti: Demo Tokens gratis 0,5 DBTC + 1.000 DUSDT, tanpa KYC,
  spot DBTC_DUSDT via API standar. Margin/futures/deposit-withdraw
  testing: "use minimum order sizes on the live API".
- KYC: level 0 (email) hanya demo/API/referral; deposit/withdraw/
  trading kripto butuh KYC level 1 (ID + selfie).

## Modal: sebagian tidak, sebagian ya

Spot API bisa diuji TANPA modal pakai demo token gratis tanpa KYC —
beda dari Bullpen. Tapi permukaan bernilai (saldo, margin, futures,
deposit/withdraw, sibling antar akun berdana) tetap produksi: butuh
dua akun sendiri KYC level 1 + dana minimum live. Demo token tidak
membuktikan dampak saldo nyata.

## Skor bau r282

15, verdict skip, confidence 0,65, ceiling 50. Program tua
(~2.200 hari, sejak 2020), audit multiple-deep, crowd tinggi
(434 submission), reward maks $10rb. Config minor-drift 6/15
(scope/email .uk vs .com). Unknown: perubahan source, TVL, tim.

## Pre-flight r288: NO-GO

Gagal verbatim-rules (automated/AI + rate-limit unknown),
enroll-own-accounts (belum ada akun), session-readiness (kata
hunting belum ada). Sama seperti Bullpen r304, ditambah skor bau
jauh lebih rendah (15 vs 40).

## Dokumen risiko r290

Rekomendasi: tetap-watchlist condong skip. EV rendah: program tua
ramai, reward kecil, extreme diskresi. Satu-satunya jalur murah
adalah demo-token spot API, tapi itu permukaan paling ramai diaudit.

## Keputusan yang dibutuhkan pengguna

Hunting WhiteBIT hanya masuk akal bila: (1) terima risiko abu-abu
automated/AI + rate limit, (2) dua akun KYC level 1 + dana minimum
untuk permukaan berdana, atau batasi ke demo-token spot saja dengan
ekspektasi rendah. Rekomendasi: lewati, Bullpen 40 lebih layak
daripada WhiteBIT 15 bila modal memang disiapkan.

Recall 43/43, FP 12, suite 3.796 tidak berubah (ronde recon).
