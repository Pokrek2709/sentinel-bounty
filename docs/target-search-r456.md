# Pencarian target baru skor bau tinggi — r456 (28 Des 2026)

Kata user 11:39 WIB. Read-only publik, tanpa
akun/email/submit/hunting/login X. Saring cash
nyata, tanpa modal/deposit/stake/bond, belum di
list, dedupe bugbounty-fyi-seen (298 entri) +
x-*-seen. Skor bau target-smell.cjs,
adjusted = raw + unknownWeight x 0,25.
Pelajaran MoveRight diterapkan: permukaan
bernilai yang butuh akun yang tidak bisa dibuat
sendiri dinilai praktis rendah dan dinyatakan.

## Ditambah ke list Belum dikerjakan, tanpa ✓

1. **Furlpay — adjusted 63,25** (raw 57,
   conf 0,75), verdict prioritas, tertinggi
   sejauh ini di atas Macroscope 51,75.
   Policy resmi furlpay.com/legal/
   responsible-disclosure, update 2 Jul 2026:
   Critical $5.000–25.000, High $2.000–5.000,
   Medium $500–2.000, Low $100–500, payout
   USDC ke wallet Furlpay atau bank transfer,
   submit security@furlpay.com subjek
   [SECURITY]. Scope: furlpay.com + semua
   subdomain, REST/GraphQL /api/v* termasuk
   x402 agent payment protocol, SDK resmi
   @furlpay/sdk + @furlpay/x402, mobile
   iOS/Android, smart contract terdeploy
   Base/Solana/Arbitrum/Ethereum. Safe harbor
   eksplisit good-faith, akun sendiri, automated
   tools volume wajar, scanner tanpa PoC out.
   AI/KYC/fee/deposit tidak dinyatakan.
   Sinyal bau: verified-claims register repo
   resmi menyatakan tidak ada audit pihak
   ketiga, PCI DSS/SOC 2 belum dimiliki;
   roadmap resmi: satu engineer memelihara
   210 API routes + 24 package; fingerprint
   PGP di policy tampak placeholder
   (0xA1B2C3D4E5F60789) — drift konfigurasi.
   Permukaan terjangkau tanpa modal: audit
   source SDK publik lokal + sandbox
   fp_test_* gratis (Developer Core $0),
   tanpa akun berbayar. Catatan jujur:
   settlement produksi sebagian sandbox-only/
   gated menurut docs resmi, lisensi regulasi
   tidak diklaim — kredibilitas payout plafon
   $25.000 belum terbukti, skor bau bukan
   jaminan dibayar.
2. **Orca Scan — adjusted 38,0** (raw 23,
   conf 0,40), watchlist. Policy resmi
   orcascan.com/legal/bug-bounty: Critical
   $500–2.000, High $400–1.000, Medium
   $200–500, Low $100–200, payout Wise
   (ID/pajak mungkin diminta). Scope: web app
   + fitur terautentikasi, app iOS/Android,
   REST API publik, backend publik. Safe
   harbour eksplisit, automated tools boleh
   selama tidak mengganggu, dua akun sendiri
   untuk cross-account eksplisit boleh, free
   plan tanpa kartu cukup, REST API tanpa
   subscription berbayar bisa diaktifkan
   setelah verifikasi identitas via email.
   Submit form resmi (Typeform). AI/fee/
   deposit tidak dinyatakan. SOC 2 belum,
   audit terpublikasi tidak ditemukan.

## Disaring keluar

- National Compute: Critical min $10.000,
  safe harbor eksplisit, scope console/API/
  MCP/OAuth — adjusted 36,25 watchlist,
  TETAPI org hanya untuk email .edu/.gov/
  .mil/public-sector Jepang, undangan org,
  waitlist wave, atau paid admission $10.000.
  Permukaan bernilai (cross-org, workspace,
  cluster) tidak bisa dibuat sendiri oleh
  user umum; jalur pasti = modal $10.000.
  Skip sesuai aturan modal + pelajaran
  MoveRight, tidak masuk list.
- dosya.dev: reward diskresi tanpa tabel
  tetap, cash tidak pasti.
- CYBORA: plafon €1.000, registrasi IP +
  konfirmasi email sebelum testing, vendor
  security sendiri.
- Picky Assist: plafon $100.
- Keystead/BlazePhoenix/PredictAsiaX:
  reward token sendiri, bukan cash;
  BlazePhoenix juga tutup 12 Des.
- Upwork MCP scope+ 9 Des: program Bugcrowd
  mateng ramai, permukaan MCP saja Critical
  $2.000.
- Program baru Des 2026 di bugbounty.fyi
  (SUN/Skin.Club/Plyra/Derive/Mezzanine/
  Ticko/Zama/Aleo/Rysk/advact) semua sudah
  di list/seen; Primetrack GoBugfree dan
  ShipHero Inspectiv sudah di seen.
- Safe bond 1.337 SAFE / Wormhole deposit W:
  modal, tidak dibuka.

## Rekomendasi

Target berikutnya: **Furlpay** recon/audit
source SDK publik (@furlpay/sdk, @furlpay/
x402, x402-guard) lokal di bawah otorisasi
clone+sweep berdiri, tanpa akun/modal;
hunting web/API hidup butuh kata hunting +
keputusan risiko AI unstated. Orca Scan
cadangan hunting dua akun free plan setelah
kata hunting. Watchlist atas lain tetap
Macroscope 51,75 / DZMM 46,5 (akun user).
Kandidat temuan 0.

Not checked: source SDK Furlpay belum
dibaca ronde ini, duplikat privat, status
pendanaan reward Furlpay, aturan AI kedua
program (tidak dinyatakan), coverage X
(cooldown bot-wall, tidak dipakai).

Metrik tidak berubah: field-recall npm
18/20, Go 14/18, mobile 20/21, api 20/23,
recall korpus 163/163, FP 12, suite 4.160,
crossref 8/8, payout terkonfirmasi $0.
