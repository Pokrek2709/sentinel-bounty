# Pencarian target baru skor bau tinggi — r443 (26 Des 2026)

Kata user 20:04 WIB. Read-only publik, tanpa
akun/email/submit/hunting. Saring: cash nyata,
tanpa modal/deposit/stake/bond, belum di list,
permukaan terjangkau Sentinel. Skor bau tool
target-smell.cjs, adjustedScore = score +
unknownWeight x 0,25.

## Kandidat terverifikasi resmi, ditambah ke list

1. **DZMM — adjusted 46,5** (raw 34, conf 0,5),
   watchlist tertinggi kedua setelah Macroscope
   51,75, di atas Creek 45,5. Policy resmi rev
   11 Des 2026 (www.dzmm.ai, salinan bugbounty.fyi
   dibaca 18 Des, dicek ulang 26 Des): s/d 50.000
   USDT RCE/mass extraction, 10.000 path data
   privat/ATO/payment, 2.000 perimeter, 500
   bounded, 100 reflected, 10 defect. Scope web
   app www.dzmm.ai + dzmm.io termasuk API; mobile
   dihapus scope 18 Des (agregator); alias/mirror/
   staging/pihak ketiga out. Safe harbour full
   eksplisit, akun sendiri (dua akun untuk IDOR),
   scanner tanpa PoC out, AI tidak dinyatakan,
   submit cyber@dzmm.ai [SECURITY], payout USDC
   Ethereum/USDT TRON setelah fix, tanpa KYC/
   fee/deposit/modal dinyatakan. Risiko: data
   percakapan privat sensitif, geographic
   restriction ToS belum terverifikasi Indonesia,
   perusahaan belum teruji payout.
2. **Derive v3 — adjusted 45,5** (raw 33, conf
   0,5), setara Creek. Immunefi live 17 Des 2026:
   Critical $20.000-250.000 (10% dana), High
   $2.000-20.000, Medium $2.000, Low $1.000,
   USDC Ethereum, KYC payout, fee kredit submit
   butuh kata user. Scope 30 aset kontrak mainnet
   + LayerZero OFT + DRV/stDRV; zk program
   closed-source black-box Sepolia; PoC fork
   wajib; audit privat known-issue.
3. **Plyra — adjusted 40,5** (raw 28, conf 0,5).
   Immunefi live 21 Des 2026: Critical flat
   $1.000 saja, KYC Stripe Identity, fee kredit.
   Scope PortfolioSeal Avalanche + source vault
   belum terdeploy commit 40d6940 (5 file),
   PoC anvil wajib, audit Hexens 2 Des, satu
   temuan vault 21 Des sudah fix. Plafon kecil,
   permukaan source sempit dan segar.

## Disaring keluar

- Beldex Audit Contest HackenProof pool $40.000
  s/d 30 Des: adjusted 34,75 skip, 1.039
  submission ramai, fee $5, KYC, C++ kripto.
- HSuite DualDefense pool $10.000 s/d 30 Des:
  Critical-only, pool dibagi rata, pentest Sep
  41 temuan resolved.
- Flipcash $250.000: challenge tutup 18 Mar 2026.
- NEAR AI $10.000: paused 19 Des, fee $5,
  reputasi 100.
- Cube Exchange: paused/closed.
- Intempt $3.500: kredit produk, bukan cash.
- Primetrack GoBugfree: reward tidak diterbitkan,
  gerbang akun/IBAN sama advact.
- Safe/Wormhole: bond/deposit modal, sudah skip.

## Rekomendasi

Target berikutnya paling layak: **DZMM**
(46,5) untuk hunting manual dua akun sendiri —
gerbang kata hunting user + keputusan risiko
AI/geografi. Alternatif audit source lokal tanpa
akun: Derive v3/Plyra (submit Immunefi berfee
tetap kata user). Payout terdekat tetap PoC
Creek. Kandidat temuan 0, tanpa checkmark baru.

Metrik tidak berubah: field-recall npm 18/20,
Go 14/18, recall korpus 163/163, FP 12, suite
4.160, crossref 8/8.
