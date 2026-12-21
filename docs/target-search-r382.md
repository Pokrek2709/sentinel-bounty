# Laporan r382 — Cari target baru skor bau tinggi (21 Des 2026)

Kata user 16:27 WIB. Recon saja: tanpa audit/hunting/akun/email/submit/X/on-chain. Sumber: list + dedupe bugbounty.fyi (122 seen) + X, daftar program baru Nov–Des 2026, halaman resmi/aggregator terverifikasi silang.

## Shortlist tergrade (skor bau r362, tool target-smell.cjs)

| Kandidat | Raw | Adjusted | Conf | Verdict | Reward | Router saat ini |
|---|---:|---:|---:|---|---|---|
| advact AG | 32 | 44,5 | 0,50 | watchlist | CHF 100–1.000 | no-go: AI unstated + belum kata hunting + akun identitas user |
| GObugfree platform | 21 | 36 | 0,40 | watchlist borderline | s/d CHF 3.000 | no-go sama |
| Socket | 20 | 35 | 0,40 | watchlist borderline | $50–1.000+ diskresi | no-go sama |
| Capable for Confluence | 21 | 33,5 | 0,50 | skip | s/d $1.500 | no-go sama |
| BoursoBank | 19 | 31,5 | 0,50 | skip | s/d €3.000 | bank matang, akun nasabah/modal permukaan bernilai |
| Teleboy | 12 | 30,75 | 0,25 | skip | s/d CHF 5.000, budget CHF 10.000 | no-go: safe harbor/AI unstated, scanner dilarang, geo-block, akun telco |
| 1Password Intigriti | 17 | 29,5 | 0,50 | skip | s/d $30.000 | program matang multiple-deep, crowd high, akun Intigriti gate |
| Threema | 12 | 24,5 | 0,50 | skip | s/d CHF 10.000 | audit reguler multiple-deep, program sejak 2022 |

## Rekomendasi

**advact AG** target berikutnya bila user bersedia registrasi GObugfree sendiri (nama/alamat/email/telepon, IBAN hanya payout) dan memberi keputusan risiko soal AI unstated, atau klarifikasi resmi dulu. Alasan: program baru terlisting 1 Des 2026, scope test environment (bukan produksi nasabah), dua platform Winnow/Brace termasuk Reporter API penerima email dan phishing simulation landing — permukaan sibling/IDOR/API kaya, audit publik tidak ditemukan, crowd rendah. Reward kecil CHF 1.000 maks adalah trade-off jujur; skor bau tertinggi bukan reward tertinggi.

Alternatif tanpa platform baru: Socket (email submit, safe harbor kuat) tetapi reward diskresi dan perusahaan security matang. GObugfree platform scope sempit misconfig IAM/CMS.

## Ditolak

Quantova (fee $5 + reputasi 150), Corda/HackenProof (fee platform), Derive/Zama/Aleo/Rysk (Immunefi berfee), Mezzanine/IOTA/SYMMIO/Yearn (Sherlock deposit), Standoff/BI.ZONE RUB payout belum terverifikasi, citytechinnsg (reward Critical mulai $5, satu domain), RaiseNow (VDP no cash / invite-only), Unique AI (detail login-gated, program lama), Nord (matang $50k crowd), Safe/Wormhole/TON (bond/deposit/fee token).

## List

advact AG, GObugfree platform, Socket ditambah ke Belum dikerjakan satu baris masing-masing, tanpa ✓. Capable/BoursoBank/Teleboy/1Password/Threema tidak masuk list (skip skor).

Artefak: ~/workspace/sentinel-bounty/r382-work/ (candidates/router input+output).
