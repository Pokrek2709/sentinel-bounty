# Laporan r428 — Recon Guardian Defender (23 Des 2026)

Kata user 21:43 WIB. Recon pasif publik saja:
guardian.security/defender + Defender Terms
defender.guardian.security/terms (efektif 22 Nov 2026)
dibaca langsung, tanpa akun/hunting/submit.

Program post-audit dua lapis: Defender Contests
time-boxed s/d 30 hari, pool Critical s/d $100.000
didanai Guardian (bagian Vanguard); hosted bug bounty
kode deployed term awal 3 bulan, pool Critical protokol
+ match Guardian s/d $50.000, pool High/Medium opsional
sponsor. Scope per Contest Brief di platform, kode yang
sudah lulus audit Guardian (dua tim + Helix AI +
invariant fuzzing), launch dalam 90 hari laporan final.
Researcher signup di defender.guardian.security, submit
PoC reproduksibel; Guardian triage/adjudikasi/payout.

Terms penting: tanpa fee/deposit/stake (§2); hanya
Critical eligible pool Critical, definisi sempit steal/
lock/kompromi material dana tanpa precondition eksotis
(§5); award diskresi penuh Guardian, hanya Payable
Award Notice yang mengikat, capacity ceiling bukan
jaminan (§6–7); KYC/tax/identity bisa diminta sebelum
payout, bayar 45 hari setelah notice (§8); assignment
IP submission ke Guardian (§9). Safe harbor eksplisit
TIDAK ada — sebaliknya §6: otorisasi hanya dari Project
via Contest Brief, Guardian bukan sumber otorisasi,
tanpa safe harbor/immunity/defense; default test hanya
lokal/private fork, dilarang mainnet/testnet publik/
produksi kecuali brief menyatakan lain. AI auditor
disebut boleh di halaman Vanguard/Defender (contest
terbuka human + AI auditors); terms researcher tidak
menyebut AI/automated secara eksplisit.

Preseden publik: contest GMX $175.000 (28 Jul–8 Agu
2025) 5 submission, 0 Critical valid, $0 dibayar —
bukti permukaan post-audit memang keras.

Skor bau terkalibrasi r362 (tool target-smell, artefak
r428-work): raw 20, adjusted **32,5**, confidence 0,50
— **skip borderline**. Program muda (31 hari terms)
dan reward besar menaikkan skor, tetapi audit
multiple-deep sebelum contest + Critical-only
menurunkannya. Di bawah Macroscope 51,75, advact 44,5,
Porkbun 42, Skin.Club 40,75.

Denominator 8 grup: 1 tested-negative pasif (halaman
program + terms publik), 7 unreachable tanpa akun/
brief live (daftar contest live + scope per brief,
source/commit per contest, known-issues audit,
duplikat privat, judging/payout praktik, KYC payout,
pool High/Medium sponsor per brief). Kandidat 0,
bukan honestly-empty, tanpa ✓.

Hipotesis (belum teruji, per contest): Critical sisa
di invariant lintas kontrak yang lolos dua tim + Helix,
oracle/liquidation edge, upgrade/initializer wiring,
cross-chain message replay. Semua butuh akun
researcher user + brief live + kata hunting; metode
Sentinel cocok (clone+sweep lab lokal sesuai §6).

Pre-flight: butuh (1) akun researcher user, (2) contest
live dengan brief/scope terbaca, (3) kata hunting.
Rekomendasi: watchlist pasif saja — pantau contest
baru; nilai ekonomis hanya bila scope fresh dengan
pool High/Medium sponsor, karena Critical post-audit
dua tim + AI peluangnya kecil dan award diskresi.

Metrik tidak berubah: recall 154/154, FP 12, suite
4.151, crossref 8/8, curriculum 8/8. Doc repo
`docs/guardian-defender-recon-r428.md`.
