# r304 — Bullpen recon + pre-flight (tanpa hunting live)

Tanggal: 17 Desember 2026. Kata pengguna persis: "Recon dan pre-flight
Bullpen dulu, tanpa hunting live". Tidak ada akun, login, API app,
transaksi, scanner, probing produksi, X, submit, atau email. Hanya
halaman publik resmi dibaca: `docs.bullpen.fi/support/bug-bounty-program`
dan `cli.bullpen.fi/security/responsible-disclosure/` (dibaca
2026-12-17T15:33Z). Bullpen TIDAK diberi ✓ — recon saja, belum diaudit.

## Program terverifikasi verbatim

- Scope: "Primary target: `app.bullpen.fi` (web/PWA) and production APIs
  behind it." Auth: X/Google SSO, wallet linking Solana+EVM, session
  management, account recovery. Wallet/funds: deposit/withdraw/bridging
  UX, referral, points berimpak finansial.
- "We do not operate a public testnet at this time." Aksi berisiko:
  raise ticket untuk koordinasi safe window/test accounts/rate
  limits/staging; selain itu "minimal sizes" dan "non-destructive
  payloads".
- Reward USDC: Critical $10.000–25.000, High $2.500–10.000, Medium
  $500–2.500, Low s/d $500. Severity final diskresi Bullpen.
- Safe harbor bersyarat persisnya: "Safe Harbor: If you comply with
  this policy and act in good faith, we will not pursue legal action.
  Coordinate with us, respect privacy/data boundaries, and avoid
  service disruption."
- Larangan: DoS/DDoS, social engineering/phishing, disruptive
  exploitation, testing pihak ketiga (SSO provider, wallet, ekstensi,
  core Hyperliquid), akses data/akun bukan milik sendiri, disclosure
  publik sebelum remediasi tanpa izin tertulis, ransom/personal gain.
- Automated/AI: TIDAK dinyatakan. Rate limit: TIDAK dinyatakan.
  Enroll: tidak ada mekanisme enroll disebut.
- KYC: "KYC may be required for higher tiers or where legally
  required. Export-control/OFAC restrictions apply."
- Kanal submit INKONSISTEN di halaman yang sama: Program Rules bilang
  report privat via ticketing Freshdesk; Eligibility bilang report
  harus langsung via support@bullpen.fi atau private Discord ticket,
  public posts/DM/third-party tidak eligible.
- CLI terpisah: "Bullpen does not currently operate a public paid bug
  bounty program for CLI reports." Safe harbor CLI serupa bersyarat;
  report via Freshdesk subjek [SECURITY].

## Skor bau r282

40, verdict watchlist, confidence 0,55, ceiling 85. Sinyal dikenal:
audit none-published 14/25 (tidak ada audit produk terbit ditemukan;
review Auditware 12 Des 2026 adalah review insiden, bukan audit kode),
perubahan besar 23 hari lalu 11/15 (sistem legacy beta dimatikan
setelah drain 24 Nov 2026), config major-drift 15/15 (insiden legacy
key compromise + inkonsistensi kanal submit). Unknown: umur program,
TVL, tim, reward-crowding (crowd tidak diketahui, sinyal diomit
fail-closed).

## Pre-flight r288: NO-GO (4/7 lolos)

Lolos: scope, rate-budget, stop-conditions, sibling-ledger.
Gagal:
- verbatim-rules: rate-limit unknown, automated-ai unknown; metode
  AI-assisted butuh izin eksplisit, bukan ketiadaan larangan.
- enroll-own-accounts: belum ada dua akun sendiri terdaftar/
  terkonfirmasi (tidak dibuat di ronde ini).
- session-readiness: aturan automated belum tercatat, akun belum
  enroll, kata pengguna untuk hunting belum ada (kata yang ada justru
  recon saja).

## Dokumen risiko r290

Rekomendasi: tetap-watchlist. Konsekuensi possible: ban akun produksi,
reward hangus (kanal inkonsisten/disclosure dini), hukum (safe harbor
bersyarat, metode AI di luar batas tertulis), KYC tier tinggi.

## Keputusan yang dibutuhkan pengguna untuk hunting

1. Keputusan risiko eksplisit hunting live kelas dana produksi
   (akun produksi, tanpa testnet, dana minimal sendiri).
2. Terima risiko abu-abu automated/AI + rate limit secara eksplisit,
   atau klarifikasi tertulis Bullpen dulu via ticket (langkah pengguna/
   kata terpisah, tidak dilakukan ronde ini).
3. Dua akun sendiri + dana minimal siap, lalu pre-flight ulang sampai
   go sebelum sesi pertama.

Recall 43/43, FP 12, suite 3.796 tidak berubah (ronde dokumen/recon).
