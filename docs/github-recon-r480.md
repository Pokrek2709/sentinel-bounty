# Recon GitHub — r480 (30 Des 2026)

Atas kata user 22:35 WIB "Recon github".
Kandidat lolos gerbang r237: 0, tanpa ✓,
bukan honestly-empty. Recon saja: tanpa
hunting/testing ke github.com, tanpa akun
baru, tanpa submit/email/posting X.
Invokasi detektor 0.

## Program terverifikasi ulang

Sumber resmi bounty.github.com/rules.html,
/rewards.html, /ineligible.html, /faq.html
dan HackerOne hackerone.com/github,
dibaca 30 Des 2026.

- Reward publik flat: Critical $10.000,
  High $5.000, Medium $2.000, Low $250,
  defense-in-depth swag tanpa cash.
  Guideline, bukan jaminan; severity dan
  reward final ditentukan GitHub dari
  dampak terbukti. Program privat/VIP
  invite-only Critical $30.000+, High
  $20.000, Medium $7.500, Low $1.000;
  eligible undangan sesudah 1 Critical /
  2 High / 4 Medium / 7 Low, tanpa
  jaminan undangan, review bulanan.
- Submit HackerOne, semua info laporan
  tetap di HackerOne, wajib langkah
  reproduksi tertulis; video saja bisa
  ineligible. Duplikat: hanya laporan
  pertama yang bisa direproduksi dibayar.
- Scope domain: github.com (semua
  subdomain kecuali daftar pengecualian
  blog/community/email/shop/smtp dll),
  githubassets.com, githubusercontent.com,
  githubapp.com (kecuali atom-io/email/
  reply), githubwebhooks.net, github.net,
  npmjs.com, npmjs.org. Domain GitHub
  lain di luar daftar: out, tanpa safe
  harbor. Target produk (Copilot, Actions,
  API, CLI, Codespaces, Desktop, Mobile,
  Enterprise, Gist, Dependabot) punya
  halaman target + ineligible sendiri.
- Tes hanya akun/org/repo sendiri;
  authorization bypass wajib akun sendiri;
  jangan dampak user lain. Disarankan
  tambah email @wearehackerone.com ke akun
  riset. PII orang lain jangan diakses;
  berhenti + lapor bila terbukti terekspos.
- Safe harbor legal eksplisit: riset
  konsisten policy dianggap authorized
  (CFAA/DMCA/Cal. Penal Code 502(c)),
  waiver DMCA circumvention scope.
  Tidak mengikat pihak ketiga.
- Automated boleh asal tidak excessive
  traffic; scanner/scraper skala besar,
  DDoS/volumetrik, spam dilarang dan
  bisa suspend akun/ban IP. DoS aplikasi
  (logic bomb/ReDoS) eligible dengan
  aturan; instance GHES sendiri
  dianjurkan. Aturan AI/agent tidak
  dinyatakan di policy resmi yang dibaca;
  prompt injection Copilot hanya eligible
  bila dampak konkret (privilege
  escalation, cross-tenant exposure,
  aksi tanpa konfirmasi/bypass policy).
- Fee/deposit/modal tidak dinyatakan.
  Payout lewat HackerOne; pajak tanggung
  jawab peneliti; sanksi AS tidak dibayar.
  KYC payout tidak dinyatakan di halaman
  resmi yang dibaca. Karyawan/kontraktor
  GitHub (atau 6 bulan terakhir) ineligible.

## Permukaan source publik

Kunci recon: ineligible.html menyatakan
"Vulnerabilities identified in Open Source
Repositories — Most open source repositories
are outside the scope". Jadi clone+sweep
repo github/* umum BUKAN permukaan bounty
yang sah dibayar, kecuali target produk
spesifik yang halaman targetnya menyatakan
in-scope (mis. Copilot CLI/coding agent,
Copilot App protocol handler). Audit lokal
tanpa PoC hidup di produk in-scope hampir
pasti tutup Not Applicable dan merusak
Signal HackerOne. Permukaan bernilai =
hunting hidup manual dua akun sendiri di
github.com/npm, program sangat mateng
(>4.100 laporan 2026 menurut recap publik
Des 2026, triage internal), plafon publik
sudah dipotong separuh Jul 2026.

## Denominator dan skor

8 grup: 0 tested, 3 pasif (policy/scope/
ineligible+reward resmi), 5 unreachable
(hunting hidup github.com dua akun,
npm registry/web, Copilot/Actions/API
produk hidup, GHES instance sendiri,
duplikat privat).

Skor tetap adjusted ~28 skip, conf 0,65.
Safe harbor + automated longgar positif,
tetapi source publik out, plafon publik
kecil relatif kematangan, duplikat privat
masif. Di bawah antrean watchlist lain.

Verdict: skip/watchlist rendah. Hunting
hanya atas kata user eksplisit + akun
HackerOne user + dua akun GitHub uji
sendiri + terima risiko AI unstated dan
Signal. Tanpa ✓.

Not checked: hunting hidup semua domain,
target produk per halaman, GHES, npm,
duplikat privat, KYC HackerOne payout.

Metrik tidak berubah: recall 163/163, FP
12, suite 4.164, crossref 8/8, payout $0.
