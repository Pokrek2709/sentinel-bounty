# Verifikasi resmi lima program lead X — r469 (29 Des 2026)

Atas kata user 02:23 WIB "Verifikasi resmi
kelima program dan masukkan list". Lead
postingan X @LilCilu 28 Des 2026 10:01 WIB:
Proton, Synology, Mozilla Firefox, Swisscom,
Trezor, klaim self-hosted gratis no KYC.
Klaim postingan bukan fakta; kelimanya
diverifikasi ke halaman resmi 29 Des 2026
02:23–02:25 WIB. Tidak ada duplikat di list.
Tanpa hunting/akun/submit/email/posting X.
Kandidat temuan 0 (ronde verifikasi saja).

Skor bau: adjustedScore = score +
unknownWeight×0,25. Program mateng berumur
panjang, triage internal, duplikat privat
besar — skor rendah semua, bukan ladang
segar seperti klaim postingan.

## 1. Proton — adjusted 23,0 skip

Sumber: proton.me/security/bug-bounty +
/security/vulnerability-disclosure +
/security/safe-harbor (modifikasi terakhir
29 Sep 2022).

- Reward terkonfirmasi persis postingan:
  Critical $25.000–50.000, High
  $2.500–25.000, Medium $1.000–2.500, Low
  case-by-case tanpa cash default, maks
  $100.000 kasus luar biasa. Panel
  adjudikasi internal, keputusan final.
- Scope: proton.me, account/calendar/drive/
  docs/mail/pass/wallet/meet/lumo web app,
  api.protonmail.ch, api.protonvpn.ch,
  protonvpn.com + account, simplelogin.io +
  app, standardnotes.com + app, apps
  desktop/mobile/extension Mail, Calendar,
  Drive, Pass, VPN, Wallet, Meet, Lumo,
  Authenticator, Bridge, SimpleLogin,
  Standard Notes. Di luar daftar = out
  (shop/support/status/partners/localize
  pihak ketiga out).
- Safe harbor eksplisit kuat (Swiss Penal
  Code 143/143bis/144bis). Metode: tanpa
  DoS/social/phishing/fisik/malware,
  berhenti + lapor saat temuan/data
  nonpublik terekspos, disclosure tunggu
  120 hari setelah ack.
- Submit form di halaman program, boleh
  anonim, PGP dianjurkan, PoC reproduksibel
  wajib. Fee/deposit/enroll tidak ada.
  KYC/payout/automated/AI tidak dinyatakan
  di halaman yang dibaca — klaim "no KYC"
  postingan tidak terkonfirmasi resmi.
- Modal: akun Proton gratis cukup untuk
  permukaan web; fitur berbayar (VPN
  premium, storage besar) permukaan
  bernilai sebagian bermodal, di-skip.
- Skor: raw 18, unknownWeight 20,
  adjusted 23,0, conf 0,70, skip. Program
  mateng, permukaan sangat luas tapi
  ter-hardening + duplikat privat besar
  (balasan postingan sendiri menyebut
  sering duplikat). Masuk list tanpa ✓.

## 2. Synology — adjusted 22,0 skip

Sumber: synology.com/en-global/security/
bounty_program.

- Reward terkonfirmasi: OS s/d $30.000
  (DSM 7, SRM 1.3 maks LAN $5.000, camera
  firmware maks $10.000, BeeStation OS),
  software + C2 cloud s/d $10.000 (paket,
  desktop/mobile apps, *.account/
  *.identity/*.c2.synology.com), web
  services s/d $5.000 (*.synology.com
  kecuali openstack-ci-logs/router/ask).
  Tabel rinci: zero-click pre-auth RCE
  plafon penuh, pre-auth SQLi
  $1.900/$1.000/$550, pre-auth stored XSS
  $1.300/$700/$400; Moderate/auth-required
  di luar tabel hanya CVE tanpa cash.
- Submit BUKAN email security@ seperti
  klaim postingan: form kontak bounty
  resmi + enkripsi PGP + PoC reproduksibel
  Inggris. Respons 7 hari, proses reward
  ≥90 hari, nama di advisory kecuali
  diminta tidak.
- Safe harbor eksplisit tidak ditemukan;
  larangan DoS/social/fisik/brute-force/
  reflected+self XSS/scanner tanpa dampak/
  upstream OSS/QEMU-emulasi/Burp-only.
  AI/automated/KYC/fee tidak dinyatakan;
  kontak pembayaran wajib bila menerima
  reward.
- Modal: permukaan OS bernilai butuh
  perangkat NAS/router/kamera Synology =
  bermodal, di-skip. Web services +
  account/C2 gratis tanpa perangkat.
- Skor: raw 16, unknownWeight 24,
  adjusted 22,0, conf 0,65, skip. Masuk
  list tanpa ✓ untuk permukaan web saja.

## 3. Mozilla Firefox (Client) — adjusted 18,0 skip

Sumber: mozilla.org/en-US/security/
client-bug-bounty/ + /security/bug-bounty/
(eligibility + safe harbor umum).

- Reward koreksi postingan: Highest Impact
  s/d $20.000 (sandbox escape, bypass
  prompt install WebExtension), Higher
  s/d $10.000 (UXSS), High Impact s/d
  $3.000 (sec-high, GPU memory corruption,
  info disclosure parent→content),
  exceptional moderate diskresi komite.
  Angka postingan $7.500/$500 tidak ada
  di tabel resmi saat ini. Mitigation
  bypass = High Impact, bonus +50% bila
  tanpa privileged access.
- Scope: Firefox/Firefox Android/Firefox
  iOS mainline + rilis (Nightly/Beta/
  release), EOL out, pihak ketiga tidak
  dibundel out. Wajib test case
  reproduksibel + ASAN stacktrace/root
  cause. First reporter, jendela tabrakan
  48 jam, reservasi 7 hari metode
  automated internal.
- Safe harbor eksplisit (CFAA authorized,
  DMCA waiver). Akun sendiri/test,
  scanning agresif dilarang. Submit form
  Bugzilla client bounty, akun Bugzilla
  gratis wajib. Fee/deposit tidak ada.
  KYC/payout/AI tidak dinyatakan; sanksi
  AS out, Indonesia eligible.
- Modal tidak wajib (source publik,
  Nightly gratis), tapi kelas bug memory
  corruption/sandbox di luar metode
  Sentinel saat ini.
- Skor: raw 14, unknownWeight 16,
  adjusted 18,0, conf 0,75, skip. Masuk
  list tanpa ✓.

## 4. Swisscom — adjusted 31,0 watchlist rendah

Sumber: swisscom.ch/en/about/security/
bug-bounty.html + github.com/swisscom/
bugbounty (Programme Rules, commit
7fe1bd1).

- Reward terkonfirmasi CHF 100–10.000
  diskresi penuh, faktor impact/
  criticality/threat/quality, dibayar
  setelah remediasi + validasi reporter,
  net 30 hari setelah konfirmasi.
- Scope open: hampir semua aset milik
  Swisscom + afiliasi >50% (Fastweb out,
  sistem pelanggan/outsourcing out),
  daftar aset otoritatif di repo scope.
  Laporan kanal lain diabaikan: wajib
  registrasi portal bugbounty.swisscom.ch.
- Safe harbour eksplisit (Swiss Criminal
  Code 143/143bis/144bis), disclosure
  terkoordinasi, remediasi diupayakan
  90 hari. Automated boleh dengan batas
  request/detik + identifier User-Agent
  -bugbounty-<username>. AI wajib
  diungkap + fakta divalidasi; laporan
  AI spekulatif ditolak/deprioritasi.
- KYC: klaim "no KYC" postingan SALAH.
  Payout wajib nama + alamat pos +
  salinan dokumen identitas internasional
  valid ber-MRZ (paspor/KTP) + rekening
  bank atas nama sendiri, payout CHF
  bank transfer saja. Registrasi =
  Bug Bounty Agreement hukum Swiss.
- Modal: registrasi portal gratis, tanpa
  fee/deposit; transaksi finansial demo
  jumlah minimal bila perlu. Akun
  pelanggan Swisscom permukaan bernilai
  sebagian mungkin butuh langganan,
  di-skip bila bermodal.
- Skor: raw 24, unknownWeight 28,
  adjusted 31,0, conf 0,60, watchlist
  rendah. Hunting butuh registrasi portal
  user (identitas + bank) + kata hunting.
  Masuk list tanpa ✓.

## 5. Trezor — adjusted 32,0 watchlist rendah

Sumber: trezor.io/security + full terms
trezor.io/other/partner-portal/
for-developers/bug-bounty-program.

- Reward terkonfirmasi per severity Low
  $0–2.000, Medium $250–5.000, High
  $500–10.000, Critical $1.000–100.000,
  plafon per kategori: Firmware Core
  $100.000 (tanpa batas kasus sangat
  kritis), Model One $50.000, Suite
  $20.000, Connect $20.000, trezor.io
  $25.000, Blockbook $10.000. Kurva
  eksponensial, keputusan tim final.
- Scope: device/firmware (seed/PIN/
  confirmation/private key/fisik/supply
  chain), Suite + Connect (XSS, supply
  chain, integritas update, modifikasi
  data, bypass auth check, trading/
  staking, UI redressing Connect popup
  dari origin web biasa), Blockbook +
  backend, trezor.io e-commerce (XSS,
  access control, data exposure, SQLi,
  payment/order tampering, open redirect
  ber-PoC). Out: phishing/social, header
  tanpa PoC, scanner automated, DoS,
  pihak ketiga *.trezor.io partner,
  self-XSS, firmware lama, CoinJoin.
- Safe harbor eksplisit tidak ditemukan;
  aturan good faith + disclosure
  terkoordinasi, remediasi reservasi
  3 bulan. Laporan scanner/LLM belum
  terverifikasi, tanpa PoC, template/
  mass-submit ditutup tanpa review.
- Submit email security@satoshilabs.com
  (alamat teredaksi di fetch, tertera di
  postingan + pola GPG key security@
  trezor.io), laporan Inggris format .md,
  GPG untuk kritis/data pribadi. Payout
  Bitcoin Lightning/address kurs saat
  bayar, EUR atas permintaan. Fee/
  deposit/enroll/KYC tidak dinyatakan.
- Modal: firmware fisik butuh device =
  bermodal, di-skip; tapi device test
  emulator trezor-firmware/tests/
  device_tests eksplisit diterima sebagai
  bukti, Suite/Connect source publik
  audit lokal gratis.
- Skor: raw 26, unknownWeight 24,
  adjusted 32,0, conf 0,60, watchlist
  rendah, tertinggi dari kelima. Masuk
  list tanpa ✓.

## Kesimpulan

Kelimanya terverifikasi resmi dan masuk
list Belum dikerjakan tanpa ✓. Koreksi
klaim postingan: Swisscom wajib KYC
identitas + bank CHF; Synology submit
form + PGP bukan email; Mozilla tabel
resmi $20.000/$10.000/$3.000 bukan
$7.500/$500; Proton/Trezor KYC tidak
dinyatakan resmi (bukan terbukti no-KYC).
Tidak ada yang segar: program mateng
bertahun-tahun, skor 18,0–32,0, di bawah
watchlist terbuka GroveX 39,25 /
Birdeye 44,0 / Gladia 44,5. Rekomendasi:
parkir kelimanya, lanjut antrean lama;
bila user mau satu, Trezor audit source
Suite/Connect lokal paling terjangkau.

Not checked: hunting/akun semua program,
duplikat privat, payout/KYC Proton/
Synology/Mozilla/Trezor di luar halaman
resmi, daftar aset Swisscom rinci.

Metrik tidak berubah: recall 163/163, FP
12, suite 4.160, crossref 8/8, payout $0.
