# Recon Trezor — r470 (29 Des 2026)

Atas kata user 02:26 WIB "Recon Trezor".
Kandidat lolos gerbang r237: 0, tanpa ✓,
bukan honestly-empty. Tanpa hunting
live/akun/submit/email/posting X/device
fisik. Kode target hanya plain-read lab
lokal, invokasi detektor 0, tanpa
build/test/import.

## Program terverifikasi ulang

Sumber resmi trezor.io/security + full
terms trezor.io/other/partner-portal/
for-developers/bug-bounty-program, dibaca
29 Des 2026. Sama seperti r469:

- Reward Low $0–2.000, Medium $250–5.000,
  High $500–10.000, Critical
  $1.000–100.000; plafon Firmware Core
  $100.000 (tanpa batas kasus sangat
  kritis), Model One $50.000, Suite
  $20.000, Connect $20.000, trezor.io
  $25.000, Blockbook $10.000. Kurva
  eksponensial, host-side dinilai lebih
  rendah karena device garis pertahanan
  terakhir, keputusan tim final.
- Scope device/firmware (seed/PIN/
  confirmation/private key/fisik/supply
  chain), Suite+Connect (XSS, supply
  chain, integritas update, modifikasi
  data, bypass auth check Safe series,
  trading/staking, UI redressing Connect
  popup dari origin web biasa), Blockbook/
  backend, trezor.io e-commerce.
- Eligible wajib: fixable di produk,
  superior dari serangan tak-tercegah,
  safeguard flawed, aktif/planned,
  demonstrated bukan teoretis. Device
  protocol wajib device test Python di
  trezor-firmware/tests/device_tests/
  melawan emulator via trezorlib.
  Pengecualian invariant source (mis.
  constant-time defect) tanpa demonstrasi.
- Out: phishing/social, header tanpa PoC,
  scanner automated, DoS, pihak ketiga
  *.trezor.io partner, self-XSS, firmware
  lama, CoinJoin, descriptor ERC-7730
  registry.
- Safe harbor eksplisit tidak ditemukan;
  good faith + disclosure terkoordinasi,
  remediasi reservasi 3 bulan. Laporan
  scanner/LLM belum terverifikasi, tanpa
  PoC, template/mass-submit ditutup tanpa
  review; pengulangan bisa ditolak.
- Submit email security@satoshilabs.com
  (teredaksi di fetch; GPG key security@
  trezor.io tertera), Inggris .md, GPG
  kritis/data pribadi. Payout Bitcoin
  Lightning/address kurs saat bayar, EUR
  atas permintaan. Fee/deposit/enroll/KYC
  tidak dinyatakan.

## Audit source terjangkau

Clone lab sparse trezor-suite pin
59beb85, packages/connect +
connect-web saja: 28 file TS/TSX,
3.046 baris plain-read.

- Bootstrap Connect popup/iframe
  (connect-web/src/bootstrap/bootstrap.ts)
  ter-hardening: iframe hanya menerima
  handshake dari event.source ===
  window.parent, origin "null"/kosong
  ditolak, forwarding hanya event.origin
  === ownerOrigin persis, postMessage
  selalu targetOrigin ownerOrigin bukan
  "*"; popup hanya menerima handshake
  error dari event.source ===
  window.opener. BroadcastChannel
  same-origin secara inheren.
- Grep dangerouslySetInnerHTML/innerHTML/
  document.write/eval/new Function di
  connect+connect-web: 0 hit non-test.
- getSuiteWebUrl: produksi tetap
  suite.trezor.io/web/connect-popup;
  localhost:8088 → localhost:8000 hanya
  origin persis itu; dev branch hanya
  bila href berawalan
  dev.suite.sldev.cz/connect/ persis.
- channelId getWeakRandomId(16) di
  popup/web.ts:19,27 — implementasi
  @trezor/utils di luar sparse checkout,
  entropi belum terverifikasi; channel
  hanya penamaan BroadcastChannel
  same-origin, bukan batas otorisasi
  origin, jadi observasi bawah gerbang.
- Duplicate-check publik: kelas popup
  origin sudah disclosed/fixed resmi
  "Cross-Origin Popup Takeover in Trezor
  Connect popup" (v9 core mode tanpa
  verifikasi sumber, fix trusted origins
  + respons tujuan spesifik). Bootstrap
  saat ini konsisten dengan fix itu;
  bukan kandidat baru.

Slice Connect bootstrap honestly-empty
pada pola yang dibaca; program tidak.

## Denominator dan skor

8 grup: 2 tested-negative source
(bootstrap origin/forwarding, pola
XSS/eval Connect), 2 pasif (program/
duplicate publik), 4 unreachable
(Suite desktop/mobile penuh + update
channel, firmware/emulator device test,
Blockbook/backend hidup, trezor.io
e-commerce hidup + duplikat privat).

Skor tetap adjusted 32,0 watchlist
rendah, conf 0,60. Permukaan gratis
nyata sempit: audit source Suite/Connect
lanjutan dan firmware invariant source;
nilai plafon besar di device fisik
bermodal yang di-skip.

Langkah berikutnya persis: audit source
Suite penuh (sparse lebih luas) atau
firmware invariant atas kata user, atau
parkir dan lanjut antrean skor lebih
tinggi (GroveX 39,25, Birdeye 44,0,
Gladia 44,5). Submit apa pun butuh PoC
demonstrated + laporan Inggris .md,
LLM/scanner mentah ditutup.

Not checked: Suite desktop/mobile,
firmware/emulator, Blockbook, trezor.io
hidup, entropi getWeakRandomId,
duplikat privat, KYC payout di luar
halaman resmi.

Metrik tidak berubah: recall 163/163, FP
12, suite 4.160, crossref 8/8, payout $0.
