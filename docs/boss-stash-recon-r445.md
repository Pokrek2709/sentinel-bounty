# Boss Stash recon r445 — verifikasi program + peta permukaan (27 Des 2026)

Kata user 12:34 WIB "Recon Boss Stash". Recon pasif
publik saja: halaman resmi bossstash.com/bug-bounty
dibaca langsung 27 Des 2026. Tanpa hunting aktif,
tanpa akun/wallet, tanpa email/submit, tanpa scanner.

## Program terverifikasi resmi

- Self-hosted, Boss Stash, Inc. (Delaware), policy
  efektif 19 Des 2026 — umur 8 hari saat recon.
- Scope versi rilis terkini: apps iPhone/Android
  (+widget/watch), desktop Mac/Windows + update
  channel downloads.bossstash.com, browser
  extension, web app app.bossstash.com, server
  api.bossstash.com (accounts, alerts, guardian
  recovery, inheritance, support chat, Boss Points,
  network relay, admin panel), Boss Pay (payment
  links, hosted checkout, widget, merchant dashboard,
  API keys/webhooks, SDK, WooCommerce plugin), team
  wallets/split bills/payment requests/.boss names/
  social+copy trading, Boss Agent + website
  assistant, bossstash.com + forms. Kode belum rilis
  boleh dihargai diskresi, biasanya satu level turun.
- Reward maksimum: Critical $10.000 (ekstrak
  phrase/key/PIN, sign/send tanpa approval, ambil
  dana via server/website/link, RCE server, bobol
  duress separation), High $2.500 (dana ke alamat/
  network/jumlah salah, approval screen menyembunyikan
  yang ditandatangani, bypass lockout/send password/
  passkey, guardian/inheritance bypass, takeover
  merchant, server down sedikit request), Medium
  $500 (auth bypass satu akun, replay/forge signed
  request, webhook forgery, XSS extension/web app/
  checkout/dashboard, Boss Pay order paid tanpa
  pembayaran penuh), Low $100 (privacy leak, fee/
  Points abuse, info disclosure tanpa secret).
  Informational tanpa reward. Keputusan final mereka;
  duplikat root-cause sama = satu isu; PoC testnet
  jelas menaikkan nilai dalam level.
- Submit security@bossstash.com, satu isu per
  laporan, ack 3 hari kerja, reproduksi/severity
  10 hari kerja, target fix Critical 7/High 30/
  Medium 60/Low 90 hari. Payout USDC setelah fix
  ship; identity/tax mungkin diminta sebelum bayar.
  Tanpa fee/deposit/modal dinyatakan.
- Safe harbor full eksplisit: riset good-faith
  sesuai policy dianggap authorized, tidak ada
  tindakan hukum/laporan law enforcement termasuk
  anti-hacking/anti-circumvention, ToS di-waive
  sebatas menghalangi riset policy; hanya sistem
  yang mereka operasikan, gugur bila sengaja melanggar
  testing rules/extortion/menyakiti user. Disclosure
  terkoordinasi 90 hari.
- Testing rules: hanya wallet/akun/merchant sendiri,
  testnet + Boss Pay test mode bila ada, mainnet
  jumlah terkecil dari wallet sendiri bila terpaksa;
  automated scanning maks 10 req/detik, stop saat
  error/slowdown, tanpa load/DoS; unverified scanner
  output/theoretical out; jangan sentuh data/dana
  orang lain, stop+laporkan bila menemukan kredensial.
  Aturan AI/agent tidak dinyatakan di policy.
- Source belum publik; peneliti bisa minta akses via
  email security. Web app + extension reproducible
  builds. Belum ada audit independen selesai
  (dinyatakan sendiri di policy).

## Peta permukaan (denominator)

9 grup: (1) website+forms bossstash.com — reachable
pasif unauthenticated; (2) web app app.bossstash.com
— butuh wallet/akun sendiri untuk permukaan bernilai;
(3) server api.bossstash.com — authenticated,
guardian/inheritance/admin; (4) Boss Pay checkout/
dashboard/API — butuh merchant test sendiri;
(5) extension — butuh install + wallet uji;
(6) apps mobile — butuh device user; (7) desktop +
downloads — butuh install user; (8) team wallets/
.boss/social-copy trading — butuh akun + pihak kedua
buatan sendiri; (9) Boss Agent/website assistant —
prompt injection hanya in-scope bila aksi tanpa
approval atau leak data. Recon ini: 1 grup dibaca
pasif (policy), 8 unreachable tanpa akun/device/
source. Kandidat 0, bukan honestly-empty, tanpa ✓.

Kelas realistis: approval-screen mismatch (provider
swap/bridge/order), guardian/inheritance release
tanpa approval/waiting period, duress separation
leak, Boss Pay paid-without-payment/webhook forgery,
signed-request replay/forge, cross-account/merchant
IDOR, extension messaging/deep-link impersonation,
.boss name resolution ke alamat salah.

## Skor bau + verdict

Raw 39, unknownWeight 18, adjustedScore =
39 + 18×0,25 = **43,5**, confidence 0,65.
Sinyal naik: program 8 hari, scope baru diperluas,
belum audit independen, permukaan wallet luas
(guardian/duress/team/Boss Pay), safe harbor full,
self-hosted tanpa fee, testnet/test mode resmi.
Sinyal turun: source tertutup (akses via email),
permukaan bernilai di balik akun/device user,
plafon Critical $10rb di bawah DZMM 50rb USDT,
AI tidak dinyatakan, identity/tax mungkin.
Di bawah Macroscope 51,75/DZMM 46,5/Creek 45,5,
di atas Plyra 40,5/Skin.Club 40,75.

Verdict: **watchlist tinggi**. Hunting tahap berikut
butuh langkah user: buat wallet uji Boss Stash
sendiri (web app/extension, seed jangan ke chat),
akun merchant Boss Pay test mode sendiri, dan kata
hunting; opsional minta akses source peneliti via
email (keputusan user, identitas). Tanpa itu
permukaan bernilai tidak terjangkau jujur.
