# Laporan r490 — Recon Cryptorio (31 Des 2026)

Atas kata user 01:32 WIB "Recon
Cryptorio". Recon saja: verifikasi
policy resmi live + permukaan publik.
Tanpa hunting terautentikasi, tanpa
akun, tanpa scanner, tanpa
submit/email.

Policy terverifikasi ulang live
cryptorio.com/security/bug-bounty:
Critical $5.000–25.000 (account
takeover, custody compromise,
fund-extraction RCE, signature
bypass), High $1.500–5.000, Medium
$300–1.500, Low $50–300; band
tipikal, komite per laporan,
exceptional bisa di atas plafon.
Submit security@cryptorio.com + PoC,
ack 2 hari kerja, triage 5, disclosure
~90 hari, PGP atas permintaan.

Scope: cryptorio.com + semua
*.cryptorio.com, api.cryptorio.com
REST/WebSocket publik, app
iOS/Android bila terbit, alur
account/KYC/custody/withdrawal/
trading. Out: testnet/staging,
self-XSS, social engineering, DDoS/
brute-force, header best-practice
tanpa PoC, pihak ketiga, email
spoofing tanpa signed payload.

Aturan: hanya akun sendiri, jangan
eksfiltrasi melebihi bukti, automated
scanner berisik/boilerplate tidak
dibayar. Safe harbor parsial: no NDA,
no legal threats good-faith; bukan
safe harbour full eksplisit. AI, fee
submit, deposit, KYC payout, modal
tidak dinyatakan.

Permukaan publik: homepage exchange
200+ aset, order types penuh, MPC
custody, proof of reserves, KYC ~2
menit, tanpa minimum deposit; docs
API REST HMAC-SHA256 + WebSocket +
FIX 4.4, rate publik 120/menit/IP,
API key scoped read/trade/withdraw
(withdraw delay aktivasi 24 jam).
Nilai bernilai ada di alur
terauntentikasi exchange.

Kandidat 0, bukan honestly-empty,
tanpa ✓, skor bau ~42 watchlist.
Tanpa submit/email.

Gerbang berikut: kata hunting +
keputusan akun/KYC/modal exchange
sendiri (dua akun untuk IDOR) +
keputusan risiko AI. Modal untuk
withdrawal/trading bernilai = aturan
bermodal skip bila wajib.

Not checked: alur terautentikasi,
API key, app mobile, custody/
withdrawal, duplikat privat.
