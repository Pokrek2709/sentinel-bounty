# Laporan r492 — Recon Notte (31 Des 2026)

Atas kata user 01:35 WIB "Recon
Notte", dengan aturan skip yang
butuh modal. Recon saja: verifikasi
policy resmi live + gerbang modal/
akun. Tanpa hunting, tanpa akun,
tanpa scanner, tanpa submit/email.

Policy terverifikasi ulang live
notte.cc/security: cash biasanya
$50–500 diskresi severity/impact/
kualitas laporan, minor biasanya
API credits bukan cash, tidak semua
laporan berhadiah. Submit email
security@notte.cc, satu isu per
laporan, wajib deskripsi + endpoint
+ reproduksi + impact, ack 3 hari
kerja.

Scope: notte.cc, api.notte.cc,
console.notte.cc, repo open-source
nottelabs/notte, notte-cli,
browser-secret-proxy, notte-tailscale.
Out: DoS/load/spam, social
engineering, pihak ketiga, scanner
tanpa impact, header best-practice,
quota/rate-limit edge, isu akun
sendiri saja.

Aturan: hanya akun/workspace
sendiri, beberapa akun test sendiri
boleh, automated scanning dilarang.
Safe harbor eksplisit good-faith:
tidak ada tindakan hukum bagi yang
mengikuti policy. AI, fee submit,
deposit, KYC payout tidak dinyatakan.

Gerbang modal: pricing resmi Free
$0, kredit $10 sekali tanpa expiry,
tanpa kartu, 5 browser konkuren,
sesi 15 menit. Jadi permukaan dasar
tidak butuh modal; plan berbayar
Developer $20/Startup $100 hanya
limit lebih besar. Repo publik juga
bisa audit lokal tanpa akun.

Kandidat 0, bukan honestly-empty,
tanpa ✓, skor bau ~40 watchlist
(plafon kecil diskresi, tapi free
tier + source publik terjangkau).
Tanpa submit/email.

Gerbang berikut: kata hunting +
akun/workspace test sendiri (dua
akun untuk IDOR lintas workspace)
atau audit lokal repo publik +
keputusan risiko AI.

Not checked: terauntentikasi, API
ber-key, console, repo open-source,
duplikat privat.
