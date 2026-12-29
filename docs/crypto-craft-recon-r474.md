# Recon Crypto Craft / Metals Mine — r474 (29 Des 2026)

Kata user 13:03 WIB persis "Recon Crypto
Craft". Recon pasif, bukan hunting: policy
resmi diverifikasi ulang, pipeline pasif
dari permukaan publik. Tanpa login/akun/
scanner/request hunting ke aset target,
tanpa email/submit/posting X.

## Program terverifikasi ulang

cryptocraft.com/bug-bounty resmi (Last
Updated December 2026, dibaca 29 Des 2026):
scope *.forexfactory.com, *.cryptocraft.com,
*.energyexch.com, *.metalsmine.com.
Critical $5.000–10.000 (server-side/RCE
elevated), High $2.500–5.000 (RCE/SQLi),
Medium $250–1.000 (client-side/XSS), Low
$100–250 (minor XSS). Submit contact form
resmi; Fair Economy menentukan kualifikasi
+ nilai final diskresi penuh, program dapat
diubah/dibatalkan kapan saja, reward tak
diterima 1 tahun hangus, embargo/SDN out,
pajak tanggung jawab peneliti.

Payout aktif terbukti tabel resmi: Medium
$2.500 (10 Des) + $2.000 (6 Des) reporter
Indonesia yang sama, High $5.000 (30 Nov),
Medium $750/$1.750/$350/$500, Low $100.
Drift minor: payout Medium aktual 2–2,5x
di atas guideline Medium $1.000 — diskresi
ke atas nyata, bukan plafon kaku.

Exclusions eksplisit: DoS, TLS, SPF/DMARC,
host header, CORS, cookie flags, weak
password, session policy, unique email,
**email enumeration / IDOR / brute force**,
CSRF token insignificant, social/phishing,
cached client/CDN. Rules: eksploitasi user/
kerusakan = diskualifikasi, hanya baru +
pertama, disclosure sebelum fix dilarang,
komunikasi internal tidak boleh dibuka.

Safe harbor, AI/automated, rate, KYC,
fee/deposit/modal, metode payout, test
account: tidak dinyatakan. Source tidak
publik; audit pihak ketiga tidak
dinyatakan di policy.

## Pipeline pasif

Asset graph: 4 wildcard sibling satu
operator Fair Economy (forex/crypto/
energy/metals forum+market+news, UGC
forum/profil/posting). Sibling matrix:
kelas yang dibayar berulang client-side
XSS (Medium/Low contoh resmi XSS) di
permukaan UGC; server-side RCE/SQLi
Critical/High tanpa contoh payout RCE
terbaru. Heat-map hipotesis (belum teruji,
bukan kandidat): stored XSS posting/
profil/signature forum, reflected XSS
search, XSS sibling antar-domain,
CSRF aksi signifikan (yang insignificant
out), upload/avatar. IDOR/email-enum/
brute-force out eksplisit menutup jalur
klasik dua-akun; nilai hunting ada di
XSS UGC + server-side, bukan IDOR.

Duplicate-check publik: tabel reward
menunjukkan peneliti aktif berulang
(Indonesia 2x Medium Des) — permukaan
XSS sedang dipanen; duplikat privat
tidak terlihat.

## Denominator dan skor

8 grup: 1 pasif (policy/payout resmi),
0 tested-negative, 7 unreachable (web/
auth hidup, forum UGC terauntentikasi,
sibling 3 domain lain, API/mobile,
upload, duplikat privat, payout/KYC
aktual). Kandidat lolos gerbang r237: 0,
bukan honestly-empty.

Skor bau formal tool r282+r362: raw 28,
adjusted **39,25**, conf 0,55, watchlist
(audit none-published 14/25, config
minor-drift 6/15, reward $10rb crowd
medium 4 band 8/15; umur program/source
change/TVL/team unknown 45). Estimasi
~40 sebelumnya terkonfirmasi.

## Langkah berikutnya persis

Hunting butuh: (1) kata "Hunting Crypto
Craft", (2) terima risiko safe harbor/AI
tidak dinyatakan, (3) akun forum gratis
user sendiri. Uji manual rate rendah:
stored/reflected XSS UGC + sibling,
CSRF signifikan; IDOR/email-enum/brute
force jangan disentuh (out eksplisit).
Alternatif: hunting GroveX dua akun.

Not checked: web/auth/forum hidup, akun
aktual, sibling domain, API/mobile,
duplikat privat, KYC/payout aktual.

Metrik tidak berubah: recall 163/163,
FP 12, suite 4.160, crossref 8/8,
payout $0.
