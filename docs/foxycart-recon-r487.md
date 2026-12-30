# Laporan r487 — Recon FoxyCart/Foxy (31 Des 2026)

Atas kata user 01:20 WIB "Recon
FoxyCart". Recon saja, tanpa hunting
terauntentikasi/akun/scanner/submit/
email. Policy resmi terverifikasi
ulang live foxy.io/security-contact +
security-known-issues: P1 Critical
$900–2.500, P2 High $300–900, P3
Medium $100–300, P4 Low diskresi
Hall of Fame/cash, P5 none; cash
P1–P3. Submit email security@foxy.io
saja (PGP dianjurkan), satu isu per
laporan, CVSS + PoC reproduksibel di
akun/store sendiri wajib, ack 5 hari
kerja, validasi 15 hari kerja.
Scope: admin.foxycart.com,
admin.foxy.io, auth.foxy.io,
api.foxycart.com, foxy-demo.
foxycart.com, store sendiri
*.foxycart.com (cart/checkout/receipt/
customer portal), subdomain takeover
foxy.io/foxycart.com. Out: store
merchant, www.foxy.io, wiki, pihak
ketiga. Safe harbour full eksplisit
good-faith. Akun/store gratis sendiri
admin.foxycart.com/signup, nama
"security"/handle, subdomain
yourhandle-security, test gateway/
kartu test saja, API OAuth 2.0 client
dari Integrations. Scanner otomatis/
high-volume fuzzing dilarang; laporan
scanner/AI tanpa verifikasi manual
ditolak, AI-generated berulang
diabaikan. Payout USD PayPal/Wise/
USDC, terbukti sejak 2014, butuh nama
legal/negara/detail pembayaran.
Fee/deposit/modal tidak dinyatakan.

Known issues (tanpa reward): cart
session ID terbaca lintas situs,
read-only API scope/role mengembalikan
secret/kredensial/data customer (fix
in progress; lintas store/scope tetap
in scope), sesi/token valid setelah
ganti password, XML datafeed RC4.
By design: parameter add-to-cart
client-controlled (bypass HMAC yang
bernilai), template JS merchant,
remote fetch (SSRF hanya bila internal).

Permukaan bernilai: lintas merchant/
store (selalu ≥P2), API token scope,
HMAC bypass, stored XSS admin,
customer portal IDOR, subdomain
takeover aktual. Semua butuh akun/
store test sendiri (dua store untuk
lintas-merchant).

Kandidat 0, bukan honestly-empty,
tanpa ✓, skor ~42 watchlist.
Gerbang berikut: kata hunting user +
akun/store test sendiri (dua store)
+ keputusan risiko AI. Tanpa
submit/email.

Not checked: terauntentikasi, admin/
auth/API/demo langsung, duplikat privat.
