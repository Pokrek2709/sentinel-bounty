# Recon Birdeye — r455 (28 Des 2026)

Kata user 01:32 WIB. Recon pasif saja:
halaman resmi + docs publik dibaca, tanpa
hunting/akun/request uji ke API/terminal/
mobile, tanpa submit/email.

Program terverifikasi ulang
data.birdeye.so/docs/resources/bug-bounty-program
(efektif/rev 25 Des 2026): Critical CVSS
9.0-10.0 s/d $5.000 (RCE, SQLi data sensitif,
auth bypass takeover, kebocoran data
personal/sensitif skala, full compromise),
High 7.0-8.9 s/d $1.000 (XSS session
hijacking, priv-esc admin, misconfig data
sensitif, DoS persisten), Medium 4.0-6.9
s/d $500 (CSRF berdampak, info disclosure
non-sensitif, traversal, partial bypass),
Low 0.1-3.9 s/d $200 case-by-case. Angka
maksimum, bukan jaminan; di bawah Low /
tanpa exploit path tidak dibayar. Payout
USDC Solana, tanpa KYC. Scope: birdeye.so
+ subdomain, birdeyeterminal.com, API yang
langsung melayani produk itu, mobile
iOS/Android. Out: jaringan internal, pihak
ketiga, non-produksi (beta/dev/test) +
legacy/deprecated, akun sosmed. Aturan:
akun test sendiri, hanya akun sendiri,
rate rendah, berhenti + lapor bila menyentuh
data user lain, non-disruption, disclosure
hanya dengan izin tertulis. Submit
dev@birdeye.so satu email per temuan, laporan
penuh di email (bukan link), ack 24 jam.
Safe harbor/AI/automated/fee tidak
dinyatakan — risiko hunting lebih berat
daripada MoveRight/Gladia.

Permukaan pasif docs: indeks llms.txt
976 baris. Data API public-api.birdeye.so,
auth X-API-KEY dari dashboard Security
(whitelist/blacklist per key), x-chain
per request; grup price/OHLCV, token stats,
transactions, wallet networth/PnL, balance/
transfer, holder, smart money, wallet
identity, blockchain account, perps,
WebSocket (OHLCV/tx/money-flow/token-stats/
meme/new-listing/large-tx/wallet-tx/transfer,
multi-subscription s/d 20). Dashboard:
keys, usage/CU, billing, audit log, referral.
Jalur x402 agentic payments (bayar per
request tanpa akun, diperluas 18 Des) adalah
permukaan segar tapi bermodal per request —
di-skip aturan modal. Terminal
birdeyeterminal.com (rename/migrasi domain
29 Okt 2026): akun wallet/email/Google/Apple,
watchlist/alert, swap/bridge dari token page,
PRO subscription; docs publik quick-start/
create-account/connect-wallet/trade/alerts.
Changelog API aktif mingguan (terakhir
18 Des: historical-price-multiple, x402
liquidity, Ethereum wallet balances) —
permukaan berubah cepat, sinyal segar dua
arah. Audit/SOC 2 terpublikasi tidak
ditemukan pencarian ini.

Skor bau: adjusted tetap **44,0** (raw 29,
unknown 60x0,25), confidence naik 0,40 ke
0,55 — watchlist, di bawah MoveRight/Gladia
44,5, di atas Boss Stash 43,5.

Denominator 7 grup: policy + indeks/auth
docs + grup API/WS + dashboard/billing docs
+ terminal docs + changelog dibaca pasif;
web/terminal terautentikasi, API berkey,
mobile, x402 unreachable tanpa akun/kata
hunting/modal. Kandidat **0**, bukan
honestly-empty, tanpa ✓.

Not checked: auth/session terminal,
watchlist/alert IDOR, API key scope/plan
bypass, CU/rate-limit bypass, WS auth,
mobile binary, duplikat privat, aturan AI
(tidak dinyatakan).

Langkah user: dua akun test Birdeye sendiri
(terminal + Data API free) + kata hunting +
keputusan risiko AI/safe-harbor unstated,
atau target berikut.

Metrik tidak berubah: npm 18/20, Go 14/18,
recall 163/163, FP 12, suite 4.160,
crossref 8/8, payout $0.
