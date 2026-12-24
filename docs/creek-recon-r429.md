# Laporan r429 — Recon Creek (24 Des 2026)

Kata user 10:07 WIB. Recon pasif publik saja: halaman
resmi docs.creek.finance/beta-the-gold-rush/bug-bounty
(terverifikasi saat program masuk list 24 Des via
bugbounty.fyi) + repo publik creek-finance/core dibaca
pasif. Tanpa wallet testnet/hunting/submit.

Program self-hosted beta testnet Sui: Critical 2.000
USDC / High 1.000 / Medium 500, tanpa Low. Scope
beta.creek.finance swap/stake/borrow+liquidation;
faucet out of scope, mainnet dilarang. Submit email
dev@creek.finance maks 24 jam sejak temuan + PoC/tx
hash. Automated scanning berlebihan dilarang; safe
harbor/AI/KYC/fee/deposit tidak dinyatakan. Modal
testnet saja (token faucet).

Sinyal publik penting: repo creek-finance/core
menerbitkan audit internal AI-assisted sendiri
(skills/creek-audit/findings, 27 Mei 2026): 67 file
Move, 0 Critical / 12 High / 7 Medium / 4 Low.
Temuan terbit = known-issue: kelas pause-coverage,
active-state borrow, arithmetic underflow, admin
timelock, oracle GUSD konstan-$1/manual_rule sudah
terdokumentasi publik — risiko duplikat tinggi bila
hunting mengulang kelas itu, tetapi juga bukti kode
beta belum matang dan audit eksternal firma belum
terlihat. Protokol: tokenisasi emas XAUm dipecah
GR (stabil) + GY (volatil), lending GUSD, XOracle
multi-feed — permukaan exchange-rate/liquidation
kaya invariant. Catatan metode: Sentinel belum
punya detektor Sui Move; audit source lokal butuh
review manual Move, bukan sweep detektor.

Skor bau terkalibrasi r362 (tool target-smell,
artefak r429-work): raw 33, adjusted **45,5**,
confidence 0,50 — **watchlist**. Program muda
(39 hari sejak tracked 15 Nov) + audit light
menaikkan skor; reward kecil 2.000 menahan nilai
ekonomis. Kedua setelah Macroscope 51,75, di atas
advact 44,5, Porkbun 42, Skin.Club 40,75.

Denominator 8 grup: 1 tested-negative pasif
(halaman program + audit publik), 7 unreachable
tanpa wallet testnet/kata hunting (swap/stake/
borrow/liquidation live testnet, status fix 32
temuan terbit di deployment beta, duplikat privat
email, judging/payout praktik, config oracle
deployment, keeper off-chain, frontend tx-build).
Kandidat 0, bukan honestly-empty, tanpa ✓.

Hipotesis (belum teruji, di luar 32 temuan terbit):
invariant GR/GY split vs harga XAUm saat stake/
unstake parsial, liquidation threshold dengan
stale-debt + oracle EMA lag, flash-loan + swap
exchange-rate manipulation, rounding redeem
vault/variasi desimal, lock_obligation witness
bypass. Semua butuh wallet testnet Sui user +
kata hunting + cek status fix temuan terbit dulu.

Pre-flight: butuh (1) wallet testnet Sui user,
(2) kata hunting, (3) keputusan risiko safe
harbor/AI tidak dinyatakan. Rekomendasi: watchlist
layak antre setelah Macroscope/advact — skor bau
tinggi karena beta muda, tetapi plafon 2.000 dan
duplikat known-issue membatasi nilai; hunting
hanya hipotesis di luar audit terbit.

Metrik tidak berubah: recall 154/154, FP 12, suite
4.151, crossref 8/8, curriculum 8/8. Doc repo
`docs/creek-recon-r429.md`.
