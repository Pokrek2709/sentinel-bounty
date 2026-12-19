# r335 — Probly audit permukaan terjangkau, watchlist NO-GO hunting

19 Des 2026. User "Lanjut ke audit selanjutnya" 10:30 WIB.
Audit read-only: tanpa akun, login, hunting aktif produksi,
real trades, transaksi, submit, email, X.

## Policy terverifikasi verbatim (docs.probly.com, updated 10 Jul 2026)

Scope `*.probly.com` + web/API/backend + auth/wallet-login/
account-linking/session + trading/orders/positions/balances/
rewards/payouts/settlement/market resolution/sync. Admin
in-scope reporting only, jangan serang. Reward P1 Critical
s/d 100.000 USDC/USDT, P2 High s/d 20.000, P3 Medium s/d
3.000, P4 Low tanpa jaminan cash; maksimum diskresi, bukan
jaminan. Submit security@probly.com. Safe harbor good-faith
eksplisit §15. Testing rules §11: akun sendiri saja, hindari
data orang lain, DoS/scraping/high-volume automation dilarang,
hindari real trades/financial loss/market disruption, stop
setelah temuan sensitif. Out of scope §10: public on-chain
data/publicly queryable wallet information, scanner-only,
missing headers, staging tanpa dampak produksi, compromised
device/malware. AI/KYC/fee/deposit/enroll/rate numerik tidak
dinyatakan.

## Permukaan terjangkau tanpa modal — tertutup

Probly prediction market di TxFlow L1 (TIP3), USDC collateral,
email embedded wallet + wallet eksternal, launch Jul 2026
172 markets (press release). Source publik aplikasi/API/
kontrak TIDAK ditemukan: pencarian GitHub hanya library ML
tak terkait (pwhofman/probly), docs publik hanya panduan
trading + policy, tidak ada API reference publik, tidak ada
audit pihak ketiga terpublikasi ditemukan, tidak ada explorer/
alamat kontrak terpublikasi di docs. Sweep/PoC 0 invokasi —
bukan bukti kode bersih, permukaan tertutup seperti Plasma
One r302/Glow r331. Klaim docs (1 YES+1 NO=$1, payout $1,
settle otomatis tanpa claim) tidak bisa diverifikasi lawan
implementasi tanpa source/akun.

## Skor bau + denominator

Skor bau formal r282: 34/ceiling 84, confidence 0,50,
watchlist (audit none-published 14/25, reward 15/15, umur
program 162 hari 5/10; recentSourceChange/tvl/teamSize/
configHygiene unknown fail-closed). Estimasi manual list
~36 dekat.

Denominator 7 grup, 0 tested-positif, 0 tested-negative kode:
(1) auth/wallet-login/account-linking/session, (2) trading/
orders/positions, (3) balances/rewards/payouts, (4)
settlement/market resolution/sync, (5) API/backend, (6)
integrasi TxFlow/oracle, (7) admin/reporting-only. Semua
unreachable tanpa akun sendiri + kata hunting; docs/policy
saja yang ter-review (tested-negative hanya untuk klaim
policy vs list: cocok).

## Verdict

Honestly empty permukaan terjangkau hasil permukaan tertutup,
tanpa kandidat, tanpa draft/submit/email. Bukan klaim bersih.
Jalur bernilai satu-satunya: hunting manual dua akun sendiri
(auth/linking/session, IDOR orders/positions non-publik,
settlement display vs logic) — butuh akun buatan user +
keputusan risiko produksi (real trades dilarang program,
modal tidak wajib dinyatakan tapi permukaan trading mungkin
butuh deposit untuk posisi; aturan skip-bermodal berlaku
bila terbukti). Probly ✓ list sebagai audit permukaan
terjangkau selesai, sisa hunting menunggu kata user.
Recall 44/44, FP 12, suite 3.916, crossref 8/8 tidak berubah.
