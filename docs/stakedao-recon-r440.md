# Recon Stake DAO — r440 (26 Des 2026)

Kata user 17:35 WIB. Recon pasif publik saja:
docs.stakedao.org/bug-bounty + halaman Mantis
mantis.inverse.finance/bounties/stakedao/stake-dao
dibaca langsung 26 Des 2026, plus sinyal audit
publik. Tanpa hunting/akun/email/submit/transaksi.

## Program terverifikasi resmi

- Submit hanya via Mantis; email tidak diterima
  (insiden berjalan: contact@stakedao.org).
  Respons awal ditargetkan 5 hari kerja.
- Severity verbatim: Critical "Loss, unauthorized
  withdrawal or permanent freezing of user
  principal, of at least $10,000" — reward "Up to
  10% of the loss, capped at $100,000"; High "Theft
  or permanent loss of user yield or rewards, of at
  least $10,000" — "Up to 10% of the loss, capped
  at $25,000". "There is no Medium or Low tier."
  Payout USDC Ethereum ke alamat profil Mantis.
- Eligible hanya bila terbukti di fork deployed
  contracts recent block: "a user ends up with less
  than they are owed and cannot get it back
  themselves", user + nominal bernama, loss
  ≥$10.000 (dihitung di fork block, dijumlah antar
  user satu skenario realistis, leak berulang
  dihitung setahun). Di bawah itu tidak eligible;
  thank-you diskresioner tanpa hak.
- Scope: kontrak produksi produk live semua chain
  — Liquid Lockers/sdTokens, Strategies/vaults
  Staking V2 + Curated Vaults + Zap, Lending,
  Votemarket platform aktif + hooks + bridge,
  SDT/vlSDT/boost/bridge, Governance + protocol
  timelock. Contract Addresses bukan scope.
  Out: produk retired (veSDT, vsdCRV, Curve V1
  strategy/Optimizer/Convex factory, Pendle
  Votemarket, Concentrator asdCRV milik
  AladdinDAO), temuan audit termasuk acknowledged/
  sibling, known issues Mantis, hardening, latent,
  compromised keys/admin, frontend/third-party
  murni.
- Evidence 4 field wajib (Target/Issue/Evidence/
  Impact), test penuh ditempel, fork deployed
  code saja (mock/redeploy/edit storage bukan
  bukti), kondisi harus ada di fork block tanpa
  impersonasi governance/keeper.
- AI/automated: "You may use AI and automated
  tools, but you are responsible for every report
  you send." Mass-submit belum dicek = semua
  report ditolak termasuk yang valid; record
  Mantis dicek.
- Safe harbour: "Stake DAO will not take legal
  action against researchers who investigate and
  report vulnerabilities in good faith and follow
  these rules, even if their report is ineligible
  for a reward." Test hanya lokal/fork.
- Fee/deposit/KYC/modal: tidak dinyatakan di
  halaman resmi; akun Mantis + alamat payout
  profil dibutuhkan untuk submit/payout (belum
  diverifikasi apakah KYC diminta Mantis).

## Permukaan

DeFi mateng multi-produk multi-chain: liquid
lockers veToken (Curve/Balancer/Frax/Pendle dll),
strategy vaults Only Boost, lending Morpho
(StrategyWrapper), Votemarket V2 storage-proof +
bridge LaPoste CCIP, vlSDT. Repo publik
github.com/stake-dao (mis. votemarket-v2, audits).
Audit publik banyak: 12 laporan TrustSec/
ChainSecurity/Omniscia dsb, terakhir Apr 2026
(vlSDT TrustSec 5 Medium/14 Low); repo
stake-dao/audits mengarsipkan semuanya. Insiden
2026 terdisclose: Votemarket oracle Mar 2026,
vsdCRV deployer key Mei 2026 — kelas oracle/
bridge/key sudah terbakar dan known-issue list
Mantis rinci (15 entri, 16–18 Nov 2026: Router
execute terbuka, unchecked CRV transfer, flash-loan
callback, Vester, manager campaign, L1BlockOracle
deprecated, ConvexSidecar sisa, claimLiquidation,
BoostMarketplace revert, LaPoste token tertahan,
CurveAccumulator epoch cap, retired strategy,
Pendle retired, IncentiveGaugeHook leftover,
LaPoste gas cap Pashov M-03). Kelas realistis
Sentinel: accounting/reward invariant, liquidation
lending, cross-chain message, gauge/accumulator
rounding — semuanya menuntut bukti loss fork
≥$10rb, bukan sekadar pola detektor.

## Skor bau dan verdict

Tool target-smell (artefak
sentinel-r440-work/stakedao-smell.json): raw 21,
adjusted **29,75**, confidence 0,65 — **skip**
(<35). Program muda (tracked 15 Nov 2026, 41
hari) dan reward besar menaikkan skor; audit
multiple-deep 12 laporan + known-issue hygiene
rapi menekan. Di bawah Socket 33,5 dan Guardian
Defender 32,5; jauh di bawah Macroscope 51,75 /
Creek 45,5. Beban bukti adalah penekan terbesar
di luar skor: tanpa Medium/Low, temuan benar di
bawah $10rb = $0 terjamin, dan reward hanya 10%
loss terbukti.

Denominator 8 grup: 1 tested-negative pasif
(halaman program + Mantis + audit publik), 7
unreachable di recon (source audit per produk,
status deployed vs repo, fork PoC loss, duplikat
privat Mantis, praktik judging/payout, KYC Mantis,
keeper/off-chain merkle). Kandidat 0, bukan
honestly-empty, tanpa ✓.

Rekomendasi: skip untuk antrean hunting saat ini;
tetap di list tanpa ✓ sebagai watchlist pasif.
Hunting hanya masuk akal bila ada lead spesifik
produk baru/audit segar (mis. Lending atau
Curated Vaults pasca-audit terakhir) + kata user
+ akun Mantis user untuk submit. Payout terdekat
tetap PoC Creek.

Metrik tidak berubah: field-recall npm 18/20,
Go 14/18, recall korpus 163/163, FP 12, suite
4.160, crossref 8/8.
