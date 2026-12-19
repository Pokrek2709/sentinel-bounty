# r342 — RedStone Settle reaudit clone+sweep (19 Dec 2026)

Atas otorisasi berdiri user clone+sweep source publik audit
bounty. Lab lokal saja: detektor membaca teks, kode target
tidak dijalankan/diinstall, tanpa hunting/akun/submit/email/X.
Submit HackenProof berfee $5/reputasi 100 tidak dilakukan.
Reaudit r297 (17 Dec, clone gagal execution-risk, sweep
0 invokasi; ronde ini menutup celah itu).

## Pin (clone shallow segar 19 Dec 2026)

- redstone-public-contracts HEAD
  `dac46d981a52504762b33b117750f0debe91e831` (15 Dec 2026) —
  identik HEAD r297. Scope pin HackenProof
  `f06cfcc33bc2b8ff023d31c8e7e6f93aaa046e24` (= final
  NM-1163) terverifikasi ulang dari halaman program.
- 5 file SNAP in-scope (678 baris: SettleNativeAtomicProvider
  373, SnapMidas 119, SnapOpenEden 86, RedeemingSnap 69,
  StorageV1 31) SHA-256 identik salinan r297 satu per satu;
  SNAP_KNOWN_ISSUES.md + NM_1102/NM_1163 PDF juga identik
  hash. Tidak ada perubahan kode/audit sejak r297.
- Komponen konteks terjangkau ikut di-clone sparse:
  redstone-oev sisa (SnapSolver/STAR/adapters/lla, di luar
  scope program), eth-contracts, evm-connector.

## Sweep

25 detektor Solidity atas 36 file: **900 invokasi, 9 finding
mentah, semua FP/kelas dikenal, 0 error/skipped**.
Primary 5 file SNAP: 125 invokasi, 2 finding — tx-origin
RedeemingSnap.sol:36 (cek sanksi tambahan atas tx.origin,
bukan otorisasi; kelas REDS-1) dan noop-verifier
setDepegCheckDisabled:214 (toggle onlyOwner, privileged).
Context 31 file: 775 invokasi, 7 finding — unchecked-call 3
ProxyConnector (success diteruskan ke _prepareReturnValue),
parallel-array 1 RedstoneAdapterBase (values diturunkan
internal sepanjang dataFeedIds), signature-replay 1
SignatureLib (library, replay/timestamp tanggung jawab
consumer), fee-cap 2 STAR (di luar scope fase-2, wilayah
NM-1102). Access-control/reentrancy/oracle/initializer/
rounding/unchecked-erc20: 0 finding di primary.

## Review manual settlement/oracle/access

- Settlement: sell (RedeemingSnap:27-43) nonReentrant+
  whenOpen, cek sanksi msg.sender/tx.origin, transferFrom +
  delta saldo >= amountIn (fee-on-transfer revert), lalu
  _sell (Provider:295-308) cek balance >= accounted+amountIn,
  quote, minOut, ZERO_OUT, exposure+=amountIn <= maxExposure
  sebelum vault.withdraw ke msg.sender. Donasi tak ter-account
  tidak memberi seller keuntungan: transferFrom tetap penuh.
  sellReceived filler-only (REDS-3, tak ada filler mainnet,
  di luar scope).
- Oracle/quote: _readPrice:359-365 menolak answer<=0,
  updatedAt future/stale > maxAge (answeredInRound diabaikan,
  staleness tetap terikat maxAge — observasi r297 tak
  berubah); _readScale menolak decimals>18, decimals live
  = REDS-2; quote rounding down memihak SNAP, maxPrice gate
  sebelum payout dengan rounding 1 base unit = REDS-7;
  depeg fail-closed tanpa feed (stablePriceInRange:97-107),
  disable hanya owner. Overflow price ekstrem hanya dari
  feed terpercaya yang di-set owner (NAV di luar scope).
- Liquidity: vaultLiquidity/morphoMarketLiquidity view-only,
  adapter dicek factory+isAdapter+marketId dari
  liquidityData; double-count dua SNAP satu vault = REDS-6,
  sale yang tak terbayar revert di vault.withdraw.
- Access/upgrade: semua setter/fund/reduce/book/withdraw
  onlyOwner, pause pauser/owner, unpause owner-only,
  renounce diblokir, initializer implementasi disabled di
  constructor, _authorizeUpgrade onlyOwner + cek stable/
  vault-asset (vault itu sendiri tak dicek — privileged,
  bukan kandidat unprivileged). initialize publik hanya
  berbahaya bila proxy deployed belum terinisialisasi —
  konfigurasi deployed tidak dibaca ronde ini (remainder).
- Midas: redeemAtMidas onlyRedeemer, amount<=accounted,
  sender/tokenOut terverifikasi, filed per
  (rwa,vault,requestId), accounted dikurangi setelah filed;
  book status Processed, accountReturned status Canceled +
  balance>=accounted+amount, writeOff owner-only status
  !=Processed. Sisa approval bila redeemRequest under-pull
  = observasi r297 (issuer terpercaya, di luar scope).
- OpenEden: redeem onlyRedeemer, minRedeem>0, delta queued
  terverifikasi persis; book delta-inference returned/
  redeemed, donasi TBILL terhitung returned hanya merugikan
  donor, request pihak ketiga receiver SNAP = REDS-5;
  lowerQueued guard exposure+amount<=accounted+queued =
  fix Medium NM-1163 hadir di pin.

## Duplicate-check

REDS-1..7 dibaca ulang utuh: sanctions previous-owner,
decimals loosening, sellReceived filler, booking deposit
seluruh saldo, OpenEden third-party receiver, dua SNAP satu
vault, maxPrice rounding — semua bentuk kandidat ronde ini
jatuh ke salah satunya. NM-1163 (10 finding 0C/0H/1M/4L/
5I-BP, Fixed 5/Acknowledged 4/Mitigated 1, final f06cfcc):
lowerQueued Medium fixed, minRedeem fixed, booking-deposit
fixed, writeOff-status fixed, accountReturned nonReentrant
fixed; sisanya acknowledged/mitigated = known per program.
NM-1102 (13 finding, Fixed 7/Acknowledged 5/Mitigated 1):
wilayah STAR/unwind/liquidation + multiplied feed, di luar
scope SNAP; fee-cap STAR dari sweep jatuh ke wilayah ini.
Duplikat privat HackenProof tidak terjangkau.

## Denominator (aturan r326) vs r297

12 grup: 10 tested-negative teks+sweep (sell settlement/
accounted/exposure, sellReceived filler, quote/oracle/
maxPrice/decimals, depeg stable, vault liquidity/Morpho,
access/pause/upgrade/initialize, Midas redeem/book/return/
writeOff, OpenEden redeem/book/lowerQueued, sanctions
screening, komponen konteks SnapSolver/STAR/adapters/
eth-contracts/evm-connector sweep-saja di luar scope) —
metode naik dari review teks r297 (0 invokasi) menjadi
teks + detector-sweep r342. 2 unreachable: web/API
settle.redstone.finance + api.settle (backend-service;
halaman resmi HackenProof dicek ulang, source tidak publik,
hunting butuh kata user) dan konfigurasi deployed/live +
duplikat privat HackenProof (source-not-public untuk
duplikatnya; state on-chain tidak dibaca ronde ini).
Unreachable 2/12 = 16,7% (noted, tidak elevated), remainder
disebut. 0 positif baru terkonfirmasi.

Gerbang pre-draft r237: tidak ada kandidat lolos
(reachable-sequence baru + duplicate-check + PoC).
Tanpa draft, tanpa submit.

Verdict: honestly empty temuan baru siap submit di atas
denominator 12 grup dengan 2 unreachable — bukan bukti
bersih. Recall 44/44, FP 12, suite 3.916, crossref 8/8
tidak berubah (ronde audit, tanpa perubahan kode detektor).
Work: `~/workspace/sentinel-r342-work/` (sweep.cjs,
sweep.json, sweep.txt, clone sparse).
