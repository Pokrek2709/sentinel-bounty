# r344 — Veda BoringVault reaudit clone+sweep (19 Dec 2026)

Atas otorisasi berdiri user clone+sweep source publik audit
bounty (19 Dec, meski execution-risk). Lab lokal saja:
detektor membaca teks, kode target tidak
dijalankan/diinstall, tanpa hunting/akun/submit/email/X.
Deposit Sherlock 250 USDC tidak dilakukan. Reaudit r293
(17 Dec, clone gagal execution-risk, sweep/PoC 0 invokasi,
review manual teks 6 file inti honestly empty; ronde ini
menutup celah sweep itu).

## Pin (clone shallow segar 19 Dec 2026)

- Veda-Labs/boring-vault HEAD
  `cffa9c3f62c70fb80cdae7f95a0be1bf6d0ead2c` (main,
  2 Nov 2026, merge sync/private-main-2026-10).
- `src/` 386 file .sol / 36.167 baris; 69 PDF di `audit/`
  (identik hitungan r293). Scope Sherlock 86 target tidak
  dipin ulang ronde ini (tanpa hunting/live read).
- SHA-256 6 file inti r293: BoringVault `3dd58080…b7ccc`,
  ManagerWithMerkleVerification `419a97c3…4776`,
  TellerWithMultiAssetSupport `2353c3f6…acb7`,
  AccountantWithYieldStreaming `242287c3…c03b`,
  BoringOnChainQueue `599ece25…ad13`,
  CrossChainTellerWithGenericBridge `867efe83…6c8`.
- Header last-audited: BoringVault + CrossChainTeller
  `3c768bd` (sigma-prime-0), Manager `b7ad406`
  (sevenSeas-19), Teller + AccountantYieldStreaming
  `568d946` (certora-1), BoringQueue `edfcba3`
  (sevenSeas-27) — HEAD clone di depan pin audit itu,
  diff pin-vs-HEAD tidak diverifikasi byte-per-byte.

## Sweep

25 detektor Solidity atas 386 file src: **9.650 invokasi,
25 finding mentah, semua FP, 0 skipped/error**. Primary
(6 file inti r293, 2.634 baris): 150 invokasi, 6 finding.
Context (380 file lain): 9.500 invokasi, 19 finding.

- parallel-array-length 11: BoringVault.manage batch
  (:59-68, requiresAuth, mismatch = OOB revert saja),
  Manager.receiveFlashLoan 2 (:209/:229, array dari
  callback Balancer, mismatch revert), AtomicSolver
  archive 4, decoder view 2 (DvStETH/EigenLayerLST,
  sanitizer view-only), BoringGovernance.manage 1,
  UManager.revokeTokenApproval 1 (requiresAuth +
  verifikasi merkle di Manager menolak panjang beda).
- access-control 8: BoringVault.transfer +
  BoringGovernance.transfer (ERC20 standar + hook),
  AtomicSolver.finishSolve archive (require initiator ==
  owner + approvedToCallFinishSolve), MockCCIPRouter 2 +
  MockLayerZeroEndPoint 3 (mock helper, bukan produksi).
- arbitrary-call 1: AtomicSolver.finishSolve archive,
  ter-guard owner/approved di atas.
- noop-verifier 1: Queue._cancelOnChainWithdrawWithUserCheck
  (:584-591) — ceknya modifier onlyRequestUser, bukan
  no-op.
- weak-randomness 1: Teller._afterPublicDeposit:666-667
  keccak komitmen deposit (termasuk block.timestamp),
  bukan material acak.
- rounding 2: TickMath max/minUsableTick di
  interfaces/UniswapV4Actions (kode Uniswap, disengaja).
- unchecked-erc20-transfer 1: MockCCIPRouter.ccipSend.

## Review manual vault/accounting/queue/crosschain/access

- Vault/access: manage/enter/exit/setBeforeTransferHook
  semua requiresAuth (BoringVault:47-121); transfer/
  transferFrom hanya hook beforeTransfer + ERC20 solmate.
  Manager: manageVaultWithMerkleVerification requiresAuth
  + pause + cek panjang 4 array + proof per call (leaf =
  decoder, target, valueNonZero, selector, alamat argumen
  hasil staticcall decoder + droneTarget) + totalSupply
  konstan sesudah batch. Strategist trust = kelas
  informational r293, tak berubah.
- Flash loan Manager: flashLoan hanya dari vault,
  receiveFlashLoan hanya Balancer + performingFlashLoan +
  intentHash cocok lalu di-reset (anti-replay); self-call
  manage tetap lewat verifikasi merkle. Tanpa celah
  unprivileged.
- Teller: deposit/depositWithPermit/bulk/withdraw semua
  requiresAuth + nonReentrant; rate via
  getRateInQuoteSafe (revert saat accountant paused),
  sharePremium, depositCap, minimumMint/minimumAssets,
  deny-list, share-lock + refundDeposit terikat hash
  deposit + jendela lock (requiresAuth). Native deposit
  menolak dual-deposit; permit fallback cek allowance.
- Accountant: vestYield/postLoss/updateExchangeRate
  requiresAuth; vestYield overwrite vest aktif dinyatakan
  disengaja di NatSpec (strategist wajib memasukkan sisa
  unvested), cap deviasi yield harian via TWAS, postLoss
  menyerap unvested dulu lalu pause bila lossBps >
  maxDeviationLoss. getRate interpolasi linear pending
  gains; frontrun postLoss = kelas dikenal (di bawah).
- Queue: request/cancel/replace/solve requiresAuth;
  cancel/replace onlyRequestUser; request mengunci shares
  + amountOfAssets dipatok saat request (previewAssetsOut
  dengan discount terikat min/max); solve dequeue semua
  request dulu (maturity/deadline/asset sama dicek),
  shares ke solver, callback boringSolve, lalu
  safeTransferFrom solver ke tiap user — reenter solve
  request sama gagal di dequeue. rescueTokens shares
  terikat jumlah request aktif. updateWithdrawAsset
  me-reset withdrawCapacity ke max = observasi admin
  r293, tak berubah. solveAsset fee-on-transfer: user
  menerima kurang dari amountOfAssets = kelas dikenal
  (di bawah), aset allowlist admin.
- CrossChain: depositAndBridge/bridge requiresAuth +
  nonReentrant, cast uint96 dicek, burn via vault.exit
  sesudah beforeTransfer, mint tujuan hanya lewat
  _completeMessageReceive internal (child bridge yang
  memverifikasi pesan: CCIP/LayerZero di context sweep,
  tanpa finding).

## Duplicate-check 69 PDF audit (ringkas kelas temuan)

69 PDF diekstrak teks (27.062 baris) dan dicek per kelas,
bukan dibaca penuh satu-satu: fee-on-transfer disebut di
spearbit-boring-vault-arctic-0 — rekomendasi cek
balance-delta, jawaban Se7en Seas "no plans to support fee
on transfer assets", acknowledged → kelas solveAsset
r293/r344 duplikat/known-excluded. certora-boring-vault-1
(pin audit Teller + AccountantYieldStreaming): 2 Low
acknowledged, termasuk L-02 frontrun postLoss dengan
withdrawal — kelas accounting ronde ini dikenal.
refundDeposit muncul di 5 PDF, solve callback di 5,
cross-chain teller di 5, vesting di 7, strategist di 17,
merkle di 19, decoder/sanitizer di 57/56 PDF — semua
permukaan inti sudah diaudit berlapis; tidak ada kelas
baru ronde ini yang lolos dari peta itu. Duplikat privat
Sherlock tidak terjangkau.

## Denominator (aturan r326) vs r293

12 grup: 10 tested-negative teks+sweep (vault
manage/enter/exit/hook, Manager merkle+decoder, Manager
flash-loan, Teller deposit/permit/cap, Teller
withdraw/refund/share-lock, Accountant vest/loss/deviasi,
Accountant rate/fee/pending, Queue
request/cancel/replace/rescue, Queue solve callback —
positif-dikenal fee-on-transfer acknowledged, CrossChain
burn/mint/uint96) — metode naik dari review teks r293
(0 invokasi) menjadi teks + sweep 9.650 invokasi atas
seluruh src, dengan batas: 380 file context (armada
decoder ~140+, archive, mock, interface) hanya sweep +
sampel manual finding, bukan review manual individual.
2 unreachable: duplikat privat Sherlock
(source-not-public) dan konfigurasi role/versi deployed
86 target scope (tidak dibaca ronde ini; lab lokal tanpa
live read/hunting, deposit/KYC keputusan user).
Unreachable 2/12 = 16,7% (noted, tidak elevated),
remainder disebut. 0 positif baru terkonfirmasi.

Gerbang pre-draft r237: tidak ada kandidat lolos
(reachable-sequence baru + duplicate-check + PoC).
Tanpa draft, tanpa submit.

Verdict: honestly empty temuan baru siap submit di atas
denominator 12 grup dengan 2 unreachable — bukan bukti
bersih. Recall 44/44, FP 12, suite 3.916, crossref 8/8
tidak berubah (ronde audit, tanpa perubahan kode
detektor). Work: `~/workspace/sentinel-r344-work/`
(sweep.cjs, sweep.json, sweep.txt, audit-txt/, clone
boring-vault).
