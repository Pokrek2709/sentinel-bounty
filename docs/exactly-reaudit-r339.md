# r339 — Exactly reaudit clone+sweep (19 Dec 2026)

Atas otorisasi berdiri user 19 Dec 2026 clone+sweep source
publik audit bounty otomatis. Lab lokal saja: detektor membaca
teks, kode target tidak dijalankan ke jaringan, tanpa hunting
produksi/akun/submit/email/X. Submit Cantina berdeposit $50
tidak dilakukan. Reaudit r292 (17 Dec, sweep 0 invokasi karena
execution-risk; ronde ini menutup celah itu).

## Pin

- exactly/protocol HEAD
  `a03d3827ea92c6432bbe3f62bd3918088cdae082` (27 Nov 2026) —
  identik pin r292, kode protokol belum berubah.
- exactly/exa HEAD `9d13fc09b97255632a3cc7ba9431a5ce16a3d2b6`
  (18 Dec 2026) — repo kedua yang di r292 belum di-review,
  kini ter-clone; permukaan kontraknya `contracts/src` 10 file.
- Scope program tetap 54 kontrak bernama (Optimism 22 + Base 32)
  + 2 repo; hanya Critical $10–25rb / High $5–10rb dibayar.

## Sweep

25 detektor Solidity Sentinel atas 44 file produksi
(protocol/contracts tanpa mocks 34 + exa/contracts/src 10,
±10,8rb baris): **1.100 invokasi, 51 finding mentah, 0 error,
0 skipped, semua FP / observasi lama** (protocol 42, exa 9):

- access-control 30: fungsi self-scoped sah — enter/exitMarket
  atas `msg.sender` sendiri (Auditor.sol:65,82), claim/transfer/
  leverage/deleverage/roll atas posisi sendiri (permit/msgSender
  DebtManager), cancel EscrowedEXA `assert(msg.sender ==
  recipient)`, receiveFlashLoan `assert(vault && hash)`,
  executeProposal hanya proposal `msg.sender` sendiri yang
  lolos timelock+nonce (ExaPlugin.sol:145-152), collectCollateral
  + checkIssuer terikat signature issuer + replay-map.
  Setter bernilai semua `onlyRole(DEFAULT_ADMIN_ROLE)`
  (Auditor.sol:382-443, MarketBase.sol:243-303,
  ProposalManager.sol:253-257, Refunder.sol:36).
- weak-randomness 10: `block.timestamp` untuk maturity pool,
  bukan entropi acak.
- oracle-dependence 3: single-feed Chainlink desain protokol;
  `assetPrice` (Auditor.sol:358-365) menolak harga ≤0 tapi
  tanpa cek staleness/sequencer — observasi r292, kelas
  known-issue (EXA-36 deprecated Chainlink API, audit 2026),
  bukan kandidat baru.
- unprotected-initializer 2 + noop-verifier 1: Market.initialize
  delegate ke extension ber-`initializer`/`reinitializer(2)`
  (MarketExtension.sol:33,55) + implementasi
  `_disableInitializers`; VerifiedAuditor.initialize `pure`
  revert, initializeVerified -> super.initialize `initializer`
  (Auditor.sol:55).
- unchecked-call 2: ExaPreviewer.discover sebenarnya mengecek
  `success`; PriceFeedWrapper.latestAnswer mengabaikan flag
  staticcall — observasi r292, decode revert pada data kosong,
  dampak di bawah High.
- unchecked-erc20-transfer 2: StakedEXA.harvest transferFrom
  eToken market sendiri (revert-on-failure), bukan token asing.
- arbitrary-call 1: DebtManager.receiveFlashLoan terikat
  assert vault + callHash + checkMarket.

## Review manual permukaan bernilai

Market/MarketBase/MarketExtension, Auditor (liquidation
checkLiquidation:198, maxRepayAmount:249, assetPrice:358),
IRM, periphery DebtManager/DebtRoller/FlashLoanAdapter,
Verified/Firewall, Escrowed/StakedEXA, price feeds — substansi
sama r292 karena pin identik; dua kandidat terkuat r292 tetap
mati di reachable-sequence (RewardsController permit-claim
STATICCALL view; VerifiedMarket transfer delegatecall ->
onlyAllowed). Observasi r292 (DebtManager permit parameter tak
tertanda tangan, nonCollateral div-by-zero, staleness oracle,
FlashLoanAdapter stuck balance, PriceFeedWrapper flag) tetap
observasi di bawah gerbang, bukan temuan terkonfirmasi.

Baru di ronde ini: exa/contracts/src. ExaPlugin executeProposal
self-scoped + timelock, receiveFlashLoan assert flashLoaner +
hash, collectCollateral signature issuer; ProposalManager
propose/preExecutionChecker `onlyRole(PROPOSER_ROLE)`,
allowTarget/setDelay admin; Refunder refund onlyIssuer +
replay, withdraw admin; IssuerChecker EIP-712 + replay-map
collections/refunds. Tidak ada kandidat.

## Duplicate-check

~35 entri audit docs resmi Exactly (ABDK/Chainsafe/Coinspect/
Sherlock/Hashlock/OpenZeppelin/Quantstamp/CertiK, termasuk
2026: EXA Cross-Chain Mar, Non-Collateral Sep, Flash Loan
Adapter & Inverse Price Feed Oct) + 91 acknowledged Trustblock
+ anchor EXA-36: semua kelas finding sweep (oracle single-feed,
initializer delegate, unchecked wrapper) sudah dikenal/diaudit.
133 submission Cantina privat per 16 Dec tidak terjangkau —
status duplikat privat tetap tidak diketahui.

## Denominator (aturan r326) vs r292

12 grup permukaan: 9 tested-negative (Markets, IRM,
Auditor/Verified liquidation+oracle, RewardsController,
periphery Debt/Installments/ETHRouter, FlashLoan/Firewall,
Escrowed/StakedEXA+EXA, price feeds, ExaPlugin/ProposalManager/
IssuerChecker/Refunder) — metode naik dari review teks r292
menjadi teks + detector-sweep r339, dan grup Exa App kontrak
yang di r292 unreachable kini tested. 3 unreachable:
WebAuthnOwnerPlugin (source tidak ada di kedua repo,
source-not-public-in-repo), TimelockController (library OZ di
luar sweep), exa app/server/mobile non-kontrak + deployed-
bytecode-vs-pin + duplikat privat Cantina (runtime/privat).
Unreachable 3/12 = 25% — di ambang elevated, remainder wajib
disebut. 0 positif terkonfirmasi.

Gerbang pre-draft r237: tidak ada kandidat lolos (reachable-
sequence + duplicate-check + PoC). Tanpa draft, tanpa submit.

Verdict: honestly empty temuan Critical/High siap submit di
atas denominator 12 grup dengan 3 unreachable — bukan bukti
bersih. Recall 44/44, FP 12, suite 3.916, crossref 8/8 tidak
berubah (ronde audit, tanpa perubahan kode detektor).
