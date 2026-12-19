# r340 — Metric reaudit authority-contracts clone+sweep (19 Dec 2026)

Atas otorisasi berdiri user clone+sweep source publik audit
bounty. Lab lokal saja: detektor membaca teks, kode target
tidak dijalankan/dibangun ke jaringan, tanpa hunting/akun/
submit/email/X. Submit Immunefi berfee kredit tidak
dilakukan. Reaudit r296 (17 Dec, sweep 0 invokasi karena
execution-risk; ronde ini menutup celah itu).

## Pin (clone segar, identik r296)

- authority-contracts `1fe8801b33b5c19a65259cd69c8718effc5e1f6d`
  (9 Dec 2026) — 4 file `contracts/` 245 baris:
  RolesAuthority 109, ImmutableAppPoolHelper 41,
  ProtocolPauseHelper 55, IProtocolPauseHelper 40.
- oracle-contracts `22df1918` (16 Dec), pool-contracts
  `ddf8ae0c` (30 Oct), periphery-contracts `639357b0`
  (16 Dec), Known_issues `b3572640` (16 Dec) — semua identik
  pin r296, tidak ada kode baru sejak r296.

## Sweep

25 detektor Solidity atas 111 file produksi `contracts/`
(authority 4 + oracle 33 + pool 37 + periphery 37,
15.287 baris): **2.775 invokasi, 43 finding mentah, 0 error,
0 skipped, semua FP/observasi lama; authority-contracts
0 finding** (oracle 11, pool 13, periphery 19):

- access-control 32: permissionless-by-design
  (createPool/createAnchoredProvider/createPriceProvider/
  createFeed — known issue feed tanpa bind token,
  register berfee+factory allowlist, swap), self-scoped
  (revokePusher/removePushers namespace sendiri,
  acceptOwnership cek pendingOwner, refundETH/unwrapWETH9
  saldo router sendiri), ber-guard yang tak dikenali
  detektor (`onlyPoolAdmin(pool_)` ekstensi allowlist/
  stop-loss/velocity + timelock execute, factory
  setPoolAdminFees dkk `onlyPoolAdmin`), dan
  signature/consent-gated CompressedOracle
  allowPushers (ECDSA + deadline single-use) /
  allowContractPushers (staticcall `isPusher`).
- tx-origin 3: `tx.origin != address(0)` gerbang baca
  price() MultiplierOracle/OracleBase/PythCompressed —
  observasi r296, eth_call quoting saja, pola teraudit.
- parallel-array-length 7: loop terikat satu array dengan
  indeks array pasangan (createPool extensions, LiquidityLib,
  router/quoter, stop-loss afterSwap) — mismatch revert
  out-of-bounds, bukan korupsi; batch setter factory punya
  cek `ArrayLengthMismatch` eksplisit.
- unprotected-initializer 1: stop-loss `initialize`
  ber-`onlyFactory`.

## Review manual access control/roles

RolesAuthority (Solmate-derived): `canCall` public-capability
ATAU irisan bitmask user-role × role-capability;
setPublicCapability/setRoleCapability/setUserRole semua
`requiresAuth` (RolesAuthority.sol:67-108). Auth.isAuthorized:
owner bypass ATAU authority.canCall — authority yang
revert/misconfig tidak mengunci owner, dan eskalasi butuh
capability yang diberikan owner (konfigurasi tepercaya).
setAuthority/transferOwnership `onlyOwner`, Auth2Step
acceptOwnership hanya pendingOwner. ImmutableAppPoolHelper:
createPool permissionless + override asymmetry pasca-create
(dokumentasi + known issue "cap creation only, uint16.max
disables, by design"; README: authorization masih pending
sehingga set-call factory revert sampai diberikan),
setPoolBidAskRefAsymmetryX8 hanya poolAdmin + provider APP
immutable terdaftar. ProtocolPauseHelper: whitelist
pauser/unpauser terpisah, `setPauser/setUnpauser`
requiresAuth, batch hanya pool factory, unpause hanya ke
L1; README: belum ter-deploy (out of scope). Factory:
setter bernilai `requiresAuth`, admin setter
`onlyPoolAdmin`, protocolPause/Unpause `requiresAuth` +
transisi level valid. Tidak ada kandidat baru; 7 kandidat
chain-dig r296 tetap mati di gerbang yang sama.

## Duplicate-check

6 laporan audit Known_issues (Sherlock 2026-07-06,
2026-09-15, 2026-10-10, 2026-12-10 [audit 12–17 Nov 2026
mencakup MultiplierOracle+adapter]; Zellic 2025-06-29 +
reaudit 2026-10-06) + contest-known-issues: ekstraksi teks
PDF menunjukkan 0 sebutan RolesAuthority/
ImmutableAppPoolHelper/ProtocolPauseHelper/
authority-contracts di keenamnya — authority memang belum
diaudit, dan tidak ada temuan ronde ini yang duplikat
karena tidak ada kandidat. Fix-pending (LiquidityAdder,
SwapMath, ScheduledMultiplier, BNB multiplier pricing) +
known by-design (asymmetry cap, feed permissionless)
tetap membunuh permukaan terkait. Duplikat privat Immunefi
tidak terjangkau.

## Denominator (aturan r326) vs r296

10 grup: 9 tested-negative teks+sweep (RolesAuthority,
ImmutableAppPoolHelper, ProtocolPauseHelper,
Auth/Auth2Step+factory auth, pool core, periphery+ekstensi,
oracle multiplier/anchored, oracle compressed/provider,
known-issues/duplicate) — metode naik dari review teks
r296 (0 invokasi) menjadi teks + detector-sweep r340.
1 unreachable: konfigurasi live RolesAuthority/helper
authorization + deployed-bytecode-vs-pin + duplikat privat
Immunefi + metric.xyz (runtime/privat, tidak dibaca ronde
ini). Unreachable 1/10 = 10% (noted), remainder disebut.
0 positif terkonfirmasi.

Gerbang pre-draft r237: tidak ada kandidat lolos
(reachable-sequence + duplicate-check + PoC). Tanpa draft,
tanpa submit.

Verdict: honestly empty temuan siap submit di atas
denominator 10 grup dengan 1 unreachable — bukan bukti
bersih. Recall 44/44, FP 12, suite 3.916, crossref 8/8
tidak berubah (ronde audit, tanpa perubahan kode detektor).
