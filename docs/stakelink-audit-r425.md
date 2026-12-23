# Laporan r425 — Audit stake.link (23 Des 2026)

Kata user 19:44 WIB, lanjut terparkir 19:55 WIB.
Program CertiK Hunt maks $250.000, scope/PoC/
severity terkunci Vanguard. Tanpa akun Vanguard/
hunting live/submit/email.

Audit clone+sweep lab lokal repo publik resmi
stakedotlink/contracts `fea9c3d`: 163 file .sol,
20.004 baris, sweep 25 detektor Solidity
**4.075 invokasi, 179 finding, semua false
positive** setelah triase: access-control 125
(64 test/mock; 61 sisanya fungsi pengguna sah
deposit/withdraw/claim/transfer/performUpkeep/
initializer internal), parallel-array 23 (array
turunan internal/owner-gated/view), unchecked-
erc20 12 (token sendiri revert-on-fail + mock),
arbitrary-call 4 + unchecked-call 3 (Multicall3
test), arbitrary-delegatecall 2
(VaultControllerStrategy deposit/withdraw
onlyStakingPool, target controller owner-set),
oracle 3, noop-verifier 2 (checkUpkeep view),
reentrancy 2, weak-randomness 2 (mock), rounding 1.
Kandidat lolos gerbang r237: **0**.

Observasi bawah gerbang: WLSTUSDCChainlink
PriceAdapter tidak cek staleness/zero answer dan
mengisi updatedAt=block.timestamp (masking feed
basi) — ter-deploy mainnet, tetapi konsumen
eksternal dan status in-scope tidak terverifikasi
(scope Vanguard terkunci), kelas dikenal audit
terbit, gagal reachable-sequence + duplikat.
Folder audits/ berisi 22 laporan Sigma Prime/
Cyfrin/Trust/CodeHawks/Zellic/Halborn s/d Cyfrin
PR187 Sep 2026.

Denominator 8 grup: 7 tested-negative (core,
linkStaking, ethStaking, polygonStaking,
espressoStaking, liquidSDIndex, vesting/
governance), 1 unreachable (scope resmi Vanguard
+ duplikat privat + konsumen adapter eksternal).
Verdict: honestly empty permukaan publik; program
belum ✓ karena scope terkunci Vanguard.

Metrik tidak berubah: recall 154/154, FP 12, suite
4.151, crossref 8/8, curriculum 8/8. Doc repo
`docs/stakelink-audit-r425.md`.
