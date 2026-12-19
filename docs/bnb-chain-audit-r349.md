# r349 — BNB Chain source publik

19 Des 2026. User "Lanjut BNB Chain source publik"
22:44 WIB. Lab lokal saja: tanpa hunting produksi,
akun, submit, email, X. Clone+sweep sesuai otorisasi
berdiri 19 Des 2026 13:27 WIB; kode target tidak
dijalankan/diinstall, review teks + detektor lokal.

## Program terverifikasi verbatim

Sumber resmi bugbounty.bnbchain.org/scope-policy dan
/vrc dibaca 19 Des 2026.

- Reward §9.4: P* case-by-case, P1 $20.000–100.000,
  P2 $5.000–20.000, P3 $1.000–5.000, P4 $300–1.000.
  VRC HashDit menulis P1 $20.001–100.000 dst.
- Scope §2.1.1: *.bnbchain.org; tss-lib, bsc, reth,
  reth-bsc, bsc-genesis-contract, greenfield-contracts,
  greenfield-cosmos-sdk, greenfield,
  greenfield-storage-provider, opbnb, op-geth,
  bnbagent-sdk. §2.2 ecosystem partner projects di
  platform. §2.1.2 hanya aset terdaftar yang eligible.
- Out §2.3.1: supporting services, social engineering,
  fisik, pihak ketiga, DoS, outdated, tanpa fix,
  known/audit findings, tanpa dampak keamanan.
- Submit eksklusif platform §4.1, PoC wajib §4.2(e).
  VRC: PoC fork mainnet Hardhat/Foundry, unit test
  tidak diterima; testing mainnet/public testnet
  dilarang.
- §4.3: "Automated, scripted, or AI-generated Reports
  are not permitted." Laporan harus riset mandiri
  reporter; penolakan tanpa review dan diskualifikasi
  permanen untuk pengulangan.
- Safe harbour §10.1 good faith + patuh policy, bukan
  eksploitasi untuk keuntungan.
- KYC §3.1(f): dapat diminta sebelum payout, gagal
  KYC reward hangus. Fee/deposit tidak dinyatakan.

Konsekuensi §4.3 untuk jalur ini: temuan apa pun dari
ronde ini tidak boleh disubmit sebagai laporan
AI-generated; submit hanya bila user menulis laporan
riset mandirinya sendiri di platform. Ronde ini
karena itu audit pengetahuan saja, tanpa draft submit.

Skor bau formal 12/72, confidence 0,40, verdict skip
(audit multiple-deep core, crowd high; sinyal lain
unknown fail-closed). Estimasi manual lama ~28
watchlist tidak bertahan di tool formal.

## Clone + sweep

Pin HEAD 19 Des 2026: bnbagent-sdk 9ccb752,
bsc-genesis-contract 8464181, greenfield-contracts
68e06d0. Kontrol positif secret-scan 1 finding.

Sweep 3.234 invokasi, 254 finding mentah, semua FP/
kelas dikenal, 0 kandidat:

- bnbagent-sdk 166 file Python, 9 detektor, 1.494
  invokasi, 84 finding: 42 hardcoded-credential
  (nama field password/token, contoh docstring
  "<redacted>"), 25 insecure-transport (http:// di
  komentar/contoh host), 17 dangerous-call
  (subprocess twak_provider + test release workflow).
  Secret-scan, tainted-py-*, deserialize, crypto: 0.
- bsc-genesis-contract 92 file Solidity, 10 detektor,
  920 invokasi, 85 finding: 73 access-control
  (permissionless-by-design staking/governance/test
  token), 6 unchecked-call, 5 weak-randomness,
  1 reentrancy kelas dikenal. Initializer/tx-origin/
  arbitrary-call/signature-replay: 0.
- greenfield-contracts 82 file Solidity, 10 detektor,
  820 invokasi, 85 finding: 80 access-control
  (hub permissionless + foundry test/script),
  3 tx-origin, 1 unchecked-call, 1 arbitrary-call.

## Review terarah bnbagent-sdk

Permukaan paling segar dan terjangkau. Key handling
teks bersih: private_key repr=False dan dibersihkan
setelah import keystore (core/config.py:87,160),
wallet_password wajib bersama private_key,
LocalStorageProvider chmod 0o700 dir / 0o600 file,
SigningPolicy default policy-gated dengan denylist
Permit/Permit2 menurut docs resmi SDK security.
Tidak ada verify=False/shell=True di python/.
Escape hatch _DANGEROUS_sign_typed_data_no_policy
terdokumentasi tests-only dengan log caller — design,
bukan kandidat.

Duplicate-check: docs keamanan SDK/Studio resmi
menjelaskan posture di atas; known/audit findings
out of scope §2.3.1(h). Audit publik khusus
bnbagent-sdk tidak ditemukan di pencarian; status
duplikat privat tidak diketahui.

## Denominator

8 grup: (1) bnbagent-sdk tested-negative teks+sweep,
(2) bsc-genesis-contract tested-negative sweep,
(3) greenfield-contracts tested-negative sweep,
(4) client Go/Rust bsc/opbnb/op-geth/reth/reth-bsc
unreachable ronde ini (di luar metode sweep),
(5) tss-lib kripto unreachable, (6) greenfield
cosmos-sdk/storage-provider unreachable,
(7) *.bnbchain.org web unreachable (tanpa hunting),
(8) ecosystem partner projects + duplikat privat
unreachable.

Verdict honestly empty permukaan terjangkau ronde ini,
0 kandidat, tanpa draft/submit. BNB Chain ✓ di list
dengan catatan sisa dan gerbang §4.3. Metrik tidak
berubah recall 44/44, FP 12, suite 3.922, crossref 8/8.
