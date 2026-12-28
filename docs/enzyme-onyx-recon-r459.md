# Recon Enzyme Onyx — r459 (28 Des 2026)

Kata user 19:19 WIB. Recon, bukan submit:
program resmi diverifikasi ulang, skor bau
formal dihitung, source publik di-clone ke
lab lokal (otorisasi berdiri clone+sweep
19 Des 2026) dan dibaca manual fokus
4 file scope baru + dependency terdekat.
Tanpa akun, tanpa tx/network target, tanpa
email/submit/posting X. Kode target hanya
plain-read: tidak di-build/test/import
(execution-risk check atas hasil clone),
jadi invokasi detektor Sentinel 0 ronde
ini; sweep pola teks + baca manual.

## Program terverifikasi ulang

Immunefi immunefi.com/bug-bounty/
enzyme-onyx (dibaca 28 Des 2026): Critical
$20.000–200.000 (10% dana terdampak),
High $5.000–20.000, Medium $1.000–5.000
USDC Ethereum, Primacy of Impact, tanpa
KYC payout, PoC wajib semua severity,
testing hanya local-fork (mainnet/testnet
publik dilarang). Network scope Ethereum,
Arbitrum, Base, MegaETH, Plume. Audit
ChainSecurity selesai 1 Sep 2025.
Out-of-scope eksplisit: isi dokumen Risks
and Limitations, isi audit report, user
error (config/admin process, termasuk
failure to initialize — kontrak diasumsikan
terinisialisasi benar, init data dibundel
dengan deploy proxy), unrealistic fund
state. Safe harbor/AI tidak dinyatakan di
halaman information/scope yang dibaca;
bugbounty.fyi mengklaim safe harbour Full
tetapi itu agregator, bukan halaman resmi.
Submit Immunefi berfee kredit (butuh kata
user) atau email security@enzyme.finance
menurut README repo resmi (link Immunefi
di README masih slug lama enzymefinance,
syarat reward jalur email tidak
dinyatakan).

Skor bau formal (target-smell, input
~/workspace/bugbounty-defi/enzyme-onyx/
smell-input-r459.json): score 24,
adjustedScore 31,5, conf 0,70, verdict
skip (<35). Sinyal: audit deep selesai
baru (QA 22 Des 2026), perubahan source
minor hari ini, drift minor 1, reward
$200rb crowd high; programAge/TVL/
teamSize tidak terverifikasi, diomit.

## Audit source slice scope baru

Clone lab ~/workspace/bugbounty-defi/
enzyme-onyx/lab/protocol-onyx pin
78e1a2c (cocok pin scope+ pantauan).
Repo src 82 file Solidity 8.777 baris;
slice dibaca manual: 4 file scope baru
509 baris (AddressDataRegistry 176,
CreWorkflowConsumer 267, OwnableBytes32List
37, SharesOwnedBytes32List 29) +
dependency Bytes32ListBase 126,
ComponentHelpersMixin 41,
LimitedAccessLimitedCallForwarder 111.
Sweep pola teks: delegatecall/tx.origin/
selfdestruct/unchecked/.call{/ecrecover
0 hit; assembly hanya slot ERC-7201 +
decode metadata CRE.

Duplicate-check: keempat file persis
scope QA ChainSecurity "CreSharedWorkflow"
22 Des 2026 (audits/QA/ di repo, diff
0f98335..ad248a4, pin sesudahnya 78e1a2c
commit QA itu sendiri) — hasil hanya
Note, tanpa finding terbuka. QA
NonceExpiry 25 Jun 2026 menutup replay/
stale report. Observasi ronde ini semua
di bawah gerbang r237 atau duplikat Note
QA (yang oleh scope Immunefi sendiri
out-of-scope sebagai isi audit report):

1. CreWorkflowConsumer.init tanpa
   proteksi dan constructor tanpa
   _disableInitializers (beda dari
   AddressDataRegistry:84 yang punya).
   Falsifier: init implementation hanya
   menulis storage implementation sendiri,
   immutable forwarder/owner tetap, proxy
   storage terpisah, tidak ada dana;
   QA Note menyatakan no impact dan scope
   mengasumsikan init atomik factory.
2. __decodeMetadata assembly tanpa cek
   panjang metadata (CreWorkflowConsumer
   :233). Falsifier: hanya
   CHAINLINK_KEYSTONE_FORWARDER bisa
   memanggil onReport (:188), metadata
   cacat gagal cek workflowId/name/owner
   secara fail-closed; forwarder/DON
   trusted di trust model QA.
3. Auth SharesOwnedBytes32List = semua
   Shares admin termasuk automation
   forwarder; strict-nonce tanpa escape
   hatch; expiresAt tanpa batas atas;
   OwnableBytes32List single-step +
   renounce membekukan list;
   AddressDataRegistry getEntries tanpa
   batas + paging bergeser antar-blok.
   Semua duplikat Note QA 22 Des 2026 /
   terdokumentasi di kode, dampak
   availability/config admin saja.

Yang bersih: onReport berurutan cek
sender, workflowId di list, name, owner
immutable, chainId, consumer, expiry,
nonce sekuensial sebelum executeCalls;
list add/remove onlyAuth dengan cek
duplikat; registry set/remove onlyOwner
Ownable2Step, paging clamp anti-overflow;
forwarder executeCalls hanya user
terdaftar + whitelist (target, selector).

## Denominator dan verdict

8 grup: 3 tested-negative source
(registry; dua list + base; consumer +
forwarder/mixin), 1 pasif (policy
Immunefi/README/QA ChainSecurity),
4 unreachable ronde ini (sisa scope
46 kontrak Immunefi di luar slice,
state terdeploy/factory hidup, workflow
off-chain + pembaca registry, duplikat
privat Immunefi). Kandidat 0. Slice
scope baru honestly-empty, program
tidak — tanpa ✓, user yang menutup bila
mau. Skor adjusted 31,5 band skip:
permukaan fresh ternyata sudah di-QA
ChainSecurity 6 hari lalu, plafon besar
tetapi program mateng teraudit dan submit
berfee; tidak direkomendasikan lanjut
kecuali user mau audit sisa scope atas
kata eksplisit.

Not checked: sisa 46 kontrak scope,
bytecode/state terdeploy, workflow
off-chain, duplikat privat, pendanaan
reward, aturan AI/safe harbor resmi,
jalur reward email.

Metrik tidak berubah: recall 163/163,
FP 12, suite 4.160, crossref 8/8,
payout $0.
