# Recon Furlpay — r457 (28 Des 2026)

Kata user 11:47 WIB. Recon, bukan hunting
hidup: policy resmi diverifikasi ulang,
permukaan dipetakan, source SDK publik
di-clone ke lab lokal (otorisasi berdiri
clone+sweep 19 Des 2026) dan dibaca manual.
Tanpa akun, tanpa request hunting ke
API/web produksi, tanpa tx, tanpa
email/submit/posting X. Kode target hanya
plain-read: tidak di-build/test/import
(execution-risk check atas hasil clone),
jadi invokasi detektor Sentinel 0 ronde ini;
sweep pola teks + baca manual file inti.

## Policy terverifikasi ulang

furlpay.com/legal/responsible-disclosure,
update 2 Jul 2026, cocok r456: Critical
$5.000–25.000, High $2.000–5.000, Medium
$500–2.000, Low $100–500 (CVSS), submit
security@furlpay.com subjek [SECURITY],
payout USDC wallet Furlpay/bank transfer,
duplikat kredit tanpa uang. Scope
furlpay.com+subdomain, REST/GraphQL
/api/v* termasuk x402, SDK @furlpay/sdk +
@furlpay/x402, mobile, kontrak terdeploy
Base/Solana/Arbitrum/Ethereum. Safe harbor
eksplisit good-faith, akun sendiri,
automated volume wajar, scanner tanpa PoC
out, disclosure min 90 hari. AI/KYC/fee/
deposit tidak dinyatakan. Fingerprint PGP
policy placeholder sekuensial
(0xA1B2C3D4E5F60789) — drift nyata.

## Permukaan dan drift scope

- `@furlpay/sdk` TIDAK ada di npm (404).
  SDK Node resmi aktual `@furlpay/furlpay-node`
  0.1.1 npm / repo 0.1.0. Policy menyebut
  nama paket yang tidak terbit.
- `@furlpay/x402` npm hanya `0.0.0-stage`;
  repo furlpay-x402 versi 0.2.0. Paket
  terbit != source repo.
- `@furlpay/x402-guard` 0.2.0 npm = repo,
  tetapi tidak disebut eksplisit di scope
  policy (hanya sdk + x402).
- Docs resmi: pre-seed, tanpa lisensi
  banking/EMI/MTL/MSB/CASP, tidak ada metode
  pembayaran operasional, settlement x402
  sandbox-only/gated signer eksternal.
  Kredibilitas payout plafon makin lemah;
  skor bau tetap, ekspektasi bayar rendah.

Pin clone lab
~/workspace/bugbounty-defi/furlpay/lab/:
furlpay-node 43776ae, furlpay-x402
7058923, x402-guard 6f28641. Source inti
14 file TS 3.276 baris dibaca manual
(webhook/client, verify/binding/claims/
facilitator/middleware, guard inti).

## Observasi di bawah gerbang kandidat

Tidak ada yang disebut kandidat: semua
gugur gerbang pre-draft r237 (reachable
sequence ke dampak program belum terbukti,
atau perilaku terdokumentasi/intended,
atau duplikat isu publik x402). Bukan
confirmed, tanpa PoC runtime.

1. Default tidak aman terdokumentasi:
   bindingSecret dan requireSettlement
   opt-in (middleware.ts); tanpa binding,
   pembayaran rute A harga sama membuka
   rute B; claim store default per-config
   object (WeakMap) sehingga dua rute cfg
   berbeda = dua store, replay lintas rute
   tidak tertahan claim. Penulis menyadari
   dan mendokumentasikan; kelas duplikat
   publik F1 x402-guard.
2. Claim sebelum verifikasi tanda tangan:
   gate() claim nonce sesudah verifyLocally
   (hanya cek signature ada, bukan valid)
   sebelum facilitator settle. Penyerang
   yang tahu nonce korban bisa claim duluan
   dengan signature sampah; settle gagal
   definitif = release, tetapi facilitator
   throw/timeout = claim ditahan s/d
   validBefore+10 menit, korban terkunci.
   Claim key network+nonce tanpa payer:
   nonce sama payer berbeda bertabrakan
   (availability). MemoryClaimStore tanpa
   cap ukuran; flood nonce unik selama
   latensi settle menumpuk entri.
3. Asset fallback salah chain:
   buildRequirements network selain
   base/solana (mis. arbitrum, yang
   diklaim facilitator dukung) jatuh ke
   alamat USDC Base. Requirements menunjuk
   token yang salah di chain itu.
4. verifyLocally expiry fail-open:
   validBefore/validAfter non-numerik/0
   lolos cek lokal; tertahan paymentIdentity
   hanya bila singleUse aktif (default).
   BigInt(value) menerima hex/tanda/spasi —
   diferensial parsing vs facilitator belum
   terbukti. Asset/from tidak dicek lokal.
5. Webhook SDK HMAC-SHA256 t.body
   (webhooks.ts:36, timingSafeEqual +
   toleransi 300 dtk benar) vs docs resmi
   mengklaim raw-byte HMAC-SHA512; baseUrl
   default api.furlpay.app vs policy
   api.furlpay.com; amount number float di
   client vs klaim strict decimal string.
   Drift integrasi, dampak keamanan belum
   terbukti tanpa akun sandbox.

Yang bersih: HMAC quote binding +
timingSafeEqual, canonicalNonce bytes32,
claim release rule unknown-vs-failed,
facilitator client menolak non-2xx dan
success tanpa transaction, no-store
headers, addressesEqual sadar chain.

## Denominator

8 grup: 3 tested-negative source
(SDK node webhook/client; x402 middleware
verify/binding/claims/facilitator;
x402-guard inti plain-read), 1 pasif
(policy/docs/npm), 4 unreachable ronde ini
(web/API hidup, mobile, kontrak terdeploy,
sandbox/akun). Kandidat 0, bukan
honestly-empty program. Skor sesudah recon
tetap adjusted 63,25 prioritas (drift
terkonfirmasi, permukaan hidup belum
tersentuh), conf payout rendah.

## Langkah berikutnya persis

Hunting sandbox/web/API butuh: (1) kata
hunting user, (2) keputusan risiko AI
unstated, (3) akun sandbox fp_test_*
gratis dibuat user sendiri (email user;
agent tidak membuat akun atas nama user),
key lewat kotak aman bukan chat. Hipotesis
pertama: webhook scheme aktual vs SDK,
baseUrl/API auth, IDOR dua akun sandbox,
x402 facilitator sandbox replay/binding.
Alternatif tanpa akun: audit kontrak
publik bila alamat terdeploy ditemukan,
atau target lain (Orca Scan/Macroscope).

Not checked: API/web/mobile/kontrak hidup,
duplikat privat, pendanaan reward, aturan
AI, perilaku facilitator produksi,
package tarball npm vs repo byte-level.

Metrik tidak berubah: recall 163/163,
FP 12, suite 4.160, crossref 8/8,
payout $0.
