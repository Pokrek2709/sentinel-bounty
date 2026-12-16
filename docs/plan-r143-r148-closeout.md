# Penutup rencana ronde r143–r148 (2026-12-02)

Rencana r143–r148 disusun 2 Des 2026 ~14:40 WIB atas permintaan user
dan DISETUJUI user 2 Des ~14:39 WIB ("Jalankan"). Rencana ini menutup
tujuh kekurangan yang disampaikan ke user 2 Des ~14:37 WIB
(penomoran dari rencana: `~/workspace/sentinel-bounty/plan-r143-r148.md`).
Angka di dokumen ini diambil dari laporan ronde
`~/workspace/sentinel-bounty/capability-report-2026-12-02-r14*.md`
dan `CHANGELOG.md`, bukan dari ingatan.

Status penutup: r143–r147 selesai dan ter-commit; r148 selesai
sebagai dokumentasi keputusan F6 + penutup ini, tanpa live smoke
test, atas keputusan user (lihat §r148). Tidak ada ronde yang
melewati batas rencana: tanpa posting ke X, tanpa submit, tanpa
eksekusi on-chain di luar read-only.

## Ringkasan hasil

| Ronde | Commit | Isi | Detektor | Suite (pass/fail/skip) |
|---|---|---|---|---|
| r143 | `6882060` | 5 detektor Rust regex | 40 → 45 | 2.501 (2.496/0/5) |
| r144 | `446f419` | `tainted-py-ldap` + korpus FP | 45 → 46 | 2.566 (2.561/0/5) |
| r145 | `ae7ee15` | Audit Lido Lend, test-only, jujur kosong | 46 | 2.566 (2.561/0/5) |
| r146 | `f7c6f5d` | Kelengkapan scope | 46 | 2.579 (2.574/0/5) |
| r147 | `15d8f70` | PoC fork Anvil + re-run SSV O-1 | 46 | 2.599 (2.594/0/5) |
| r148 | — | Keputusan F6 Opsi C + penutup ini | 46 | 2.599 (2.594/0/5) |

Suite naik 2.423 → 2.599 (+176 test) sepanjang rencana; semua run
0 fail, 5 skip (win32-only). Detektor naik 40 → 46.

## Hasil per ronde

### r143 — Track A: lima detektor Rust lapis 1 (regex) — commit `6882060`

Menutup kekurangan #1 sebagian. Lima detektor regex atas teks sumber
(tanpa toolchain — cargo/rustc/semgrep/Docker tidak terinstal di VM,
terverifikasi 2 Des): `rust-unwrap-expect` (CWE-754, medium),
`rust-unsafe-block` (CWE-693, medium), `rust-transmute` (CWE-704,
high), `rust-static-mut` (CWE-362, medium),
`rust-unchecked-arithmetic` (CWE-190, medium). 78 test baru; suite
2.423 → 2.501 (2.496/0/5); win32 sim 2.485/0/16; `verify-install`
11/11. Penyempitan yang disengaja dan terdokumentasi: aritmatika
polos (`let x = a + b;`) di luar scope — lapis regex tidak bisa
menilai apakah operan bisa overflow. Housekeeping: entri r121
dilipat dari `[Unreleased]` ke `## [0.3.0]`; entri r140 ditambahkan
belated.

### r144 — Track A: presisi detektor — commit `446f419`

Menutup kekurangan #2 sebagian + celah Python LDAP. Detektor baru
ke-46, `tainted-py-ldap` (CWE-90, high), via method resolution
minimal di `src/detection/py-taint.js` (+198 baris, opt-in per
detektor; `py-parser.js` tidak disentuh); 33 test baru. Korpus
regresi false positive: 22 pola dari audit Merkl r129 (8), Ethena
r138 (4), Symbiotic r134 (10) — direproduksi sebagai fixture
minimal (21 fixture; pola 13 tidak butuh fixture) dan dipin oleh
`tests/fp-regression.test.js` (23 test). **Target "FP pada korpus →
0" TIDAK tercapai penuh: 3/22 pola di-suppress, 19/22 tetap
ter-flag dan didokumentasikan sebagai known limitation** (analisis
yang dibutuhkan tiap pola: value-taint, fund-flow tracking,
cross-file resolution, enum resolution). Tidak satu pun pola yang
ternyata missed real finding. Tiga narrowing aman terkirim
(rounding di argumen `emit`, self-call access-control,
`isEntity` sebagai guard); satu narrowing di-DEFER (bentuk `!=`
pada role check, pola 20 — desain name-match tercatat di
`docs/fp-regression-corpus-v1.md` untuk ronde mendatang). 65 test
baru; suite 2.501 → 2.566 (2.561/0/5); win32 sim 2.550/0/16.

### r145 — Track C: audit Lido Lend, test-only, jujur kosong — commit `ae7ee15`

Menutup kekurangan #5 (target muda) dan membuktikan r143–r144 di
kode nyata. Target: Lido Lend (Immunefi), live 27 Nov 2026 (5 hari),
max $2.000.000, tanpa fee submit, PoC wajib, tanpa KYC — dipilih
atas Metric (5 audit sebelumnya), Cosmos (8 tahun, sangat diaudit),
OKX Labs, dan kandidat lain yang tercatat ditolak. Source pinned:
53 file (8.051 baris) di 3 repo (`lend` @ `4d55f1dd`,
`lend-irm` @ `97af4c39`, `lend-markets` @ `23416c43`); fetch 53/53,
keccak256 49 langsung + 4 via aggregate-root match, blob SHA-1
53/53. Sweep: 451 invokasi, 18 finding, 0 crash — **18/18 false
positive** dengan fakta kode persis. Review manual: semua 53 file
dibaca; **0 finding terkonfirmasi**; tiga observasi near-miss (O-1
M-8 duplikat, O-2 M-6 known issue, O-3 jendela initialize tertutup
di deployed). Jujur soal target: **detektor Rust r143 TIDAK teruji
di kode nyata** (tidak ada Rust di scope — Solidity + daemon
TypeScript). Audit lengkap: `docs-archive/lido-lend-audit-r145.md`. Suite
tetap 2.566 (2.561/0/5).

### r146 — Track A: kelengkapan scope — commit `f7c6f5d`

Menutup kekurangan #4, dibuktikan pada target r145. RPC lewat
proxy: hanya `ethereum.publicnode.com` yang merespons (477 ms,
block 26541576); empat RPC publik lain timeout (llamarpc, ankr,
cloudflare-eth, drpc). **Bytecode ter-deploy vs sumber: 24/24
cocok** dengan hash tercatat Cyfrin pada block 26541632, 0 mismatch;
keenam slot implementasi proxy EIP-1967 menunjuk implementasi
terverifikasi. **Kompilasi lokal independen TIDAK dilakukan** —
konten clone yang di-fetch gagal execution-risk check, jadi butuh
go-ahead eksplisit user; prosedur kompilasi yang bisa diulang
tercatat di `docs/scope-completeness-v1.md` §2.2. Setiap "match"
adalah terhadap hash Cyfrin, bukan hasil build lokal, dan
perbandingan membuktikan kode tidak berubah *sekarang*, bukan pada
pinned block (re-fetch pinned-block gagal 403). **Pembacaan
on-chain read-only: 21 reads** (block 26541635–26541637), 4
parameter berubah sejak Stage-2 — pasar ternyata sudah diaktifkan
(controller terdaftar, settlement enabled, IRM route
AdaptiveCurveIrm, dust supply ~0,0032 WETH); verdict honest-empty
r145 tidak berubah, premis "market belum aktif" yang basi.
**Sweep file test: 207 file** (58.216 baris), 11 detektor Solidity ×
207 file = 2.277 invokasi, 332 finding, **332/332 false positive**
dengan verdict per finding. Checklist kelengkapan scope masuk
standar Track C v2 (`docs/track-c-report-standard-v1.md`) + butir
pre-submit ke-11. Helper offline `scripts/verify-bytecode.cjs` +
13 test. Suite 2.566 → 2.579 (2.574/0/5); win32 sim 2.563/0/16
(pada run pre-push kedua; run pertama mencatat 2.558 — lihat
laporan r146 §7/§9).

### r147 — Track A: kapabilitas PoC fork-based (Anvil) — commit `15d8f70`

Menutup kekurangan #6 untuk target EVM dan membantu #3 dengan angka.
Workflow: `anvil --fork-url https://ethereum.publicnode.com` +
`forge test --fork-url http://127.0.0.1:8545`, didokumentasikan di
`docs/fork-poc-v1.md`, helper offline `scripts/fork-poc.cjs` + 20
test. **Re-run PoC O-1 SSV di fork: verdict IDENTIK dengan r142 —
attack FAIL** dengan revert `StateChangeDuringStaticCall` yang sama,
control test PASS dengan semua count == 1; dua jalur (fork block
26541758 via Anvil, 26541799 direct) + dua re-run independen
koordinator (block 26541904, 26541908) dengan verdict dan trace
identik. **Eksposur O-1 terkuantifikasi sebagai plafon
counterfactual, bukan kerugian nyata: 383 dari 2.364 operator
memakai whitelisting contract eksternal, 58.952 operator-slots,
terbesar 2.991 validator — kerugian nyata 0**, karena mekanismenya
tidak bisa jalan (STATICCALL). Kandidat Lido dinilai dan tidak
menghasilkan angka kerugian nyata (dust ~0,0032 WETH tidak berubah;
borrow 0). Batas jujur: latest-block saja (archive butuh token RPC);
devnet non-EVM tetap di luar jangkauan; satu RPC provider. Suite
2.579 → 2.599 (2.594/0/5); win32 sim 2.583/0/16.

### r148 — Track A: keputusan F6 Opsi C + flaky drill test + penutup rencana

Ruang lingkup r148 diubah oleh keputusan user (lihat rencana,
§r148): tanpa live smoke test, tanpa penanganan kunci NIM.

- **Keputusan F6 (user, 2 Des ~19:30 WIB): Opsi C — SKIP live smoke
  test.** F6 tetap annotation-only, default OFF, tidak pernah
  live-verified. Alasan: live test butuh kunci NIM asli di
  `NIM_API_KEY`, dan connector NIM yang terdaftar melarang kunci
  masuk environment variable. Ronde ini tidak meminta kunci, tidak
  menaruh kunci di env var, dan tidak menjalankan adapter dengan
  kunci sungguhan. Catatan keputusan lengkap:
  `docs/ai-verifier-v1.md` (§"Live smoke test decision (round 148)")
  dan entri CHANGELOG r148. Yang bisa mengubahnya: keputusan user
  baru yang menyebut alur kunci yang disetujui; enforcement tetap
  di tangan user. Adapter dan default-nya tidak berubah;
  `POLICY_VERSION` tetap 1.0.0.
- **Flaky drill test — TIDAK ter-reproduksi; ditutup sebagai
  known-flaky dengan mitigasi defensif.** `tests/public-fetch-activation-drill.test.js:409`
  ("drill kill-switch 4: in-flight cancellation") gagal 1x di r141
  dengan ENOTEMPTY dari teardown `t.after`, dan tidak pernah
  ter-reproduksi: 0x di r142, 0x di rilis v1.0.0, 0x di r148 setelah
  50 iterasi (20 sequential + 25 paralel dalam 5 proses + 5 dengan
  `--test-concurrency=4`, semuanya hijau 8/8). Mitigasi defensif
  saja di `tests/helpers/temp-dir.js`: teardown kini retry terbatas
  pada ENOTEMPTY/EBUSY/EPERM (4×, backoff 10/25/50/100 ms); kegagalan
  persisten tetap throw, jadi leak asli tidak tertutupi. Ini BUKAN
  perbaikan atas penyebab yang ter-reproduksi. Kandidat terkuat
  (belum terbukti): poller kill-switch 100 ms di
  `src/http/public-http-adapter.js:521` — `cleanup()` me-clear
  interval tapi tick async yang sudah berjalan tetap lanjut dan
  `assertNotTriggered()`-nya mengambil lock kill-switch sehingga
  membuat `kill-switch.json.lock` di state dir. Didokumentasikan
  sebagai known-flaky di `docs/public-fetch-activation-drill-v1.md`;
  bila flake muncul lagi, langkah berikutnya adalah bukti (log isi
  direktori saat teardown gagal), bukan retry yang lebih besar.
- **Penutup rencana:** dokumen ini.

## Yang ditutup rencana ini

- **#1 (cakupan detektor sempit) — sebagian.** Detektor 40 → 46:
  lima Rust regex + `tainted-py-ldap`. Yang tidak tertutup: logika
  bisnis / flash loan / MEV / oracle / auth / rate-limit tetap
  manual; parser subset; detektor Rust belum teruji di kode nyata.
- **#2 (detektor berisik) — sebagian.** Korpus 22 pola FP dipin
  sebagai test regresi; 3 pola di-suppress. Yang tidak tertutup:
  19/22 pola tetap ter-flag sebagai known limitation; FP→0 tidak
  tercapai penuh.
- **#4 (scope audit tidak penuh) — sebagian besar.** Bytecode
  24/24, sweep test 207 file, 21 on-chain reads, checklist scope
  masuk standar v2. Yang tidak tertutup: kompilasi lokal independen
  dan RPC archive bertoken (lihat bawah).
- **#5 (target terlalu matang) — dibuktikan satu kali.** Lido Lend
  (5 hari, 4 audit sebelumnya) diaudit test-only dan jujur kosong.
  Target muda berikutnya adalah keputusan ronde mendatang, bukan
  bagian rencana ini.
- **#6 (PoC terbatas) — tertutup untuk EVM.** Fork PoC Anvil jalan
  dan terbukti dengan re-run SSV O-1. Devnet non-EVM tetap di luar
  jangkauan.
- **#7 (AI verifier belum pernah live-test) — ditutup oleh keputusan
  user, bukan oleh test.** Opsi C: skip; F6 tetap annotation-only
  tanpa live-test.

## Yang tetap terbuka

1. **Detektor Rust belum teruji di kode nyata.** Tidak ada Rust di
   scope Lido Lend maupun SSV. Butuh: target audit mendatang
   dengan scope Rust.
2. **FP→0 belum penuh.** 3/22 pola di-suppress, 19/22 pinned
   sebagai known limitation. Butuh: ronde presisi mendatang
   (value-taint, fund-flow tracking, cross-file resolution, enum
   resolution); pola 20 (`!=` role-check) menunggu desain
   name-match yang tercatat di `docs/fp-regression-corpus-v1.md`.
3. **Penilaian dampak ekonomi tetap manual.** Angka fork r147
   memberi bukti kerugian ("definite loss"), bukan otomasi
   penilaian. Tidak ada ronde di rencana ini yang berpura-pura
   mengotomasi ini.
4. **Kompilasi lokal independen butuh go-ahead user** pasca
   execution-risk check atas konten clone yang di-fetch. Tanpa
   itu, "match" bytecode bersandar pada hash tercatat Cyfrin.
5. **RPC archive bertoken.** `publicnode` mengembalikan HTTP 403
   untuk pembacaan pinned-block; fork hanya latest-block.
   Butuh: RPC dengan personal token, atau penerimaan atas batas
   latest-block saja.
6. **Usual O-1 tak terkonfirmasi** (`UsualMV2.disableEarning()`
   tanpa access control dan tanpa jalur re-enable) — butuh cek
   on-chain read-only; keputusan user terpisah, di luar rencana
   ini.
7. **Lombard belum diputuskan** — butuh kata user bahkan untuk
   test-only (fee submit non-refundable); di luar rencana ini.
8. **F6 annotation-only tanpa live-test.** Keputusan Opsi C
   berlaku sampai keputusan user baru yang menyebut alur kunci
   yang disetujui.
9. **Jalur kartu `sentinel fetch` tetap belum terbukti.**
   curl+proxy tetap jalur kerja; nilai perbaikannya rendah selama
   alternatifnya jalan.
10. **Selisih Lido belum ditelusuri:** 603.252.589.414 wei antara
    `market.totalSupplyAssets` dan vault `totalAssets`, dan asal
    deposit dust ~0,0032 WETH — bukan finding, dicatat untuk ronde
    audit Lido berikutnya bila ada.
11. **forge-std di `/tmp` hilang tiap restart VM** (pelajaran
    r147: kompilasi ulang 418 detik yang tidak terhindarkan).
    Simpan di lokasi persisten (`~/workspace/`) sebelum ronde PoC
    berikutnya.
