# r345 — ts-async-response-slot-race alias canonicalization (19 Dec 2026)

Menutup miss terdokumentasi r338: detektor
`ts-async-response-slot-race` (r320) memberi 0 finding di
source nyata Keeper karena slot ditulis `ref.current` di
hook `useInjectedBridgeRequestsSubscription`, ref
dikembalikan hook dan di-rename pemanggil menjadi
`injectedBridgeResponseRef`, lalu di-resolve sebagai
`injectedBridgeResponseRef.current` di `handleClose`.
Lab lokal saja: detektor membaca teks, kode target tidak
dijalankan, tanpa hunting/submit/email/X. Clone Keeper
r338 tidak tersimpan, jadi ronde ini tidak mengklaim
sweep ulang file upstream — bukti adalah fixture
sintetis yang mereproduksi pola alias itu; verifikasi
file nyata menunggu reaudit dengan clone segar.

## Perubahan

`src/detection/ts-async-response-slot-race.js`:

- `equivalentSlots`: canonicalization nama base slot
  (bagian sebelum `.current`) ke satu grup, fixpoint,
  via rename langsung (`const x = ref;`, rantai dua
  arah) dan rename return-hook dua arah — maju: fungsi
  yang span-nya memuat overwrite mengembalikan anggota
  grup dan pemanggil mengikat call-nya
  (`const injectedBridgeResponseRef = useHook(...);`);
  mundur: pemanggil mengikat anggota grup dan hook
  mengembalikan nama yang `.current`-nya dipakai di
  dalam hook. Constraint span pada edge maju mencegah
  dua hook yang masing-masing mengembalikan `ref`
  lokalnya tergabung (test negatif).
- Semua bagian pola (reject pendahulu, busy guard,
  resolve, alias nilai) boleh memakai ekspresi
  ekuivalen mana pun; evidence menambah `slot_aliases`
  + `resolve_slot` bila grup >1 nama; finding id tidak
  berubah (kunci slot overwrite + tiga baris).
- Dispatch verb: bentuk telanjang `setRequest` /
  `setPrompt` kini dikenali (pin r338 :53); sebelumnya
  hanya guard "already in progress" yang membawa file
  nyata itu.

Belum dimodelkan (known miss, tercatat di header +
`docs/detection-ts-async-response-slot-race-v1.md`):
return objek yang di-destructure pemanggil
(`return { responseRef: ref }` +
`const { responseRef: x } = useHook()`), rename lewat
argumen fungsi, nama base yang di-shadow lokal tak
terkait, handler terbelah antar file.

## Bukti

Fixture sintetis baru
`tests/fixtures/ts-async-response-slot-race/hook-return-alias.ts`
(pola r338, bukan salinan upstream): sebelum perbaikan
0 finding, sesudah 1 finding — slot `ref.current`,
alias `[ref.current, injectedBridgeResponseRef.current]`,
reject 37, overwrite 38, dispatch 39 `setRequest`,
resolve 62 via nama rename. Lima test baru di
`tests/ts-async-response-slot-race.test.js` (25 total,
semua lolos): fixture alias, rantai rename langsung dua
tingkat, rename hook arah mundur, negatif resolve lewat
ref hook lain, negatif resolve-by-id lewat alias.

## Metrik (diukur ronde ini)

- Recall 44/44 (`scripts/measure-recall.cjs`), label
  `syn-ts-async-response-slot-race-01` tetap caught.
- FP 12 tidak berubah (`scripts/measure-fp.cjs
  --fetched-root ~/workspace/sentinel-bounty`, set
  bersih 118 file; detektor ini 0 finding di set itu).
- Crossref: sebelum ronde ini sebenarnya 6/8, bukan
  8/8 seperti diklaim ronde-ronde r333–r344 — 7 doc
  r333–r339 belum masuk indeks `docs/README.md` dan 10
  doc r333–r342 tanpa anchor SKILL/allowlist. Ronde ini
  memperbaikinya (indeks + allowlist beralasan) sehingga
  crossref kembali 8/8 terukur.
- Suite penuh 3.921 tes: 3.916 pass, 0 fail, 5 skipped.
