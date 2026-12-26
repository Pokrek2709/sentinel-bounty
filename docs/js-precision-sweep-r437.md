# JS precision sweep r437 — Directus

Atas kata user 26 Des 2026 15:06 WIB "Tetap lanjutkan sweep
Directus terparkir" (persetujuan eksplisit memproses clone
di lab lokal; ronde terparkir execution-risk sesudah clone).
Tujuan: presisi lapangan tiga bentuk baru r436 — ReDoS
empty-able separator-group, ReDoS lazy any-char +
backreference, SSRF protocol-relative first-segment
template. Lab lokal teks saja: tanpa menjalankan kode
Directus, tanpa network scanner/target hidup, tanpa
akun/email/submit/X.

## Denominator

Directus `directus/directus` pin `7ef2531`, monorepo
TypeScript. 2.300 file JS/TS own-code non-test
(.js/.mjs/.cjs/.ts/.tsx/.mts/.cts, tanpa .d.ts, test/spec,
vendor, node_modules, dist). 2.300 invokasi detektor
`npm-unsafe-patterns` per set.

## Hasil

Detektor pra-r436 (r435 `8190c37`) 21 hit vs r436
(`9438b12`) 21 hit — **added 0, removed 0**. Hit lama:
npm-ssrf 12, npm-timing-unsafe-compare 5,
npm-unsafe-deserialization 2, npm-vm-eval-escape 1,
npm-command-injection 1; tidak diklasifikasi ulang.

Per bentuk baru:

- **ReDoS empty-able separator-group: 0 added.** Permukaan
  regex nyata ada (new RegExp, literal), bentuknya absen.
- **ReDoS lazy any-char + backreference: 0 added.** Tidak
  ada literal regex ber-backreference `\1` di permukaan
  non-test yang disapu.
- **SSRF protocol-relative: 0 added.** 45 situs template
  segmen pertama tetap (`api.get(\`/items/${collection}\`)`
  dst.) benar diam. Enam situs bentuk persis
  `api.patch(\`/${collection}\`)` /
  `api.get(\`/${config.collection}\`)`
  (app/src/composables/use-move-to-folder.ts:31,
  app/src/utils/delete-folder.ts:33,46,74,84,132) tidak
  menyala karena detektor hanya mencakup fetch/http.get/
  axios.* — instance `api.*` di luar cakupan. Ini celah
  recall bernama, bukan FP: broadening ke instance generik
  ditolak, karena collection internal dan baseURL instance
  dijaga lintas file; menyalakannya di sini adalah FP
  persis yang diperingatkan r436.

## Tanpa perubahan detektor

Presisi added ketiga bentuk di codebase ini: 0 FP dari
0 added — tidak ada FP nyata yang perlu diperbaiki, dan
tidak ada bukti positif lapangan baru. Metrik tetap
keadaan r436: field-recall npm 18/20, FP patched 0/14,
fixture r368 24/24 + 0/24, fixture r436 3/3 + 0/7,
recall korpus 163/163, FP clean-code 12, suite 4.159,
crossref 8/8 (suite + crossref diukur ulang ronde ini).

## Batas jujur

Satu codebase satu pin, non-test saja; 21 hit lama tidak
diklasifikasi ulang. 0 added membuktikan tidak ada FP
bentuk baru di Directus, bukan presisi umum: bentuk
ReDoS-nya absen struktural di sini, dan SSRF-nya hanya
teruji pada fetch/axios bernama. Bukti lapangan positif
tetap excerpt advisory r436 + fixture.
