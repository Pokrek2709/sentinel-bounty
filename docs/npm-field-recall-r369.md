# r369 — Field-recall npm non-sintetis

20 Dec 2026, kata user "Field-recall npm non-sintetis".
Lab lokal saja: tanpa clone target bounty, tanpa
hunting/submit/email, tanpa install paket rentan, kode
advisory hanya dianalisis sebagai teks (tidak dijalankan).

## Dataset kasus nyata

`corpus/npm-field/cases.json` — 20 kasus, 2 per pola untuk
10 dari 12 pola r368. Tiap kasus: potongan kode rentan yang
dikutip dari advisory/write-up publik (dibaca 20 Des 2026),
pin advisory ID + versi terdampak/fixed + URL sumber +
SHA-256 potongan; potongan patched sebagai negatif field
bila fix dikutip sebagai kode (14/20; 6 tanpa patched:
node-serialize tanpa fix, decompress/Directus/axios/vm2/
js-yaml-vm fix tidak dikutip sebagai potongan).
`npm-files-field-leak` dan `npm-exports-bypass`: tidak ada
kasus advisory terpublikasi dengan potongan manifest yang
bisa dikutip ditemukan ronde ini — 0 kasus, field recall
kedua pola tetap unmeasured, dinyatakan jujur.

| Pola | Kasus nyata | Baseline | Setelah fix |
|---|---|---|---|
| Prototype pollution | lodash CVE-2019-10744, minimist CVE-2021-44906 | 0/2 | 2/2 |
| ReDoS | ansi-regex CVE-2021-3807, @peculiar/utils GHSA-r5p3-rj5x-c7cc | 0/2 | 0/2 |
| Path traversal | decompress CVE-2020-12265, adm-zip CVE-2018-1002204 | 0/2 | 1/2 |
| Command injection | systeminformation GHSA-hvx9-hwr7-wjj9, patchbay disclosure 2026-11-20 | 1/2 | 2/2 |
| SSRF | Directus CVE-2023-26492, axios CVE-2024-39338 | 0/2 | 1/2 |
| Unsafe deserialization | node-serialize CVE-2017-5941, js-yaml CVE-2013-4660 | 1/2 | 2/2 |
| Postinstall | ua-parser-js GHSA-pjwm-rvh2-c87w, event-stream GHSA-mh6f-8j2x-4483 | 0/2 | 1/2 |
| Typosquat/dep-confusion | crossenv GHSA-c2m4-w5hm-vqjw, Birsan 2021 | 1/2 | 2/2 |
| Files leak | — | — | — |
| Exports bypass | — | — | — |
| vm/eval escape | vm2 CVE-2023-32314, js-yaml CVE-2013-4660 | 1/2 | 2/2 |
| Timing compare | mojic CVE-2026-41244, hono CVE-2026-56764 | 1/2 | 2/2 |
| **Total** | **20** | **5/20** | **15/20** |

FP field pada potongan patched: 0/14 baseline, 0/14 setelah
fix. Fixture r368 tetap recall 24/24, FP 0/24.

## Klasifikasi miss

Miss dalam-pola (detektor lemah, diperbaiki ronde ini,
tanpa menaikkan FP fixture/patched):

- PP lodash/minimist: guard `__proto__` saja tanpa guard
  constructor/prototype + assignment kunci terkomputasi —
  bentuk guard-tidak-lengkap yang dieksploitasi kedua
  advisory. Aturan baru mensyaratkan ketiganya; versi
  patched (guard constructor/isConstructorOrProto) diam.
- adm-zip: `entryName` langsung jadi path tulis
  (`createWriteStream(zipEntry.entryName)`), tanpa
  path.join; containment token tetap menekan.
- systeminformation: string shell dibangun di variabel
  (`const cmd = \`...${}\``) lalu `execSync(cmd)`.
- Directus SSRF: deny-list + `.hostname` bukan allowlist
  (DNS rebinding); supresi `.hostname` dicabut, hanya
  token allowlist yang menekan, dan bentuk
  `axios.get(encodeURL(importURL))` dikenali.
- node-serialize: sink internal `eval(...FUNCFLAG...)`
  kini juga pola deserialization (sebelumnya hanya vm).
- ua-parser-js: preinstall `start /B node preinstall.js &
  node preinstall.js` — chaining/background + file
  install; postinstall jinak fixture tetap diam.
- crossenv: typosquat penghapusan separator dari
  cross-env; nama populer eksak tetap diam.
- vm2: bentuk entry `require('vm2')` + `new VM()`/`.run()`.
- hono: `timingSafeEqual` lokal dengan early-exit indexed
  compare bukan primitif crypto; `crypto.timingSafeEqual`
  tetap menekan, versi patched XOR diam.

Miss di luar definisi/bentuk r368 (tidak dipaksakan):

- ansi-regex: grup nested `(?:;CLASS*)*` — subpola yang
  sama persis masih ada di versi patched (dianchori
  `[a-z]+` sebelumnya); aturan naif akan men-flag patched
  (FP field) dan negatif separator fixture. Trade-off
  dinyatakan, perbaikan tidak diambil.
- @peculiar/utils: ReDoS lazy-quantifier kuadratik, bukan
  nested quantifier (subshape di luar r368).
- decompress: flaw symlink internal library; potongan
  advisory hanya bentuk pemakaian API.
- axios CVE-2024-39338: parsing protocol-relative di
  library, bukan fetch URL caller tanpa allowlist.
- event-stream: payload di dependensi, tanpa install
  script di manifest (di luar bentuk postinstall).

## Batas jujur

20 potongan pendek bukan sampel acak paket nyata; recall
field di sini adalah recall atas bentuk advisory yang
terambil, bukan presisi lapangan. Files/exports tanpa
kasus. Guard lintas file, isi tarball, kebenaran registry,
konfirmasi runtime tetap unmeasured.
