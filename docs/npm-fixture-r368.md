# r368 — Fixture npm pertama + detektor `npm-unsafe-patterns`

20 Dec 2026, kata user "Fixture npm pertama". Celah terukur
r359: npm kelas unmeasured terakhir (Go ditutup r364–r365,
mobile r366, api r367). Lab lokal saja: tanpa hunting
live/submit/email/akun/X, tanpa install paket, kode target
hanya dibaca sebagai teks.

## Korpus fixture berlabel

`corpus/npm/` — 24 positif + 24 negatif sintetis (source Node
+ manifest `package.json`, bentuk kanonik, ditulis untuk ronde
ini, bukan salinan kode target; semua secret adalah string
fixture, host `example.invalid`), 2 per pola, manifest
`corpus/npm/manifest.json`:

| Pola | Positif | Negatif aman |
|---|---|---|
| Prototype pollution merge | merge rekursif; deepExtend rekursif | guard `__proto__`/`constructor`/`prototype` ×2 |
| ReDoS | `([a-zA-Z0-9]+)+`; `(\w+\s?)*` | kelas linear anchored; grup separator-anchored |
| Path traversal zip-slip | tar entry.path join; zip entry.fileName join | resolve+prefix check; relative check |
| Command injection | exec template literal; execSync concat | execFile argv; spawnSync shell:false |
| SSRF | fetch(url); https.get(targetUrl) | allowlist hostname; host tetap + encodeURIComponent |
| Unsafe deserialization | node-serialize unserialize; yaml.load polos | JSON.parse+schema zod; yaml.load JSON_SCHEMA |
| Postinstall berbahaya | curl \| sh; node -e https.get | tanpa postinstall; postinstall node script lokal |
| Typosquat/dependency confusion | lodahs+expres; acme-internal-auth unscoped | @acme/internal-auth scoped; nama populer eksak |
| Files field bocor | files [.env]; files [**/*] | files [dist, README, LICENSE]; files [lib] |
| Exports bypass | ./* → ./src/*; ./internal/* | exports . saja; types+default+./cli eksak |
| vm/eval escape | vm.runInNewContext; new Function | tabel operator tetap; vm frozen + codeGeneration off |
| Timing compare | apiKey ===; signature !== | timingSafeEqual buffer; timingSafeEqual digest |

Positif masuk `corpus/labels.json` (121→145 label, family
`npm` baru di `scripts/measure-recall.cjs`; family npm
mencakup ekstensi .js dan .json).

## Celah detektor lama terbukti

Diukur sebelum detektor dibangun, di korpus yang sama:
secret-scan, hardcoded-credential, insecure-crypto,
insecure-transport masing-masing **0/24**; dangerous-call
**5/24** dengan **3/24** negatif ikut ter-flag (execFile argv
dan yaml.load ber-schema). Keluarga tainted-*:
tainted-prototype-pollution, tainted-path-traversal,
tainted-command-execution, tainted-ssrf masing-masing
**2/24** — keluarga sendiri — sambil men-flag **kedua**
negatif aman keluarga itu (guard/containment/argv/allowlist
tak dikenali); tainted-deserialize **1/24** + negatif amannya;
tainted-redos **0/24**. Delapan positif manifest
(postinstall/typosquat/files/exports) tanpa cakupan generik
sama sekali, dan tainted-* error di manifest .json (8/24).
Union sebelas detektor terukur: **11/24** positif, **9/24**
negatif ter-flag. Detektor npm khusus perlu, dan keluarga
yang sudah tercakup sebagian tetap masuk detektor npm agar
satu gate bahasa + guard yang dikenali.

## Detektor

`npm-unsafe-patterns` (ke-68, nyata ke-67, npm pertama):
regex satu file untuk source, parse JSON untuk manifest,
komentar di-blank, language gate .js/.mjs/.cjs/.ts/.json
(`npm-language-gate.js`), terdaftar registry/CLI/kedua
SKILL.md. Recall fixture **24/24** (2/2 per pola, tepat 1
finding per file), FP **0/24** negatif. Evidence tidak pernah
mencetak nilai script/secret (literal di-blank, teruji).

Guard supresi level-file dinyatakan jujur: token
`__proto__`/containment/allowlist/schema/codeGeneration/
timingSafeEqual di file yang sama menekan aturannya — tukar
recall demi presisi. Sinyal typosquat adalah near-miss nama
(Damerau jarak 1 dari paket populer, atau nama
internal/private unscoped): nama mirip bisa paket sah
(preact vs react), jadi sinyal saja, di bawah gerbang tanpa
cek registry. Match membuktikan bentuk ada di teks; guard/
config lintas file, isi tarball terbit, dan status registry
tidak terbukti, confidence `potential`.

Tetap unmeasured (manifest): guard/config di file lain
(.npmignore, publishConfig, mapping registry scope di .npmrc,
guard merge di modul sibling), isi tarball yang benar-benar
terbit, kebenaran registry untuk sinyal typosquat/
dependency-confusion, subshape ReDoS alternation-overlap
((a|aa)+), konfirmasi runtime/device, field recall.

## Sweep sampel lokal (Patchstack r350 tidak tersedia)

Clone Patchstack r350 (7 paket: standardwebhooks,
memorystore, cookie, cookie-signature, ufo, cookie-es,
srvx) **tidak lagi tersedia lokal** — tidak ditemukan di
workspace, jadi honestly-empty r350 **tidak teruji ulang**
ronde ini dan tidak diklaim bertahan dari sweep baru. Tanpa
clone baru. Sampel lokal relevan pengganti: clone Keeper
r338 pin a9f6ac6 yang sudah ada, permukaan npm-nya 4.037
file (4.024 JS/TS + 13 package.json, tanpa
node_modules/dist/build/coverage). Sweep teks saja: 4.037
invokasi, 0 error, naif **81 lead** → **27** setelah
perbaikan presisi (token aset bukan secret, perbandingan
null/undefined bukan compare secret, grup regex
separator-anchored, konstanta URL huruf besar).

Triase 27 lead satu per satu, 0 kandidat:

- path-traversal 1: `readdirSync` lokal squirrelEvents,
  bukan entri arsip — FP.
- command-injection 5: script build/release
  (extension-builder, locales check-unused,
  prepare-release ×3) — input operator build-time, di bawah
  gerbang.
- ssrf 11: fetch klien (endpoint notifikasi ×2, generated
  request client ×3, deviceAuth, dappBrowser suggestions,
  httpBridge TON Connect, tonendpoint) + 2 script operator
  check-* — konteks klien, bukan SSRF server, di bawah
  gerbang.
- timing-compare 9: compare accessToken kedaluwarsa milik
  sendiri ×2, signature.length, kesetaraan block.signature
  publik, password vs confirm UI ×3, dedupe
  viewedMethods signature ×2 — semua di bawah gerbang/FP.
- exports-bypass 1: ui-kit `./icons/*` subpath publik
  disengaja — sinyal di bawah gerbang.

Honestly-empty Keeper untuk temuan siap submit **bertahan**;
tidak ada kandidat, tidak ada submit/email. Presisi lapangan
paket npm server/library dan field recall tetap unmeasured
sampai sampel paket berlabel non-sintetis ada.

## Curriculum + metrik akhir

npm measured fixture-proven (24+24 fixture, recall 24/24,
FP 0/24, skor formula 92, celah cross-file/tarball/registry/
runtime/field-recall dinamai); **tidak ada kelas unmeasured
tersisa** — kedelapan kelas measured, verdict curriculum
`curriculum-complete`, dengan batas jujur tetap dinyatakan:
field recall non-sintetis, konfirmasi device/runtime,
guard/config lintas file, duplikat privat, source tidak
publik. Recall korpus **114/114→138/138** (label 121→145),
FP clean-code **12 tetap** (118 file/68 detektor/8.024
invokasi, detektor npm skip file Solidity via gate), suite
**4.122** (4.117 pass/0 fail/5 skipped, +9 tes), crossref 8/8.
