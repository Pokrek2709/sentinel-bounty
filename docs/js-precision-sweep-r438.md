# JS precision sweep r438 — highlight.js

Atas kata user 26 Des 2026 17:15 WIB "Sweep JS codebase
kedua". Tujuan: presisi lapangan tiga bentuk r436 di
codebase kaya regex/backreference, sesudah Directus r437
added 0 dengan bentuk ReDoS absen struktural. Lab lokal
teks saja: kode highlight.js tidak dieksekusi, tanpa
install, tanpa network scanner/target hidup, tanpa
akun/email/submit/X. Scaling pola diuji dengan harness
lab sendiri atas regex yang dikutip, bukan menjalankan
library-nya.

## Denominator

highlight.js `highlightjs/highlight.js` pin `23ca096`,
grammar bahasa padat regex. 294 file JS own-code non-test
(tanpa test/spec, vendor, node_modules, dist), 294
invokasi detektor `npm-unsafe-patterns` per set. Permukaan
regex: 2.336 situs `begin:`/`match:` di `src/`, 12 situs
backreference `\1` di 214 file `src/` (termasuk bentuk
aman tempered-greedy csharp dan string-built lua yang
benar diam).

## Hasil

Detektor pra-r436 (r435 `8190c37`) 11 hit vs r436
(`9438b12`) 16 hit — **added 5, removed 0**, kelimanya
npm-redos. Klasifikasi manual + uji scaling adversarial
(input near-miss, n 1.000–64.000):

- **Erlang triple-quote, 2 situs bentuk-benar**
  (`src/languages/erlang.js:85,92`):
  `"""("*)"(?!\")[\s\S]*?"""\1` kuadratik pada run quote
  sesudah pembuka — 2,6 ms @1.000, 36,9 ms @4.000,
  610 ms @16.000, 9,2 detik @64.000 quote. Capture
  empty-able `("*)` mempartisi run quote ambigu melawan
  penutup tetap + backreference. Ini bukti lapangan
  positif bentuk lazy any-char + backreference di luar
  excerpt advisory. Di bawah gerbang kandidat: severity
  rendah (highlighting source tak tepercaya, input
  kerajinan 64 KB), duplikat publik belum dicek, tidak
  ada program/submit ronde ini.
- **Asciidoc heading FP** (`src/languages/asciidoc.js:150`):
  lazy dot `.+?([ \t]\1)?$` terikat baris, scaling linear
  (0,8 ms @64.000). Bentuk dot bukan any-char peculiar.
- **C hex-float FP** (`src/languages/c.js:115`):
  empty-able separator `[a-fA-F0-9]*(?:'[a-fA-F0-9]*)*`
  di dalam fraksi opsional tanpa jangkar akhir; ekor
  semua opsional sehingga match pendek langsung sukses,
  scaling linear. Kelas FP terdeklarasi: bentuk tekstual
  hadir, blowup tidak, karena konteks unanchored.
- **Oxygene raw-string FP** (`src/languages/oxygene.js:207`):
  idiom delimiter `# + ("+) [\s\S]*? \1(?!")`, capture
  non-empty, scaling linear. Kelas FP terdeklarasi idiom
  delimiter; tidak terpisah tekstual dari bentuk erlang
  tanpa kehilangan situs bentuk-benar itu.
- **SSRF protocol-relative: 0 added** — highlight.js
  tanpa permukaan HTTP client; bentuk absen struktural
  di codebase ini (teruji di Directus r437).

## Perbaikan sempit

Bentuk lazy-backreference kini mewajibkan span any-char
`[\s\S]`, membuang alternatif dot terikat baris.
Fixture negatif baru `corpus/npm-field-r438/` 0/1.
Sweep ulang: added **5 → 4** (2 erlang bentuk-benar +
2 kelas FP terdeklarasi), removed 0.

## Metrik sebelum → sesudah

Field-recall npm tetap **18/20**, FP patched 0/14,
fixture r368 24/24 + 0/24, r436 3/3 + 0/7, r438 0/1,
recall korpus **163/163**, FP clean-code **12**,
suite **4.160** (4.155 pass/0 fail/5 skipped, +1 tes),
crossref **8/8**.

## Batas jujur

Satu codebase satu pin, non-test saja; 11 hit lama tidak
diklasifikasi ulang. Denominator file tipis (294) —
nilainya kepadatan regex/backreference, bukan volume.
Presisi added bentuk ReDoS r436 sesudah perbaikan:
2/4 situs bentuk-benar superlinear, 2/4 FP terdeklarasi;
bentuk SSRF belum teruji positif di sweep mana pun.
