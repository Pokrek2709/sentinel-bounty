# npm field-recall repair — round 436 (26 Dec 2026)

Atas kata user 26 Des 2026 14:59 WIB "Perbaiki field-recall
npm" — kelas field terlemah 15/20 (r369), sesudah Go naik
14/18 di r431 dan jalur sweep TOCTOU direkomendasikan tutup
di r435. Lab lokal teks saja: tanpa clone target, tanpa
install paket rentan, tanpa menjalankan kode advisory,
tanpa hunting/submit/email/akun/X.

## Bedah 5 miss r369

| Kasus | Pola | Keputusan r436 |
|---|---|---|
| ansi-regex CVE-2021-3807 | npm-redos | ditutup bentuk sempit |
| @peculiar/utils GHSA-r5p3-rj5x-c7cc | npm-redos | ditutup bentuk sempit |
| axios CVE-2024-39338 | npm-ssrf | ditutup bentuk sempit |
| decompress CVE-2020-12265 | npm-path-traversal | batas struktural |
| event-stream GHSA-mh6f-8j2x-4483 | npm-postinstall-dangerous | batas struktural |

## Tiga bentuk sempit baru

1. **Empty-able class + empty-able separator group**
   (`[...]*` langsung diikuti `(?:;[...]*)*`) menutup
   ansi-regex. r369 menolak aturan nested-group naif karena
   grup yang sama ada di versi patched; diskriminatornya
   ternyata kuantifier: patched menjangkar satu sisi dengan
   `+` (`[...]+(?:;[...]*)*` atau `(?:;[...]+)*`), rentan
   `*` di kedua sisi sehingga run separator terpartisi
   ambigu. Syarat `*` dua sisi membuat excerpt patched dan
   slug separator-anchored tetap diam.
2. **Lazy any-char + backreference**
   (`[\s\S]*?` … `\1`, span tidak menyeberang `/` tak
   ter-escape) menutup @peculiar/utils: delimiter penutup
   dicoba ulang di tiap posisi, kuadratik pada input
   near-miss. Lazy tanpa backreference dan backreference
   tanpa lazy any-char tetap diam.
3. **Protocol-relative first-segment template**
   (`axios.get(\`/${userId}\`)`) menutup axios: nilai yang
   diawali `/` menjadi URL protocol-relative `//host` yang
   keluar dari origin tujuan. Segmen pertama tetap
   (`/users/${id}`), nilai ter-`encodeURIComponent`, atau
   `baseURL` terkonfigurasi di file yang sama tetap diam;
   token allowlist file-level yang sudah ada juga menekan.

Fixture baru `corpus/npm-field-r436/`: 3 positif + 7
negatif berlabel (recall 3/3, FP 0/7; negatif memin bentuk
patched/anchored/encoded/baseURL). Tiga positif masuk
`corpus/labels.json`.

## Dua miss struktural, tidak dipaksakan

- decompress: excerpt advisory hanya usage
  (`decompress('slip.tar.gz', 'dist')`); flaw symlink ada
  di internal library, tidak ada kode rentan di excerpt.
  Menandai tiap panggilan `decompress()` adalah broadening
  FP, ditolak.
- event-stream: payload jahat ada di dependensi
  (flatmap-stream 0.1.1), manifest tanpa install script.
  Menandai nama dependensi tertentu adalah blocklist
  insiden, bukan pola; di luar bentuk postinstall.

Files-field leak dan exports bypass: pencarian publik
singkat r436 tidak menemukan advisory terpublikasi dengan
potongan manifest quotable untuk kedua pola; field recall
keduanya tetap unmeasured jujur, bukan 0%.

## Metrik sebelum → sesudah

- Field recall npm **15/20 → 18/20** pada 20 excerpt r369
  yang sama (redos 0/2 → 2/2, ssrf 1/2 → 2/2; pola lain
  tidak berubah), FP patched **0/14** tetap.
- Fixture npm r368 tetap recall 24/24, FP 0/24; fixture
  r436 3/3 + 0/7.
- Recall korpus **160/160 → 163/163**, FP clean-code **12**
  tetap (118 file/68 detektor/8.024 invokasi).
- Suite **4.159** (4.154 pass/0 fail/5 skipped, +2 tes),
  crossref **8/8**.

## Batas jujur

20 excerpt pendek bukan sampel acak paket npm; ini recall
atas bentuk advisory terambil, bukan estimasi populasi.
Presisi lapangan tiga bentuk baru belum terukur sweep
codebase JS nyata — bentuk protocol-relative khususnya
bisa menyala di kode sah yang segmen pertamanya memang
dinamis dan origin-nya dijaga di file lain (baseURL
lintas file tidak terlihat detektor satu file). Reachability,
guard lintas file, isi tarball, registry state, dan runtime
exploitability tidak terbukti dari excerpt level-file.

## Opsi berikutnya

- Sweep presisi tiga bentuk r436 di codebase JS publik
  besar (clone+sweep otorisasi berdiri) untuk FP rate nyata.
- PoC Creek — jalur payout terdekat, menunggu wallet Sui
  testnet user.
- Recon Stake DAO / Bloomsbury Health atas kata user.
