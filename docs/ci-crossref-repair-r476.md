# Perbaikan workflow CI — r476 (29 Des 2026)

Kata user 15:17 WIB: "Perbaiki workflow Sentinel yang gagal".

Diagnosis: ci-guards dan windows-test failure beruntun di step
`npm test` (terbaru run untuk dbce48b r475). Reproduksi lokal di
worktree bersih dari origin/main: suite 4.160, pass 4.153, fail 2,
skipped 5. Kedua fail di tests/docs-crossref.test.js: 37 doc ronde
r439–r475 tidak terindeks di docs/README.md dan tidak punya
SKILL.md anchor maupun entri allowlist NO_SKILL_ANCHOR. Drift
crossref sejak r439; pola sama pernah diperbaiki r431 dan r345.

Perbaikan minimal, tanpa perubahan detektor/kode: 37 entri indeks
ditambahkan ke docs/README.md (judul dari H1 tiap doc, ditandai
"index entry added r476") dan 37 entri allowlist beralasan
ditambahkan ke tests/docs-crossref.test.js.

Verifikasi: crossref 8/8; suite penuh dan run Actions dicatat di
laporan ronde r476.
