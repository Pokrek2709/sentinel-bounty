# Perbaikan workflow windows-test — r494 (31 Des 2026)

Diagnosis: windows-test run 52814487226 (commit adb19a2 r492) gagal
di tests/docs-crossref.test.js. Reproduksi lokal worktree bersih
origin/main: 2 fail — 2 doc (cryptorio-recon-r490,
foxycart-recon-r487) belum terindeks di docs/README.md, dan 11 doc
ronde r480-r492 tanpa SKILL.md anchor maupun entri allowlist
NO_SKILL_ANCHOR. Drift crossref sejak r480; pola sama diperbaiki
r476.

Perbaikan minimal, tanpa perubahan detektor/kode: 2 entri indeks
docs/README.md + 12 entri allowlist beralasan (11 doc ronde + doc
perbaikan ini) di tests/docs-crossref.test.js.

Verifikasi: crossref dan suite dicatat di laporan ronde r494.
