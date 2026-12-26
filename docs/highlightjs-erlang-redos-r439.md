# Cek duplikat erlang triple-quote highlight.js — r439

Atas kata user 26 Des 2026 17:21 WIB "Cek duplikat erlang
hljs". Read-only publik 26 Des 2026: pencarian web,
issue/advisory/changelog highlight.js. Tanpa akun/email/
submit/komentar/posting.

## Temuan r438

highlight.js pin `23ca096` (package.json versi 11.13.0),
`src/languages/erlang.js:85,92`:
`"""("*)"(?!")[\s\S]*?"""\1` (TRIPLE_QUOTE + varian
SIGIL). Scaling lab lokal r438: kuadratik pada run quote,
9,2 detik @64.000 quote. Grammar erlang triple-quoted
masuk 11.11.0 (enh OTP 27, CHANGES.md).

## Sumber dicek dan hasil

- Issue #4529 "Security: ReDoS in 15 grammars (17
  regexes)" (v11.12.0): daftar 15 grammar — livescript,
  stan, csharp, perl, scilab, bash, json, fsharp, dart,
  markdown, r, rust, powershell, xquery, zephir.
  **Erlang tidak ada di daftar.** Kelas pola yang sama
  persis ada di `csharp.js:181`
  (`"""("*)(?!")(.|\n)*?"""\1`, live-confirmed) dan
  diperbaiki di 11.13.0; erlang terlewat audit itu dan
  pola masih ada di 11.13.0 (pin r438).
- Issue #4582 / changelog 11.13.0 (15 Des 2026): fix
  ReDoS bash/csharp/ruby, javascript/typescript/qml,
  yaml, dll. **Erlang tidak disebut.**
- GHSA-7wwv-vh3v-89cq (2020, fix 10.4.1): grammar
  erlang-repl eksponensial, bukan erlang triple-quote
  (fitur baru 11.11.0, jauh sesudah advisory itu).
- GHSA-cgx4-p4cg-j8rq / CVE-2026-133937: livescript
  saja, dari #4529.
- Snyk highlight.js: dua entri ReDoS (<11.13.0 daftar
  bash/livescript/scilab/stan/csharp/perl; <10.4.1
  GHSA lama). Erlang tidak disebut.
- Pencarian web "erlang.js highlight.js ReDoS/quadratic/
  backtracking" dan site:github.com/highlightjs erlang
  ReDoS: tidak ada issue/PR erlang triple-quote.

Tidak terjangkau/tidak dicek langsung: pencarian issue
GitHub terautentikasi, advisory privat yang belum
terbit, OSV API langsung (hasil OSV/GHSA di atas lewat
pencarian web + Snyk/CIRCL). Duplikat privat tidak bisa
disingkirkan.

## Verdict gerbang r237

- Reachable: ya — `hljs.highlight(input, {language:
  'erlang'})` dan highlightAuto bila grammar terdaftar;
  input attacker-controlled tens-of-KB quote run.
- Severity realistis: rendah–sedang (kelas sama dengan
  csharp #4529 yang diterima maintainer sebagai
  security; kuadratik, mitigasi cap input; butuh grammar
  erlang terdaftar, bukan common subset default).
- Duplikat publik: **tidak ditemukan** per 26 Des 2026.
- Jalur submit: tidak ada program bounty highlight.js
  yang diketahui; jalur realistis disclosure biasa —
  issue/PR GitHub atau security@highlightjs.org (alamat
  yang dipakai GHSL-2020-306). Payout tidak diharapkan.
- Rekomendasi: layak draft disclosure (di bawah),
  kirim hanya atas kata user. Bukan kandidat bounty.

Draft: `docs/highlightjs-erlang-redos-draft-r439.md`
(belum dikirim). Checklist 13 poin dinilai di draft:
gagal di poin program/severity-quote (tidak ada program)
dan runtime-confirmation library penuh (scaling regex
lab saja, library tidak dieksekusi) — jadi draft
disclosure, bukan submit bounty.

## Metrik

Tanpa perubahan kode: field-recall npm 18/20, recall
korpus 163/163, FP clean-code 12, suite 4.160,
crossref 8/8 (keadaan r438, tidak diukur ulang ronde
docs-only ini).
