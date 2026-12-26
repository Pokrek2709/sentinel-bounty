# DRAFT (belum dikirim) — ReDoS erlang triple-quote highlight.js

Judul usulan issue: Security: quadratic ReDoS in erlang
triple-quoted string rule (same class as csharp #4529,
still present in 11.13.0)

## Isi draft

The Erlang grammar's triple-quoted string rules in
`src/languages/erlang.js` (lines 85 and 92, v11.13.0)
use:

    /"""("*)"(?!")[\s\S]*?"""\1/
    /~\w?"""("*)"(?!")[\s\S]*?"""\1/

This is the same shape as the csharp raw-string rule
fixed for #4529 in 11.13.0. On a long run of quote
characters the lazy any-char span plus backreference
backtracks quadratically: locally measured ~9.2s for a
64,000-quote input against the regex. `hljs.highlight()`
is synchronous, so highlighting attacker-controlled
input with the erlang grammar registered can stall the
calling thread/event loop. Erlang was not in the #4529
grammar list, and the pattern is still present in
11.13.0. Suggested fix: same treatment as csharp —
bound the opener run / make the closing delimiter scan
disjoint, or cap as done for other grammars in #4529.

Not checked: full-library timing (regex-level lab
measurement only), highlightAuto reachability with the
common subset (erlang is not in it by default).

## Checklist 13 poin (penilaian jujur)

1. Pin file:line — lolos (erlang.js:85,92 @11.13.0).
2. Severity quote program — GAGAL, tidak ada program
   bounty; severity dinilai sendiri rendah–sedang.
3. PoC followable — sebagian: regex + payload run
   quote; belum PoC library penuh.
4. Duplicate search — lolos publik 26 Des 2026
   (#4529/#4582/GHSA lama/Snyk/web; erlang absen).
5. Reachable-sequence — lolos (highlight erlang /
   highlightAuto terdaftar).
6. Runtime confirmation — GAGAL sebagian: scaling
   regex lab, library tidak dieksekusi.
7. Falsifier — payload quote run linear akan
   membatalkan; belum diuji di library.
8. Not checked — dicantumkan di draft.
9. Prosa ≤600 kata — lolos.
10. Tanpa sebut AI/tool — lolos.
11. Verdict — source-proven, runtime regex-confirmed,
    library-unconfirmed.
12. Jalur submit — disclosure biasa, bukan bounty.
13. Keputusan kirim — menunggu kata user.
