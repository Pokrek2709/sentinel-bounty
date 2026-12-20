# r364 — Fixture Go pertama + detektor `go-unsafe-patterns`

20 Dec 2026, kata user "Fixture go". Celah terukur r359: kelas
`go` unmeasured (tanpa detektor/fixture/label korpus), sweep
Mattermost r337/r360 hanya 5 detektor teks generik atas 2.707
file Go. Lab lokal saja: tanpa hunting live/submit/email/akun,
kode target hanya dibaca sebagai teks.

## Korpus fixture berlabel

`corpus/go/` — 14 positif + 14 negatif sintetis (bentuk kanonik
kelas gosec, ditulis untuk ronde ini, bukan salinan kode target;
manifest `corpus/go/manifest.json`), 2 per pola:

| Pola | Positif | Negatif idiomatik |
|---|---|---|
| SQL `fmt.Sprintf`/concat | Sprintf query, concat DELETE multiline | placeholder `$1`/`?`, Sprintf hanya di log |
| Command exec | `sh -c` + input, program dinamis | program konstan, argumen terpisah |
| Path traversal | `filepath.Join`+input, `ServeFile` concat | Clean+HasPrefix guard, path config |
| SSRF | `http.Get(url input)`, host dari header | URL konstan, allowlist host |
| XSS template | `template.HTML(input)`, Fprintf HTML concat | html/template Execute, HTML statis |
| InsecureSkipVerify | literal `true` ×2 bentuk | `false`, komentar peringatan |
| Weak rand | token math/rand, OTP + Seed(time) | jitter math/rand, crypto/rand token |

Positif masuk `corpus/labels.json` (51→65 label, family `go`
baru di `scripts/measure-recall.cjs`). Race shared-state
goroutine dinyatakan unmeasured di manifest: tanpa fixture/
detektor ronde ini (FP-prone tanpa analisis tipe/flow).

## Celah generik terbukti per pola

Diukur sebelum detektor dibangun, di korpus yang sama: lima
detektor generik r337 (secret-scan, hardcoded-credential,
insecure-crypto, insecure-transport, dangerous-call) menangkap
**0/14** positif; lima tainted-* JS error parse di semua file
Go. Jadi detektor Go khusus memang perlu; tidak ada pola yang
terbukti cukup ditangani generik.

## Detektor

`src/detection/go-unsafe-patterns.js` (detektor ke-64, Go
pertama) + `go-language-gate.js` (`.go`/`go`/`golang`, selain
itu `language-mismatch`), terdaftar di registry + CLI
`sentinel detect --detector go-unsafe-patterns` + kedua
SKILL.md. Regex + taint intra-file (sumber FormValue/URL/
Header/mux.Vars/PathValue/os.Args, propagasi assignment/
Sprintf/concat/Join, ter-scope per fungsi), komentar
di-blank, evidence tanpa isi literal string, confidence
`potential`, nama fungsi pembungkus di evidence.

Hasil fixture: **recall 14/14 (2/2 per pola), FP 0/14 negatif**.
Recall korpus total **44/44 → 58/58** (Solidity 32, Go 14,
Rust 6, tainted 4, TS 2; 7 label tanpa detektor terpisah).
FP harness clean-code: **12 tetap** (118 file, 64 detektor,
7.552 invokasi; detektor Go skip 118/118 via language gate).

Batas jujur: taint tidak menyeberang fungsi/struct field/file;
program konstan + argumen variabel tidak ditandai (argument
injection unmeasured); guard path/allowlist adalah supresi
level-file; recall fixture sintetis bukan recall lapangan.

## Sweep ulang Mattermost pin r360

Clone segar sparse `server/` pin
`681411d0246d083ae5eac4b472e30da5596c4be5`, 2.707 file Go,
teks saja, server tidak dijalankan (otorisasi berdiri
clone+sweep 19 Dec).

- **Sebelum** (5 generik, definisi r337): 13.535 invokasi,
  **1.404 finding** — persis angka r337 di pin berbeda
  (insecure-transport 1.106, hardcoded-credential 286,
  dangerous-call 10, secret-scan 1, insecure-crypto 1),
  semua kelas FP dikenal r337.
- **Sesudah** (+`go-unsafe-patterns`): 16.242 invokasi,
  +**39 lead Go** (15 test, 24 non-test): go-sql-format 14,
  go-insecure-tls 10, go-xss-template 9, go-command-exec 6,
  go-path-traversal 0, go-ssrf 0, go-weak-rand 0.
  Versi naif pertama menghasilkan 64; scope taint per fungsi +
  pengecualian query builder `.ToSql()` + guard `path.Clean`
  menurunkannya ke 39 tanpa kehilangan fixture.

Triase 39: semua FP/bawah gerbang, 0 kandidat — SQL concat di
test/storetest + identifier internal (view/retention), TLS
8 test + 2 opt-in admin S3/Azure (verdict r337 bertahan),
template.HTML atas HTML email/i18n yang sudah ter-render,
exec program dari konfigurasi operator (editor/pager/plugin/
test). Honestly-empty r336–r337 bertahan di permukaan ini;
39 lead adalah biaya presisi lapangan detektor baru, dicatat
apa adanya.

## Curriculum

Fixture `tests/fixtures/capability-curriculum-r364.json`:
kelas `go` kini **measured fixture-proven** (skor formula 92
dari recall 14/14 + FP fixture 0/14; celah race/field-recall/
taint lintas fungsi dinamai + item kurikulum), `mobile` tetap
**unmeasured** skor null. Denominator unmeasured:
api/mobile/npm; prioritas api → mobile → npm.
