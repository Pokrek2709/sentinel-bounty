# r365 — Fixture race Go + detektor `go-race-patterns`

20 Dec 2026, kata user "Fixture race Go". Celah terukur r364:
race shared-state goroutine dinyatakan unmeasured (tanpa
fixture/detektor). Lab lokal saja: tanpa hunting
live/submit/email/akun, kode target hanya dibaca sebagai teks.

## Korpus fixture berlabel

`corpus/go-race/` — 12 positif + 12 negatif sintetis (bentuk
kanonik race Go, ditulis untuk ronde ini, bukan salinan kode
target; pola slot adalah analog Keeper TON Connect
r319/r320/r345), 2 per pola, manifest
`corpus/go-race/manifest.json`:

| Pola | Positif | Negatif aman |
|---|---|---|
| Slot response tunggal | pending ditimpa + resolve tanpa cek id; currentHandler ditimpa | mutex+cek id; map per-id + mutex |
| Map konkuren | map package ditulis goroutine; field map di-`++` goroutine | mutex RWMutex; sync.Map |
| Counter | var package `hits++`; field `total += 1` di goroutine | atomic.Int64; mutex |
| Closure loop var | capture `u`; capture `i, user` | shadow `u := u`; parameter goroutine |
| Channel close ganda | Stop+Shutdown close field sama; defer+eksplisit | sync.Once; single owner defer |
| WaitGroup misuse | Add di dalam goroutine; Wait sebelum Add | Add sebelum go; Add(len) di muka |

Loop-var capture hanya race pada semantik pra-Go-1.22 (atau
`GOEXPERIMENT=noloopvar`); detektor tekstual tidak melihat
direktif `go` modul — kelas FP yang dinyatakan, bukan
disembunyikan. Positif masuk `corpus/labels.json`
(65→77 label).

## Celah detektor lama terbukti

Diukur sebelum detektor dibangun, di korpus yang sama: lima
detektor generik r337 (secret-scan, hardcoded-credential,
insecure-crypto, insecure-transport, dangerous-call) dan
`go-unsafe-patterns` r364 masing-masing menangkap **0/12**
positif, 0 FP negatif. Detektor race khusus memang perlu.

## Detektor

`src/detection/go-race-patterns.js` (detektor ke-65, nyata
ke-64, Go kedua) + language gate `.go` yang sama, terdaftar
di registry + CLI `sentinel detect --detector
go-race-patterns` + kedua SKILL.md. Regex + analisis span
kurung kurawal satu file (komentar di-blank): slot
pending/current ditimpa dan di-invoke dari fungsi lain tanpa
mutex/cek id; map/counter shared (var package / field struct)
ditulis di dalam literal `go func()` tanpa mutex/atomic;
loop var tertangkap closure goroutine tanpa parameter/shadow;
channel sama di-close ≥2 situs tanpa sync.Once/CAS (nama
lokal dikelompokkan per fungsi); WaitGroup Add di dalam
goroutine atau Wait sebelum Add pertama (Wait di dalam
closure drain dikecualikan). Evidence tanpa isi literal
string, confidence `potential`.

Hasil fixture: **recall 12/12 (2/2 per pola, tepat satu
finding per file), FP 0/12 negatif**. Recall korpus total
**58/58 → 70/70**. FP harness clean-code: **12 tetap**
(118 file, 65 detektor, 7.670 invokasi; detektor race skip
118/118 via language gate).

Batas jujur (unmeasured di manifest): shared state
dideklarasikan di file lain package yang sama; goroutine
`go obj.Method()` yang memutasi receiver tanpa literal func;
akses atomic/non-atomic campuran pada word sama; deadlock
lock-ordering; Done WaitGroup berlebih (hitungan loop tak
diketahui statis); guard mutex/CAS adalah supresi level-file;
recall fixture sintetis bukan recall lapangan.

## Sweep ulang Mattermost pin r360/r364

Clone r364 masih tersedia (`server/` sparse pin
`681411d0246d083ae5eac4b472e30da5596c4be5`, 2.707 file Go,
modul `go 1.27.5`), teks saja, server tidak dijalankan
(otorisasi berdiri clone+sweep 19 Dec). Detektor race saja:
2.707 invokasi, 0 error.

- Versi naif: **47 lead** (19 non-test): chanclose 27,
  loopvar 18, waitgroup 1, map 1; slot 0, counter 0.
- Dua perbaikan umum dari triase (bukan overfit nama):
  nama channel lokal dikelompokkan per fungsi penutup
  (`tchan`/`pchan`/`done` berulang antar-fungsi adalah
  channel berbeda) + close ber-CAS-guard disupresi, dan
  Wait di dalam closure drain (`import.go`, dieksekusi
  setelah Add) dikecualikan → **35 lead** (11 non-test,
  24 test): chanclose 16, loopvar 18, map 1;
  slot/counter/waitgroup 0. Fixture tetap 12/12 + 0/12.

Triase 11 non-test, semua FP/bawah gerbang, 0 kandidat:
6 loopvar aman pada modul go1.27 (semantik per-iterasi
sejak 1.22); 4 chanclose cabang eksklusif (defer-close di
cabang if vs close di else `content_flagging.go`,
dua cabang return `websocket_reliable.go`, 2 di storetest);
1 map channel-owned (`jobs/schedulers.go` —
`nextRunTimes` hanya disentuh goroutine Start tunggal,
"not safe for concurrent use, caller synchronizes"
terdokumentasi). Lead test (24) kelas yang sama:
loopvar modul modern + chanclose cabang/lokal.
Honestly-empty r336–r337 bertahan di permukaan ini; 35 lead
adalah biaya presisi lapangan detektor baru, dicatat apa
adanya. Pola slot analog TON Connect: 0 lead di Mattermost.

## Curriculum

Fixture `tests/fixtures/capability-curriculum-r365.json`:
kelas `go` tetap **measured fixture-proven**, kini termasuk
race (26+26 fixture, recall 26/26, FP 0/26, skor formula
92→94; celah cross-file/field-recall/taint lintas fungsi
dinamai), `mobile` tetap **unmeasured** skor null.
Denominator unmeasured: api/mobile/npm; prioritas
api → mobile → npm.
