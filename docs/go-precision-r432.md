# Go precision sweep r432 — bentuk r431 di codebase nyata

Atas kata user 26 Des 2026 12:07 WIB: "Sweep presisi Go
r431". Lab lokal saja: sweep teks atas clone Mattermost yang
sudah ada dari r360 (pin 681411d0), tanpa menjalankan kode
target, tanpa hunting/submit/email/akun/X.

## Denominator

Mattermost `server/`: 1.603 file Go own-code non-test
(vendor dikecualikan), modul `go 1.27.5`. Dua detektor Go
(go-unsafe-patterns + go-race-patterns) = 3.206 invokasi
per set. Pembanding: detektor pra-r431 (007ae41) vs r431
(7634532) pada file yang sama; hit tambahan (added) adalah
bentuk baru r431, hit lama tidak diklasifikasi ulang ronde
ini. Pra-r431: 118 hit. R431: 124 hit, added 6, removed 0.

## Klasifikasi 6 hit tambahan (manual, pin file:line)

Loopvar address-capture: 3 hit, 3 FP.

- `server/channels/api4/ldap.go:185` — `mug.ID = &group.Id`,
  group elemen `[]*model.Group`-turunan; alamat field lewat
  pointer menunjuk objek heap, bukan variabel loop.
- `server/channels/app/export_converters.go:104` —
  `&member.Username` dan sejenisnya, bentuk yang sama.
- `server/channels/app/notification.go:1552` —
  `groupsMap[group.Id] = &group.Group`, group
  `*model.GroupWithSchemeAdmin`.

Regex r431 `&rangeVar\b` ikut menangkap `&rangeVar.Field`.
Di modul Go ≥1.22 bentuk ini juga aman secara semantik
per-iterasi, tetapi FP di sini lebih dasar: yang diambil
alamatnya bukan variabel loop sama sekali.

SQL helper-parameter: 3 hit, 2 FP + 1 bentuk-benar di
bawah gerbang.

- `server/channels/store/sqlstore/access_control_policy_store.go:511`
  — `Where(sq.Eq{"ID": id})` di helper `Get(ctx, id)`;
  predikat squirrel terparameterisasi by construction.
  Hit muncul karena pencarian caller `\bGet\(` menabrak
  panggilan `tx.Get(&x, sql, ...)` lain di file yang sama
  dengan argumen posisi-id berupa string SQL (tabrakan nama,
  batas yang sudah dinamai r431).
- `server/channels/store/sqlstore/property_field_store.go:151`
  — `builder.Where(sq.Eq{"GroupID": groupID})`, mekanisme
  tabrakan nama yang sama.
- `server/channels/store/storetest/settings.go:123` —
  `db.Exec(sqlCommand)` di `execAsRoot`, caller meneruskan
  `"CREATE DATABASE "+dbName` dan sejenisnya. Bentuknya
  benar (concat SQL menyeberang helper ke sink), tetapi
  kode test-only dengan dbName hasil generate internal:
  di bawah gerbang r237, bukan kandidat, tidak disubmit.

Quota TOCTOU counter: 0 hit di 1.603 file. Presisi bentuk
ini tidak terdefinisi dari sweep ini (0/0); tidak ada FP,
recall lapangan juga belum terbukti.

Presisi bentuk r431 pra-perbaikan di codebase ini:
loopvar 0/3, SQL helper 1/3 bentuk-benar (0/3 kandidat),
TOCTOU 0 hit.

## Perbaikan sempit

1. Loopvar: hanya `&rangeVar` langsung yang dihitung;
   `&rangeVar.Field` dikecualikan. Alias field struct-value
   pra-Go-1.22 tidak bisa dibedakan tekstual dari alamat
   field lewat pointer, jadi menjadi miss yang dinamai —
   ditukar dengan menghapus kelas FP 3/3 terukur.
2. SQL helper: argumen predikat builder squirrel
   (`sq.Eq{...}` dan varian perbandingan) dilewati di aliran
   helper; itu bukan query string.

Fixture negatif baru `corpus/go-field-r432/` 0 positif +
2 negatif (field-address pointer element, squirrel Eq
dengan tabrakan nama Get), dipin
`tests/go-field-r432.test.js`.

## Ukur ulang

- Sweep yang sama sesudah perbaikan: added 6 → 1
  (execAsRoot saja), removed 0; hit tambahan FP 0.
- Field recall Go tetap 14/18, FP patched 0/12
  (tests/go-field-recall.test.js), fixture r431 6/6 + 0/8.
- Recall korpus 160/160, FP clean-code 12 tetap
  (118 file/68 detektor/8.024 invokasi).
- Suite 4.156 (4.151 pass/0 fail/5 skipped, +1 tes),
  crossref 8/8.

## Batas jujur

Satu codebase, satu pin, file non-test saja; presisi di
codebase Go lain (terutama modul pra-1.22, pemakai
strings.Builder SQL, dan kode quota/limit) belum terukur.
Hit lama pra-r431 (118) tidak diklasifikasi ulang ronde
ini. TOCTOU tetap tanpa bukti lapangan dua arah. Tabrakan
nama caller satu file tetap ada untuk bentuk SQL/SSRF
selain predikat squirrel yang kini dilewati.
