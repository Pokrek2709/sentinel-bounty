# Jalur sweep-teks cadangan ter-pin (round 321, 18 Dec 2026)

Ronde kedua penutupan celah r320–r326 atas perintah user
("Tutup semua celah dalam beberapa ronde ke depan", 18 Dec
2026). Lab lokal saja: tanpa hunting live/submit/email/posting
X/transaksi. Implementasi pertama ronde ini hilang karena VM
restart (worktree /tmp); ditulis ulang di worktree bersih
origin/main `61f4478` atas kata eksplisit user "Tetap lanjut"
18 Dec 2026 11:01 WIB.

## Masalahnya

Beberapa ronde mencatat pola yang sama dalam prosa: clone atau
submodule gagal execution-risk check, sweep detektor 0
invokasi, yang berjalan hanya review teks manual (r291–r297,
r314, r317, r318). Kejujuran itu hidup di kalimat laporan.
Tidak ada yang mencegah ringkasan berikutnya meratakan
"0 invokasi + review teks" menjadi "sudah di-sweep, bersih",
dan tidak ada yang mengunci byte mana yang sebenarnya dibaca
review teks — file yang di-fetch ulang sesudah review bisa
berbeda diam-diam dari yang direview.

## Jalur cadangannya

`src/analysis/text-sweep-fallback.js` + CLI
`scripts/text-sweep-fallback.cjs` (exit 0 bila coverage bisa
diklaim pada mode terklasifikasi, 1 bila 0-invokasi/invalid,
2 usage/IO). Setiap file membawa pin: path + SHA-256 yang
diharapkan, diambil dari ref sumber ter-pin; byte yang
benar-benar diperoleh di-hash dan dibandingkan sebelum
coverage apa pun dikreditkan:

- hash cocok + invokasi detektor > 0 → `sweep-penuh`;
- hash cocok + 0 invokasi + review teks tercatat →
  `sweep-teks`;
- hash cocok + tidak keduanya → `0-invokasi` (jujur: byte
  terverifikasi tapi tidak ada yang memeriksa);
- hash mismatch, atau byte tidak pernah diperoleh →
  `unreachable`, fail-closed: klaim sweep penuh atas byte yang
  tidak cocok pin mengkreditkan nol, karena byte yang di-sweep
  bukan byte yang di-pin. Invokasi/finding yang diklaim atas
  file unreachable dikeluarkan dari total, bukan ditambahkan
  diam-diam.

Klasifikasi keseluruhan adalah weakest-link atas daftar file
ter-pin: `sweep-penuh` hanya bila SETIAP file ter-pin
full-swept, `sweep-teks` hanya bila setiap file minimal
text-reviewed, selain itu `0-invokasi`. Hitungan per mode
selalu dilaporkan di samping klasifikasi, jadi label
weakest-link tidak menyembunyikan progres parsial — dan
progres parsial tidak pernah menaikkan label.

`runTextSweep` adalah pencarian cadangannya sendiri: pola
regex dari operator atas teks yang hash-nya terverifikasi
saja, hit dengan nomor baris. Hit pada file mismatch/tidak
diperoleh tidak dihitung dan tidak dikembalikan; file itu
tetap unreachable. CLI menerima byte lewat `content` inline
atau `contentFile` lokal relatif terhadap file record;
contentFile hilang = byte tidak pernah diperoleh =
unreachable, bukan error yang menutupi record.

## Integrasi coverage r308

`deriveSweepCoverageCells` menurunkan sel matriks coverage
r308 per file ter-pin × domain: sweep-penuh/sweep-teks →
tested-negative/positive (finding > 0), 0-invokasi → pending,
unreachable → unreachable dengan alasan. String method
membedakan permanen `detector-sweep (N invocations)` dari
`text-sweep-fallback (pinned text review, 0 detector
invocations)`, jadi sel text-reviewed tidak pernah bisa
menyamar jadi sel detector-swept. Evidence pin sel memuat
path + sha256 ter-pin (12 hex pertama) + sumber/ref pin.
Klaim honestly-empty dari jalur ini hanya berlaku pada
kekuatan mode terklasifikasi — label `sweep-teks` harus ikut
dalam klaimnya.

## Batas jujur

- Sweep-teks adalah pencarian pola + review tercatat, bukan
  ekuivalen detektor: tidak ada parsing, taint, atau
  cross-file reasoning. Klasifikasi tidak menaikkan kekuatan
  bukti review teks; ia hanya mencegahnya dilaporkan lebih
  kuat dari adanya.
- Pin membuktikan byte yang dibaca = byte pada ref ter-pin
  saat pin dicatat; ia tidak membuktikan ref itu sendiri
  adalah versi yang ter-deploy (itu wilayah r238
  deployed-vs-source).
- Modul ini tidak mengambil byte dari mana pun: tanpa network,
  fetch, atau kontak target. Memperoleh byte tetap di bawah
  aturan otorisasi biasa; `textReviewed` adalah klaim operator
  yang dicatat, bukan diverifikasi modul.
- Daftar file ter-pin adalah denominator-nya: file yang tidak
  masuk daftar tidak terklasifikasi sama sekali. Memilih
  daftar yang lebih kecil menaikkan klasifikasi tanpa kerja —
  denominator tetap harus di-anchor lewat r308.

## Metrik

14 tes baru (`tests/text-sweep-fallback.test.js`): pin/hash
cocok (vektor sha256 dikenal), mismatch fail-closed
unreachable dengan klaim kerja tidak dikreditkan, byte tidak
diperoleh unreachable, klasifikasi tiga mode termasuk campuran
full+teks = sweep-teks dan satu file tak tereview menarik ke
0-invokasi, 0-invokasi jujur, input tanpa pin/duplikat/kosong
throw, hit runTextSweep hanya pada file terverifikasi, sel
coverage r308 dengan method terpisah, CLI contentFile
verifikasi/mismatch/hilang dengan exit code. Recall/FP/crossref
dan suite penuh diukur ulang ronde ini; angka final di
CHANGELOG r321 dan capability report r321.
