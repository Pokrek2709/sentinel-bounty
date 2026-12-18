# Verdict source-proven, runtime-unconfirmed (round 322, 18 Dec 2026)

Ronde ketiga penutupan celah r320–r326 atas perintah user
("Tutup semua celah dalam beberapa ronde ke depan", 18 Dec
2026; "Tetap lanjut"). Lab lokal saja: tanpa hunting
live/submit/email/posting X/transaksi. Worktree bersih
origin/main `4a02194` (r321).

## Masalahnya

Kasus Keeper TON Connect (r319) membuktikan reachable
sequence dari source ter-pin plus PoC model lab, duplicate
check publik bersih, severity Medium menurut definisi
program — tetapi konfirmasi device terbuka, dengan falsifier
runtime eksplisit (suspensi JS tab background di device
nyata). Gerbang pre-draft r237 hanya punya `confirmed` /
`not-a-finding` / `duplicate` / `needs-evidence`: `confirmed`
melebih-lebihkan, `needs-evidence` meremehkan yang sudah
dibuktikan source. Kejujuran "source-proven, runtime
unconfirmed" hidup di prosa laporan dan kalimat draft;
tidak ada yang mekanis mencegah ringkasan berikutnya
meratakannya menjadi "confirmed", dan tidak ada kelas resmi
yang mengunci syarat masuk serta batas klaimnya. Laporan
Keeper akhirnya terkirim 18 Dec 2026 atas kata eksplisit
user terpisah — persis pola yang verdict ini formalkan.

## Verdict resminya

`Verdict: source-proven, runtime-unconfirmed` (bentuk
ternormalisasi `source-proven-runtime-unconfirmed`) di
`src/analysis/pre-draft-gate.js`, gerbang yang sama yang
menilai klaim confirmed. Syarat masuk, semuanya wajib:

1. reachable sequence ter-pin langkah demi langkah dengan
   precondition (cek r237 yang sama; pin `.tsx`/`.jsx` kini
   dikenali, bentuk file kasus Keeper);
2. PoC model lab: section lab model yang menyatakan dirinya
   model, menamai kontrol (single/serial/negatif), dan
   menyatakan hasil teramati — model tanpa kontrol ditolak;
3. duplicate check ter-scope publik (sumber + istilah
   terquote + tanggal + hasil, cek r237) dengan status
   duplikat privat dinyatakan unknown — cek publik tidak
   bisa meniadakan laporan privat;
4. ledger duplikat prior-audit r256 tetap wajib;
5. falsifier runtime eksplisit: section "Runtime falsifier"
   menamai kondisi runtime yang belum teruji dan kondisi
   bunuhnya ("if <kondisi runtime>, then klaim gugur"),
   dinyatakan untested/unconfirmed.

## Klaim yang boleh dan tidak boleh

Boleh: menyatakan sequence source terbukti, hasil model lab
beserta kontrolnya, hasil duplicate check publik, dan
severity yang dinilai menurut definisi program yang dikutip
verbatim (severity tanpa kutipan definisi program ditolak).

Tidak boleh, ditolak mekanis di teks draft: kata "confirmed"
sebagai klaim, device-verified / verified/tested/reproduced
on a device, exploitable/proven in production, dan
"submit-ready". Wajib: badan draft (bukan hanya baris
verdict) menyatakan runtime belum terkonfirmasi dan menamai
falsifier-nya. Negasi jujur tetap legal ("not confirmed",
"not tested on a device", "no device test").

Arah sebaliknya juga dikunci: draft `Verdict: confirmed`
yang mengakui runtime unconfirmed / device belum teruji /
hanya model lab ditolak dan diarahkan turun ke verdict ini.

## Semantik gerbang

Lolos syarat masuk = `gatePassed: true`, tidak pernah `ok`
atau `submitReady` (semantik r237 tidak berubah: `ok` hanya
confirmed submit-ready, jadi komposisi lama chain-dig,
claim-vs-live, evidence receipt r299, falsifier r300 tidak
bisa membaca verdict ini sebagai confirmed). Hasil membawa
`submitRequiresUserWord: true` dan alasan `blocking`:
kirim/submit tetap butuh kata eksplisit user terpisah, setiap
kali; verdict ini tidak mengotorisasi apa pun dengan
sendirinya. Komposisi finding-gate, chain-dig, dan
claim-vs-live melaporkan verdict kelas ini apa adanya,
bukan `pre-draft-incomplete`.

Standar Track C (`docs/track-c-report-standard-v1.md`)
diamendemen: section verdict ini + item checklist 14
menyebut dua jalur lolos gerbang (confirmed submit-ready;
source-proven gatePassed + kata user terpisah untuk kirim).

## Batas jujur

- Gerbang mekanis: membuktikan bukti dinyatakan dan ter-pin,
  bukan bahwa sequence/model/falsifier benar. Review manusia
  tetap memutuskan.
- Model lab bukan runtime: verdict ini tidak menaikkan
  kekuatan bukti, hanya memberi nama resmi dan batas klaim
  pada kekuatan yang sudah ada.
- Severity pada verdict ini adalah penilaian terhadap
  definisi program, bukan hasil runtime terukur; elemen
  definisi yang bergantung runtime tetap belum terbukti
  sampai falsifier teruji.
- Scan bahasa terlarang adalah pola teks: parafrase klaim
  confirmed yang menghindari kata-katanya bisa lolos scan;
  yang dikunci adalah bentuk klaim yang selama ini dipakai.
