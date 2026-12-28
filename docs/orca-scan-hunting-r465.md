# Hunting Orca Scan dua akun — r465 (29 Des 2026)

Kata user 01:45 WIB "Hunting Orca Scan dua
akun". Kata hunting diberikan, tetapi belum
ada login tersimpan dan belum ada catatan dua
akun free plan sudah dibuat user. Pembuatan
akun langkah user; ronde ini: policy
diverifikasi ulang persis, hunting manual
terbatas permukaan unauthenticated/publik,
docs/SDK API publik dipetakan, rencana uji
dua akun disiapkan persis. Tanpa akun baru,
tanpa data pengguna lain, tanpa scanner
agresif, tanpa email/submit/posting X.
Kandidat 0, tanpa ✓, bukan honestly-empty.

## Policy terverifikasi ulang

orcascan.com/legal/bug-bounty-29af0c2c
(URL tanpa sufiks hash 404; halaman resmi
yang hidup memakai sufiks), dibaca 29 Des
2026, sama dengan r456: Critical $500–2.000
(account takeover/RCE/major data exposure),
High $400–1.000 (privilege escalation/
serious authorisation bypass), Medium
$200–500, Low $100–200, payout Wise tanpa
minimum, fee transfer ditanggung, ID/pajak
mungkin diminta. Scope: web app + fitur
terauntentikasi, app iOS/Android resmi,
REST API publik, backend publik yang mereka
operasikan. Out: pihak ketiga, social
engineering/phishing, brute force/credential
guessing, ganggu performa/downtime, akses
data pelanggan nyata. Safe harbour eksplisit
bila ikut aturan, tanpa tindakan hukum.
Automated tools boleh selama tidak merusak
performa/DoS. Dua akun cross-account
eksplisit boleh asal milik sendiri + data
uji sendiri. Free plan boleh, tanpa kartu.
REST API tanpa subscription: email
hello@orcascan.com verifikasi identitas,
lalu API diaktifkan di akun test. Submit
form resmi (Typeform) dari halaman policy,
ack target 72 jam, disclosure hanya setelah
fix/izin tertulis. AI/fee/deposit/rate
limit angka tidak dinyatakan.

Drift pricing: halaman pricing resmi
menempatkan Rest API, Live Data URL,
WebHook In/Out, Lookup/Validation URL hanya
di Business $99/bln ke atas; Free $0
selamanya 1 user/1 sheet/100 rows/7 hari
revision history, hanya Barcode Image +
Parser API. Jadi permukaan API bernilai
gratis bergantung aktivasi manual via
hello@orcascan.com sesuai FAQ policy —
langkah itu belum dijalankan, dan apakah
aktivasi diberikan ke free plan belum
terbukti. Web app free tetap terjangkau
tanpa itu.

## Hunting unauthenticated terbatas

±14 request manual rate rendah, ID sheet
palsu buatan sendiri, tanpa kredensial
orang lain:

- GET api.orcascan.com/v1/ping tanpa auth
  dan dengan Bearer palsu: 401 "Invalid API
  key" — kontrol positif auth API hidup.
- GET /v1/sheets tanpa auth: 401 sama.
- GET /v1/sheets/{id-palsu}/rows, /settings,
  /users, /hooks, /fields, /history,
  /rows/count tanpa auth: semua 404 "The
  requested URL was not found", bukan 401.
  Artinya lookup sheet mendahului cek auth
  atau route disembunyikan untuk sheet tak
  dikenal — tidak bisa dibedakan tanpa sheet
  nyata milik sendiri. Bukan kandidat:
  tidak ada data bocor, ID palsu memang
  tidak ada. Falsifier/uji lanjutan: sheet
  penanda akun B nyata, request akun A dan
  tanpa auth harus 401/403/404 tanpa isi.
- Live Data URL pola resmi
  api.orcascan.com/sheets/{id}.json dengan
  ID palsu: 404 kosong. Fitur ini opt-in
  per sheet ("Allow public URL access",
  mati default menurut docs pihak ketiga
  Hornbill + guide resmi), akses dikontrol
  sheet ID saja tanpa auth bila diaktifkan
  pemilik — by design, bukan temuan, kecuali
  terbukti aktif tanpa opt-in atau ID mudah
  ditebak; keduanya butuh akun sendiri.
- cloud.orcascan.com (web app) 200, header
  X-Frame-Options SAMEORIGIN, nosniff,
  HSTS; orcascan.com HSTS. security.txt
  404. Tidak ada observasi lolos gerbang.

## Peta API dari SDK resmi

Clone lab ~/workspace/bugbounty-defi/
orca-scan/lab/orca-scan-node pin 0c75017,
plain-read saja (tidak di-build/test/import,
detektor 0): index.js 1.139 baris, endpoint
default https://api.orcascan.com/v1, auth
Bearer API key (index.js:27-31). Objek:
sheets (list/create/clear/rename/delete,
_id, isOwner/canAdmin/canUpdate/canDelete/
canExport), settings per sheet (termasuk
allowPublicExport/publicExportUrl,
allowPublicEntry, webHookInUrl, secret,
itemLinkPin, qrFormPin — field sensitif
bila bocor lintas akun), rows (list/get/
add/updateOne/updateMany/deleteOne/
deleteMany/count), fields, history sheet +
row, users per sheet (add/update/remove,
canUpdate), hooks + hook-events, triggers,
filters. Semua path berpola
/sheets/{sheetId}/... — permukaan IDOR
klasik: otorisasi per sheetId dan per
rowId/fieldKey/userId/hookId/triggerId/
filterId di bawahnya.

Duplicate-check publik: tidak ditemukan
write-up/CVE Orca Scan; bugbounty.fyi
mencatat program sejak 15 Nov 2026 tanpa
perubahan, NVD tanpa CVE cocok. Duplikat
privat tidak terlihat.

## Rencana uji dua akun persis

Penanda akun B (dibuat user, lihat langkah
di bawah): 1 sheet "PENANDA-B-r465" berisi
1 row barcode unik + nilai penanda unik,
1 field kustom, settings dicatat (public
export/entry MATI), bila API aktif: API key
B. Akun A: sheet sendiri sebagai kontrol
positif (A bisa baca sheet A = 200).

Urutan uji manual rate rendah, A menyerang
objek B, tiap langkah catat status + isi:
1. Read: GET rows, rows/{rowId}, fields,
   settings, users, history, hooks,
   triggers, filters, rows/count sheet B
   dengan sesi/API key A; ulangi tanpa auth.
   Lolos hanya bila 401/403/404 tanpa data
   penanda.
2. Write: POST rows, PUT rows/{rowId},
   PUT settings (allowPublicExport true),
   POST users (undang A), PUT rename,
   PUT clear sheet B sebagai A. Verifikasi
   dari akun B tidak berubah.
3. Sub-objek silang: rowId B di sheet A dan
   sebaliknya; fieldKey/hookId/triggerId/
   filterId B di bawah sheet A.
4. Live Data URL sheet B sebelum opt-in
   (harus 404), sesudah B opt-in lalu opt-out
   (harus mati lagi); public entry URL sama.
5. Web app: URL sheet B dibuka sesi A;
   export/download sheet B sebagai A;
   peran canUpdate tanpa canAdmin/canExport
   bila B mengundang A read-only.
Falsifier tiap kandidat: respons tanpa data
penanda, perubahan tidak persisten di B,
atau akses ternyata karena undangan/publik
opt-in. Kandidat hanya lolos gerbang r237
dengan bukti penanda B terbaca/berubah oleh
A + duplicate-check + verdict; severity
dikutip policy (IDOR read sheet orang lain
= Medium/High tergantung sensitivitas,
write/settings/users = High, takeover =
Critical).

## Langkah akun user seminimal mungkin

1. Buka https://cloud.orcascan.com/#register
   (link resmi dari homepage), buat akun A
   dan B dengan dua email berbeda, plan
   Free $0, tanpa kartu. Verifikasi email
   bila diminta.
2. Kirim balik hanya kedua email. Password
   jangan di chat — via kartu aman/browser
   takeover saat sesi hunting.
3. Opsional tapi menentukan permukaan API:
   email hello@orcascan.com dari salah satu
   akun minta aktivasi REST API akun test
   untuk bug bounty sesuai FAQ policy.
   Agent tidak mengirim email ini tanpa kata
   terpisah.
Sesudah itu kata "Lanjut hunting Orca Scan"
cukup; penanda B dan uji di atas jalan
manual.

## Denominator dan skor

8 grup: 2 tested-negative (API unauth
401/404, header web app), 2 pasif (policy/
pricing/docs/SDK), 4 unreachable (web app
terauntentikasi dua akun, REST API
terauntentikasi/API key, mobile iOS/Android,
duplikat privat). Kandidat 0. Skor tetap
adjusted 38,0 watchlist: policy bersih dan
cross-account eksplisit menaikkan
keterjangkauan, plafon $2.000 dan gerbang
aktivasi API manual menahan.

Not checked: semua permukaan
terauntentikasi, aktivasi API free plan
aktual, mobile, Live Data URL opt-in
aktual, duplikat privat, pendanaan reward.

Metrik tidak berubah: recall 163/163, FP
12, suite 4.160, crossref 8/8, payout $0.
