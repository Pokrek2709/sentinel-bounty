# r333 — gotranscript.com hunting manual dua akun, honestly empty permukaan teruji

19 Des 2026 01:53–02:03 WIB, atas kata user "Gas" lalu
"Hunting gotranscript, akun kubuatkan panduannya". Dua akun
test milik user (email+password, login kartu aman/takeover),
hunting manual rate rendah tanpa scanner/fuzzer, tanpa data
user lain, tanpa pembayaran, tanpa submit/email/X. Policy
r332: scope gotranscript.com termasuk API, akun test sendiri
boleh >1, safe harbor good-faith eksplisit, reward tetap
Low $50/Medium $200/High $500/Critical $2.000, contoh High
IDOR data user lain, Critical account takeover/RCE.

## Dummy kedua akun (tanpa membayar)

- Akun A: workspace 154242, folder 589960, glossary 653
  (1 term), cart order 24077416 total $0.70 tidak dibayar,
  daftar /orders tetap kosong.
- Akun B: workspace 154246, folder 589963, glossary 654,
  cart order 24077480 tidak dibayar.

## Teruji negatif

- IDOR lintas akun dua arah: dari sesi B akses workspace/
  folder/glossary-edit/payment milik A dan sebaliknya —
  semua 404 Page Not Found; kontrol milik sendiri 200.
  ID sekuensial (workspace 154242 vs 154246 dst.) tapi
  otorisasi objek ditegakkan.
- Stored XSS: nama folder dan comment file berisi payload
  svg onload tampil ter-escape sebagai teks di daftar,
  judul, breadcrumb; tidak dieksekusi. Render comment di
  halaman order/transkrip belum terlihat (order belum
  dibayar).
- Import dari link: URL non-media ditolak ("Upload failed /
  This URL can't be downloaded"), media publik demo berhasil
  diimpor. SSRF internal tidak dicoba (batasan: known-no-
  reward import public link kecuali internal address, dan
  target internal tidak diuji atas batasan tugas).
- Auth dasar: tanpa login, workspace redirect /login;
  payment redirect /register (inkonsistensi redirect,
  info rendah, bukan temuan). GET /glossaries 405 Method
  Not Allowed.
- API token kedua akun ada dalam keadaan tersamarkan di
  /settings/api; tidak di-reveal/copy/regenerate.

## Belum teruji (denominator sisa)

API token langsung (permukaan API baru masuk scope),
order berbayar/editor transkrip/download, invite team/
role, manipulasi pembayaran/promo, reset password/2FA,
upload file lokal, render comment pasca-bayar, SSRF
internal address.

## Verdict

Honestly empty di permukaan teruji (IDOR dua arah, stored
XSS folder/comment, import URL, auth dasar) — tanpa
kandidat High/Critical, tanpa draft, tanpa submit. Bukan
klaim bersih: permukaan API langsung dan pasca-bayar belum
teruji. Skor bau r332 24 skip terbukti konsisten dengan
hasil kosong ini; plafon kecil + VAPT Sept 2025 bersih.
List bug bounty: gotranscript.com ✓ pindah ke Sudah
dikerjakan. Metrik tidak berubah: recall 44/44, FP 12,
suite 3.916 (3.911 pass/0 fail/5 skipped), crossref 8/8.
