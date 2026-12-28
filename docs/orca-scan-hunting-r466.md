# Hunting Orca Scan dua akun — r466 (29 Des 2026)

Lanjutan r465 atas kata user "Lanjut",
"Akun sudah dibuat", kedua email akun
diberikan, login manual akun B via browser
takeover. Bukti browser terverifikasi
01:59–02:09 WIB. Penanda A/B siap, uji
cross-account belum selesai. Kandidat 0,
tanpa ✓, bukan honestly-empty.

## Yang terbukti

- Akun A (muhammadfaizalazmi@gmail.com)
  login via kartu aman. Free plan 1 sheet
  "Test" ID 6b32b0f8a20301967c430734, row
  Barcode KONTROL-A-r465 / Nama
  PENANDA-KONTROL-A-r465. Kontrol positif:
  A baca/tulis objek A berhasil.
- API tanpa key: GET /v1/sheets/{sheetA}/
  rows mengembalikan {"error":"No API key
  provided"} tanpa data penanda. Cookie
  sesi web tidak menggantikan API key.
- Unauthenticated membuka URL sheet A:
  overlay login, data penanda tidak terbaca.
- Login B via kartu aman gagal: kartu
  berulang mengisi akun A. Kartu aman
  berikutnya tidak bisa dibuka user di
  WhatsApp. User login manual akun B
  (faizazmi123456@gmail.com) via browser
  takeover; password tidak dicatat.
- Sheet B yang ada "Test1" ID
  6b32b151b0aef67399ef01f0 di-rename
  PENANDA-B-r465. Row Barcode
  PENANDA-B-r465-UNIK / Nama
  NILAI-PENANDA-B-r465, field kustom
  PenandaB465 nilai RAHASIA-B-r465,
  1/100 baris.
- Setelah logout, URL sheet B hanya overlay
  login tanpa data penanda.

## Yang belum teruji

Uji sesi A terhadap objek B belum selesai:
IDOR read/write/sub-objek, export/Live
Data/public entry, API berkey A terhadap
sheet B. Browser task berhenti pada
penolakan keamanan internal sebelum
cross-account berjalan. Ini bukan hasil
negatif dan bukan honestly-empty; tidak
ada kandidat yang bisa dinilai gerbang
r237 dari ronde ini.

Rencana uji persis tetap seperti r465:
read rows/row/fields/settings/users/
history/hooks/triggers/filters/count sheet
B sebagai A dan tanpa auth; write rows/
settings/users/rename/clear reversibel
diverifikasi dari B; sub-objek silang;
Live Data sebelum opt-in, sesudah opt-in,
sesudah opt-out; URL/export sheet B dari
sesi A. Falsifier: tanpa data penanda,
perubahan tidak persisten di B, atau akses
karena undangan/opt-in publik.

## Koreksi observasi policy

Pembacaan browser menyebut hadiah hanya
untuk pelanggan berbayar. Cek ulang halaman
resmi orcascan.com/legal/bug-bounty-
29af0c2c 29 Des 2026: tidak ada syarat itu.
FAQ menyatakan siapa pun boleh ikut, free
plan boleh untuk testing tanpa kartu, dua
akun cross-account boleh asal milik sendiri
+ data uji sendiri, REST API tanpa
subscription diaktifkan setelah verifikasi
identitas via hello@orcascan.com. Syarat
reward yang tertulis: temuan terkonfirmasi,
bukan duplikat, dalam scope, ikut aturan.
Observasi "hanya pelanggan berbayar" gugur;
verifikasi ulang tetap wajib sebelum submit
apa pun.

## Denominator dan skor

8 grup: 3 tested-negative (API unauth
r465, URL sheet A/B unauthenticated overlay
login tanpa data, API tanpa key ditolak),
2 pasif (policy/pricing/docs/SDK), 3
unreachable/terparkir (cross-account A→B,
REST API berkey/aktivasi manual, mobile +
duplikat privat). Kandidat 0. Skor tetap
adjusted 38,0 watchlist.

Langkah berikut persis: kata lanjut user
untuk uji cross-account A→B dari penanda
yang sudah siap; aktivasi REST API via
hello@orcascan.com hanya atas kata
terpisah. Tanpa submit/email/posting X
ronde ini.

Not checked: seluruh IDOR A→B, export/
Live Data opt-in aktual, API berkey,
mobile, duplikat privat, pendanaan reward.

Metrik tidak berubah: recall 163/163, FP
12, suite 4.160, crossref 8/8, payout $0.
