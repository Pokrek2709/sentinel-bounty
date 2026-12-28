# IDOR Orca Scan dua akun — r467 (29 Des 2026)

Lanjutan r466 atas kata user "Lanjut"
02:10 WIB. Bukti browser 02:10–02:16 WIB:
uji cross-account A→B pada UI dan API
tanpa key tertutup. Kandidat 0, tanpa ✓,
bukan honestly-empty.

## Yang terbukti

- Kontrol positif A: login tersimpan
  muhammadfaizalazmi@gmail.com, sheet A
  6b32b0f8a20301967c430734 dengan row
  KONTROL-A-r465 terlihat dari sesi A.
  Sesi dan objek kontrol valid.
- UI cross-account: dari sesi A membuka
  URL sheet B 6b32b151b0aef67399ef01f0
  redirect ke sheet A. Tidak ada
  PENANDA-B-r465-UNIK, PenandaB465, atau
  RAHASIA-B-r465 yang terbaca. Falsifier
  lolos: akses UI A→B tertutup.
- API tanpa key terhadap sheet B:
  rows/fields/settings/users/history/
  hooks/triggers mengembalikan 401
  Unauthorized "Access denied. Check your
  API key and try again." tanpa data
  penanda.
- filters/count sheet B mengembalikan 404
  Not found tanpa data. Route mungkin
  tidak ada pada bentuk itu; ini bukan
  bukti otorisasi, hanya tanpa kebocoran.
- Write cross-account tidak dilakukan
  karena read tertutup; tidak ada dasar
  kandidat dari ronde ini.

## Yang belum teruji

- API terautentikasi dengan API key A
  terhadap sheet B (uji IDOR berkey
  sebenarnya). Aktivasi REST API free
  plan via hello@orcascan.com belum
  dijalankan.
- Write cross-account rows/settings/
  users/rename/clear.
- Export/Live Data/public entry sheet B
  via URL langsung, termasuk opt-in dan
  opt-out.
- Varian route filters/count yang benar.
- Mobile dan duplikat privat.

## Denominator dan skor

8 grup: 4 tested-negative (API unauth
r465, URL sheet A/B unauthenticated,
UI A→B redirect tanpa data, API tanpa
key sheet B 401/404 tanpa data), 2 pasif
(policy/pricing/docs/SDK), 2 unreachable/
belum teruji (API berkey + write/export/
Live Data, mobile + duplikat privat).
Kandidat 0. Skor tetap adjusted 38,0
watchlist.

Langkah berikut persis: aktivasi REST
API via hello@orcascan.com atas kata
terpisah user, lalu uji API key A
terhadap sheet B; atau tutup Orca Scan
dengan ✓ atas kata user bila sisa
permukaan dinilai tidak sepadan. Tanpa
submit/email/posting X ronde ini.

Not checked: API berkey A→B, write
cross-account, export/Live Data/public
entry B, route filters/count benar,
mobile, duplikat privat.

Metrik tidak berubah: recall 163/163, FP
12, suite 4.160, crossref 8/8, payout $0.
