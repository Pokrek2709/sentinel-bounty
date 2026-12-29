# Hunting Crypto Craft — r475 (29 Des 2026)

Kata user 13:17 WIB persis "Hunting Crypto
Craft, terima risiko safe harbor". Manual
rate sangat rendah, tanpa scanner, tanpa
akun, tanpa IDOR/email enumeration/brute
force (eksplisit out), tanpa submit/email.

## Uji unauthenticated

Kontrol positif: halaman publik Crypto
Craft dan Metals Mine termuat (fetch teks,
29 Des 13:18 WIB) — scanner, kalender,
news, forum/search terindeks publik.
Search publik ada (searchid), UGC forum
terbaca tanpa login.

Kontrol negatif/gerbang: request langsung
curl ke cryptocraft.com (home + search
marker unik) 2x 403 Cloudflare challenge
(Cf-Mitigated: challenge) — encoding
reflected XSS, header/cookie aplikasi,
open redirect tidak bisa diuji jujur dari
jalur ini; fetch teks tidak menunjukkan
encoding mentah. Tidak diulang/spam,
tidak bypass challenge.

Permukaan bernilai (stored XSS posting/
profil/signature, upload/avatar, CSRF
signifikan) butuh akun forum untuk menulis
UGC. Berhenti di gerbang akun sesuai
rencana; akun adalah langkah user.

Kandidat lolos gerbang r237: 0. Bukan
honestly-empty. Skor tetap adjusted 39,25
watchlist.

## Denominator

8 grup: 2 tested-negative terbatas
(halaman publik sibling termuat bersih,
search/forum publik terbaca), 1 pasif
(policy r474), 5 unreachable (UGC write
terauntentikasi, reflected encoding di
balik Cloudflare, upload, CSRF, duplikat
privat).

## Langkah persis user

1. Buat akun forum gratis di cryptocraft.com
   (Join/Register), email sendiri, password
   jangan lewat chat — kartu aman/takeover
   saat login di browser saya.
2. Balas "Akun Crypto Craft siap".
3. Saya uji manual rate rendah dengan akun
   itu: penanda unik di posting/profil/
   signature (stored XSS), search reflected,
   sibling 4 domain, CSRF signifikan.
   IDOR/email-enum/brute force tetap out.

Not checked: semua permukaan terauntentikasi,
reflected encoding mentah, upload/avatar,
CSRF, API/mobile, duplikat privat.

Metrik tidak berubah: recall 163/163,
FP 12, suite 4.160, crossref 8/8, payout $0.
