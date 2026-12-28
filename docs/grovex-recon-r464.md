# Recon GroveX — r464 (28 Des 2026)

Kata user 21:53 WIB. Recon, bukan hunting
hidup: program resmi diverifikasi ulang,
source API publik di-clone ke lab lokal
(otorisasi berdiri clone+sweep 19 Des) dan
dibaca manual. Tanpa akun, tanpa request
hunting ke web/API produksi, tanpa
email/submit/posting X. Kode target hanya
plain-read, tidak di-build/test/import,
invokasi detektor Sentinel 0.

## Program terverifikasi ulang — drift kanal

grovex.io/bug-bounty resmi, dibaca 28 Des
2026: Critical s/d $5.000, High
$1.000–3.000, Medium $250–1.000, Low
$50–250, submit support@grovex.io. Scope
grovex.io + www, API publik/terauntentikasi,
WebSocket resmi, app Android/iOS,
auth/2FA/recovery, withdrawal/API-key.
Safe harbour eksplisit good-faith, akun
sendiri, jangan gerakkan dana orang lain,
tanpa perubahan persisten produksi.
Larangan: DoS, destruktif, social
engineering, credential stuffing, spam,
pihak ketiga, disclosure sebelum remediasi.
Respons target ack 2 hari kerja, triase 5,
severity 10, keputusan reward 15 hari kerja
sesudah validasi. Statistik resmi: 100
submission HackenProof ($350 dibayar),
~30 laporan kanal lain ($25.000+ dibayar),
Hall of Fame kosong. AI/automated/KYC/fee/
deposit/payout method tidak dinyatakan.

Drift kanal nyata: program HackenProof
"GroveX Web & Mobile" yang dirujuk statistik
itu sendiri berstatus paused (salinan
bugbounty.fyi 27 Des 2026 dari
hackenproof.com), Critical s/d $1.500 dan
High s/d $300 saja, scope grovex.io +
*.grovex.io + app, dan aturannya mewajibkan
lapor maks 24 jam eksklusif lewat
hackenproof.com. Halaman self-hosted tidak
menyebut HackenProof sama sekali dan
mengarahkan ke email. Kanal submit yang
mengikat dan plafon yang berlaku ambigu —
risiko duplikat/penolakan kanal bila
hunting lanjut tanpa klarifikasi.

## Gerbang akun/KYC

Halaman resmi pembuatan akun: email +
password + verifikasi email, gratis, 2FA
dianjurkan sebelum deposit. Aktivitas
crypto-to-crypto yang eligible "may not
require KYC by default", tetapi GroveX
dapat meminta verifikasi identitas kapan
saja untuk keamanan/compliance/withdrawal
review. Restricted Jurisdictions resmi
(update 15 Sep 2026): AS dan Australia
tidak dilayani; Indonesia tidak disebut
terlarang. Jadi dua akun email gratis untuk
uji auth/IDOR/API-key tanpa deposit layak
tanpa modal; permukaan withdrawal bernilai
butuh dana sendiri = bermodal, di-skip
sesuai aturan user kecuali logika
zero-balance.

## Source API publik

Clone lab ~/workspace/bugbounty-defi/
grovex/lab/grovexfile pin 3ea637e: hanya
dokumentasi API (api_doc_en.md 1.581 baris)
+ demo.txt, bukan source aplikasi.
REST openapi.grovex.io, WS
ws.grovex.io/kline-api/ws, rate limit
6 req/2 dtk. Signing spot: parameter
diurutkan, digabung keyvalue, secret
ditempel, MD5 (api_doc_en.md:99-109).
Dokumen yang sama juga memuat skema
ACCESS-KEY/ACCESS-SIGN base64/
ACCESS-TIMESTAMP jendela 30 dtk
(baris 86-88, 165) — dua skema auth
bertentangan dalam satu dokumen resmi,
halaman grovex.io/api mengakuinya.
Endpoint privat termasuk create/cancel
order, account, all_order/all_trade,
order_info, dan user_balance_info
(baris 1066) yang menerima uid/
mobile_number/email target lain dengan
kode error "Users do not have query
privileges" — hipotesis IDOR/privilege
untuk hunting, belum teruji.

Observasi bawah gerbang r237, bukan
kandidat: (1) MD5 dengan secret ditempel
dan tanpa nonce terdokumentasi — replay
dalam jendela timestamp spot yang tidak
dinyatakan; falsifier: server dapat
menolak time basi/duplikat. (2) demo.txt
repo resmi berisi nilai mirip kredensial
api_key/sign/time pada contoh curl/Java/
PHP/Python/Go — tidak dipakai dan tidak
diuji ronde ini; dapat berupa contoh mati,
dan mengujinya berarti memakai kredensial
yang mungkin milik orang lain. (3) Contoh
Python demo menunjuk host asing
"openapi,momoex,com" — drift copy-paste
template exchange lain. Duplicate-check
publik: tidak ditemukan write-up/Hall of
Fame peneliti GroveX; 100 submission
HackenProof privat tidak terlihat.

## Denominator dan skor

8 grup: 2 tested-negative source/dokumen
(API docs signing/endpoint, demo), 2 pasif
(program/terms/akun resmi), 4 unreachable
(web/auth hidup, API privat/withdrawal,
mobile Android/iOS, duplikat privat).
Kandidat 0, bukan honestly-empty. Skor
naik tipis 38,25 → adjusted 39,25
(raw 28, conf 0,55, watchlist) karena
drift kanal/auth terkonfirmasi; plafon
efektif mungkin $1.500 bila kanal
HackenProof yang mengikat.

## Langkah berikutnya persis

Hunting butuh: (1) kata "Hunting GroveX",
(2) terima risiko AI unstated + ambigu
kanal submit, (3) user membuat dua akun
email gratis sendiri + 2FA, tanpa deposit.
Uji manual rate rendah: IDOR antar-akun,
user_balance_info privilege, API-key
scope/replay timestamp, 2FA/recovery,
WebSocket auth. Withdrawal berdana
di-skip bermodal. Alternatif: hunting
Orca Scan dua akun, retry mint Furlpay
r461 besok 09:52 WIB.

Not checked: web/API/mobile hidup, akun
aktual, KYC/withdrawal aktual, nilai
demo.txt valid atau tidak, duplikat
privat HackenProof, pendanaan reward.

Metrik tidak berubah: recall 163/163,
FP 12, suite 4.160, crossref 8/8,
payout $0.
