# Hunting sandbox Furlpay — r458 (28 Des 2026)

Kata user 16:05 WIB: "Hunting sandbox
Furlpay, terima risiko AI". Hunting manual
sandbox saja (/api/sandbox/*), rate rendah,
tanpa scanner, tanpa akun/dana nyata/tx/
email/submit/posting X. Fakta docs resmi
quickstart: mint key self-serve
POST /api/sandbox/keys -> fp_test_* 24 jam
+ whsec_sbx_*, journey customer ->
simulate-kyb -> quote -> settlement
Idempotency-Key -> simulate-deposit ->
webhook HMAC-SHA512 -> events. OpenAPI
resmi mengkonfirmasi semua path itu plus
/api/sandbox/x402/simulate-settlement dan
/api/sandbox/webhooks/test.

## Hasil: terblokir di mint, kandidat 0

Hunting tidak bisa masuk permukaan
terauntentikasi ronde ini. Bukti terukur
28 Des 2026 ~16:06-16:45 WIB, request
manual berjarak, lewat egress proxy
platform:

- POST /api/sandbox/keys: 8x
  503 {"error":"temporarily_unavailable",
  "retryAfterSeconds":30}, selebihnya
  timeout baca 20-30 dtk 0 byte (total
  >15 percobaan, body label/{}//kosong,
  host furlpay.com/www/api.furlpay.com).
  Tidak ada key A/B yang berhasil di-mint;
  file sandbox-key-A/B.json mode 600 hanya
  berisi body error 503, bukan kredensial.
- Kontrol positif jalur: GET
  /docs/quickstart 200; GET tanpa key
  /api/sandbox/settlements, /events,
  /customers semua 401 ERR_AUTH_MISSING
  dengan requestId — auth boundary sandbox
  hidup dan benar untuk unauthenticated.
- GET /api/rails 503 controls_unavailable
  reason plan_limit — backend kontrol
  Furlpay sedang kena batas plan; konsisten
  dengan mint 503/timeout. Ini drift
  ketersediaan nyata vs klaim docs
  "exact sequence exercised continuously
  by automated integration tests", tetapi
  kelas availability, bukan kandidat
  keamanan lolos gerbang r237.
- GET langsung sebagian kena Cloudflare
  403 error 1010 (bot-wall egress).

Karena key tidak pernah terbit, uji
berikut TIDAK dijalankan dan tidak diklaim:
IDOR A/B customer/settlement/events,
idempotency replay/konflik/race, state
machine KYB/quote/deposit, amount edge,
compliance country variants, webhook
SHA512 vs SDK SHA256 replay, x402
simulate-settlement replay/binding.
Skrip uji lengkap siap di
~/workspace/bugbounty-defi/furlpay/
hunt_r458.py (secret tidak dicetak, log
teredaksi) untuk dijalankan ulang begitu
mint pulih — satu perintah, tanpa akun
user.

## Denominator dan skor

8 grup: 1 tested-negative (auth
unauthenticated sandbox), 1 pasif
(docs/OpenAPI), 6 unreachable ronde ini
(mint/key, customer/KYB, quote/settlement,
webhook/events terauntentikasi, x402
sandbox, mobile/kontrak/produksi di luar
scope ronde). Kandidat 0, bukan
honestly-empty. Skor tetap adjusted 63,25
prioritas di atas kertas, conf payout
makin rendah: permukaan sandbox yang
dijanjikan docs tidak bisa diakses saat
diuji, sejalan pre-seed/tanpa lisensi/
settlement gated r457.

Langkah berikutnya persis: coba lagi mint
sandbox di ronde berikut (backend
plan_limit mungkin pulih); bila mint
sukses, jalankan hunt_r458.py apa adanya.
Alternatif tanpa menunggu: Orca Scan dua
akun free plan, atau buka gerbang
Macroscope/DZMM/Birdeye.

Not checked: semua permukaan
terauntentikasi sandbox, duplikat privat,
pendanaan reward, aturan AI (diterima
user ronde ini), produksi/mobile/kontrak.

Metrik tidak berubah: recall 163/163,
FP 12, suite 4.160, crossref 8/8,
payout $0.
