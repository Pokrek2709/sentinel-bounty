# Hunting sandbox Furlpay — r461 (29 Des 2026)

Retry mint atas kata user 28 Des 2026
17:35 WIB: "Coba lagi mint Furlpay
besok", melanjutkan otorisasi 28 Des
16:05 WIB "Hunting sandbox Furlpay,
terima risiko AI". Sandbox
/api/sandbox/* saja, rate rendah,
tanpa live key/dana nyata/tx on-chain,
tanpa email/submit/posting X, data
sandbox sendiri saja. Ronde ini
mengisi nomor r461 yang terlewat
(r459/r460 28 Des malam, r462+
menyusul sesudahnya); commit di atas
HEAD r472.

## Hasil: mint masih terblokir, kandidat 0

Bukti terukur 29 Des 2026, request
manual berjarak lewat egress proxy
platform (log teredaksi
~/workspace/bugbounty-defi/furlpay/
r461-mint.log, skrip mint_r461.py):

- Kontrol unauthenticated ~09:55 WIB:
  GET /api/sandbox/settlements tanpa
  key 401 ERR_AUTH_MISSING dengan
  requestId — auth boundary sandbox
  tetap hidup dan benar.
- GET /api/rails 503
  controls_unavailable reason
  plan_limit — backend kontrol Furlpay
  masih kena batas plan, sama seperti
  r458.
- POST /api/sandbox/keys (label
  sentinel-r461-A): 3x timeout baca
  30 dtk berturut-turut berjarak,
  key A tidak terbit; mint B tidak
  dicoba agar tidak spam.
- Satu percobaan tunggal tambahan
  11:18 WIB sesudah jeda panjang:
  503 {"error":
  "temporarily_unavailable",
  "retryAfterSeconds":30} dalam
  3,6 dtk. Mint belum pulih hampir
  19 jam sesudah r458.

Tidak ada key/secret yang terbit atau
dicetak; tidak ada file kredensial
baru. Karena key tidak pernah terbit,
uji terauntentikasi TIDAK dijalankan
dan tidak diklaim: IDOR A/B,
idempotency replay/konflik/race,
state machine KYB/quote/settlement/
deposit, amount edge, compliance
variants, webhook SHA512 vs SDK
SHA256 + replay, x402 sandbox
replay/binding. Skrip hunt_r458.py
tetap siap rerun begitu mint pulih.

Kelas availability, bukan kandidat
keamanan lolos gerbang r237; tidak
ada yang disebut confirmed (tanpa
evidence receipt + falsifier).
Drift ketersediaan vs klaim docs
quickstart makin kuat: permukaan
sandbox yang dijanjikan tidak bisa
diakses dua hari berturut-turut.

## Denominator dan skor

8 grup: 1 tested-negative (auth
unauthenticated sandbox), 1 pasif
(kontrol /api/rails), 6 unreachable
ronde ini (mint/key, customer/KYB,
quote/settlement, webhook/events
terauntentikasi, x402 sandbox,
mobile/kontrak/produksi di luar scope
ronde). Kandidat 0, bukan
honestly-empty. Skor tetap adjusted
63,25 prioritas di atas kertas, conf
payout makin rendah. List diperbarui
tanpa ✓.

Langkah berikutnya persis: mint
dicoba lagi hanya atas kata user
berikutnya (jangan retry otomatis
berkala tanpa kata); bila mint
sukses, jalankan hunt_r458.py apa
adanya. Alternatif tanpa menunggu:
target lain dari list (mis. gerbang
akun Macroscope/DZMM/Birdeye/GroveX
menunggu kata user).

Not checked: semua permukaan
terauntentikasi sandbox, duplikat
privat, pendanaan reward, aturan AI
(diterima user), produksi/mobile/
kontrak.

Metrik tidak berubah: recall 163/163,
FP 12, suite 4.160, crossref 8/8,
payout $0.
