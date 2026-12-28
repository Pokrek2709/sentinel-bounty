# Audit Suite Trezor penuh — r471 (29 Des 2026)

Atas kata user 02:28 WIB "Audit Suite
Trezor penuh". Kandidat lolos gerbang
r237: 0, tanpa ✓, bukan honestly-empty,
audit penuh BELUM tuntas: ekspansi clone
sparse lab (pin 59beb85, connect +
connect-web saja) ke Suite penuh
terparkir execution-risk — pemrosesan
clone/checkout source target dapat
menjalankan kode lewat hooks/filter,
sehingga ronde ini hanya plain-read teks
slice yang sudah ada + dokumentasi resmi
publik. Tanpa build/test/import/git di
dalam lab, tanpa device fisik/modal/
hunting live/akun/submit/email/posting X.
Invokasi detektor 0.

## Yang terbaca ronde ini

- Slice connect/connect-web plain-read
  ulang (28 file TS/TSX): bootstrap
  origin/source persis, origin "null"
  ditolak, forwarding hanya ownerOrigin
  persis, postMessage bukan "*"
  (bootstrap.ts:183,205-231,331-401).
  Grep dangerouslySetInnerHTML/innerHTML/
  document.write/eval/new Function:
  0 hit non-test. Konsisten r470.
- getWeakRandomId dipakai channelId
  popup (web.ts:19,27, 16 char) dan
  iframeId (iframe.ts:26, 8 char).
  Pencarian publik: helper ini memang
  weak/Math.random dan dipakai untuk
  korelasi, bukan batas otorisasi;
  channel BroadcastChannel same-origin.
  Observasi bawah gerbang, falsifier:
  bukti channelId menjadi kredensial
  otorisasi lintas origin — tidak ada.
- Update desktop (docs resmi): electron-
  updater + verifikasi tanda tangan file
  unduhan terhadap SL signing key bawaan
  build; update ke build dev non-codesign
  ditolak, signature verification hard
  requirement. Flag --updater-url custom
  ada untuk dev/mock; apakah flag itu
  aktif di build produksi codesign belum
  terverifikasi dari source — hipotesis
  belum teruji, bukan kandidat.
- Storage/metadata (docs resmi): label
  metadata terenkripsi AES-256-GCM,
  master key dari device; Suite Sync
  Evolu E2E encrypted, ownerSecret
  SLIP-21 dari device, delegated identity
  private key P-256 disimpan Suite per
  device dan dapat menandatangani proof
  pelepasan owner secret ke device.
  Cara penyimpanan lokal kunci delegasi
  itu (platform encryption atau plaintext
  user-data) belum terverifikasi dari
  source Suite penuh — permukaan prioritas
  audit lanjutan, bukan kandidat.
- Deep link/QR: docs/issue publik
  menunjukkan coin-protocol URI dan
  Connect deeplink method/params/callback;
  parser transfer-uri baru sedang
  dikerjakan upstream. Source parser dan
  handler desktop/mobile belum terbaca
  karena di luar sparse checkout.
- Duplicate-check publik: disclosure
  Suite terbaru yang ditemukan kelas
  firmware/chip fisik dan popup-origin
  lama (sudah fixed, r470); tidak ada
  write-up publik baru untuk update/
  storage/deeplink Suite yang cocok
  dengan observasi di atas.

## Denominator dan skor

8 grup: 2 tested-negative source
(bootstrap origin/forwarding, pola
XSS/eval Connect), 2 pasif (docs update/
storage + duplicate publik), 4
unreachable/terparkir (Suite desktop/
mobile source penuh + update flag
produksi, deep link/QR/import parser,
storage lokal delegated key + signing
flow invariant, firmware/emulator +
duplikat privat).

Skor tetap adjusted 32,0 watchlist
rendah, conf 0,60. Plafon Suite $20.000;
host-side dinilai lebih rendah, laporan
LLM/scanner belum terverifikasi ditutup,
submit butuh PoC demonstrated.

Langkah berikutnya persis: kata lanjut
eksplisit user untuk ekspansi clone/
checkout Suite penuh di lab lokal
(plain-read/sweep saja), lalu audit
prioritas: penyimpanan delegated
identity key, --updater-url di build
codesign, parser transfer-uri/deeplink,
address validation + signing invariant.
Atau parkir dan lanjut antrean skor
lebih tinggi (GroveX 39,25, Birdeye
44,0, Gladia 44,5).

Not checked: Suite desktop/mobile source
penuh, update mechanism source, deep
link/QR/import, storage lokal, crypto/
address validation, signing flow,
firmware/emulator, duplikat privat.

Metrik tidak berubah: recall 163/163, FP
12, suite 4.160, crossref 8/8, payout $0.
