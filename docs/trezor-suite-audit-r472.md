# Audit Suite Trezor penuh — r472 (29 Des 2026)

Atas kata user 02:34 WIB persis "Tetap
lanjutkan ekspansi clone Suite Trezor
terparkir" — persetujuan eksplisit
memproses kelompok execution-risk
ekspansi clone/checkout Suite penuh di
lab lokal sampai audit selesai.
Kandidat lolos gerbang r237: 0, tanpa ✓,
bukan honestly-empty. Kode target hanya
lab lokal plain-read, tanpa build/test/
import/install dependency, tanpa device
fisik/modal/hunting live/akun/submit/
email/posting X. Invokasi detektor 0.

## Ekspansi clone

Lab sparse pin 59beb85 (connect +
connect-web) diekspansi checkout ke
packages suite/suite-storage/connect/
connect-core/utils/urls/env-utils/
node-utils + suite, suite-app,
suite-common, suite-native,
suite-native-app, scripts, docs:
282 MB, 9.077 file TS/TSX ter-checkout.
Hooks dimatikan (core.hooksPath=/dev/null),
LFS smudge dilewati.

## Prioritas r471 — hasil audit

- Delegated identity key Suite Sync:
  disimpan hanya terenkripsi platform.
  saveDelegatedIdentityKey mengenkripsi
  via platformEncryption sebelum dispatch
  ke persistentDeviceData; bila enkripsi
  tidak tersedia kunci TIDAK disimpan
  (null, fail-closed, device wajib
  terhubung); decrypt gagal menghapus
  simpanan (loadDelegatedIdentityKeyFromState).
  Desktop: Electron safeStorage di main
  process; backend Linux 'basic_text'
  (plaintext) ditolak eksplisit
  (safeStorage.ts:13-33), decrypt dibatasi
  validasi nilai Suite dikenal agar bukan
  decrypt oracle bebas. Bukan kandidat;
  falsifier plaintext di user-data gugur.
- --updater-url build codesign: flag aktif
  di produksi tetapi terkurung.
  parseCustomFeedURL hanya menerima
  localhost (semua protokol, tanggung
  jawab user eksplisit) atau domain remote
  allowlist trezor.io/sldev.cz via HTTPS;
  selain itu fallback feed default
  data.trezor.io. Verifikasi file update
  wajib OpenPGP terhadap APP_PUBKEY
  bawaan build (update-checker.ts,
  auto-updater.ts:37-133); APP_PUBKEY
  undefined menghentikan modul.
  autoDownload=false. Bukan kandidat;
  falsifier feed arbitrer/file tak
  bertanda tangan gugur.
- Parser transfer-uri/deeplink/QR:
  parseTransferUri memvalidasi URL +
  scheme dikenal sebelum dispatch.
  BIP-321 menolak parameter tunggal
  duplikat, amount hanya bila parseFloat
  > 0. ERC-681 alamat regex 0x40hex,
  chainId digit + network dikenal wajib,
  fungsi selain transfer ditolak, plain
  ETH dengan query extraneous ditolak,
  uint256 digit saja. Handler hanya
  menyimpan form + toast, tanpa signing
  otomatis. Deeplink desktop: spasi/quote
  mentah memicu alert + exit(1) sebelum
  switch Electron diproses (protocol.ts).
  Observasi bawah gerbang: alamat
  BIP-321 tidak divalidasi parser (validasi
  di send-form), amount string mentah
  diteruskan ke form. Bukan kandidat.
- Storage/metadata, address, signing:
  grep dangerouslySetInnerHTML/
  document.write/new Function di suite/
  suite-common/suite-native/connect-core/
  utils: 0 hit non-test. Address validator
  terpusat suite-common/address +
  networks/createAddressValidator.
  Signing tetap konfirmasi device;
  invariant host-side yang dapat
  didemonstrasikan tanpa device tidak
  ditemukan ronde ini.
- Duplicate-check publik: docs resmi
  Suite Sync + desktop updates konsisten
  dengan source; disclosure Suite publik
  terbaru kelas firmware/biometric/EIP-712
  lama, tidak ada write-up cocok untuk
  observasi di atas.

Slice prioritas r471 honestly-empty pada
pola yang dibaca; program tidak.

## Denominator dan skor

8 grup: 5 tested-negative source
(delegated key storage, updater feed +
signature, transfer-uri/deeplink parser,
pola XSS/eval Suite, bootstrap Connect
r470), 1 pasif (duplicate publik),
2 unreachable (firmware/emulator device
test + device fisik bermodal, Blockbook/
backend + trezor.io hidup + duplikat
privat).

Skor tetap adjusted 32,0 watchlist
rendah, conf 0,60. Plafon Suite $20.000;
host-side dinilai lebih rendah, laporan
LLM/scanner belum terverifikasi ditutup,
submit butuh PoC demonstrated.

Langkah berikutnya persis: parkir Trezor
dan lanjut antrean skor lebih tinggi
(GroveX 39,25, Birdeye 44,0, Gladia
44,5), atau firmware invariant source
atas kata user. Tutup dengan ✓ hanya
atas kata user.

Not checked: firmware/emulator, device
fisik, Blockbook/backend hidup,
trezor.io hidup, mobile runtime,
duplikat privat.

Metrik tidak berubah: recall 163/163, FP
12, suite 4.160, crossref 8/8, payout $0.
