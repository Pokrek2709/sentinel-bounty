# r346 — Verifikasi detektor alias di file nyata Keeper (19 Dec 2026)

Clone segar tonkeeper-web pin `a9f6ac6a` (14 Dec 2026, sama
pin r338), otorisasi berdiri clone+sweep user 19 Dec 2026.
Kode target lab lokal saja, tidak dijalankan, tanpa
hunting produksi/akun/submit/email. Laporan TON Connect
18 Dec tetap menunggu triage; ronde ini verifikasi detektor,
bukan kiriman baru.

## Hasil sweep

Detektor `ts-async-response-slot-race` (perbaikan alias
r345) atas seluruh repo: 4.024 file TS/JS, 4.024 invokasi,
0 error. Kontrol positif korpus sintetis: 1 finding.

Sweep pertama: **0 finding** — detektor masih miss file
nyata, sebab berbeda dari r338. Alias canonicalization
r345 bekerja (slot `ref.current` = `injectedBridgeResponseRef.current`
terikat), tetapi heuristik safe-shape resolve-by-id terlalu
luas: kesetaraan `.id ===` mana pun sebelum resolve di span
komponen dianggap cek id request. File nyata membandingkan
`c.wallet.id === wallet.id` di baris 86, 69 baris di atas
resolve baris 155 — tidak berhubungan, tetapi menekan
finding.

Perbaikan r346: kesetaraan id hanya menekan bila barisnya
menamai identifier request/response/payload/pending/
displayed/currentRequest. Test regresi baru (kesetaraan
wallet.id di fixture alias tetap fire); test negatif lama
resolve-by-request-id tetap diam. Detektor 26/26, suite
3.922 tes (3.917 pass/0 fail/5 skipped), recall 44/44,
FP 12 tidak berubah.

## Finding file nyata (sesudah perbaikan)

Tepat **1 finding** di seluruh repo, 0 FP:

`apps/mobile/src/app/components/TonConnectSubscription.tsx`
- reject baris 47: `ref.current.reject('Request Cancelled')`
- overwrite baris 49: `ref.current = { resolve, reject }`
- dispatch baris 52: `setRequest(request)` (tanpa await;
  baris 51 await fokus view di antaranya)
- resolve baris 155: `injectedBridgeResponseRef.current.resolve(response)`
  di `TonConnectSubscription` (handleClose), tanpa cek id
  request; slot di-null-kan baris 156.

Ini persis pola r319 yang sudah dilaporkan 18 Dec —
bukan temuan baru, dan bukan bukti device. Desktop/
extension TonConnectSubscription tidak fire (pola slot
tunggal ini khusus mobile injected bridge).

## Perbandingan

- r338: miss karena alias rename return-hook.
- r345: alias tertutup di fixture sintetis; file nyata
  belum terverifikasi.
- r346: file nyata terverifikasi sesudah mempersempit
  heuristik resolve-by-id; miss kedua yang berbeda sebab
  ditemukan dan ditutup dalam ronde yang sama.
