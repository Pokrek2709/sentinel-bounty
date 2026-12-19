# r338 — Keeper Wallet reaudit clone+sweep (19 Dec 2026)

Atas otorisasi berdiri user 19 Dec 2026 clone+sweep source
publik audit bounty otomatis. Kode target lab lokal saja:
detektor membaca teks, aplikasi tidak dijalankan, tanpa
hunting produksi/akun/submit/email/X. Reaudit r318/r319.

## Pin dan sweep

tonkeeper/tonkeeper-web HEAD
`a9f6ac6a1aeca22aeeb427a5454a6a2c3e822c28` (commit
14 Dec 2026), shallow clone 19 Dec 2026. File kunci
`TonConnectSubscription.tsx` SHA-256 identik dengan clone
r318 — kode yang diaudit r318/r319 belum berubah di pin ini.

Sweep 7 detektor (ts-async-response-slot-race, secret-scan,
hardcoded-credential, insecure-crypto, insecure-transport,
dangerous-call, tainted-xss) atas 4.024 file TS/TSX/JS:
28.168 invokasi, 636 finding mentah, semua FP kelas dikenal.
Kontrol positif: detektor async-race menangkap fixture
korpus r320 (1 finding). Breakdown: insecure-transport 513
(508 namespace SVG `http://www.w3.org`, sisanya URL di
test/komentar), hardcoded-credential 63 (fixture test,
nama field/query-key, generated model), dangerous-call 51
(`exec(` regex, spawn build/desktop lokal, script rilis),
insecure-crypto 6 (`Math.random` ID migrasi/session/UI,
bukan kunci/nonce), tainted-xss 3 (sink `toString` FP;
2.562 file skipped parse-JS atas sintaks TS — batas jujur,
bukan bukti bersih), secret-scan 0.

## Detektor async-race vs pola nyata: MISS

`ts-async-response-slot-race` r320 memberi **0 finding** di
source nyata, termasuk file pola asalnya, padahal kontrol
korpus hijau. Sebab terpin: slot ditulis sebagai
`ref.current` di `useInjectedBridgeRequestsSubscription`
(reject :48, overwrite :50, dispatch `setRequest` :53,
guard throw "Request already in progress" :99), tetapi
di-resolve sebagai `injectedBridgeResponseRef.current`
di `handleClose` (:156) — ref yang sama dikembalikan hook
dan di-rename pemanggil. Detektor mengikat keempat bagian
ke nama slot yang sama, jadi alias rename lintas fungsi
ini lolos. Ini miss terdokumentasi baru (alias slot via
return value), bukan bukti pola hilang: pola r319 masih
utuh di pin ini. Perbaikan detektor (resolusi alias
`const x = useHook()` -> slot `ref`) adalah pekerjaan
ronde berikut, tidak dikerjakan diam-diam di ronde audit.

## 12 kandidat lama

Spot-check pin source clone: substansi tidak berubah.
(1) Routing TON Connect mobile masih utuh (:47-53,99,156)
— sudah dilaporkan terkirim 18 Dec 2026 atas kata user,
menunggu triage; duplikat laporan sendiri, tidak
di-draft ulang. (2) EVM opaque origin: manifest
`all_frames` + `file://*/*` masih ada, cek origin content
script :64-67 masih ada; runtime iframe sandbox belum
terverifikasi. (3) PIN mobile model, (4) walletAuthKey
plaintext (`account.ts:768`), (5) vault v1 legacy
SHA-256 decrypt-only (`cryptoService.ts:7,95`, v2 PBKDF2
600k benar), (6) popup substitution, (7) background
sender, (8) openPage (`appSdk.ts:25`), (9) deeplink
`dapp/` (`deeplinkingService.ts:362`), (10) variant
divergence, (11) signData blind signing, (12) perps key
cache — semua tetap di bawah gerbang confirmed: tanpa
PoC runtime/device, duplikat privat tak diketahui.
Duplicate-check publik 19 Dec: tidak ada duplikat publik
baru (fix signData 4.7.0 kelas berbeda, sudah dicatat
r318). Gerbang pre-draft r237: tidak ada kandidat baru
yang lolos; tidak ada draft baru, tidak ada kiriman.

## Denominator vs r318 (aturan r326)

56 sel sama: 41 tested-negative (metode naik dari review
teks r318 menjadi teks + detector-sweep r338), 15
unreachable (native-not-in-repo, backend-service,
runtime-device, external-library — sweep tidak menutup
sebab-sebab ini), 0 positif baru terkonfirmasi.
Unreachable 15/56 = 26,8% elevated (>25%): verdict
coverage-limited, remainder wajib disebut.

Verdict: honestly empty untuk temuan baru siap submit di
atas denominator 56 dengan 15 unreachable — bukan bukti
bersih. Sisa: triage laporan routing 18 Dec, konfirmasi
device dua-tab, dan perbaikan alias detektor async-race.
Recall 44/44, FP 12, suite 3.916, crossref 8/8 tidak
berubah (ronde audit, tanpa perubahan kode detektor).
