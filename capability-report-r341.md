# r341 — NoirWallet reaudit clone+sweep (19 Dec 2026)

Atas otorisasi berdiri user clone+sweep source publik audit
bounty. Lab lokal saja: detektor membaca teks, kode target
tidak dijalankan/diinstall, tanpa hunting/akun/submit/email/X.
Submit HackenProof berfee $5/KYC/reputasi tidak dilakukan.
Reaudit r295 (17 Dec, clone gagal execution-risk, sweep
0 invokasi; ronde ini menutup celah itu).

## Pin (clone shallow segar 19 Dec 2026)

- noir-wallet `fea3a8a7f4ae7cdaa71ddf6ea3b11abbfa38b65f`
  (18 Dec 2026, prepare release 2.3.0; r295 `20977d8`) —
  ekstensi + `packages/sdk`.
- zcash-wallet-wasm `55b62bd485cc023d23b9ec2537b601e4a5b5218e`
  (18 Dec 2026; r295 `eec741e`). Lock ekstensi
  `scripts/zcash-wasm-source.lock.json` menunjuk source
  `c01da7a0` + SHA-256 artefak — bukan pin HEAD wasm,
  korespondensi deployed tetap remainder.
- zcash-wallet-adapter `785fd3f4eb8e22212a227674e4cc9c666f01a36b`
  (16 Dec 2026, identik r295).
- noir-wallet-sdk legacy `5018e18f306d2bd2cd27111eae16aab67f8370ee`
  (26 Oct 2026, archived).

## Sweep

13 detektor TS/JS (secret-scan, hardcoded-credential,
insecure-crypto, insecure-transport, dangerous-call,
tainted-xss/ssrf/prototype-pollution/deserialize/
command-execution/open-redirect/redos,
ts-async-response-slot-race) atas 1.333 file ekstensi
1.273 + SDK 24 + adapter 28 + legacy 8, dan 8 detektor
(5 Rust + secret/credential/transport) atas 62 file Rust
own-code WASM (`src/` 48 + `crates/` 14, vendored
librustzcash di luar set): **17.825 invokasi, 461 finding
mentah, semua FP/kelas dikenal; SDK/adapter/legacy
0 finding**. Taint-detektor: 906 file TS skipped parse-JS
per detektor (6.342 skipped total) — batas jujur, bukan
bukti bersih. Breakdown: rust-unwrap-expect 315
(expect/unwrap, mayoritas test/invariant; panic = DoS
lokal, bukan kebocoran kunci), dangerous-call 54
(`RegExp.exec(`), hardcoded-credential 34 (field
token/password, nilai enum), rust-unchecked-arithmetic 30
(indeks array), tainted-prototype-pollution 14 (spread
objek internal + glue WASM generated), insecure-crypto 6
(Math.random ID/jitter/backoff, bukan kunci/nonce),
tainted-ssrf 6 (fetch ikon token/pinned-wasm/glue),
insecure-transport 2 (komentar glue + TermsOfUse),
secret-scan 0, async-race 0.

## Review manual seed/key/storage/bridge/origin

- Seed/vault: Argon2id vault multichain ada
  (`raw-wallet-engine.ts:279-330`), tetapi envelope legacy
  PBKDF2-100k SHA-256 masih hidup dan masih menulis seed
  phrase (`secure-storage.ts:33-48,saveEncrypted` →
  chrome.storage.local; `zcash-wallet-runtime.ts:1794`
  saveWalletSeedPhrase) — persis F1 publik 18 Nov,
  duplikat, bukan kandidat baru. Credential-envelope
  authentication juga PBKDF2 100k
  (`credential-envelope-authentication.ts:13`).
- Storage/session: `chrome.storage.local/session`
  setAccessLevel TRUSTED_CONTEXTS
  (`background/index.ts:2413-2414`), sesi kredensial di
  storage.session, session_password/key_material dibersihkan
  (`secure-storage.ts:357`). DB Zcash persist ke IndexedDB
  via `core.persistDb` (`zcash-wallet-runtime.ts:1352-1370`)
  — kelas F4 publik (DB/UFVK tak terenkripsi), duplikat.
- Bridge/origin: content-script hanya `event.source===window`
  + target/method allowlist + rate token, postMessage ke
  origin sendiri; background menurunkan origin dari sender
  (`getContentScriptSenderOrigin`, runtime-message-security
  :1629-1654: sender.id ekstensi sendiri, frameId 0, semua
  kandidat url/documentUrl/tab.url/origin harus sepakat),
  bukan dari payload halaman. exportViewingKey: cek tab
  aktif + abort saat tab berubah/timeout 120 dtk +
  approval per ekspor. Tidak ada bypass origin terpin.
- Auto-connect: hardcoded `https://app.zknoir.com` +
  `https://noirdevelop.refburrow.top`
  (`first-party-policy.ts:3-6`, authorizeAllWalletAccounts
  saat unlocked) — persis F3 publik, duplikat/intended.
- SDK/adapter provider detect masih shape-only
  `window.noirwallet.*` (sdk provider.ts:36, adapter
  NoirZcashWalletAdapter.ts:286) — persis F2 publik.
- WASM network boundary: PRIVACY.md:40 masih menyatakan
  http CDN diterima, manifest tak bertanda tangan,
  buffer penuh sebelum maxChunkBytes — self-documented
  host responsibility, observasi r295 tak berubah.

## Duplicate-check

BlockSec Jun 2026 WASM #10 broadcast error handling +
#12 recovery-start-date balance sync: known-issue
excluded di halaman HackenProof resmi (terverifikasi
ulang pencarian 19 Dec), tidak disentuh kandidat mana pun
karena tidak ada kandidat. Token Wrap Dec 2026: eksistensi
di README, teks temuan tidak dibaca — remainder jujur.
Audit independen publik 18 Nov 2026 (21 finding, tanpa
Critical, F1/F2 High reproduced, F3/F4 confirmed, pin
cfab7c33/9f9f166): keempat kelasnya terkonfirmasi masih
ada di pin r341 di atas, sehingga semuanya duplikat/
previously-disclosed, bukan temuan baru. Duplikat privat
HackenProof (238 submission r295, $0) tidak terjangkau.

## Denominator (aturan r326) vs r295

12 grup: 9 tested-negative teks+sweep (keyring/vault,
seed storage, session/storage-access, content bridge/
origin, dApp approval/sign/exportViewingKey, SDK provider
detect, adapter WalletConnect, legacy SDK, WASM Rust
core + network boundary) — metode naik dari review teks
r295 (0 invokasi) menjadi teks + detector-sweep r341.
3 unreachable: deployed build v2.3.0/store vs pin +
source-to-binary WASM (release-artifact; lock menunjuk
c01da7a0 bukan HEAD), runtime/device MV3 nyata
(runtime-device), duplikat privat HackenProof +
teks audit Token Wrap (source-not-public untuk teksnya).
Unreachable 3/12 = 25% (noted, tidak elevated), remainder
disebut. 0 positif baru terkonfirmasi.

Gerbang pre-draft r237: tidak ada kandidat lolos
(reachable-sequence baru + duplicate-check + PoC).
Tanpa draft, tanpa submit.

Verdict: honestly empty temuan baru siap submit di atas
denominator 12 grup dengan 3 unreachable — bukan bukti
bersih. Recall 44/44, FP 12, suite 3.916, crossref 8/8
tidak berubah (ronde audit, tanpa perubahan kode detektor).
