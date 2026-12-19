# r334 — Glow wallet bundle ekstensi, review teks

19 Des 2026, user "Glow wallet" 10:25 WIB membuka jalur bundle
ekstensi dari r331. Review TEKS saja: kode ekstensi tidak
dijalankan, tidak di-install, tanpa wallet/seed/dana, tanpa
submit/email/X.

## Bundle

Chrome Web Store (id ojbcfhjmpigfobfclfflafhblgemeidi) tidak
terjangkau dari VM: egress proxy 403 ke clients2.google.com.
Sumber resmi alternatif (r326): Microsoft Edge Add-ons, id
niihfokdlimbddhfmngnplgfcgpmlido, ditautkan dari
glow.app/download. CRX3 3.594.338 byte, SHA-256
2e52447f518a45e00da586e47dec6290fa092317b11d2e4bd6526d38553d9852,
versi 0.61.0 — sama dengan listing Chrome (Nov 2024). 23 file;
background/content/inpage + 5 halaman, semua minified.
Firefox AMO hanya 0.2.2 (2022), tidak representatif, tidak
dipakai.

## Denominator (r326)

8 grup permukaan ekstensi ter-review teks, 0 positif
terkonfirmasi siap submit:

1. Manifest/permissions — MV3, storage/tabs/alarms/
   webNavigation saja, content script https://*/* +
   localhost document_start, inpage web-accessible
   <all_urls> (standar wallet), tanpa externally_connectable.
   Tested-negative.
2. Vault crypto — AES-256-GCM, PBKDF2-SHA256 10.000 iterasi,
   salt 32B acak, IV 16B acak, password hash bcrypt cost 11.
   Kandidat lemah: 10k iterasi jauh di bawah OWASP 600k;
   brute-force offline bila vault bocor. Sendiri bukan
   seed-leak.
3. Temp password (unlock state) — KANDIDAT TERKUAT: password
   plaintext di-secretbox (XSalsa20-Poly1305) dengan key +
   nonce HARDCODED di bundle publik, disimpan
   chrome.storage.local prefix glow2__xIdentifier, expiry
   15 menit + alarm clear. Siapa pun yang membaca file
   storage ekstensi dalam jendela unlock memulihkan password
   plaintext dengan key dari bundle, lalu mendekripsi vault
   (phrase/secret key). Enkripsinya obfuscation, bukan
   perlindungan. Prasyarat: akses baca lokal ke profil
   browser (malware/backup/forensik) — bukan remote.
4. Biometrics — key acak 32B dipegang server
   (glow-api.glow.app /glow/extension/set-encryption-key),
   encryptedPassword lokal expiry 4 minggu, key dirilis
   server setelah verifikasi tanda tangan WebAuthn
   (verifikasi server-side unreachable). Desain tradeoff:
   server + storage lokal = password. Bukan kandidat sendiri.
5. Message bridge — content script hanya meneruskan
   sendInpageRequest dari window message tanpa cek
   origin/source; background memvalidasi hostname dari
   sender.url (bukan klaim requester), connect
   only_if_trusted, aksi lain wajib connected + prompt.
   Dispatcher runtime.onMessage memanggil qY[type] tanpa
   cek sender, dan qY memuat getPhraseAndAccounts/
   getPhraseForAccountDangerously/getPrivateKey (butuh
   unlock/password) — tetapi halaman web tidak bisa
   runtime.sendMessage (tanpa externally_connectable) dan
   content script tidak mengeksposnya; getPromptInfo
   mengecek sender == prompt.html. Tested-negative dari
   permukaan web; iframe bisa memicu request teratribusi
   hostname top-frame, tetap lewat prompt.
6. Sentry/analytics — Sentry aktif sampleRate 0,5,
   allowUrls origin ekstensi, breadcrumbs console mati,
   tanpa beforeSend scrubbing khusus; analytics
   /glow/insight hanya address/type/client_id. Tidak
   ditemukan jalur phrase/password ke log/analytics di teks.
7. Sign/connect — signTransaction/signMessage butuh unlock
   (temp password) + prompt untuk inpage; tidak ada jalur
   sign tanpa prompt dari web di teks.
8. Storage schema — zod-validated prefixes glow2__, 
   storedInfo terenkripsi, connectedDapps per address.
   console.log pada data malformed mencatat key/prefix,
   bukan isi secret teramati.

Unreachable: iOS/Android/Safari (tanpa device), runtime
device nyata, verifikasi server get-encryption-key, bundle
Chrome persis (versi sama diasumsikan, byte tidak
dibandingkan), status duplikat privat.

## Verdict

Source-proven, runtime-unconfirmed (r322) untuk kandidat
temp-password hardcoded; di bawah gerbang confirmed/submit:
prasyarat akses lokal, scope program diskresi hanya
seed-leak/wallet-locked, safe harbor tidak dinyatakan,
duplikat publik tidak ditemukan (pencarian web hanya guide
spam), privat tidak diketahui. PBKDF2 10k penguat konteks,
bukan temuan standalone. Tanpa draft/submit/email — kirim
tetap kata user. Skor bau r331 38 watchlist tidak berubah;
permukaan ekstensi terjangkau selesai diaudit teks, sisa
mobile/server/device. Recall 44/44, FP 12, suite 3.916,
crossref 8/8 tidak berubah (ronde dokumentasi/review).
