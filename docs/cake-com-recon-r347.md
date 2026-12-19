# r347 — CAKE.com recon/pre-flight, tanpa hunting

19 Des 2026. User "Lanjut cake.com" 16:41 WIB. Recon saja:
tanpa membuat akun, login, hunting, scanner ke aset,
submit, email, X. Clone+sweep source publik ekstensi
sesuai otorisasi berdiri 19 Des 2026 13:27 WIB, lab lokal,
kode target tidak dijalankan/diinstall.

## Program terverifikasi verbatim

Sumber resmi security.cake.com dibaca 19 Des 2026
(halaman bertanggal Aug 27, 2026).

- Rewards: Critical $2,500, High $1,000, Medium $500,
  Low $100. Payout setelah fix + retest reporter;
  internasional hanya wire transfer; US ACH/check.
  Respons s/d 2 minggu volume tinggi; follow-up email
  soal status dilarang.
- In-scope web: app.clockify.me, app.plaky.com,
  app.pumble.com, account.cake.com, marketplace.cake.com,
  developer.marketplace.cake.com. API: *.api.clockify.me,
  *.api.plaky.com, *.api-ga.pumble.com, account.cake.com/api,
  *.api.marketplace.cake.com,
  *.api.developer.marketplace.cake.com. Android/iOS
  Clockify+Plaky+Pumble. Ekstensi Chrome+Firefox Clockify.
- Out: help/blog/forum/learn, security.cake.com, wildcard
  subdomain *.clockify.me/*.plaky.com/*.pumble.com/*.cake.com
  di luar aset terdaftar, landing page lain.
- Submit eksklusif form di halaman resmi. Wajib verbatim:
  "Every report must include the relevant HTTP request and
  response, clear step-by-step reproduction using Burp Suite,
  Caido or an equivalent tool, and a detailed PoC video
  demonstrating the manual reproduction process using Burp
  Suite or an equivalent proxy tool."
- In-scope vuln: XSS, CSRF, SSRF, database injection, RCE,
  XXE, access control, exposed admin panel tanpa login,
  "Anything not listed but important".
- Out vuln penting: DoS, brute force, social engineering,
  password policy, token lifetime, user enumeration, missing
  headers, CSV injection, race condition, rate limit,
  improper session invalidation, known-vulnerable library
  tanpa exploitability, pre-account takeover, pihak ketiga/
  integrasi, temuan arsip Web Archive.
- Prohibited: "Using automated scanning tools to scan
  assets", spam/high volume, mass creation users/groups/
  projects, persistent connection, deletion/modification
  data, webshell, transaksi finansial tak sah, social
  engineering. Disclosure publik = ineligible; PoC/video
  tidak boleh keluar dari researcher + tim CAKE.com.
- Keputusan triage/severity/duplikat/reward final, diskusi
  ulang hanya dengan bukti teknis baru substantif.
- Tidak dinyatakan: safe harbor, AI-assisted research,
  rate limit numerik, akun test, fee/deposit/enroll, KYC.
  Modal tidak wajib dinyatakan. ~24 kontributor bernama
  terdaftar di halaman (program hidup, bukan perawan).

## Akun gratis (modal)

Ketiga produk punya free plan permanen (sumber sekunder
Des 2026 membaca halaman pricing resmi; belum diverifikasi
dengan membuat akun — recon tanpa akun): Clockify Free $0
s/d 5 user aktif, Plaky Free unlimited user/board, Pumble
Free unlimited user/history. Jadi permukaan workspace
sendiri terjangkau tanpa modal; fitur Enterprise (SSO,
SCIM, audit log, guest access Pumble Business) berbayar
dan di luar aturan skip-bermodal kecuali trial resmi.
Satu akun CAKE.com account.cake.com mengikat ketiga produk.

## Source publik + sweep ekstensi

Ekstensi Clockify open-source resmi
github.com/clockify/browser-extension. Clone pin
49bb2997 (27 Jul 2026), versi manifest dev 2.12.5.
Sweep 6 detektor teks (secret-scan, hardcoded-credential,
insecure-crypto, insecure-transport, dangerous-call,
tainted-xss) atas 200 file JS src/: 1.200 invokasi,
52 finding mentah semua FP/kelas dikenal (25 namespace
SVG w3.org, 9 Math.random ID non-kunci, 13 dangerous-call
innerHTML ikon/custom-field, 3 nama field kredensial,
2 tainted-xss sink innerHTML). Kontrol positif format
record diverifikasi (run pertama 0 finding karena format
salah, dibuang dan diulang — pola r337).

Review teks manual: content script match http+https semua
situs, host_permissions *://*/ + *.clockify.me, CSP
extension_pages script-src 'self'. externally_connectable
ids ["*"] tanpa matches dan tanpa listener
onMessageExternal — halaman web tidak bisa memanggil
dispatcher background; tidak ada jembatan postMessage
ditemukan. Dispatcher runtime.onMessage
(contentScripts/background.js:626) tanpa cek sender,
memuat aksi tulis (createProject/editTask/deleteTimeEntry
dll) tetapi hanya terjangkau konteks ekstensi sendiri.
Token+refreshToken disimpan localStorage ekstensi
(storeExtensionTokens), X-Auth-Token header.
Kandidat di bawah gerbang: nama custom field workspace
di-render innerHTML popupDlg/clockifyCustomField.js:43
di DOM halaman host — stored XSS lintas user hanya bila
nama field admin-controlled tidak di-escape server dan
popup terpicu di situs korban; runtime/akun belum diuji,
duplikat privat tidak diketahui. Bukan temuan, bahan
cek hunting manual akun sendiri.

Source web/API/mobile ketiga produk tidak publik;
marketplace/developer API docs publik belum diaudit.

## Skor bau + pre-flight

Skor bau formal r282: 6/ceiling 91, confidence 0,15,
skip fail-closed insufficient data (hanya rewardCrowding
terverifikasi: $2.500, crowd medium ~24 kontributor,
4 band = 6 poin; programAge/audit/sourceChange/tvl/
teamSize/configHygiene unknown tidak dikarang). Catatan
jujur: skor formal tidak menangkap permukaan terjangkau
akun gratis tiga produk + ekstensi open-source; nilai
harapan ditekan plafon $2.500, kewajiban video PoC
manual, dan safe harbor/AI tak dinyatakan.

Pre-flight r288 NO-GO hunting sekarang:
PASS scope (aset terdaftar eksplisit, out jelas),
stop-conditions (scanner dilarang, mass creation dilarang,
disclosure privat, data orang lain tidak disentuh).
FAIL verbatim-rules sebagian: safe harbor dan AI-assisted
tidak dinyatakan — hunting berbantuan AI butuh keputusan
risiko user eksplisit; bentuk paling defensible manual
browser dua akun/workspace sendiri + Burp/Caido sesuai
syarat laporan program sendiri.
FAIL enroll-own-accounts: belum ada akun CAKE.com
(langkah user; satu akun untuk Clockify/Plaky/Pumble,
workspace kedua untuk uji lintas workspace).
FAIL rate-budget: tidak dinyatakan program; budget manual
konservatif ditetapkan sebelum hunting.
FAIL session-readiness: kata hunting belum ada, ronde ini
recon saja. Video PoC Burp/Caido juga belum siap —
syarat submit, bukan syarat hunting.

Denominator 8 grup, 1 tested-negative teks+sweep
(ekstensi), 7 unreachable recon ini, 0 positif — bukan
honestly-empty program: (1) Clockify web/API, (2) Plaky
web/API, (3) Pumble web/API, (4) account.cake.com auth/
SSO/session, (5) marketplace+developer API, (6) mobile
Android/iOS x3, (7) ekstensi Clockify source publik
tested-negative + 1 kandidat bawah gerbang, (8) duplikat
privat/runtime berbayar.

## Rencana hunting manual bila dibuka (menunggu kata user)

Dua workspace sendiri A/B satu akun + akun kedua bila
perlu, manual Burp/Caido, tanpa scanner/mass creation:
1. IDOR/BOLA lintas workspace Clockify (time entry,
   project, report), Plaky (board/item/file), Pumble
   (channel/message/file) — access control in-scope.
2. Stored XSS nama project/task/custom field/channel
   (termasuk kandidat ekstensi clockifyCustomField),
   kontrol payload inert di workspace sendiri.
3. account.cake.com: session, ganti email/password
   tanpa re-auth, undangan workspace, marketplace app
   permission scope.
4. API token Clockify/Plaky: scope, IDOR via API,
   token workspace lain.
5. SSRF webhook/integrasi URL workspace sendiri ke
   internal address (kontrol URL publik), tanpa
   persistent connection.
Bukti hanya akun/workspace sendiri; berhenti di bukti
akses. Submit form security.cake.com + HTTP req/resp +
video PoC manual; kirim tetap kata user terpisah.

## Rekomendasi

Watchlist: permukaan terjangkau tanpa modal dan ekstensi
sudah bersih sweep, tetapi plafon $2.500, safe harbor/AI
tak dinyatakan, dan beban video PoC membuat nilai harapan
di bawah BNB Chain source publik. Dibuka hanya bila user
membuat akun CAKE.com + memberi keputusan risiko AI/
safe-harbor dan kata hunting manual. Tanpa ✓ (recon).

Metrik tidak berubah: recall 44/44, FP 12, suite 3.922,
crossref 8/8.
