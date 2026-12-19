# r350 — Patchstack JavaScript/npm

19 Des 2026. User "Lanjut" 23:01 WIB = Patchstack npm
r350. Lab lokal saja: tanpa hunting produksi, akun,
submit, email, X. Clone+sweep sesuai otorisasi berdiri
19 Des 2026 13:27 WIB; kode target tidak
dijalankan/diinstall, review teks + detektor lokal.

## Program terverifikasi verbatim

Sumber resmi patchstack.com/articles/
bug-bounty-guidelines-rules/ (updated 9 Des 2026) +
database/leaderboard/npm dibaca 19 Des 2026.

- Scope npm baru: "starting December 1, 2026:
  JavaScript / npm packages join the program."
- §3.10 daftar paket terdaftar per family (TanStack
  Start, Next/React, Express, Hono, WebSockets,
  Sessions, Login, Auth.js, Clerk, DIY auth,
  standardwebhooks, Supabase runtime, Database,
  Validation, CORS, Uploads, axios/nodemailer, MCP,
  rendering, rich-text, jspdf, vite). Package reports
  tanpa minimum unduhan; kode rentan harus di paket
  itu sendiri (§3.11), versi stabil terdukung (§3.12),
  pemakaian sesuai dokumentasi/default aman (§3.13),
  dampak dari paket saja (§3.14).
- §3.15 supply chain: paket npm ≥100.000 unduhan/
  minggu — malicious code live, kelemahan publish
  outsider, dependency confusion; bukti berhenti
  sebelum harm (takeover/publish/push repo orang/
  pakai kredensial bocor dilarang).
- Out npm §4.11–4.16: kesalahan aplikasi/expected
  functionality, AC:H, info disclosure tanpa dampak,
  missing hardening/open redirect/clickjacking, DoS
  segala jenis termasuk ReDoS, prototype pollution
  tanpa exploit end-to-end, timing/weak randomness
  tanpa exploit praktis, dev server localhost, hosted
  service / infrastruktur bukan milik sendiri.
- Submit eksklusif form resmi §2.1
  patchstack.com/database/report; email tidak
  diterima. Akun researcher dibuat otomatis setelah
  laporan valid pertama lolos validasi (§2.3), satu
  akun per researcher (§2.4).
- AI §6.8: "The use of AI tools in vulnerability
  research and report preparation is permitted."
  Researcher bertanggung jawab akurasi/validitas/
  reproduksibilitas; laporan halusinasi AI / belum
  diuji = cooldown seminggu (§6.7).
- Reward: pool gabungan minimum $10.000/bulan
  WordPress+npm (§18.3); alokasi npm Desember
  $1.000, payout per share AXP dikurangi rejection
  rate, cap $500/researcher (leaderboard resmi).
  Leaderboard Des: 28 researcher, 6 validated
  reports terlihat (2+3+1), kompetisi berakhir
  31 Des 2026 23:59 UTC.
- Safe harbor eksplisit: tidak ditemukan di rules.
  Fee/deposit/KYC: tidak dinyatakan. Payout
  PayPal ≥$50 / bank ≥$500 + invoice (§24.3–24.5).

Skor bau formal 15/65, confidence 0,50, verdict skip
(program muda 19 hari +9, audit multiple-deep paket
mateng +3, reward cap $500 crowd medium +3; sinyal
lain unknown fail-closed). Estimasi manual lama ~30
watchlist tidak bertahan di tool formal — audit
sampel tetap jalan atas kata user.

## Clone + sweep

Paket in-scope kecil/keamanan-relevan dipilih:
standardwebhooks, memorystore, cookie,
cookie-signature, ufo, cookie-es, srvx.
Pin HEAD 19 Des 2026: standard-webhooks d897a9f
(v1.4.2 JS), memorystore d0d2ab7 (1.6.9), cookie
a437ef0 (2.0.2), cookie-signature b7bd4cb (1.2.2),
ufo f06c800 (1.6.4), cookie-es f89ede8 (3.1.1),
srvx bbd6716 (1.0.11).

Sweep 15 detektor JS/TS atas 215 file: 3.225
invokasi, 311 finding mentah, semua FP/kelas
dikenal, 0 kandidat. Run pertama 0 finding karena
record tanpa id defaults (skipped diam-diam) —
ketahuan kontrol positif secret-scan, dibuang dan
diulang; kontrol sesudah perbaikan 1 finding.

- standardwebhooks JS 28 file, 420 invokasi, 23
  finding: semua ecosystem-tests/scripts/test
  (spawnSync CLI test, fs test, secret fixture).
- memorystore 3 file, 45 invokasi, 1 finding:
  prototype-pollution tainted-key result[key]
  lib/memorystore.js:229 — key sid dari store,
  result={} lokal; sid __proto__ hanya mengganti
  prototipe objek hasil all(), bukan Object.prototype,
  tanpa exploit end-to-end = out §4.15.
- cookie 11 file, 165 invokasi, 2 finding: fetch
  script benchmark + token fixture spec.
- cookie-signature 2 file, 30 invokasi, 1 finding:
  password fixture test.
- ufo 22 file, 330 invokasi, 120 finding: 116
  insecure-transport URL contoh foo.com/example.com
  di test/komentar, 2 prototype-pollution (punycode
  cache o[e], Object.assign query), 2 nama field.
  Query parser menolak __proto__/constructor
  eksplisit (src/query.ts:62).
- cookie-es 15 file, 225 invokasi, 4 finding: URL
  atribusi komentar + setCookie[attrLower] parser
  atribut tetap.
- srvx 134 file, 2.010 invokasi, 160 finding:
  95 insecure-transport (URL contoh test + contoh
  mtls rejectUnauthorized:false terdokumentasi
  opt-in, default true = out §4.11), 27
  prototype-pollution dynamic-key/spread opsi,
  13 dangerous-call RegExp.exec, 12 tainted-ssrf
  fetch handler/test, sisanya fixture.

## Review terarah

- standardwebhooks verify: timestamp tolerance
  dua arah, HMAC sign msgId.timestamp.payload,
  timingSafeEqual per versi signature
  (src/index.ts:107-118,210-224). Bersih di teks.
- cookie-signature unsign: HMAC-SHA256, panjang
  sama + crypto.timingSafeEqual. Bersih.
- cookie/cookie-es parse: objek prototype-less
  Object.create(null); cookie-es set-cookie menolak
  nama terlarang. Bersih di teks.
- srvx static: asPrefix segment-boundary
  (static.ts:303,328), decode sekali, %2F/%5C/%00
  ditolak, dotfile deny per segmen, openServable
  realpath+inode pin anti symlink-swap
  (static.ts:405-423). Hardened, bersih di teks.
- memorystore: serializer JSON, TTL/prune, tanpa
  kandidat selain all() di atas.

Duplicate-check: pencarian CVE 2026 untuk
srvx/memorystore/standardwebhooks/cookie-es tidak
menemukan advisory relevan (hasil cookie lain);
leaderboard Des menunjukkan 6 validated reports
privat yang paketnya tidak terlihat — status
duplikat privat tidak diketahui.

## Denominator

8 grup: (1) standardwebhooks tested-negative
teks+sweep, (2) memorystore+cookie+cookie-signature
tested-negative, (3) ufo+cookie-es tested-negative,
(4) srvx tested-negative sweep+static/mtls teks,
(5) sisa daftar §3.10 (~100 paket framework/auth/
DB/editor) unreachable ronde ini, (6) supply-chain
§3.15 unreachable (tanpa bukti takeover/malicious),
(7) WordPress scope unreachable (di luar ronde),
(8) duplikat privat unreachable.

Verdict honestly empty permukaan terjangkau ronde
ini, 0 kandidat, tanpa draft/submit. Patchstack npm
✓ di list dengan catatan sisa. Metrik tidak berubah
recall 44/44, FP 12, suite 3.922, crossref 8/8.
