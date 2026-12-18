# r332 — gotranscript.com recon/pre-flight, tanpa hunting

18 Des 2026. User "Recon gotranscript r332, tanpa hunting dulu"
22:52 WIB. Recon read-only: tanpa membuat akun, login, request
testing ke aset, scanner, submit, email, X.

## Program terverifikasi verbatim

Sumber resmi: `gotranscript.com/.well-known/security.txt`
(Contact: mailto:mantas@gotranscript.com, Policy menunjuk
security-policy.txt) dan policy-nya sendiri, dibaca 18 Des 2026.

- Scope: "gotranscript.com, including the API. Subdomains and
  mobile apps are out of scope."
- Testing: "create your own test accounts (more than one is
  fine) and use them to test any part of the website or API.
  Do not access other users' data. Denial-of-service testing
  is not allowed."
- Disclosure: temuan dijaga privat, tidak dipublikasikan
  tanpa izin tertulis.
- Safe harbor eksplisit: "if you act in good faith and follow
  this policy, we will not take legal action against you for
  your testing."
- Reward tetap per severity: No-fix $0, Low $50, Medium $200,
  High $500, Critical $2.000. Payout USDC (BEP20), PayPal,
  atau bank transfer. Hanya laporan valid pertama; duplikat
  known/sudah dilaporkan tidak dibayar.
- Severity contoh verbatim: Low = open redirect; Medium =
  reflected XSS butuh klik; High = "Unauthorized access to
  other users' data or actions", contoh IDOR data user lain
  tanpa interaksi; Critical = full compromise, contoh
  account takeover / RCE.
- Known tidak dibayar: import file dari public link (kecuali
  mencapai internal address = SSRF tetap hidup), enumerasi
  email terdaftar, kupon affiliate sendiri, missing security
  headers tanpa working attack.
- Tidak dinyatakan: automated scanning, AI-assisted research,
  rate limit numerik, KYC, fee/deposit/enroll, format laporan,
  waktu respons/triage. Modal tidak wajib dinyatakan; akun
  test sendiri eksplisit diizinkan lebih dari satu.
- Konteks kematangan (trust center resmi): VAPT pihak ketiga
  OSCP/CREST Sept 2025, 0 Critical/High, temuan prioritas
  diremediasi + retest; ISO 27001/27002/27017/27018, HIPAA/
  GDPR. Platform matang, bukan permukaan perawan.

## Skor bau + pre-flight

Skor bau formal r282: **24/ceiling 84, confidence 0,40,
skip** (known weight 40/100: audit standard 1x Sept 2025
>12 bulan lalu 15/25, reward $2.000 crowd low 4 band 9/15;
programAge/recentSourceChange/tvl/teamSize/configHygiene
unknown fail-closed tidak dikarang). Catatan jujur: skor
rendah terutama plafon kecil + audit VAPT bersih, bukan
permukaan tak terjangkau — kebalikan Corporate Tools/
Hostinger/Glow. API yang baru masuk scope adalah sinyal
fresh yang tidak tertangkap tool (recentSourceChange
unknown karena tanggal perubahan tidak terverifikasi).

Pre-flight r288 NO-GO untuk hunting sekarang:
PASS scope (satu domain + API, out jelas), stop-conditions
(DoS dilarang, data user lain dilarang, disclosure privat),
sibling-ledger (IDOR order/file/API, SSRF import-link,
auth/session, billing/coupon).
FAIL verbatim-rules sebagian: automated/AI dan rate limit
numerik tidak dinyatakan — gerbang ini gugur fail-closed
untuk hunting berbantuan tool/AI sampai ada keputusan
risiko user atau klarifikasi program; hunting manual
browser dua akun sendiri adalah bentuk paling defensible
di bawah safe harbor good-faith.
FAIL enroll-own-accounts: belum ada 2 akun test (langkah
user membuat akun; policy mengizinkan >1).
FAIL rate-budget: tidak dinyatakan program; budget manual
konservatif harus ditetapkan user sebelum hunting.
FAIL session-readiness: kata hunting belum ada, ronde ini
eksplisit tanpa hunting.

Denominator 6 grup permukaan, 0 tested, 0 positif — bukan
honestly-empty, tanpa klaim bersih: (1) auth/session/
password-reset/2FA, (2) order/transkrip (buat, lihat,
unduh, hapus, share), (3) file upload/import-link/download,
(4) API (auth token, IDOR/BOLA, rate), (5) billing/coupon/
affiliate/payout transcriber, (6) admin/internal (hanya
bila terjangkau dari akun sendiri, tanpa akses data orang).

## Rencana hunting manual bila dibuka (menunggu kata user)

Urutan dua akun test sendiri A/B, manual, tanpa scanner:
1. IDOR/BOLA order + file + transkrip A↔B (contoh High
   program persis), termasuk API dan link unduh bertanda.
2. SSRF import-from-link ke internal address (satu-satunya
   bentuk import yang dibayar), kontrol link publik biasa.
3. Auth: reset token, session invalidation, 2FA, ganti
   email/password tanpa re-auth (akun sendiri).
4. Billing: kupon/affiliate lintas akun (kupon sendiri
   known-no-reward), manipulasi harga/order status.
5. Stored XSS nama file/profil/order note (Medium contoh
   program reflected; stored naik kelas), open redirect Low.
Bukti hanya dari akun sendiri; berhenti di bukti akses,
jangan baca data user nyata. Submit email mantas@gotranscript.com
format Track C, kirim tetap kata user terpisah.

## Rekomendasi

Watchlist nilai rendah tapi permukaan paling terjangkau di
list belum dikerjakan: safe harbor eksplisit + dua akun
sendiri diizinkan + contoh High IDOR. Plafon $2.000 dan
VAPT bersih Sept 2025 menekan nilai harapan; skor formal
24 skip. Dibuka hanya bila user mau hunting manual Web2
berisiko rendah dengan dua akun test buatannya sendiri +
keputusan soal automated/AI tak dinyatakan. Modal tidak
wajib; order berbayar tidak perlu untuk permukaan IDOR.

Metrik tidak berubah: recall 44/44, FP 12, suite 3.916,
crossref 8/8. List diperbarui satu baris tanpa ✓ (recon).
