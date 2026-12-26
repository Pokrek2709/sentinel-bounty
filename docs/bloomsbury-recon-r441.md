# Bloomsbury Health recon r441 (26 Des 2026)

Recon pasif publik saja atas kata user 19:27 WIB.
Sumber resmi dibaca langsung 26 Des 2026:
bloomsburyhealth.org/vulnerability-disclosure
v2.1 efektif 14 Des 2026. Tanpa hunting aktif,
tanpa request pengujian ke target, tanpa akun/
email/submit, tanpa menyentuh data kesehatan.

## Program terverifikasi resmi

- Scope persis 4 domain first-party + subdomain
  first-party: bloomsburyhealth.org,
  referapatient.org, consentapatient.org,
  recordmyhealth.care. Third-party/SaaS out
  (AWS, Google Workspace, GitLab, Slack, Xero,
  Pipedrive disebut eksplisit).
- Hanya unauthenticated public web/API. Tanpa
  test account/staging/allowlist/geo bypass.
  Signup impersonasi clinician/patient/org
  dilarang; authenticated testing hanya partner
  berkontrak NDA di workspace terisolasi.
- Reward verbatim: P1 (Critical) $3.500–4.500
  "Unauthenticated access to live patient/
  clinical data (PHI/PII), remote code execution,
  SQL injection, or authentication bypass on
  production clinical systems"; P2 (High)
  $1.500–2.500 IDOR non-enumerable/SSRF internal/
  secret leak; P3 (Medium) $500–750; P4 (Low)
  $175–225; P5 (Informational) $30 di tabel
  reward, tetapi raw scanner/theoretical tanpa
  PoC reproduksibel masuk non-qualifying P5.
- Holiday sprint 13 Des 2026–18 Jan 2027: P1/P2
  + safe harbour tetap terbuka penuh; reward
  P3/P4 pause s/d 18 Jan 2027 09:00 GMT (report
  selama pause diakui, $0).
- Safe harbour full eksplisit: riset patuh policy
  dianggap authorised thd UK Computer Misuse Act
  1990, UK GDPR, DPA 2018, CFAA bila berlaku;
  accidental good-faith boundary encounter tidak
  dituntut bila stop + report segera.
- Larangan: credential/login testing aktif
  (barrier auth harus pasif), DoS/high-rate
  scanning/fuzzing, payload ke mailbox staff/
  helpdesk/NHS, social engineering/fisik,
  destructive/state-modifying, referral sintetis
  ke pathway live, SSRF hanya callback listener
  sendiri (bukan VPC/localhost/metadata).
- PHI/PII: indikasi endpoint bisa mengekspos
  data pasien/clinician nyata = stop segera,
  verifikasi paling tidak intrusif (header atau
  Range bytes=0-0), report segera, hapus jejak
  lokal; dilarang view/download/enumerate data.
- AI/automated: tidak dinyatakan. Raw scanner
  tanpa PoC = non-qualifying; high-rate automated
  scanning dilarang. Keputusan risiko AI di user.
- Submit email plain-text help@bloomsburyhealth.org,
  satu temuan per email, tanpa attachment/link,
  wajib handle konsisten, hostname/URL/endpoint,
  kelas + impact + usulan P-rating, repro
  copy-pasteable, konfirmasi stop sebelum akses
  data live, remediasi. Ack target 2–3 hari kerja
  UK. First-reporter only; duplikat internal
  tracker $0; root-cause consolidation.
- Payout bank transfer/Wise nama legal terverifikasi,
  invoice setelah triage, settle 30 hari sejak
  invoice disepakati; jangan kirim detail bank/
  identitas di report awal. Fee/deposit/modal/KYC
  di muka tidak dinyatakan.
- Kerahasiaan permanen: disclosure publik temuan/
  award/korespondensi dilarang selamanya tanpa
  izin tertulis eksekutif; syarat safe harbour +
  reward.

## Permukaan publik (dokumentasi terbuka)

Platform klinis NHS: referapatient (referral
management regional, kontrak NHS publik 2025–
2026), consentapatient (shared decision-making),
recordmyhealth.care, layanan Synergos
(treatapatient/recall disebut di klausul NDA).
Hosting cloud UK (AWS disebut di policy +
dokumen NHS publik). Source tidak publik;
authenticated surface tertutup partner NDA.
Permukaan unauthenticated yang dinyatakan
program sempit: web/API publik 4 domain.
Kelas realistis Sentinel: auth bypass/IDOR
non-enumerable/SSRF/secret leak di permukaan
publik — semuanya berisiko menyentuh PHI,
sehingga bukti harus berhenti di indikator.

## Skor bau dan verdict

Raw 30, unknownWeight 17, adjusted
30 + 17×0,25 = **34,25**, confidence 0,7.
Verdict: **watchlist rendah / skip hunting
sekarang** — setara Socket 33,5, di bawah
GObugfree 36, jauh di bawah Skin.Club 40,75,
Creek 45,5, Macroscope 51,75. Reward P1/P2
nyata dan safe harbour kuat, tetapi permukaan
unauth sempit, P3/P4 pause s/d 18 Jan 2027,
AI tidak dinyatakan, dan risiko PHI membuat
setiap lead mahal secara kehati-hatian.

Denominator 8 grup: 1 tested-negative pasif
(policy/scope), 7 unreachable di recon.
Kandidat 0, lead 0, bukan honestly-empty,
tanpa ✓. Rekomendasi: parkir s/d P3/P4 buka
18 Jan 2027 lalu nilai ulang; hunting hanya
atas kata user + keputusan risiko AI/PHI
eksplisit. Payout terdekat tetap PoC Creek.
