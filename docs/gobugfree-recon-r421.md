# Laporan r421 — Recon GObugfree platform (23 Des 2026)

Kata user 15:31 WIB. Recon pasif saja: halaman resmi
program dibaca, tanpa login akun user, tanpa hunting/
testing/submit/email.

Program terverifikasi resmi
(app.gobugfree.com/public/engagements/gobugfree-org/bbh):
Critical CVSS 9,0–10,0 CHF 2.000–3.000, High CHF
1.000–2.000, Medium CHF 500–1.000, Low CHF 100–500.
Scope verbatim: Website gobugfree.com; IAM
id.gobugfree.com (only misconfigurations); CMS
cms.gobugfree.com (only misconfigurations). Not in scope:
layanan pihak ketiga (Fidentity, Gmail), missing
ratelimit form id, known issues Keycloak, known issues
Strapi. Domain lain tidak eligible dan di luar Legal
Safe Harbor. Safe harbor eksplisit (Art. 143/143bis
Swiss Criminal Code). Aturan: social engineering,
spamming, phishing, DoS/brute force, physical attacks
dilarang; hentikan scanning bila degradasi signifikan;
laporan automated tools/scans tanpa dokumentasi
penjelasan ditolak; self-XSS, missing headers/best
practice, missing rate limiting tanpa impact, library
rentan tanpa bukti exploitability non-qualified.
Dokumentasi eksklusif via form platform, kerahasiaan
90 hari, data customer diunggah dan salinan lokal
dihapus. AI/agent tidak dinyatakan; rate limit numerik
tidak dinyatakan. Tanpa fee/deposit/modal dinyatakan;
registrasi/login platform langkah user, level-2
identitas + IBAN payout dari recon r383.

Catatan drift: app.gobugfree.com (platform aplikasi,
tempat engagement lain) tidak ada di scope program ini —
hanya gobugfree.com + id/cms misconfiguration. VDP
terpisah tanpa cash mencakup *.gobugfree.com/*.gbf.dev/
*.gobugfree.io; temuan di luar scope bounty hanya VDP.

Permukaan publik: source produk tidak publik. Stack
terbaca dari policy: Keycloak (IAM), Strapi (CMS) —
keduanya hanya misconfiguration, known upstream issues
out. Website gobugfree.com permukaan penuh satu-satunya.

Skor bau terkalibrasi r362 (r382, tidak berubah):
raw 21, adjusted **36**, confidence 0,40 — **watchlist
borderline**. Di bawah Skin.Club 40,75/Porkbun 42/
advact 44,5, di atas Socket 35.

Denominator 8 grup: 1 tested-negative pasif (policy
resmi), 7 unreachable tanpa login/hunting (website
gobugfree.com interaktif, IAM Keycloak misconfig, CMS
Strapi misconfig, auth/session platform, report form/
submission flow, payout/identity flow, VDP wildcard
surface). Kandidat 0, bukan honestly-empty, tanpa ✓.

Hipotesis (belum teruji): misconfig Keycloak realm/
client redirect URI, Strapi permission/role exposure,
XSS/CSRF/IDOR di website, info leak error handling.
Semua butuh hunting manual.

Pre-flight hunting: butuh (1) kata hunting user,
(2) keputusan risiko AI unstated atau klarifikasi resmi,
(3) akun user level-2 untuk submit (agent tidak boleh
submit di GObugfree), (4) IBAN payout. Rekomendasi:
watchlist borderline; scope sempit misconfig IAM/CMS,
nilai lebih rendah dari Skin.Club/advact/Porkbun.

Metrik tidak berubah: recall 154/154, FP 12, suite
4.151, crossref 8/8, curriculum 8/8. Doc repo
`docs/gobugfree-recon-r421.md`.
