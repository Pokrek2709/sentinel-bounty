# Laporan r427 — Recon Socket (23 Des 2026)

Kata user 21:42 WIB. Recon pasif publik saja: policy
resmi socket.dev/security/disclosure dibaca langsung
(crawl 23 Des 2026) + docs publik, tanpa akun/hunting/
submit/email.

Program self-hosted: $50–100 minor, $500–1.000 real
risk, $1.000+ severe, semua diskresi ("approximately",
guide saja), submit security@socket.dev, ack 5 hari
kerja, target fix critical 10 hari kerja. Scope:
socket.dev + semua subdomain kecuali CNAME (mis.
feedback.socket.dev), socketusercontent.com + semua
subdomain. Exclusions: DoS, spamming, social
engineering karyawan, fisik. Safe harbor eksplisit kuat
(CFAA, anti-circumvention, DMCA, waiver ToS terbatas),
pihak ketiga tidak bisa diotorisasi. Policy updated
22 Jul 2025. Automated/AI/rate/KYC/fee/deposit/enroll
tidak dinyatakan; hanya akun sendiri yang boleh
diinteraksi.

Permukaan publik dari docs: dashboard org + API token
ber-scope (mis. full-scans:create), API api.socket.dev,
CLI npm `socket` + Python `socketsecurity`, GitHub app
socket-security + GitHub Actions, integrasi
GitLab/Bitbucket/Azure, package analysis publik
npm/PyPI/dll. Source produk tidak publik; CLI/action
open-source di org SocketDev. Akun free dinyatakan ada
(docs/skill publik), modal belum terverifikasi untuk
permukaan bernilai (enterprise: reachability, policy).

Skor bau terkalibrasi r362 (tool target-smell, artefak
r427-work): raw 21, adjusted **33,5**, confidence 0,50
— **skip borderline**, turun dari 35 watchlist r382
setelah umur program terverifikasi (policy Jul 2025,
program mateng perusahaan security, permukaan likely
picked over) dan reward diskresi kecil.

Denominator 8 grup: 1 tested-negative pasif (policy +
docs publik), 7 unreachable tanpa akun/hunting
(dashboard org/RBAC, API token scope enforcement,
scan/report IDOR antar-org, GitHub app installation
permissions, CLI token storage/config, socketusercontent
content serving/XSS, billing/enterprise policy flow).
Kandidat 0, bukan honestly-empty, tanpa ✓.

Hipotesis (belum teruji): API token scope escalation,
scan/report lintas org, GitHub app installation IDOR,
package-page stored XSS via metadata, CLI config/token
leak ke CI logs, socketusercontent content-type/XSS.
Semua butuh dua akun/org sendiri + kata hunting.

Pre-flight: butuh (1) kata hunting user, (2) akun free
user dua org, (3) keputusan risiko AI/automated
unstated. Rekomendasi: skip borderline — di bawah
Macroscope 51,75, Skin.Club 40,75, Porkbun 42;
safe harbor kuat tetapi reward diskresi dan target
mateng.

Metrik tidak berubah: recall 154/154, FP 12, suite
4.151, crossref 8/8, curriculum 8/8. Doc repo
`docs/socket-recon-r427.md`.
