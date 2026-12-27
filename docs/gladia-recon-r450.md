# Laporan r450 — Recon Gladia (27 Des 2026)

Kata user 23:29 WIB "Lanjut audit berikutnya".
Recon saja: halaman resmi dibaca ulang,
SDK publik plain-read lab lokal, tanpa
hunting aktif/akun/request uji ke API/app,
tanpa submit/email.

Program terverifikasi ulang gladia.io/
bug-bounty 27 Des: Critical $2.000, High
$1.000, Medium $250, Low $50, bank transfer
USD via invoice tanpa tax form, SLA ack 5 /
triage 15 / bayar 30 hari kerja, disclosure
90 hari setelah fix. Scope eu/us.api
(Highest), eu/us.app (High), SDK resmi
npm/PyPI (Medium), gladia.io (Low). Legacy
api/app out sejak 4 Des 2026, *.gladia.io
lain out, pihak ketiga out. Qualifying:
auth bypass, cross-tenant, injection, RCE,
SSRF, XSS, CSRF, webhook signature bypass/
replay, kebocoran audio antar-akun, API key
leak. Non-qualifying: header/cookie/
clickjacking/TLS/enumeration/SPF/rate-limit/
password policy/self-exploitation, scanner
tanpa validasi manual. Safe harbor full
good-faith eksplisit, akun+data sendiri,
stop saat terkonfirmasi, scanner volume
tinggi butuh persetujuan. AI/KYC/fee/deposit
tidak dinyatakan; Indonesia eligible
(daftar terlarang 8 negara, Indonesia tidak
termasuk). SOC 2 + ISO 27001 + audit HIPAA
dinyatakan program. Submit form
gladia.io/bug-bounty-report, pertanyaan
security@gladia.io.

SDK publik: github.com/gladiaio/sdk commit
09eda7e (16 Des 2026, "redact credentials
from http errors and client serialization"),
@gladiaio/sdk + gladiaio-sdk versi 2.2.1.
Denominator plain-read: 43 file src non-test
JS+Python 10.995 baris (termasuk generated
types); clone terflag execution-risk jadi
kode tidak dijalankan/diinstall, sweep
detektor tidak diklaim. Hipotesis SDK
terfalsifikasi dari teks: bocor kredensial
via redirect (JS manual-redirect strip
x-gladia-key/authorization/cookie lintas
origin, Python hook strip sebelum hop),
bocor via error/log/repr (redaksi header
sensitif + repr=False opsi klien, baru
diperbaiki 16 Des), eval/exec/subprocess/
pickle/innerHTML 0 hit. Drift minor: default
SDK masih https://api.gladia.io (legacy,
out-of-scope sejak 4 Des) dan region
eu-west/us-west hanya untuk live session —
pengguna default diarahkan ke host legacy;
dampak keamanan tidak terbukti, bukan
kandidat. Webhook hanya tipe generated,
verifikasi signature sisi server tidak
terlihat dari SDK.

Skor bau r282: raw 37, adjusted **44,5**
(unknown 30×0,25), confidence 0,70 —
**watchlist**. Di bawah Macroscope 51,75/
DZMM 46,5, di atas Boss Stash 43,5. Sinyal:
audit standard 12/25, perubahan major
regional 11/15, drift minor 5/15, reward
rendah crowd rendah 9/15; umur program/
TVL/tim unknown.

Denominator 6 grup scope: SDK dibaca pasif,
eu/us.api + eu/us.app + gladia.io + form
report unreachable tanpa akun/kata hunting.
Kandidat **0**, bukan honestly-empty,
tanpa ✓.

Not checked: API/app regional terautentikasi
(cross-tenant audio, webhook replay, SSRF
audio URL), gladia.io, duplikat privat,
aturan AI (tidak dinyatakan).

Langkah user: buat dua akun test Gladia
sendiri (free plan) + kata hunting untuk
uji cross-tenant/IDOR manual, atau target
berikut. AI unstated = keputusan risiko
sebelum hunting.

Metrik tidak berubah: npm 18/20, Go 14/18,
recall 163/163, FP 12, suite 4.160, crossref
8/8. Doc repo `docs/gladia-recon-r450.md`.
