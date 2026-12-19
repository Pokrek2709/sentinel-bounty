# r337 — Mattermost pendalaman clone+sweep (19 Dec 2026)

Atas otorisasi berdiri user 19 Dec 2026 13:27 WIB:
"clone + sweep source publik untuk audit bounty jalan
otomatis". Kode target hanya lab lokal: clone sparse
server, detektor membaca teks, server tidak dijalankan,
tanpa hunting instance orang/akun/submit/email/X.

## Pin dan sweep

mattermost/mattermost HEAD a94436a3 (pin sama r336),
2.707 file Go server. Sweep 5 detektor teks generik
(secret-scan, hardcoded-credential, insecure-crypto,
insecure-transport, dangerous-call; Sentinel belum punya
detektor Go khusus): 13.535 invokasi, 1.404 finding
mentah. Kontrol positif format input diverifikasi
(detector menolak record tanpa session/target/asset id;
run pertama 0 finding karena itu, dibuang dan diulang).

Triage: 1.234 finding di file _test.go (kredensial/URL
fixture). Non-test 170: insecure-transport 125 (URL http
di komentar/config/default), hardcoded-credential 41
(nama field/konstanta audit/testhelper), dangerous-call 4
(eval healthcheck = method name, bukan exec). secret-scan
1 = PEM fixture ldap_test; insecure-crypto 1 = MD5 di
test. Semua FP kelas dikenal, 0 kandidat.

InsecureSkipVerify non-test semuanya opt-in admin:
S3/Azure SkipVerify, Elasticsearch SkipTLSVerification,
Redis/mail/httpservice config. Bukan default tak aman.

## Review terarah

- File ABAC: kelima handler file (getFile, thumbnail,
  link, preview, info) konsisten requireChannelReadAccess
  + SessionHasPermissionToReadChannel +
  HasPermissionToChannelAction DownloadFileAttachment;
  getFile deleted-file hanya content reviewer terverifikasi
  flagged post cocok. Sibling bersih.
- Auth: perbandingan token/secret constant-time
  (session, OAuth client secret, public link hash,
  pbkdf2 verify).
- SSRF/webhook/config: verdict r336 tidak berubah.

## Denominator vs r336

8 grup sama; grup file ABAC dan auth naik dari
unreachable-runtime menjadi tested-negative teks+sweep;
IDOR channel/team runtime, desktop/mobile, 12 plugin
lain tetap unreachable. 0 positif. Duplicate-check r336
(114 CVE/12bln) tetap berlaku di pin yang sama.

Verdict: honestly empty permukaan terjangkau, tanpa
kandidat/draft/submit. Sisa hunting instance sendiri
butuh akun Bugcrowd + kata user. Recall 44/44, FP 12,
suite 3.916, crossref 8/8 tidak berubah.
