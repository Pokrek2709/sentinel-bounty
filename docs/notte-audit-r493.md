# Laporan r493 — Audit repo Notte lokal (31 Des 2026)

Atas kata eksplisit user 01:38 WIB
"Lanjutkan audit Notte terparkir".
Clone+sweep+manual lab lokal saja,
tanpa target live, tanpa akun,
tanpa submit/email.

Pin: notte `db6f6d0` (3.425 file),
notte-cli `2919df6` (418),
browser-secret-proxy `68bcbc2`
(152), notte-tailscale `a477d07`
(145).

Diaudit permukaan kritis:
browser-secret-proxy hostmatch
(userinfo/otoritas jahat ditolak),
destination SSRF guard (loopback/
private/link-local/CGNAT/NAT64/
6to4/Teredo/numeric-host, resolve
sekali lalu dial alamat tercek),
auth CONNECT constant-time,
sealed token (tanda tangan issuer,
exp wajib, cache kedaluwarsa),
scope per principal+CONNECT host,
authority mismatch ditolak.
notte vault origin verifier +
masking screenshot, node-sdk
cookie file (symlink ditolak,
0600, staging privat), openBrowser
spawn tanpa shell. notte-cli
cookie decrypt domain-filtered,
partitioned/expired dilewati.
notte-tailscale policy grants
tag:notte hanya autogroup:internet,
exit tidak jadi source.
Sweep pola berbahaya Python/Go/TS:
tidak ada eval/exec/shell-True/
pickle/InsecureSkipVerify di kode
produksi; exec hanya argumen
tetap/playground lokal, sha1 hanya
TOTP/PBKDF2 Chromium. PostHog key
publik bukan kandidat.

Kandidat 0, jujur kosong di
permukaan diaudit, tanpa ✓, skor
~40 watchlist. Tanpa submit/email.

Not checked: API/console
terauntentikasi dua akun, runtime
Go (toolchain tidak ada di VM),
monorepo notte di luar permukaan
kritis, duplikat privat.
