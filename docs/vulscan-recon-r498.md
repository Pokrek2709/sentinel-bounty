# Laporan r498 — Recon Vulscan (31 Des 2026)

Atas kata user 02:13 WIB "Recon
Vulscan", skip yang butuh modal.
Recon saja: verifikasi policy resmi
live + gerbang. Tanpa hunting,
tanpa akun, tanpa scanner, tanpa
submit/email.

Policy terverifikasi ulang live
vulscan.com/vdp 31 Des 2026:
Critical $1.337, High $733,
Medium $337, Low $137 — tier
minimum, cap maksimum $1.337,
severity CVSS dapat disesuaikan
dampak bisnis. Submit email
contact@vulscan.com kanal resmi
satu-satunya.

Scope hanya www.vulscan.com.
Out: content.vulscan.com,
learn.vulscan.com, clickjacking
tanpa aksi sensitif, CSRF form
unauthenticated/tanpa aksi
sensitif, MITM/fisik, weak cipher,
library rentan tanpa PoC, CSV
injection tanpa demo, content
spoofing tanpa vektor, DoS,
bruteforce oracle unauthenticated,
SPF/DKIM/DMARC, browser usang,
version/banner disclosure, interaksi
korban tidak wajar.

Aturan: tes hanya akun test
sendiri, disclosure publik minimal
90 hari, data minimum untuk PoC,
berhenti bila ketemu data user.
Safe harbor full eksplisit:
authorized anti-hacking/
anti-circumvention, waiver TOS/AUP
terbatas, tanpa tindakan hukum
good-faith. Automated, AI, fee
submit, deposit, KYC payout, modal
tidak dinyatakan.

Permukaan publik: homepage
www.vulscan.com nyaris kosong —
logo + contact@ + PGP saja, tanpa
form/akun publik terlihat. Satu
website statis adalah seluruh
scope; tidak ada permukaan
terauntentikasi yang terlihat dari
recon, dan tidak ada gerbang modal
yang terkonfirmasi (juga tidak ada
akun test yang bisa dibuat sendiri
dari permukaan publik).

Kandidat 0, bukan honestly-empty,
tanpa ✓, skor bau ~38 watchlist
rendah (plafon sedang, scope satu
website statis, safe harbor full).
Tanpa submit/email.

Gerbang berikut: kata hunting
manual unauthenticated www saja +
keputusan risiko AI; akun test
bila ternyata ada permukaan login.

Not checked: hunting aktif, form/
endpoint tersembunyi, header/TLS
(out of scope sebagian), duplikat
privat.
