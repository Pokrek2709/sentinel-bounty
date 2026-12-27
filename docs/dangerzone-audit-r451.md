# Laporan r451 — Audit Dangerzone sanitasi (27 Des 2026)

Kata user 23:30 WIB "Audit Dangerzone
sanitasi". Audit source lab lokal saja,
tanpa PR/submit/email, tanpa menjalankan
kode target (clone dangerzone-image terflag
execution-risk, dibaca plain-text saja).

Program terverifikasi ulang 27 Des dari
README repo resmi freedomofpress/
santa-pwn-dangerzone (commit 316cf48,
21 Des) + dangerzone.rocks/news/
2026-12-17-santa-pwn-sequel: capped bounty
$4.500, tiga flag — raster $450 SUDAH
tertangkap @HenriqueGalvim PR #10, sisa
gvisor $1.500 + host $2.550 = $4.050.
Submit PR hanya mengubah letter.age
(terenkripsi age ke kenny.pub), CI
sanitasi Dangerzone, flag dicari di dokumen
sanitasi atau stderr konversi (fuzzy
max_l_dist 4). Payout via Bugcrowd
SecureDrop. AI/agent-friendly eksplisit
("either AI-assisted or not", FAQ agent),
eksperimen lokal dianjurkan, jangan PR
beruntun. Isu lain yang melemahkan
keamanan boleh via Bugcrowd; serangan ke
CI job sendiri out of scope. Deadline/KYC/
safe harbor formal tidak dinyatakan.
Tanpa fee/deposit/modal.

Denominator: dangerzone 8ad2d42
(9 Des 2026, pasca 0.11.2) — jalur host
base.py 500 + container.py 204 +
document.py 343 + conversion_errors.py
116 baris dibaca penuh; dangerzone-image
ff8bf1c (8 Des, v1.1.1) — doc_to_pixels.py
291 + common.py 143 + entrypoint.py 239 +
Dockerfile.in dibaca plain; santa-pwn
workflow + dz.patch + check_submission.py
76 baris. Total 8 file inti 1.912 baris.
Sweep pola shell=True/os.system/eval/
pickle di jalur inti: 0 hit; subprocess
semua argv list tanpa shell.

Arsitektur terkonfirmasi: dokumen via
stdin ke container Podman (network none,
cap-drop all + SYS_CHROOT, no-new-
privileges, userns nomap, seccomp custom,
user dangerzone, image digest terverifikasi
tanda tangan), entrypoint menjalankan
gVisor runsc rootless network none
directfs false, rootfs inner terpisah
(/etc /opt /usr salinan), masking tmpfs
denylist direktori sistem, env outer
diteruskan kecuali daftar host. Di dalam:
MIME via libmagic, PDF/EPUB/SVG/gambar via
PyMuPDF, office via LibreOffice headless
safe-mode, output protokol biner uint16
n_pages/width/height + RGB. Host memvalidasi
pages 1..10000, width/height 1..10000,
baca piksel exact, filter acak ±2 per nilai
byte (fix polyglot 0.11.2), OCR pool spawn
terbatas, stderr disanitasi control-char.

Hipotesis terfalsifikasi dari kode:
(1) /gvisor.flag di root container luar
terbaca dari sandbox — rootfs inner
terpisah di /home/dangerzone/
dangerzone-image/rootfs, flag luar tidak
ada di dalamnya; masking bukan satu-satunya
penghalang. (2) Env host bocor ke sandbox
— podman run tidak mewarisi env host,
hanya -e eksplisit; RUNSC_FLAGS host-
controlled dan tidak diteruskan. (3) Path
traversal nama dokumen/output/archive —
output stem+suffix, archive nama file saja,
symlink archive dir diganti direktori,
parent control-char ditolak (fix 0.11.2).
(4) Protokol piksel overflow/host parser —
dimensi dibatasi sebelum alokasi, baca
exact, PyMuPDF host hanya menerima piksel
mentah + PDF hasil OCR sendiri. (5) SSRF/
network dari dokumen — network none di
container dan gVisor. (6) Temp file tetap
/tmp/input_file — tmpfs per sandbox, satu
konversi per container, symlink butuh RCE
yang sudah setara raster flag. Sisa risiko
nyata sesuai model mereka: RCE parser
LibreOffice/PyMuPDF = raster (sudah
tertangkap), gvisor/host butuh escape
gVisor + container — di luar audit source
sanitasi ini, tidak diklaim teruji.

Duplicate check: audit Trail of Bits
0.11.2 (9 Des 2026) lima temuan, tiga
advisory GHSA-79hg-q3wg-vjwv (polyglot
zip/Python), GHSA-37jv-6mgh-rjmv (replace
file direktori tak tepercaya),
GHSA-gw7c-8vxc-ggv2 (rich-text tooltip);
tidak ada yang menyasar sandbox, semua
sudah terfix di pin yang diaudit. Tidak
ada pengulangan known issue.

Kandidat **0** — honestly empty permukaan
source sanitasi terjangkau, tanpa ✓
(flag gvisor/host masih terbuka, escape
belum teruji runtime).

Not checked: escape gVisor/kernel runtime,
CVE parser LibreOffice/PyMuPDF versi image,
Qubes provider, updater/signatures,
GUI, duplikat privat Bugcrowd.

Langkah user: tidak ada, kecuali mau
eksperimen dokumen lokal (butuh install
Dangerzone + gVisor) atau tutup dengan ✓.

Metrik tidak berubah: npm 18/20, Go 14/18,
recall 163/163, FP 12, suite 4.160, crossref
8/8. Doc repo `docs/dangerzone-audit-r451.md`.
