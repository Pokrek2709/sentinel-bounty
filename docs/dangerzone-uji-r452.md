# Laporan r452 — Uji Dangerzone terparkir (28 Des 2026)

Kata user 00:14 WIB "Tetap lanjutkan uji
Dangerzone terparkir". Tanpa PR/submit/
email. Install kali ini berhasil (approval
disetujui): Podman 4.9.3, crun, runc 1.3.4,
runsc 0.0~20230807 (apt Ubuntu 24.04),
python3-fitz PyMuPDF 1.23.7. Image busybox
berhasil di-pull (docker.io + vfs storage).

Runtime container/gVisor tetap tidak
feasible di VM ini, terbukti berlapis:
(1) overlay+fuse-overlayfs: /dev/fuse tidak
ada; (2) crun: create keyring Operation
not permitted (keyctl diblokir seccomp,
Seccomp=2, 5 filter); (3) runc: setns
mntns Operation not permitted; (4) cgroup
/sys/fs/cgroup read-only, runsc cgroup cpu
controller missing; (5) rootless podman:
newuidmap uid_map Invalid argument (VM
sudah di userns 0→131072/65536); (6) runsc
langsung systrap+ptrace --ignore-cgroups:
sandbox EOF saat start (mounts sync file
kosong). /dev/kvm juga tidak ada. Jadi flag
gvisor/host belum teruji runtime — bukan
bukti aman, batas lingkungan lab.

Uji parser/konversi lokal tanpa container
(dokumen buatan sendiri, canary
CANARY452 di file sentinel, dirujuk
file://): LibreOffice 24.2.7.2 headless —
DOCX external image rel, DOCX altChunk
external, ODT external image, HTML img+
iframe file://, SVG external image, EPUB
external img; PyMuPDF 1.23.7 — SVG render,
PDF link file:// render piksel. Hasil:
canary 0 hit di output PDF mentah, teks
pdftotext, dan stderr pada 8 dokumen.
SVG mencetak "ignoring external image
'file:///...'" ke stderr — path saja,
bukan isi file. Dokumen malformed:
stderr generik, string terkontrol dokumen
tidak terpantul. Catatan versi lokal lebih
tua dari image Dangerzone; hasil ini
falsifikasi jalur file:// parser umum,
bukan klaim atas versi image persis.

Kandidat **0**, tanpa ✓. Status sama
r451: honestly empty source + parser
file:// lokal; escape gVisor/host runtime
belum teruji karena VM memblokir
container. Sisa cap $4.050.

Not checked: escape gVisor/kernel runtime,
CVE parser versi image, Qubes, updater,
GUI, duplikat privat Bugcrowd.

Langkah user: uji runtime butuh mesin
dengan container/gVisor jalan (di luar VM
ini), atau tutup Dangerzone dengan ✓.

Metrik tidak berubah: npm 18/20, Go 14/18,
recall 163/163, FP 12, suite 4.160,
crossref 8/8. Doc repo
`docs/dangerzone-uji-r452.md`.
