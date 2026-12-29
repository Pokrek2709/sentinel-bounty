# Portabilitas Windows r479 (29 Dec 2026)

Atas kata user "Ronde portabilitas Windows" + "Tetap lanjutkan ronde
portabilitas Windows terparkir". Annotation windows-test #432
(919d58c) membuka 9 tes gagal spesifik Windows:

1. Corpus/PHP variant-search pins (5 tes): pin dibangun dari
   `path.relative` — backslash di Windows tidak pernah cocok pin
   berlabel slash. Perbaikan produk: `normalizePinFile` di
   variant-search (source, seedPin, scoreCandidates); pin adalah
   identifier portabel file:line.
2. Log archiver (2 tes): cek `unzip` jalan sebelum API dan unzip
   tidak ada di PATH windows-latest untuk execFile. Perbaikan:
   extractor bercabang platform — bsdtar `tar` di Windows asli
   (System32, bisa zip), `unzip` di Unix/sim (GNU tar tidak bisa
   zip); kode error UNZIP_* dipertahankan.
3. Freeze-gated scripts: spawn `python3` — di Windows itu stub
   Store. Perbaikan: launcher `python` di win32, pola python-scripts.
4. Python unittest track_c annotate: tulis teks menerjemahkan
   `\n`→CRLF sehingga sha draft berubah. Perbaikan tes:
   `newline="\n"` eksplisit; asersi byte-identical tidak dilemahkan.

5. Freeze gate (sisa 1 tes sesudah putaran pertama): 
   `require.main.filename.endsWith('/'+name)` tidak pernah cocok
   path Windows backslash — gate diam-diam tidak pernah menyala di
   Windows. Perbaikan: terima kedua separator.

Tanpa tes dilemahkan/dihapus. Verifikasi akhir: Actions
windows-test + ci-guards pada commit r479.
