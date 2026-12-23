# Laporan r424 — Audit Conflux Scan/Confura (23 Des 2026)

Kata user 17:24 WIB. Lanjutan r422 SDK + r423
Fluent/Hub. Scope ConfluxScan + Confura Service.
Tanpa hunting live/submit/email.

Audit clone+sweep lab lokal 3 repo publik resmi:
confura `c4a92a4` (408 file, 87.492 baris, Go),
sirius/confluxscan `c4cbb2c` (396 file, 57.003
baris), conflux-scan-backend `58e48b8` (361 file,
80.012 baris). Total 1.165 file, sweep 22 detektor
**25.630 invokasi, 341 finding, semua false
positive** setelah triase: prototype-pollution 158
(assign field internal state/API, bukan merge objek
tak tepercaya), insecure-transport 41 (URL
test/contoh/RPC konfigurasi), go-unsafe 40 (SQL
format string nama tabel/partisi internal + fixture
test, bukan input pengguna), insecure-crypto 23
(Math.random UI/id), api-unsafe 23, dangerous-call
16, path-traversal 12 (script/tool lokal
FileMap/tool.js, bukan endpoint), npm-unsafe 11,
hardcoded-credential 9 (fixture test), ssrf 6
(fetch API/RPC konfigurasi sendiri), command-
execution 1 (script deploy lokal), xss 1
(lib-dag.js:548 innerHTML tooltip DAG — isi txt
hanya hash blok hex dari render(), bukan teks
penyerang; diverifikasi manual). Kandidat lolos
gerbang r237: **0**.

Denominator 8 grup: 7 tested-negative (SDK
JS/Python/Java/Go r422, Fluent helios r423,
ConfluxScan sirius+backend, Confura), 1 unreachable
(ConfluxHub tanpa source publik + duplikat privat).
Verdict: honestly empty permukaan Scan/Confura
publik; program keseluruhan belum ✓ karena Hub
tertutup.

Metrik tidak berubah: recall 154/154, FP 12, suite
4.151, crossref 8/8, curriculum 8/8. Doc repo
`docs/conflux-scan-confura-audit-r424.md`.
