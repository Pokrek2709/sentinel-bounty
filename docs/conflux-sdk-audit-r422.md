# Laporan r422 — Audit Conflux SDK (23 Des 2026)

Kata user 16:47 WIB. Program terverifikasi resmi
(github.com/Conflux-Chain/bug-bounty-program, pin
`114dc49`): Critical $4.000–20.000, High $1.000–4.000,
Medium $200–1.000, Low $10–200, Informational $0 sejak
22 Des 2026, dibayar CFX. Scope SDK JS/Python/Java/Go +
Fluent Wallet + ConfluxHub + ConfluxScan + Confura.
Submit private vulnerability reporting GitHub repo
terkait, satu isu per laporan, PoC dijalankan sendiri.
Tanpa hunting live/submit/email.

Audit clone+sweep lab lokal 4 repo SDK resmi:
js-conflux-sdk `11dde7c` (126 file), python-conflux-sdk
`f3b9c96` (80), java-conflux-sdk `2e6cddf` (101),
go-conflux-sdk `02afd4d` (144). Total 451 file,
64.142 baris, sweep 22 detektor **9.922 invokasi,
106 finding, semua false positive** setelah triase:
prototype-pollution 60 (assign field ABI/parser internal,
bukan merge objek tak tepercaya), insecure-transport 28
(URL http di JSDoc/contoh/test/license, URL RPC dari
pengguna; contoh resmi lain https), hardcoded-credential
8 (fixture test), path-traversal 5 (script dokumentasi
lokal), dangerous-call 2 (konstruktor Function Java
salah kelas), xss 1, npm-unsafe 1, insecure-crypto 1
(Math.random hanya request-id BaseProvider.js:44;
private key dari sign.randomPrivateKey). Python 0
finding. Kandidat lolos gerbang r237: **0**.

Duplikat publik: isu terbuka js-conflux-sdk #345
(21 Des 2026) — prefix jaringan alamat base32 tidak
dicek saat sign/send, alamat jaringan salah tertanda
tangan sebagai hex sama; kelas dikenal tim, bukan
kandidat baru. Tidak ada CVE/advisory SDK lain
ditemukan pencarian publik.

Denominator 8 grup: 4 tested-negative (SDK JS, Python,
Java, Go), 4 unreachable/belum diaudit (Fluent Wallet,
ConfluxHub, ConfluxScan/Confura, duplikat privat).
Verdict: honestly empty permukaan SDK publik; program
keseluruhan belum ✓ karena Fluent/Hub/Scan/Confura
belum diaudit.

Metrik tidak berubah: recall 154/154, FP 12, suite
4.151, crossref 8/8, curriculum 8/8. Doc repo
`docs/conflux-sdk-audit-r422.md`.
