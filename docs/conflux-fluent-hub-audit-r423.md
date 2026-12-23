# Laporan r423 — Audit Conflux Fluent/Hub (23 Des 2026)

Kata user 16:49 WIB. Lanjutan r422 SDK. Scope Fluent
Wallet (repo publik Conflux-Chain/helios `28a3e4c`) +
ConfluxHub. Tanpa hunting live/submit/email.

Audit clone+sweep lab lokal helios: 1.001 file
JS/TS/TSX, 79.980 baris, sweep 22 detektor **22.022
invokasi, 490 finding, semua false positive** setelah
triase: prototype-pollution 231 (assign field internal
state/RPC, bukan merge objek tak tepercaya),
hardcoded-credential 109 (fixture integration test),
insecure-transport 63 (URL test/contoh/RPC pengguna),
ssrf 34 (fetch RPC/endpoint wallet dari konfigurasi
pengguna), dangerous-call 23 + xss 14 (examples/basic-dapp,
bukan kode wallet; grep innerHTML/
dangerouslySetInnerHTML di packages non-test: 0),
npm-unsafe 7, insecure-crypto 5 (Math.random hanya
shuffle UI/selfCloseId/idCounter, bukan kunci),
path-traversal 4 (script dokumentasi lokal).
Kandidat lolos gerbang r237: **0**.

ConfluxHub: tidak ada repo publik resmi di org
Conflux-Chain (cek API org: helios, fluent-wallet-doc,
fluent-wallet-storybook; tanpa hub) — permukaan
front-end tertutup, unreachable untuk audit source.

Denominator 8 grup: 5 tested-negative (SDK JS/Python/
Java/Go r422 + Fluent helios), 3 unreachable
(ConfluxHub tanpa source publik, ConfluxScan/Confura
belum diaudit, duplikat privat). Verdict: honestly
empty permukaan Fluent publik; program keseluruhan
belum ✓ karena Hub/Scan/Confura belum tuntas.

Metrik tidak berubah: recall 154/154, FP 12, suite
4.151, crossref 8/8, curriculum 8/8. Doc repo
`docs/conflux-fluent-hub-audit-r423.md`.
