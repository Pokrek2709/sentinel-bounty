# Recon Finchippay — r462 (28 Des 2026)

Kata user 21:16 WIB, terima risiko submit.
Recon source publik lokal, tanpa akun,
tanpa hunting live/tx/email/submit/X.
Clone lab pin f160192, plain-read saja
(execution-risk check atas clone: tidak
di-build/test/import, detektor Sentinel 0).

## Program terverifikasi ulang

SECURITY.md repo resmi: Critical
$10.000–25.000, High $3.000–10.000,
Medium $500–3.000, Low $50–500; scope
kontrak Stellar + backend API + frontend
+ SDK; safe harbor eksplisit; KYC reward
>$1.000; disclosure 90 hari; AI/automated/
fee/deposit tidak dinyatakan. Drift tetap:
tabel SECURITY_AUDIT_FRAMEWORK beda
(Critical $5.000–25.000), PGP "coming
soon" vs docs/security "published",
audit pihak ketiga TBD/pending,
pre-mainnet checklist semua belum dicentang.
Jalur submit: issue publik #1060
(26 Des 2026, peneliti lain, masih open)
menyatakan security@finchippay.dev tidak
terjangkau + private reporting GitHub
mati. Belum kami uji (tanpa email ronde
ini); tidak ada jalur alternatif resmi.

## Audit source inti

Kontrak 12 file Rust 11.906 baris
(lib.rs 7.349). Auth umumnya benar:
escrow/streams/airdrop/vesting/multi-sig
claim-cancel require_auth pemilik,
CEI + reentrancy guard, upgrade langsung
dimatikan (wajib quorum admin), emergency
withdrawal butuh threshold + timelock.
Backend hanya dipetakan (30 file routes),
tidak diaudit dalam ronde ini.

Observasi utama, di bawah gerbang r237:

1. **Yield escrow oracle bebas** —
   create_yield_escrow (yield_escrow.rs:
   80–140) menerima oracle_address dari
   pemanggil tanpa allowlist, shares =
   amount (placeholder 1:1, pool tidak
   pernah dideposit), claim (142–188)
   membayar principal + max(0, shares ×
   harga oracle / PRICE_SCALE − principal)
   dari saldo kontrak. Oracle jahat buatan
   penyerang dengan harga raksasa =
   menguras saldo token_a kontrak (dana
   escrow pengguna lain) bila kontrak
   terdeploy berisi dana. Gugur gerbang
   submit saat ini: modul dinyatakan
   scaffold feature-gated + TODO
   amm-integration publik, pre-mainnet,
   tidak ada bukti deployment mainnet
   berdana; reachable-sequence ke dana
   nyata belum ada, dan scaffold dikenal
   publik = risiko duplikat/intended-
   unfinished. Dicatat sebagai lead
   Critical bersyarat bila mainnet launch
   tanpa perbaikan.
2. initialize tanpa require_auth
   (lib.rs:1212) — front-run admin bila
   deploy tidak atomik; pre-mainnet,
   kelas umum.
3. claim_yield_escrow/timeout_multisig/
   execute_emergency_withdrawal tanpa
   auth pemanggil, tetapi dana hanya ke
   penerima tercatat — bukan pencurian.

## Denominator dan skor

8 grup: 3 tested-negative source (kontrak
inti escrow/stream/multi-sig; admin/
upgrade/emergency; oracle staleness),
1 pasif (policy/docs/issue), 4 unreachable
(backend dalam, frontend, SDK, deployment
mainnet/state). Kandidat lolos gerbang 0,
bukan honestly-empty. Skor bau tetap
adjusted 64,25 di atas kertas; conf
payout/submit sangat rendah — jalur
submit rusak menurut issue terbuka,
pre-mainnet, reward belum terbukti
terdanai. Rekomendasi: parkir, pantau
mainnet launch + perbaikan jalur submit;
lead yield-escrow dinilai ulang saat itu.

Not checked: backend/frontend/SDK dalam,
duplikat privat (peneliti issue #1060
mungkin memegang laporan), pendanaan
reward, deployment testnet state.

Metrik tidak berubah: recall 163/163,
FP 12, suite 4.160, crossref 8/8,
payout $0.
