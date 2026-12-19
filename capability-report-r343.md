# r343 — Osero SDK reaudit clone+sweep (19 Dec 2026)

Atas otorisasi berdiri user clone+sweep source publik audit
bounty (19 Dec, meski execution-risk). Lab lokal saja:
detektor membaca teks, kode target tidak
dijalankan/diinstall, tanpa hunting/API live/akun/submit/
email/X. Deposit Sherlock 250 USDC tidak dilakukan.
Reaudit r303 (17 Dec, clone gagal execution-risk, sweep
0 invokasi; ronde ini menutup celah itu).

## Pin (clone shallow segar 19 Dec 2026)

- osero-io/kit HEAD `4b3e010bcb71e5acc7e50c38d9690784dbe46b69`
  (main). `packages/client/package.json` name `@osero/client`
  version **1.1.0** — identik versi scope Sherlock r303
  (pin scope commit pendek `63f918f`; fetch ref pendek
  ditolak remote, diff pin-vs-HEAD tidak terverifikasi
  byte-per-byte). Indikasi kuat tak berubah: `lib/api.ts`
  tetap 3.410 baris persis hitungan r303.
- SHA-256 file inti: api.ts `17644cdd…934ee`, validation.ts
  `8b896ca3…81fc8f`, plan.ts `50bb20c0…52045`,
  prepareSwap.ts `9fca68b5…e2363`, allowance.ts
  `03f0e70f…e9024`.

## Sweep

13 detektor TS/JS (secret-scan, hardcoded-credential,
insecure-crypto, insecure-transport, dangerous-call,
tainted-xss/ssrf/prototype-pollution/deserialize/
command-execution/open-redirect/redos,
ts-async-response-slot-race) atas 70 file .ts
packages/client: **910 invokasi, 42 finding mentah, semua
FP**. Primary (src non-test, 43 file/13.667 baris):
559 invokasi, 16 finding. Context (test/fork, 27 file):
351 invokasi, 26 finding.

- hardcoded-credential 29: 26 fixture test (apiKey/token
  dummy) + 3 primary balances.ts:199/206/213 `token:
  'USDC'|'USDS'|'sUSDS'` — simbol token, bukan kredensial.
- tainted-prototype-pollution 9: telemetry.ts:360-376,
  523-524 spread field error/context/event terenumerasi
  satu-satu ke objek literal baru (sanitizer), bukan merge
  kunci penyerang ke prototipe.
- insecure-crypto 2: telemetry.ts:429 Math.random fallback
  ID bila crypto.getRandomValues absen + :530 sampleRand
  Sentry — bukan material kunci.
- dangerous-call 2: simulation.ts:188 +
  validation.ts:108 `RegExp.exec`, bukan command exec.
- secret-scan/insecure-transport/ts-async-response-slot-race:
  0 finding.
- Batas jujur: 7 detektor taint skip 52/70 file (364
  invokasi skipped/error parse — parser JS gagal sintaks
  TS, mis. api.ts:9); 18 file terparse, 0 finding taint
  selain kelas telemetry di atas. Sweep taint parsial,
  bukan bukti bersih.

## Review manual execution/approval/agregat/slippage

- Execution step: assertSwapQuoteInvariants
  (api.ts:2269-2405) mengikat sender, amount, aset,
  slippageBps, referral, provider, expiry, format amount;
  approval step kanonik approve(spender, requiredAmount)
  byte-per-byte (assertApprovalCalldata:2464-2496),
  requiredAmount ≤ input (:2388), token = source,
  recipient = token, value 0. Execution step hanya
  sender+chain (assertPreparedTransaction:2448-2462
  dipanggil :2399) — recipient/calldata/value otoritas
  API. Mekanisme persis r303, tak berubah.
- Agregat approval: cap per-step saja, tanpa cap agregat
  lintas approvalSteps maupun siklus refresh;
  prepareHostedWorkflow (api.ts:1445-1600) mengembalikan
  approval pertama yang kurang, siklus berikutnya
  menambah spender baru masing-masing sampai penuh input,
  allowance persisten. Persis r303.
- Slippage hosted: quote.minimumOutput hanya dicek
  ≤ expectedOutput (api.ts:2340-2345), tidak diikat bawah
  ke slippageBps — respons API crafted bisa menetapkan
  minimum nyaris nol. Kelas sama #120 (API otoritatif
  atas execution; desain dinyatakan policy r303), bukan
  kandidat mandiri. Slippage lokal sehat:
  applySlippageDown/Up di quoteSwap.ts, enforcedBy 'none'
  butuh opt-in allowUnprotectedSlippage
  (prepareSwap.ts:267), allowance-capped exact-out
  menolak policy 'max' (allowance.ts:148 konteks r303).
- validateExecutionPlan/validateExecutorBinding
  (validation.ts:335/437) mengikat account+chain langkah
  pertama, plan campuran ditolak (r303, terkonfirmasi
  baca ulang). Recovery sender-free terdokumentasi
  (api.ts:738), kelas #120.

## Duplicate-check

- #120 (27 Nov 2026, Critical claim, execution-step
  insufficiently validated, deposit waiver diminta) —
  masih klaim publik, mekanisme execution opaque ronde
  ini + minimumOutput longgar jatuh ke kelasnya.
- #135 (15 Dec 2026, High claim, aggregate approval
  exposure, state open per cek 19 Dec, deposit-blocked)
  — agregat approval ronde ini persis klaimnya.
Duplikat privat Sherlock tidak terjangkau.

## Denominator (aturan r326) vs r303

10 grup: 8 tested-negative teks+sweep (invarian quote
hosted, approval kanonik per-step, execution step —
positif-dikenal duplikat #120, agregat approval —
positif-dikenal duplikat #135, slippage lokal +
opt-in, plan/executor binding + adapter, allowance
policy, telemetry/balances/simulation/validation sweep
FP terklasifikasi) — metode naik dari review teks r303
(0 invokasi) menjadi teks + detector-sweep r343, dengan
catatan taint parsial 52/70 file skip parse TS.
2 unreachable: hosted Swap API black-box 5 endpoint +
staging (source tidak publik, butuh API key sendiri +
kata user + deposit/KYC keputusan user) dan duplikat
privat Sherlock (source-not-public). Unreachable
2/10 = 20% (noted, tidak elevated), remainder disebut.
0 positif baru terkonfirmasi.

Gerbang pre-draft r237: tidak ada kandidat lolos
(reachable-sequence baru + duplicate-check + PoC).
Tanpa draft, tanpa submit.

Verdict: honestly empty temuan baru siap submit di atas
denominator 10 grup dengan 2 unreachable — bukan bukti
bersih. Recall 44/44, FP 12, suite 3.916, crossref 8/8
tidak berubah (ronde audit, tanpa perubahan kode
detektor). Work: `~/workspace/sentinel-r343-work/`
(sweep.cjs, sweep.json, sweep.txt, clone kit).
