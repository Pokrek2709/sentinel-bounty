# RGB Protocol audit r328 (18 Dec 2026)

Atas kata user "Boleh" 18 Dec 2026 15:25 WIB, setelah r327
Corporate Tools ter-push (`fcb78d6`). Audit lokal teks saja:
clone repo resmi gagal execution-risk check sehingga hanya
baca teks plain, tanpa build/test/run kode target, tanpa
transaksi Bitcoin/RGB nyata, akun, scanner, submit/email, X.
Verdict: **honestly empty untuk kandidat Critical siap
submit di atas denominator 33 sel dengan 11 sel
unreachable/pending** (coverage-limited, elevated 33%),
bukan bukti bersih.

## Program terverifikasi verbatim (rgbprotocol.org/bug-bounty, 18 Dec 2026)

- Reward **10.000 USD per kerentanan**, Critical saja:
  "Vulnerabilities that enable inflation, double-spend, or
  any consensus-level break in the RGB protocol."
  Non-critical/code quality/theoretical out, otomatis ditolak.
- Target utama: **RGB consignment validation** — "Any attack
  involving a malicious consignment that goes undetected by
  an honest receiver is considered valid."
- Wajib **working Rust test case** compile melawan repo
  resmi rgb-protocol + penjelasan skenario/impact. Tanpa
  PoC reproduksi tidak direview/dibayar.
- Out: RGB CLI penuh, kode di luar org rgb-protocol, fork,
  implementasi tak resmi, versi usang, pihak ketiga.
- Submit/kontak: halaman contact Association mencantumkan
  rgb.bugbounty@proton.me. Safe harbor dan aturan AI tidak
  dinyatakan. Tanpa modal/akun dinyatakan.
- Versi: stable core 0.11.1 (rgb-aluvm, rgb-consensus,
  rgb-ops, rgb-schemas, rgb-api); HEAD clone yang diaudit
  0.11.2-rc.3/rc.4 dan supporting 1.0.7 — temuan apa pun
  wajib dicek ulang di tag stable sebelum submit, dan
  program menolak versi usang. Catatan governance: kubu
  rgb.tech menyatakan 0.11.1 fork tak direkomendasikan;
  scope program Association tetap org rgb-protocol, risiko
  payout dicatat apa adanya.

## Skor bau r282

Formal via `scripts/target-smell.cjs`: **34, ceiling 79,
confidence 0,55, verdict watchlist**. Sinyal unknown
(audit/TVL/team) di-omit fail-closed, tidak dikarang.

## Coverage denominator r308+r326

33 sel repo x permukaan (CLI dikecualikan): rgb-consensus
5, rgb-schemas 3, rgb-aluvm 3, rgb-ops 10, rgb-api 4,
rgb-strict-encoding 3, rgb-ascii-armor 2, rgb-strict-types
3. Tested-negative teks 22 sel, unreachable/pending 11 sel
(ops/api permukaan dalam belum terbaca 6, supporting
strict skim saja 5; sebab execution-risk-blocked untuk
build/PoC Rust dan permukaan belum terbaca), 0 positif
terkonfirmasi. Sweep detektor 0 invokasi atas kode target
(clone execution-risk); review teks manual 170+39 file .rs
src. Honestly empty di atas denominator 33 sel dengan 11
unreachable — klaim bersih ditolak aturan r326.

## Temuan per permukaan

- **rgb-consensus**: jalur validasi ter-hardening. BundleId
  commit input_map, tiap transisi terikat opid+input_map,
  prev-state dihapus saat dipakai (double-spend opout
  gugur), seal null ditolak, MPC leaf position + DBC
  opret/tapret dicek, SPV menolak tx 64-byte, amount u64
  checked_add, schema_id mengikat validator. Kandidat
  terkuat K1 policy: witness `Tentative`/`Ignored` diterima
  `Valid` tanpa warning bila `safe_height=None`
  (`validator.rs:288,452`) — double-spend hanya bila wallet
  penerima mengkreditkan sebelum finality; semantik
  Tentative terdokumentasi, keputusan finality di caller.
  Di bawah gerbang Critical program tanpa bukti perilaku
  wallet penerima.
- **rgb-schemas**: NIA/CFA/UDA/PFA konservasi amount utuh
  (svs/sas), IFA inflate/burn terikat hak + anti-overflow.
  IFA/PFA/BFA berlabel not-safe-production. BFA mint
  kondisional pada resolver klaim eksternal — guard ada:
  klaim `Plc` wajib resolved sebelum finalize di consensus
  dan `PendingClaims` gagal di rgb-ops, jadi jalur inflasi
  BFA gugur pada jalur default terbaca.
- **rgb-aluvm**: aritmetika checked, jump/call terbatas,
  decode error fail, determinisme terjaga. Observasi
  non-critical: ambiguitas preimage LibId truncasi ISAE u8
  (teoretis, guard charset/urutan kuat), register VM tak
  di-reset antar-exec (kondisional VM reuse), batas
  kompleksitas cl0 mati (DoS saja).
- **rgb-ops/rgb-api**: validasi didelegasikan consensus.
  Lead terkuat hitung ganda alokasi per witness alternatif
  di pay selection (`pay.rs:220,320-325`) — dampak wallet
  lokal, transisi tak seimbang ditolak validator penerima,
  di bawah bar Critical. Reorg/invalid konsisten;
  Tentative/Ignored dihitung valid (sama K1).
- **Supporting strict**: skim teks, unwrap/expect tersisa
  di bin/test/internal invariant, tanpa kandidat Critical.

## Gerbang dan verdict

Tidak ada kandidat melewati r237+r299+r300+r310: tidak ada
reachable sequence inflasi/double-spend ter-pin dengan PoC
Rust jalan (build terblokir execution-risk dan kandidat
terkuat K1 policy-level). Non-critical dicatat observasi
saja sesuai scope program, tanpa draft, tanpa submit.
Sisa layak dalami hanya dengan kata user eksplisit
"tetap lanjutkan" untuk build/test clone: test case K1
Tentative/Ignored dan cek ulang di tag stable 0.11.1.

Metrik tidak berubah: recall 44/44, FP 12, suite 3.916,
crossref 8/8.
