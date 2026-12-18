# r329 — RGB K1 pendalaman, gugur gerbang Critical (18 Dec 2026)

Atas kata user "Tetap lanjut" 18 Dec 2026 15:55 WIB: persetujuan eksplisit
build/test clone r328. Lokal saja; tanpa transaksi/akun/email/submit/X.
Worktree/commit/push ronde ini diproses atas kata user "Gas" 20:23 WIB
setelah tertahan execution-risk.

Pin: rgb-consensus rc 0.11.2-rc.3 `af951d80890258cbecaafa15bcd81c7c323fe70d`;
stable 0.11.1 `32a67862aef0f4c7a1fdc7834a3555d702f1bdf0`. rgb-api stable
`102f4b09efa8f0e5987e60714364ba693c89def7` / rc
`199a48458a3c5ede1686ba2e71e5e145117e7460`; rgb-schemas stable
`906817a0c24a6bb7d2e53ceac9e2c185ec70a5ff` / rc
`97b9a3cc3c52a396ed259743cda145f4048acb89`.

## Bukti test

Rust test K1 (unit test di validator.rs consensus-rc, cargo 1.100.1):
2 passed. Tentative/Ignored + `safe_height=None` -> `WitnessSafety::Safe`,
Status validity Valid, 0 warnings. Kontrol `safe_height=100` -> Unsafe,
1 warning UnsafeHistory, validity Warnings. Stable 0.11.1: logika sama
di `validate_bundles` (warning hanya bila safe_height Some),
`cargo test --lib` 45 passed/2 ignored; API lama tanpa PendingValidation
jadi test K1 persis hanya di rc, perilaku stable setara dari kode ter-pin.

## Verdict

GUGUR gerbang Critical r237/r299/r300/r310. Perilaku terdokumentasi
verbatim di kode: `WitnessSafety::Safe` = "witness is within the
configured safe height, or none was configured"; "Consensus only warns
about an unsafe witness... caller apply a stricter policy". Tentative
adalah witness valid by design (mempool/channel/RBF). `safe_height`
adalah knob policy caller; tanpa bukti wallet penerima jujur mengikuti
API resmi mengkreditkan sebelum finality, ini bukan consensus
break/inflasi/double-spend terbukti. Duplicate-check publik: tidak
ditemukan laporan K1; status duplikat privat tidak diketahui. Tanpa
draft Track C, tanpa submit. RGB ditutup honestly empty.

Metrik tidak berubah: recall 44/44, FP 12, suite 3.916, crossref 8/8.
