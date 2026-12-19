# r345 — ts-async-response-slot-race alias canonicalization (19 Dec 2026)

Menutup miss terdokumentasi r338: detektor async-race
r320 memberi 0 finding di source nyata Keeper karena
slot ditulis `ref.current` di hook, ref dikembalikan
dan di-rename pemanggil menjadi
`injectedBridgeResponseRef`, lalu di-resolve dengan
nama itu. Lab lokal saja, kode target tidak dijalankan,
tanpa hunting/submit/email/X. Clone Keeper r338 tidak
tersimpan — tidak ada klaim sweep ulang file upstream;
bukti fixture sintetis pola alias, verifikasi file
nyata menunggu reaudit clone segar.

## Perubahan

- `src/detection/ts-async-response-slot-race.js`:
  `equivalentSlots` canonicalization base slot fixpoint
  (rename langsung berantai dua arah + rename
  return-hook maju/mundur dengan constraint span),
  semua bagian pola boleh memakai nama ekuivalen,
  evidence `slot_aliases`/`resolve_slot`, dispatch
  telanjang `setRequest` dikenali.
- Fixture sintetis
  `tests/fixtures/ts-async-response-slot-race/hook-return-alias.ts`
  + 5 test baru (25 total detektor, lolos): sebelum
  0 finding, sesudah 1 (reject 37, overwrite 38,
  dispatch 39, resolve 62 via alias); negatif dua-hook
  dan resolve-by-id-via-alias tetap diam.
- Docs: `docs/ts-async-response-slot-race-alias-r345.md`,
  seksi alias di
  `docs/detection-ts-async-response-slot-race-v1.md`.
- Crossref dipulihkan: terukur sebenarnya 6/8 sejak
  r333 (bukan 8/8 seperti diklaim r333–r344); indeks
  `docs/README.md` + allowlist dilengkapi, kini 8/8.

## Metrik terukur ronde ini

- Recall 44/44, FP 12 tidak berubah, crossref 8/8.
- Suite penuh 3.921 tes: 3.916 pass, 0 fail, 5 skipped.

Sisa celah jujur: return objek di-destructure, rename
lewat argumen fungsi, shadow nama base, handler antar
file, dan sweep ulang file Keeper nyata belum
dilakukan ronde ini.
