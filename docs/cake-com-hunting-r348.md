# r348 — CAKE.com hunting manual, honestly empty permukaan teruji

19 Des 2026 19:39–19:55 WIB. User membuat akun CAKE.com
sendiri (muhammadfaizalazmi@gmail.com, email+OTP) lalu
memberi kata hunting manual + rekam video PoC. Hunting
manual terarah rate rendah di workspace sendiri, tanpa
scanner/fuzzer/enumerasi data orang lain, tanpa pembayaran,
tanpa submit. Workspace: PokrekStudio + BBWS2-1912, owner
sama (satu akun).

## Hasil teruji — bersih

- Stored XSS nama entitas: project, custom field, client,
  dan tag menolak karakter `<>` saat dibuat; entity tampil
  literal (ter-escape) di tracker dan report. Kandidat
  bawah gerbang r347 (nama custom field innerHTML di
  ekstensi, popupDlg/clockifyCustomField.js:43) tidak
  terkonfirmasi runtime lewat jalur nama ini — input
  ditolak sebelum render.
- IDOR konteks workspace dua arah: mengakses konteks
  workspace seberang me-redirect tanpa menampilkan data
  workspace lain. Catatan jujur: kedua workspace owner-nya
  sama, jadi ini bukan uji non-member sejati; isolasi
  antar-akun belum terbukti.
- API key UI: tidak terlihat pilihan scope/expiry di UI.
  Token tidak dibuat, jadi perilaku token (scope efektif,
  expiry, revoke) tidak teruji. Observasi UI saja, bukan
  kandidat.

## Belum teruji (unreachable ronde ini)

- Akun kedua non-member (IDOR/isolasi antar-akun sejati).
- API token call langsung (token tidak dibuat).
- Export/PDF/shared report render.
- Peran non-admin (member/viewer) dan batas izinnya.
- Plaky/Pumble permukaan setara, mobile, marketplace,
  account.cake.com sesi — di luar sesi hunting ini.

## Verdict

Honestly empty permukaan teruji: 0 kandidat, tanpa video
PoC (tidak ada temuan untuk direkam), tanpa draft/submit.
Denominator 8 grup r347: ekstensi tested-negative (r347),
XSS nama entitas + konteks workspace + API key UI
tested-negative ronde ini; sisanya unreachable seperti di
atas — bukan klaim CAKE.com bersih menyeluruh.

Metrik tidak berubah: recall 44/44, FP 12, suite 3.922,
crossref 8/8. CAKE.com ✓ di list dengan catatan sisa.
