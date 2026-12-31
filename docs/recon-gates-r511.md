# Gerbang recon r511 — patch celah r510 (31 Dec 2026)

Atas kata user 22:42 WIB "Terapkan patch celah skill r510".
Empat celah dari re-audit OrbChain r510 kini wajib di recon
(seksi "Recon wajib sebelum hunting" SKILL.md):

1. **Rute login + serah sesi** — verifikasi metode login aktual
   (password/OAuth/passkey/captcha-Turnstile) dan metode serah
   sesi yang terbukti jalan (takeover browser vs login
   tersimpan) sebelum hunting terautentikasi dijanjikan. Akun
   siap tanpa rute terverifikasi = gerbang, bukan siap hunting
   (OrbChain r509: dua akun siap, Turnstile gagal berulang).
2. **Kedaluwarsa verifikasi email** — tanggal/jam hangus
   verifikasi/aktivasi akun test dicatat di laporan recon +
   list dan diingatkan sebelum hangus (akun pertama OrbChain
   1 Jan ~12:49 WIB).
3. **Pin artefak + drift** — ZIP/plugin/SDK/source yang diaudit
   dipin versi + hash; re-audit membandingkan dan melaporkan
   drift (EDD 0.2.17 r508 → 0.2.18 r510).
4. **Base API aktual** — dipetakan dari bukti SPA/OpenAPI/
   respons same-origin vs subdomain, bukan tebakan
   (`api.orbchain.io` gagal, API terbukti same-origin).

Kegagalan gerbang dicatat sebagai gerbang akses, bukan hasil
uji dan bukan honestly-empty. Kandidat ronde ini 0 (patch
skill, tanpa hunting/submit).
