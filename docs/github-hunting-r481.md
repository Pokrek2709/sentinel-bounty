# Hunting GitHub — r481 (30 Des 2026)

Atas kata user 22:48 WIB "Hunting GitHub,
terima risiko AI/Signal". User punya akun
HackerOne. Kandidat 0, tanpa ✓, bukan
honestly-empty. Tanpa submit/email.

## Yang diuji (manual, akun sendiri)

Unauthenticated, rate rendah, hanya aset
Pokrek2709 sendiri:
- Profil + repo publik sendiri terbaca 200
  (kontrol positif permukaan publik).
- GET actions/secrets repo sendiri
  sentinel-bounty: 401 Unauthorized.
- GET hooks repo sendiri: 401 Unauthorized.
- Gists publik: 403 rate limit unauthenticated,
  tidak diulang.

Tidak ada kebocoran secrets/webhook tanpa
auth. Browser live login tersimpan tidak
tersedia di subagent ini, jadi permukaan
terauntentikasi (repo privat, Actions,
OAuth app, Pages, packages) belum teruji.
IDOR lintas akun butuh akun B sendiri yang
belum diketahui ada; akun tidak dibuat atas
nama user.

Denominator 8 grup: 2 tested-negative
(secrets, hooks unauth), 1 pasif, 5
unreachable terauntentikasi/lintas akun.
Kandidat 0. Skor tetap ~28 skip.

Gerbang sisa: akun B GitHub uji sendiri +
browser live login Pokrek2709 untuk tahap
terauntentikasi, atau tutup/skip.
