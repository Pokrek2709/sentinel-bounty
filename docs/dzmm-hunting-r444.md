# DZMM hunting r444 — permukaan publik unauthenticated (26 Des 2026)

Kata user 20:21 WIB "Hunting DZMM" = kata hunting +
keputusan risiko target ini. Metode manual, tanpa
scanner, rate rendah (~15 request), tanpa akun.
Basis otorisasi: policy resmi DZMM + kata user.

## Policy + geografi terverifikasi resmi

- Policy live www.dzmm.ai/security rev 11 Des 2026:
  scope web app www.dzmm.ai + dzmm.io termasuk API
  yang dipanggilnya, plus aplikasi mobile resmi
  (agregator mengklaim mobile dihapus 18 Des;
  policy resmi yang berlaku). Alias/mirror/staging/
  pihak ketiga out. Submit cyber@dzmm.ai subjek
  [SECURITY], satu temuan per email, sertakan email
  akun uji. Reward s/d 50.000 USDT, payout USDC
  Ethereum/USDT TRON setelah fix. Safe harbour full
  untuk riset sesuai Section 4: akun sendiri saja,
  buktikan di data sendiri/dua akun, stop bila
  menyentuh data orang lain, tanpa DoS/scan rate
  mengganggu, tanpa social engineering.
- ToS www.dzmm.ai/legal/tos Section 6.1 Geographic
  Restrictions: layanan tidak tersedia di wilayah
  sanksi (Korea Utara, Iran, Suriah, Kuba, Crimea/
  Donetsk/Luhansk), Tiongkok daratan (tanpa HK/
  Makau), Amerika Serikat, Jepang, Singapura, UEA,
  Arab Saudi. **Indonesia tidak terlarang.**
  Safe harbour tidak mengangkat 6.1; payout tidak
  bisa ke yurisdiksi terlarang. AI tidak dinyatakan
  di policy.

## Denominator yang benar-benar dicek

Permukaan unauthenticated publik in-scope:
homepage www.dzmm.ai + www.dzmm.io (200, HTML sama),
robots.txt, .well-known/security.txt (policy +
canonical dzmm.io), sitemap.xml, bundle JS utama
/assets/zwcSxJ0w.js (1,86 MB, analisis lokal),
/api/health (200), /api/auth/token unauth (401),
/api/trpc tanpa prosedur (301), /api/app/latest
(200, metadata rilis publik),
/api/character-card-image/404.webp (404), header
homepage + CORS API dengan Origin asing.
Tidak dicek: permukaan authenticated (butuh akun
user), mobile, alias/mirror, pihak ketiga
(Supabase/storage host di bundle = out of scope).

## Hasil: 0 kandidat

- Auth: /api/auth/token tanpa sesi 401, tidak ada
  bypass unauth yang teramati.
- Return-path di bundle tersanitasi: hanya
  /chat?open=summon yang diterima, // ditolak —
  open redirect tidak teramati.
- Image proxy: path card image dipin regex UUID
  v4 + ekstensi gif/webp; 404.webp 404 — SSRF/
  traversal tidak teramati di permukaan ini.
- Secret leak bundle: pola private key/AKIA/sk-/
  ghp_ 0; host Supabase + rls.dzmm.ai adalah
  konfigurasi storage publik, bukan kredensial.
- CORS: homepage ACAO * (HTML publik); API health/
  auth tidak memantulkan Origin asing, tanpa
  credentials — misconfig berdampak tidak teramati.
- Header: HSTS + nosniff ada; CSP hanya
  upgrade-insecure-requests (kelas tidak diterima
  policy tanpa exploit, tidak diklaim).

Bukan honestly-empty: permukaan bernilai
(authenticated chat/karakter/payment, IDOR dua
akun) belum terjangkau tanpa akun user. Tanpa ✓.

## Langkah akun user (tahap dua akun)

User buat sendiri 2 akun DZMM gratis di
www.dzmm.ai (email berbeda, password tidak ke
chat), jangan isi data pribadi/percayapan nyata —
pakai karakter + percakapan penanda buatan sendiri
di akun B. Kirim ke chat hanya email kedua akun
uji (wajib dicantumkan di laporan submit) +
konfirmasi siap; sesi/token jangan dikirim.
Hunting tahap berikut: IDOR chat/karakter antar
dua akun sendiri sesuai Section 4.

Metrik tidak berubah: field-recall npm 18/20,
Go 14/18, recall korpus 163/163, FP 12, suite
4.160, crossref 8/8. Kandidat 0, tanpa submit.
