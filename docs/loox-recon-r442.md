# Loox recon r442 (26 Des 2026)

Recon pasif publik saja atas kata user 19:28 WIB.
Sumber resmi dibaca langsung 26 Des 2026:
loox.app/legal/loox-bug-bounty-policy
(last updated Desember 2026). Tanpa hunting
aktif, tanpa akun/dev store, tanpa email/submit.

## Program terverifikasi resmi

- Scope persis 5 host: loox.io (merchant admin,
  storefront widgets, review forms, Loox APIs),
  checkout.loox.io, images.loox.io + subdomain
  loox.io lain yang melayani app, app.reviewers.com
  (Reviewers.com app + API), partners.loox.io
  (partner portal). Selain itu out kecuali
  konfirmasi tertulis. Out eksplisit: loox.app
  marketing + status.loox.app, help center pihak
  ketiga (Freshdesk/Intercom/Webflow/Shopify/
  Cloudflare/Customer.io), staging/QA, DoS/volume.
- Yang dicari verbatim kelasnya: akses admin/
  settings/billing/data non-publik merchant lain,
  data pribadi shopper/reviewer belum terpublikasi,
  account takeover/auth bypass/privilege escalation,
  stored XSS di merchant admin/store lain, SSRF,
  SQL/NoSQL injection, RCE, leaked credentials.
- Reward verbatim "Example reward ranges":
  Critical $1,000 - $2,000; High $500 - $1,000;
  Medium $100 - $300; Low Hall of Fame recognition.
  Severity/reward diskresi Loox (CVSS v3 + internal),
  keputusan final, low real-world impact bisa $0.
- Aturan uji: hanya Shopify development store
  milik sendiri maks 2 (untuk cek cross-store);
  "Loox does not provide test accounts, sandboxes
  or API keys." Dilarang store merchant/demo
  (loox-demo-store disebut), post review/upload/
  email/redeem di store orang, data orang maks
  5 record pertama sebagai bukti lalu stop+report,
  automated tools tidak boleh bulk-extract/degrade.
  Kecelakaan menyentuh data nyata: stop, lapor
  bug-bounty@loox.io maks 24 jam, hapus, safe
  harbor tetap berlaku.
- AI/automation eksplisit: "You may use AI tools
  and scanners in your research." Wajib nama
  penanggung jawab, reproduksi pribadi, ungkap
  bila AI menulis laporan; "Do not send reports
  automatically through an AI system, agent or
  script: a person must review and send every
  report." Klaim karangan/severity digelembungkan
  ditutup tanpa reward.
- Safe harbor full eksplisit: patuh policy +
  good faith = tidak ada legal action, riset
  dianggap authorized, kerja sama resolusi;
  gugur bila aturan uji dilanggar sengaja.
- Submit email bug-bounty@loox.io bahasa Inggris,
  satu temuan per email, host/endpoint + impact +
  langkah plain-text yang bisa diikuti di dev
  store mereka; tidak bisa direproduksi = tidak
  eligible. First valid reproducible only;
  duplikat/varian satu root cause tanpa reward.
  Ack target 10 hari kerja; fix target Critical
  3 hari, High 7 hari, Medium 60 hari kalender.
- Payout PayPal USD maks 30 hari setelah fix
  terkonfirmasi + detail diterima (nama, negara,
  email PayPal; alamat mungkin untuk pajak/
  sanksi). Tanpa kripto/invoice. Fee/deposit/
  modal tidak dinyatakan. Disclosure publik hanya
  izin tertulis sebelumnya. Hukum Israel,
  pengadilan Tel Aviv-Jaffa.

## Permukaan publik (sumber terbuka)

Produk Shopify reviews/referrals app sejak 2015,
klaim 100.000 bisnis e-commerce, Built for
Shopify, rating app store 4,9. Permukaan yang
dinyatakan program: merchant admin, widget
storefront, review form + upload foto/video,
API, checkout extension, image serving,
Reviewers.com, partner portal. Kelas realistis
Sentinel: cross-merchant IDOR/authz (dua dev
store memang disiapkan policy untuk itu),
stored XSS via review/media, SSRF/injection di
API, secret leak. Source aplikasi tidak publik;
repo publik loox-io yang ditemukan hanya
loox-widget-builder (agent skill Apache-2.0,
Nov 2026), bukan kode app. Postur terpublikasi:
pentest tahunan pihak ketiga (terakhir Jun 2026),
Shopify annual security assessment, scan kode
harian otomatis. Hall of Fame ada; daftar nama
tidak dibaca ronde ini. Daftar not-eligible +
working-as-designed sangat luas (header, CSRF
non-sensitif, enumeration, rate limit, self-XSS,
open redirect tanpa token theft, dsb).

## Skor bau dan verdict

Raw 33, unknownWeight 18, adjusted
33 + 18×0,25 = **37,5**, confidence 0,7.
Verdict: **watchlist sedang-rendah** — di atas
Bloomsbury 34,25/GObugfree 36, di bawah
Skin.Club 40,75/Creek 45,5/Macroscope 51,75.
Plus: safe harbor full, AI eksplisit boleh,
scope 5 host dengan kelas cross-merchant yang
memang dicari, policy segar Des 2026. Minus:
plafon kecil ($2.000 maks, Medium $100–300),
produk mateng + pentest tahunan, source tertutup,
gerbang Shopify dev store milik user, manusia
wajib review + kirim laporan sendiri.

Denominator 8 grup: 1 tested-negative pasif
(policy/scope), 7 unreachable di recon.
Kandidat 0, lead 0, bukan honestly-empty,
tanpa ✓. Hunting hanya setelah user membuat
Shopify development store sendiri (maks 2) +
kata hunting; submit tetap manusia. Payout
terdekat tetap PoC Creek.
