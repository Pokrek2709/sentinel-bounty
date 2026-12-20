# Hostinger recon ulang — round 363 (20 Dec 2026)

Atas kata user "Uji skor baru di Hostinger recon ulang"
(20 Dec 2026 18:30 WIB). Recon read-only halaman publik
resmi/dokumentasi saja: tanpa akun/login/hunting live/
scanner/submit/email/X, tanpa request ke target selain
halaman program resmi. Menguji skor terkalibrasi r362 +
pipeline r351–r361 pada target r330 (watchlist, pre-flight
NO-GO, formal 21 skip vs manual 35–40).

## Aturan resmi terverifikasi ulang (verbatim ter-fetch)

HackerOne `hostinger` (policy "Last Revised: 2026-10-21",
ter-fetch 20 Dec 2026):

- Kupon/modal: "Bug Bounty Program participants must
  register a new account at hostinger.com. Participants
  can receive a coupon covering one month of our Premium
  Shared Hosting plan." Klaim via security@hostinger.com
  dengan HackerOne username + email akun Hostinger +
  notice partisipasi HackerOne; "a coupon code that
  covers all expenses for one month of Premium Shared
  Hosting". Agency/H5G: "please email
  security@hostinger.com and ask for a coupon for the
  Agency plan testing" + email hPanel.
- Cross-tenant saja: "Only affects your own account,
  hosting, VPS, or sandbox (only cross-tenant issues or
  impact on internal systems qualify)"; juga own
  AI/Horizons/preview sandbox, own-object IDOR/BOLA,
  race single paid feature, API token vs 2FA by-design
  = N/A.
- Reward: "The minimum bounty amount for a validated
  bug submission is $100 USD, and the maximum bounty
  for a validated bug submission is $25000 USD",
  diskresi penuh ("in no event shall Hostinger be
  obligated to pay you a bounty"); retest $50/$100;
  first response 2 / triage 5 / bounty 14 hari kerja.
- Safe harbor bersyarat diskresi: "if we conclude, in
  our sole discretion, that a disclosure respects and
  meets all the guidelines ... Hostinger will not bring
  a private action against you or refer a matter for
  public inquiry" — bukan explicit.
- Automation: "Scanner output or scanner-generated
  reports, including any automated or active exploit
  tool" N/A. AI tidak dinyatakan di policy ter-fetch.
  Rate-limit numerik tidak dinyatakan.
- Daftar aset scope terstruktur tidak muncul di teks
  policy ter-fetch ("in-scope domain list above" tanpa
  daftar); 11 aset (hostinger.com, cpanel, hpanel,
  builder, ecommerce, payments, ai-builder, reach,
  mail, H5G/Agency, Managed OpenClaw) tetap klaim
  agregator bugbounty.fyi, konsisten dengan r330.

Intigriti Sprint POV (app.intigriti.com, ter-fetch segar
20 Dec 2026): teks resmi yang ter-fetch hanya terms —
validasi Exceptional/Critical 2 hari kerja, High 5,
Medium/Low 15, bonus €25 bila lewat; submit wajib
deskripsi+reproduksi+traffic+request/response+email
test account+IP; disclosure tanpa izin tertulis
dilarang. Scope 7 host, reward Tier 1 Critical
$5.000–25.000 / Tier 2 $4.000–10.000, rate 5 req/detik,
safe harbour full, timeframe 23-11-2026–17-01-2027,
dan kupon Premium dengan Intigriti username semuanya
hanya klaim agregator (bugbounty.fyi salinan 18 Dec),
tidak muncul di teks resmi ter-fetch. Baru sejak r330:
tiga agregator (bugbounty.fyi, bountyhunte.rs,
bbradar.io) menyatakan Sprint paused/private sejak
19 Dec 2026, tidak menerima laporan publik — klaim
agregator, halaman resmi ter-fetch tidak menyatakan
status itu. KYC Intigriti terverifikasi dari help
center resmi: ID check Onfido wajib untuk penerima
pembayaran (KYC/tax/bookkeeping, maks 3 attempt);
blog resmi Intigriti 15 Oct 2026: ID verification
bergeser jadi syarat submit program publik berbayar.
Fee submit tidak dinyatakan di kedua platform.

Modal: tidak wajib via HackerOne (akun gratis + kupon
Premium 1 bulan; Agency coupon terpisah). Ecommerce/
payments penuh di atas Premium tetap belum terverifikasi
gratis (r330). Aturan skip-bermodal tidak terpicu jalur
HackerOne; jalur Intigriti modal unknown dari teks resmi
+ status paused/private agregator.

## Pipeline r351–r362 dijalankan eksplisit

- Skor bau r362, input persis fixture r362: raw 21,
  adjusted **38,5 watchlist**, confidence 0,30,
  ceiling 91, densitas 70 — masuk rentang manual
  r330 35–40. Watchlist terkonfirmasi tool, bukan
  lagi estimasi manual melawan formal skip.
- Router r351 HackerOne (scope verified, safe harbor
  unstated=bersyarat diskresi, source closed, akun
  free-self-serve count 0, modal none, AI unstated,
  automation manual-only, hunting not-granted):
  **no-go** kondisi kini, denominator 9 grup
  (8 permukaan + private-duplicates) 0 reachable.
  Kontrafaktual langkah user saja (2 akun + kata
  hunting, aturan sama): tetap **no-go** — blok
  tersisa persis dua: safe harbor tidak explicit +
  AI rule unstated. Akun/kupon tidak membuka router;
  yang membuka hanya keputusan risiko eksplisit user
  atas dua aturan itu (pola Maxy) atau klarifikasi
  resmi program.
- Router r351 Intigriti Sprint (scope unverified dari
  teks resmi): **recon-only**, denominator 7, 0
  reachable, evidenceNeeded scope/safe-harbor/AI/
  automation/modal verbatim.
- Asset graph r352: 11 node, 8 in-scope, 2
  unknown-scope (Sprint, Managed OpenClaw), 7
  in-scope unreachable-no-account, denominator jujur
  11 (1 reachable = root program). Batas modul: tepat
  satu node program — platform kedua terpaksa node
  docs unknown-scope.
- Sibling matrix r353: 5 fitur cross-tenant ×
  web/api = 10 sel, 0 tested/0 observed/10 untested,
  denominator 11. Sibling = kanal, bukan host —
  matriks per-host harus dipecah jadi fitur.
- Notebook r354: 3 hipotesis parked (hPanel
  cross-tenant IDOR, collaborator-role escalation,
  ai-builder sandbox cross-tenant), 9 permukaan
  untouched, denominator 4.
- Historical r355: 1 artefak terpin policy
  2026-10-21, 1 sinyal unpatched-sibling prioritas
  tinggi (cross-tenant IDOR qualify vs own-object
  N/A), 4 jenis artefak hilang, denominator 6.
- Artefact miner r356: artefak sah satu-satunya
  tanpa akun/request target adalah teks policy
  publik — 0 item/0 hipotesis, 5 jenis artefak
  hilang, denominator 6. Bundle target tidak
  di-fetch (di luar halaman resmi/dokumentasi).
- Heat-map r357+r361 program-facts dari router
  HackerOne: verdict **no-go** (router mengikat,
  heat tidak override), smell terapan dari record
  (21→38,5 watchlist), health 30 confidence 0,50
  (chaining/payout/aiPolicy unknown). Dua permukaan
  eligible ter-rank: builder/ai-builder 52,75
  (conf 0,85) > identity/hPanel 50,75 (conf 0,65);
  ecommerce/payments 41,75 dan Agency/OpenClaw
  50,5 ineligible evidenceReachability low;
  mail/reach 37,25 di bawah minimum 40.
  Denominator heat 6, 0 settled. Hipotesis satu
  jalur bila gerbang dibuka: builder/ai-builder
  preview/sandbox sibling mengekspos file/env
  tenant lain; falsifier dua sandbox sendiri saling
  tak terlihat di semua sibling preview. Runner-up
  hPanel cross-tenant IDOR.
- Evidence pack r358: tidak relevan — tidak ada
  kandidat/temuan untuk dipack (0 tested).
- Curriculum r359: gaps-open-unmeasured (input
  sentinel-self r360), kelas web2 fixture-proven;
  celah Go/mobile tidak relevan target ini.

## Verdict vs r330

Rekomendasi **berubah sebagian, arah sama**: watchlist
kini verdict tool terkalibrasi (38,5), bukan manual
melawan formal skip; jalur HackerOne tetap satu-
satunya layak dan Intigriti Sprint makin lemah
(paused/private klaim agregator 19 Dec + scope/reward/
kupon tak terverifikasi resmi + KYC). Tetapi pre-flight
tetap **NO-GO**, dan pipeline menunjukkan alasannya
lebih tajam dari r330: bukan hanya akun/kata hunting
yang kurang — sesudah semua langkah user pun router
tetap no-go karena AI unstated + safe harbor
diskresi. Denominator 8 grup permukaan r330 bertahan
(9 dengan private-duplicates), 0 tested, 0 positif —
bukan honestly-empty, tidak ada klaim bersih.

Langkah user persis bila lanjut: (1) akun HackerOne;
(2) 2 akun Hostinger baru; (3) email kupon ke
security@hostinger.com (HackerOne username + email
akun + notice HackerOne; Agency coupon email
terpisah bila jalur itu dipilih); (4) keputusan
risiko eksplisit hunting manual cross-tenant akun
sendiri meski AI unstated + safe harbor diskresi,
atau minta klarifikasi resmi dulu; (5) kata hunting.
Jangan submit temuan sama ke dua platform.

Metrik tidak berubah (kode tak disentuh): recall
44/44, FP 12, suite 4.079, crossref 8/8 (r362).
Bukti run: ~/workspace/sentinel-r363-work/.
