# r330 — Hostinger Sprint recon/pre-flight, watchlist NO-GO (18 Dec 2026)

Atas kata user "Boleh" 18 Dec 2026 20:21 WIB. Recon read-only: tanpa
akun/login/active testing/scanner/submit/email/X. Worktree/commit/push
diproses atas kata user "Gas" 20:23 WIB setelah tertahan execution-risk.

## Terverifikasi resmi

Intigriti Sprint (`app.intigriti.com/programs/hostinger/hostingersprintprogrampov/detail`):
validasi Exceptional/Critical 2 hari kerja, High 5, Medium/Low 15,
bonus €25 bila lewat; submit wajib deskripsi+reproduksi+traffic+
request/response+email test account+IP; disclosure tanpa izin tertulis
dilarang. Scope persis/reward tier/rate-limit TIDAK muncul di teks resmi
ter-fetch — angka Tier1 $5–25rb/Tier2 $4–10rb, 7 host
(hpanel/builder/ecommerce/payments/ai-builder/mail/reach), rate
5 req/detik, safe harbour full, 22 laporan/1 diterima masih klaim
agregator bugbounty.fyi.

HackerOne hostinger (policy revisi 2026-10-21, verbatim): 11 aset
(hostinger.com, cpanel, hpanel, builder, ecommerce, payments,
ai-builder, reach, mail, H5G/Agency, Managed OpenClaw), reward
$100–25.000 diskresi, retest $50/$100, first response 2 hari
kerja/triage 5/bounty 14. Hanya cross-tenant/internal yang qualify;
own account/hosting/VPS/sandbox, scanner output, CSRF, self-XSS, race
single paid feature, API token vs 2FA by-design = N/A. Safe harbor
bersyarat diskresi ("if we conclude, in our sole discretion").
Automated/AI tidak dinyatakan; scanner-generated report N/A.

## Modal — kunci

TIDAK wajib via HackerOne: register akun Hostinger baru gratis, lalu
kupon Premium Shared Hosting 1 bulan gratis dari security@hostinger.com
(username HackerOne + email akun). Itu menutup hPanel/builder/mail
dasar. Ecommerce/payments penuh: Premium tidak termasuk ecommerce
(Unlimited/trial terbatas, payment provider tidak bisa connect di
trial) — belum terverifikasi apakah kupon/Agency coupon menutupnya.
Via Intigriti kupon tidak dinyatakan di teks ter-fetch. Akun gratis
bisa build/preview builder, publish butuh plan. Verdict: aturan
skip-bermodal TIDAK terpicu selama jalur HackerOne + kupon; permukaan
ecommerce/payments penuh ditandai belum terverifikasi, bukan
diasumsikan gratis. Intigriti: registrasi gratis, KYC/ID-check wajib
untuk payout (Onfido), fee submit tidak dinyatakan.

## Skor bau + pre-flight

Skor bau formal tool r282 (dijalankan saat pemrosesan worktree):
**21/ceiling 91, confidence 0,30, skip fail-closed insufficient data**
(known weight 30/100: recentSourceChange major 25 hari 11 poin,
rewardCrowding $25.000/medium/4 bands 10 poin; programAge/audit/tvl/
teamSize/configHygiene unknown tidak dikarang). Estimasi manual ronde
ini ~35–40 watchlist dicatat apa adanya di samping skor formal;
verdict ronde tetap watchlist, pre-flight NO-GO.

Pre-flight r288 NO-GO: PASS scope/rate-budget/stop/sibling; FAIL
verbatim-rules Sprint (scope/reward/rate agregator) + rate numerik
HackerOne tidak dinyatakan, enroll-own-accounts (belum ada akun
platform + 2 akun Hostinger), session-readiness (kata hunting +
pilihan platform belum ada).

Denominator 8 grup permukaan, 0 tested, 0 positif — bukan
honestly-empty: identity/hPanel, builder/ai-builder sandbox,
ecommerce, payments, mail, reach, Agency/H5G, Managed OpenClaw.
Nilai utama cross-tenant IDOR/BOLA + auth.

## Rekomendasi

Watchlist, layak dibuka via HackerOne (bukan Intigriti): policy
verbatim + kupon modal + scope lebih luas; Sprint Intigriti hanya
bila scope/reward terkonfirmasi resmi dan kupon setara dinyatakan.
Jangan submit temuan sama ke dua platform. Langkah user bila lanjut:
akun HackerOne, 2 akun Hostinger baru, email kupon ke
security@hostinger.com, keputusan risiko hunting manual cross-tenant
akun sendiri.

Metrik tidak berubah: recall 44/44, FP 12, suite 3.916, crossref 8/8.
Tanpa tanda selesai di list (recon). Work: smell-input +
preflight-record di arsip ronde.
