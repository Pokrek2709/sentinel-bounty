# Porkbun audit r374 — pipeline pasif, gerbang signup

21 Des 2026. Kata user "Audit Porkbun". Policy resmi
porkbun.com/products/bug_bounty terverifikasi ulang:
P1 $750/P2 $500/P3 $250/P4 $0-100/P5 $0, scope
porkbun.com (akun/checkout/OAuth) + api.porkbun.com
termasuk sandbox key (sandbox-only tidak dibayar,
harus mencapai produksi), takeover *.porkbun.com
harmless proof, safe harbor eksplisit, automated
lambat beberapa req/detik, scanner/AI tanpa
reproduksi manual tidak eligible, akun test/
subaccount/sandbox gratis, submit
bug-bounty@porkbun.com.

## Pipeline

Router: Web2/API manual dua akun + sandbox,
pre-flight GO bersyarat (skor adjusted 42 watchlist
recon). Asset graph dari OpenAPI spec resmi v3.143:
utility/pricing publik, apikey management, domain,
DNS/DNSSEC, SSL (private key via API), email,
hosting/linkinbio, Cloudflare, account/funding,
webhook, closeout/marketplace, ANS eksperimental
(out of scope), sandbox/mock. Subaccount tidak ada
di spec; delegasi = scoped key, connected app OAuth,
site share, invite.

Sibling/heat-map tertinggi: (1) permission bypass
key terbatas di keluarga sibling baru — pola
changelog v3.116-v3.123 berulang (cloudflare,
hosting subdomain, email/setPassword tanpa domain
di path, updateAutoRenew array body, dns
history/restore/import); (2) IDOR antar akun pada
record/snapshot/webhook/invoice/backup id;
(3) sandbox escape ke produksi (SANDBOX_UNSUPPORTED
hosting/email/closeout/ANS); (4) persistensi akses
connected-app pasca-disconnect (v3.115-v3.143);
(5) webhook signature/SSRF; (6) login-email
protection sibling; (7) dryRun mengeksekusi
(pola v3.109).

## Gerbang

Signup live: halaman resmi menampilkan banner
one-time identity check (foto ID pemerintah, nama+
kontak cocok form) sebelum register/manage domain;
KB resmi: subset akun baru via Veriff, dokumen
paspor/SIM/residence permit, 1 percobaan/hari maks
3/30 hari. Payment method tidak dibutuhkan.
Verifikasi email+telepon wajib sebelum
subaccount/pembelian. Identitas user tidak dipakai;
hunting dashboard/checkout/OAuth live berhenti di
gerbang ini. Langkah user: isi form persis ID,
Continue with ID Verification, verifikasi
email/telepon, buat sandbox key di
porkbun.com/account/api, subaccount via ACCOUNT >
Subaccounts (tanpa kartu).

Sandbox throwaway tanpa akun tersedia resmi via
MCP create_sandbox_key (pk1_sb_/sk1_sb_, kredit
palsu $1.000, terisolasi); eksekusi hunting sandbox
ronde ini tidak tuntas (egress langsung gagal),
jadi tidak diklaim teruji.

## Denominator + verdict

8 grup: akun/dashboard, checkout, OAuth, API
domain/DNS, sandbox, hosting/email,
webhook/Cloudflare, takeover subdomain.
Teruji pasif: policy + spec + signup gate.
0 grup hunting live tuntas, 0 kandidat, tanpa
draft/submit/email. Bukan honestly-empty; list
tanpa tanda selesai. Sisa: sandbox dua tenant +
restricted key, lalu akun live user untuk
dashboard/OAuth/hosting/email.
