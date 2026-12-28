# Laporan r460 — Cari target baru skor bau tinggi (28 Des 2026)

Kata user 19:21 WIB. Read-only publik, tanpa
akun/email/submit/hunting/login X. Saring cash
nyata, tanpa modal, belum di list. Skor bau
target-smell.cjs, adjusted = raw +
unknownWeight x 0,25. Input tersimpan di
~/workspace/bugbounty-defi/<program>/
smell-input-r460.json.

Tiga program terverifikasi resmi ditambah ke
list Belum dikerjakan, tanpa ✓:

1. **Finchippay — adjusted 64,25** (raw 53,
   conf 0,55), watchlist (conf <0,6 menahan
   band prioritas). Di atas kertas melewati
   Furlpay 63,25, tetapi kredibilitas
   payout/submit jauh lebih lemah. SECURITY.md
   repo resmi FinChippay/Finchippay-Solution:
   Critical $10.000–25.000, High
   $3.000–10.000, Medium $500–3.000, Low
   $50–500, submit security@finchippay.dev,
   scope kontrak Stellar + backend API +
   frontend + SDK, safe harbor eksplisit,
   KYC reward >$1.000, disclosure 90 hari.
   AI/automated/fee/deposit tidak dinyatakan.
   Tanpa modal: audit source publik lokal.
   Sinyal bau: audit pihak ketiga TBD/
   pending, pre-mainnet checklist belum
   jalan, drift besar — tabel reward
   SECURITY.md vs SECURITY_AUDIT_FRAMEWORK
   beda, PGP "coming soon" vs "published",
   GOVERNANCE menyebut platform eksternal
   vs email. Issue publik 26 Des 2026:
   security@finchippay.dev tidak terjangkau
   dan private reporting GitHub mati —
   jalur submit saat ini rusak menurut
   peneliti lain, belum kami uji (tanpa
   email ronde ini).
2. **Avala — adjusted 39,75** (raw 31,
   conf 0,65), watchlist. security.avala.ai
   resmi (rules efektif 26 Okt 2026):
   Critical $500–1.500, High $250–500,
   Medium $100–150, Low $25, pool cap
   $5.000/bulan, discretionary, submit form
   magic-link. Scope Mission Control +
   api.avala.ai Django/MCP + SDK PyPI/npm +
   Auth0 config + infra publik. Safe harbor
   disclose.io eksplisit; scanner produksi
   wajib izin tertulis; laporan LLM wajib
   validasi independen; timeline respons/
   pembayaran dicabut Okt 2026. SOC 2 Type
   II, seed pre-Series-A. Tanpa modal audit
   SDK publik; hunting API butuh akun +
   kata hunting.
3. **GroveX — adjusted 38,25** (raw 27,
   conf 0,55), watchlist. grovex.io/
   bug-bounty resmi: Critical s/d $5.000,
   High $1.000–3.000, Medium $250–1.000,
   Low $50–250, submit support@grovex.io.
   Scope web + API + WebSocket + app
   Android/iOS + auth/2FA/withdrawal/
   API-key. Safe harbour eksplisit, akun
   sendiri, AI/KYC/fee tidak dinyatakan.
   Statistik resmi: 100 submission
   HackenProof + ~30 kanal lain, Hall of
   Fame kosong, audit/pentest terpublikasi
   tidak ditemukan. Akun exchange/KYC untuk
   permukaan bernilai belum terverifikasi;
   hunting butuh kata user + cek gerbang
   akun dulu.

Disaring keluar: QEX Africa adjusted 37,25
(Critical s/d $5.000, safe harbour, audit
internal saja, SOC 2/pentest pending) —
akun tier 1 wajib BVN Nigeria, permukaan
terauntentikasi tidak bisa dibuat sendiri
dari Indonesia, skip gerbang akun. Tessik
$250–2.500 diskresi di domain railway.app
+ KYC; 1mind/dosya.dev reward diskresi
tanpa tabel; Nordantech paused; Kernel
private invite-only (sudah dicatat seen);
Intempt reward kredit bukan cash; BNESIM
maks €500; program baru Des 2026
bugbounty.fyi semua sudah di list/seen;
Aikido/Spark/ShipHero sudah dinilai
pantauan, skip.

Rekomendasi: recon Finchippay (audit source
publik lokal, tanpa akun/modal) hanya bila
user menerima risiko jalur submit rusak +
payout pre-mainnet belum terbukti; alternatif
recon Avala SDK atau hunting Orca Scan dua
akun. Retry mint Furlpay besok jadi r461.
Kandidat temuan 0.

Not checked: source Finchippay/Avala/GroveX
belum dibaca, duplikat privat, pendanaan
reward, gerbang akun GroveX/Avala, coverage
X tidak dipakai.

Metrik tidak berubah: recall 163/163, FP 12,
suite 4.160, crossref 8/8, payout $0.
