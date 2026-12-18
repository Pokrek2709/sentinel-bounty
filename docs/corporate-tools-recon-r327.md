# Corporate Tools recon/pre-flight r327 (18 Dec 2026)

Atas kata user "Boleh" 18 Dec 2026 15:23 WIB menyetujui target
Corporate Tools. Recon read-only saja: tanpa membuat akun, login,
active testing ke aset target, scanner, submit/email, posting X,
atau transaksi. Verdict: **watchlist, pre-flight NO-GO** — bukan
audit selesai, bukan honestly-empty (denominator 14 grup permukaan,
0 tested, 0 positif; tidak ada klaim bersih).

## Program terverifikasi verbatim (hackerone.com/corporatetools, dibaca 18 Dec 2026)

- Publik, laporan hanya lewat HackerOne program ini.
- Reward CVSS: Critical $2.000–3.000, High $750–1.000,
  Medium $300–500, Low $100–250. Critical s/d $5.000 bila di
  `api.corporatetools.com`, `www.onlineaccount.net`,
  `accounts.northwestregisteredagent.com`,
  `tokenizer.onlineaccount.net`,
  `securepay.onlineaccount-payments.com`, atau API vuln tervalidasi
  di aset Critical-tier, atau akses/leak PII. epik.com cap $1.500
  (efektif 12 Jan 2026), tanpa maksimum $5.000.
- Tier aset = cap severity reward; wildcard
  `*.corporatetools.com`/`*.epik.com`/`*.onlineaccount.net` cap Low.
- Scope terdaftar (mirror bugbounty.fyi dari HackerOne 11–12 Dec):
  100 aset — 94 web, 3 wildcard, 1 Android, 1 iOS, 1 produk
  Website Hosting platform (ditambah 10 Dec 2026); 15 excluded
  (`*staging*`, `*test*`, `*.at.*`, `*api-v3*`, bitmitigate/tp-nl).
  Koreksi list lama: 99 → 100 aset.
- Safe harbor Gold Standard + AI Research Safe Harbor untuk aset
  AI/MCP. "AI-assisted research is allowed, but you must verify
  each finding yourself" + working reproduction; scanner-only tanpa
  PoC manual = Informative. Semua request wajib header
  `X-HackerOne-Handle`.
- Akun test gratis client-portal maks 3, nama
  "HackerOne <username>". Hosting container sendiri boleh diuji
  (berbayar opsional — skip aturan bermodal; temuan internal saja
  PR:L).
- Larangan keras: filing/charge nyata, dispute/chargeback, PI
  orang lain (stop), pesan ke orang/nomor bukan milik sendiri,
  kontak staf/form/chat, malware, social engineering, brute-force
  akun, DoS/mass scanning.
- Out-of-scope notable: CSRF `*.epik.com` Informative (fix
  universal berjalan), XSS dashboard inputs tidak diterima, IDOR
  UUID tanpa jalur discovery realistis Informative, known issues
  internal = Informative tanpa bounty, duplikat self-report =
  Duplicate tanpa bounty.
- Tanpa fee/deposit/enroll dinyatakan; modal tidak wajib untuk
  permukaan bernilai (akun gratis). Aturan skip-bermodal tidak
  terpicu.

## Skor bau r282 formal

Input `~/workspace/sentinel-bounty/r327-work/smell-input.json`:
recentSourceChange major 8 hari (hosting platform masuk scope
10 Dec) = 11 poin; rewardCrowding $5.000/high/4 band = 5 poin;
programAge/audit/tvl/team/config unknown (program lama 1.232
laporan/90 hari + $301rb terbayar dari list, umur persis tidak
terverifikasi). **Skor 16, ceiling 86, confidence 0,30 → skip
fail-closed insufficient data** (<0,35), di bawah skor manual ~24
sebelumnya karena sinyal unknown tidak dikarang.

## Pre-flight hunting live r288

Record `r327-work/preflight-record.json`, hasil **NO-GO**:
- PASS: scope, rate-budget (rencana 10 req/menit), stop-conditions,
  sibling-ledger.
- FAIL verbatim-rules: rate-limit numerik tidak dinyatakan program
  (hanya larangan mass scanning/DoS) — silence bukan izin.
- FAIL enroll-own-accounts + session-readiness: belum ada 2 akun
  test terkonfirmasi (pembuatan akun langkah user, maks 3,
  format nama HackerOne) dan kata hunting ronde ini belum ada.

Penyembuhan gerbang butuh: akun test user dibuat + keputusan risiko
eksplisit user soal rate-limit tak ternyatakan (budget konservatif
+ header wajib), atau aturan tertulis program berubah.

## Pemetaan permukaan (denominator 14 grup, 0 tested)

Butuh akun test (nilai utama): identity/accounts+2FA/Keycloak
(Critical), client-portal/legal/workflows (Critical), payments
quickpay/tokenizer/securepay (Critical, test card saja), API
api/v2/legal/agentprocessing (Critical), epik registrar/accounts
(Critical, cap $1.500), AI chat/MCP (Critical/High, data antar
customer saja), livechat/comms (Critical/High, jangan kontak staf).
Tanpa akun/lokal saja: marketing WordPress (High, banyak kelas
Informative), docs/static (Low), RDAP/whois epik (High/Critical).
Unreachable ronde ini: hosting containers (berbayar, skip modal;
sebab backend-service), mobile apps (runtime-device, Medium),
admin/data-platform hosts (auth-only, Low cap, backend-service),
ephemeral wildcard (Low, butuh evidence bundle + submit ≤1 minggu).
Sumber alternatif r326: official-docs = policy HackerOne terbaca;
explorer/IDL/package/audit-archive not-applicable Web2 tertutup;
source tidak publik (source-not-public) untuk semua grup backend.

## Rekomendasi

Watchlist, jangan hunting sekarang: skor bau skip fail-closed,
program ramai/mateng (1.232 laporan/90 hari), pre-flight NO-GO
3 gerbang. Bila user tetap mau: buat 2 akun test format HackerOne,
keputusan risiko rate-limit, lalu hunting manual terurut
identity → API Critical-tier → AI/MCP data-isolation → payments
test-card, header X-HackerOne-Handle di semua request, verifikasi
manual tiap temuan, stop di PI/filing/charge. Keputusan di user.
