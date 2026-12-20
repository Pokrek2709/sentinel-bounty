# SimScale audit r376 — pipeline pasif, gerbang akun Intigriti

21 Des 2026. Kata user "Audit SimScale". Program masuk
list dari bugbounty.fyi run 21 Des 00:47 WIB (scope+
MCP and OAuth 20 Des 2026). Policy resmi Intigriti
(app.intigriti.com/programs/simscale/simscale/detail,
crawl 20 Des 2026 19:04 UTC) terverifikasi ulang:

- Aset Tier 2: SimScale API, SimScale Platform,
  SimScale MCP and OAuth (baru 20 Des). Forum/Website
  no bounty. Out: www.simscale.com/api/v1/projects/*
  dan forum/users/*.json wildcard, domain tak terdaftar,
  pihak ketiga (Intercom/HubSpot/Maps/dll).
- Reward Tier 2 €250–€6.000; halaman menampilkan nilai
  250/750/2.000/4.000/6.000 (pemetaan severity persis
  tidak terbaca dari fetch — list lama Low €250/Medium
  €750/High €2.000/Critical €6.000 menyisakan €4.000
  tak terpetakan, kemungkinan tingkat exceptional;
  jangan klaim pemetaan tanpa cek UI login).
- Safe harbour eksplisit. Automated maks 2 req/detik,
  header `X-Intigriti-Username: <username>` wajib.
- Akun: "Use only accounts registered with your
  @intigriti.me address"; self-register Community
  gratis (modal tidak wajib); Professional org bersama
  bisa diminta setelah ≥1 submission. API key via
  halaman API keys akun sendiri.
- Cross-account hanya dua akun sendiri atau target
  data resmi (space/project/CAD/mesh/simulation/run/
  result/workflow/method/data/chat/organization ID
  diterbitkan program untuk bukti akses privat).
- Code execution di workspace Agent/workflow method
  expected; finding hanya bila mencapai luar
  environment itu, stop di proof terkecil (id/hostname),
  dilarang pakai kredensial temuan/metadata cloud/
  scan internal.
- Out-of-scope eksplisit relevan: jailbreak/prompt
  injection chat sendiri, API key disclosure tanpa
  impact, pre-auth ATO/OAuth squatting, API key +
  connected apps (MCP) tetap valid setelah logout
  sampai revoke, quota/credit race, signed URL dalam
  expiry, blind SSRF tanpa impact.
- Fee/deposit/enroll: tidak dinyatakan. Aturan AI dan
  KYC payout: tidak dinyatakan di halaman program
  (Intigriti KYC payout + akun platform = langkah
  user). Deadline: tidak ada (program berjalan).
  Submit hanya via Intigriti dengan akun valid.
  Respons target 5 hari kerja pasca-triage Intigriti.

## Pipeline pasif

Router: Web2/API/MCP manual dua akun, fail-closed di
gerbang akun. Asset graph dari policy + docs publik
SimScale (collaboration/sharing, dashboard spaces,
halaman security/MCP): akun/session/SSO/API key;
project/folder/space/org + sharing view/copy/edit;
CAD import/edit; simulation/mesh/formula/material;
post-processor + download hasil; Agent chat;
MCP server + OAuth connected apps (klaim resmi:
OAuth sign-in, scoped permissions, izin sama dengan
user, revoke kapan saja, audit trail tool call);
API v1 (api.simscale.com/v1) target-data.

Sibling/heat-map tertinggi (hipotesis, belum teruji):
1. MCP/OAuth scope-escalation: token connected-app
   mencapai project/space di luar izin user pemberi,
   atau sibling tool MCP melewati cek izin yang tool
   lain terapkan (permukaan fresh 20 Des).
2. OAuth flow: redirect_uri/PKCE/client registration/
   consent confusion antar dua akun sendiri (di luar
   pre-auth squatting yang out-of-scope).
3. IDOR target-data via API v1/MCP tool: chatId,
   workflow/method/data ID target resmi dari akun
   Community sendiri (bukti yang program minta).
4. Agent/workflow escape: dari workspace expected
   mencapai kredensial/session/data tenant lain —
   stop di proof terkecil sesuai aturan.
5. Sharing permission: view→copy/edit, space/org
   boundary, share-link pasca-revoke.
6. CAD import: parser file/URL import mencapai SSRF
   berimpact atau file tenant lain.
7. Signed URL download hasil lintas project pasca-
   expiry/revoke sharing.

## Gerbang berhenti

Pre-flight 7 gerbang: scope lolos, safe harbour
lolos, rate/header lolos bersyarat username,
modal lolos (Community gratis), submit/KYC langkah
user, AI tidak dinyatakan (risiko dicatat), akun
GAGAL — hunting wajib akun @intigriti.me, yang
mensyaratkan akun researcher Intigriti milik user.
Identitas/kredensial user tidak dipakai dan akun
atas nama user tidak dibuat; tanpa @intigriti.me
tidak ada akun test yang sah menurut policy, jadi
hunting live tidak dijalankan. Ini bukan
honestly-empty.

Denominator 8 grup (akun/session/API-key;
project/space/sharing; CAD; simulation/workflow;
post-processor/download; Agent chat; MCP/OAuth;
API v1 target-data): 0 tested live, 8 unreachable
di gerbang akun, 0 kandidat, tanpa draft/submit/
email/X.

Langkah user persis: (1) buat/login akun researcher
Intigriti sendiri + selesaikan KYC payout bila
diminta platform; (2) catat username Intigriti
(untuk header X-Intigriti-Username) dan alamat
@intigriti.me; (3) register dua akun SimScale
Community dengan alamat @intigriti.me (+alias bila
diizinkan policy — plus-email bypass out-of-scope,
jadi pakai alamat kedua yang sah dari Intigriti
bila tersedia, atau konfirmasi cara akun kedua);
(4) buat API key tiap akun; (5) beri kata hunting —
uji manual maks 2 req/detik, dummy data sendiri +
target data resmi, urutan hipotesis 1→3 dulu.

Metrik tidak berubah (laporan saja): recall 154/154,
FP 12, suite 4.151, crossref 8/8 (r375).
