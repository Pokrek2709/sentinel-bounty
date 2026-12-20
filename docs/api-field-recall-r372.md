# r372 — Field-recall API (21 Des 2026)

Atas kata user "Field-recall api" — kelas field-recall terakhir
setelah npm r369, Go r370, mobile r371. Lab lokal teks saja:
tanpa hunting live, submit, email, akun, posting X, atau
menjalankan kode advisory.

## Dataset

`corpus/api-field/cases.json` — 23 kasus advisory/CVE API nyata
terpublikasi, dikutip atau diringkas-bentuk dari sumber publik
dibaca 21 Des 2026. Pin per kasus: advisory ID, versi
terdampak/fixed, URL sumber, SHA-256 potongan rentan dan
patched; catatan per kasus membedakan kutipan bentuk vs
ringkasan prosa/rekomendasi fix; nilai secret diredaksi, tidak
pernah dicetak. 2 kasus per pola untuk 11/12 pola r367,
pagination 1 kasus (kasus pagination kedua yang quotable
JS/Python tidak ditemukan — kandidat dimensi gambar,
GraphQL Elixir, dan REST Java di luar definisi/gate bahasa,
tidak dipaksakan). Tidak ada pola field-unmeasured
(`no_case_patterns: []`), tetapi subbentuk di bawah tetap
unmeasured. 23 potongan patched sebagai negatif field.

| Pola | Kasus (advisory) | Baseline | Sesudah |
|---|---|---|---|
| api-idor | Taskosaur CVE-2026-77514; Directus CVE-2026-142071 | 0/2 | 2/2 |
| api-missing-auth | Strapi CVE-2026-154362; Langflow CVE-2025-3248 | 0/2 | 1/2 |
| api-mass-assignment | Flowise CVE-2026-41267; PicPeak CVE-2026-122256 | 1/2 | 2/2 |
| api-jwt-weak | jsonwebtoken CVE-2022-23540; 9router CVE-2026-49352 | 0/2 | 2/2 |
| api-cors-wildcard-credentials | Open WebUI GHSA-6xcp-7mpr-m7wm; OpenCode CVE-2026-22812 | 1/2 | 1/2 |
| api-rate-limit-missing | LightRAG CVE-2026-85734; Apostrophe CVE-2026-33877 | 2/2 | 2/2 |
| api-ssrf | Trigger.dev CVE-2026-85650; MLflow CVE-2026-64849 | 0/2 | 2/2 |
| api-injection | OneUptime CVE-2026-32306; Mongoose CVE-2026-142595 | 0/2 | 2/2 |
| api-pagination-uncapped | Apostrophe GHSA-6c53-5v48-jp45 | 0/1 | 1/1 |
| api-error-stack-leak | express-restify-mongoose CVE-2026-150049; mcp-searxng CVE-2026-129298 | 1/2 | 1/2 |
| api-webhook-no-signature | OneUptime CVE-2026-33143; Ever Gauzy CVE-2026-135402 | 2/2 | 2/2 |
| api-tenant-filter-missing | Skills provider GHSA-x2xp-mpwv-4hjg; OneUptime CVE-2026-30956 | 1/2 | 2/2 |

Baseline detektor r367: **field recall 8/23, FP patched 1/23**
(patched Directus ter-flag mass-assignment karena sink lama
menangkap `req.body.title` di dalam object literal allowlist).

## Perbaikan miss dalam-pola

Semua perbaikan diuji tidak menaikkan FP fixture r367
(24/24 recall, 0/24 FP, tiap positif tepat 1 finding) dan
tidak menaikkan FP clean-code (12 tetap):

- **IDOR**: sink `findMany/findFirst/findUnique/findOne` dengan
  `req.params` di filter dan `updateOne/findByIdAndUpdate/
  findOneAndUpdate` dengan ID dari `req.params`/`req.body`;
  guard `userId:` hanya mensupresi bila caller-bound
  (`req.user`/`current_user`/`user.id`/`caller`) — `userId:
  req.params.userId` bukan ownership check (Taskosaur).
- **Missing auth**: route mutating `PUT/PATCH/DELETE` sensitif
  di path mana pun, tidak hanya prefix `/api` (Strapi
  `/content-manager/...`). Blanket `POST /api` tidak diambil:
  akan men-flag route login/publik sah dan fixture negatif.
- **Mass assignment**: sink plain `update`/`upsert(req.body)`
  (PicPeak); sink diperketat ke argumen `req.body` utuh,
  sehingga `{ title: String(req.body.title) }` allowlist tidak
  lagi ter-flag (FP patched Directus baseline hilang).
- **JWT**: `jwt.verify` tanpa pinned `algorithms` di file
  (jsonwebtoken alg-none default) dan fallback literal untuk
  secret env (`process.env.JWT_SECRET || '...'` 9router,
  nilai diredaksi di dataset).
- **SSRF**: sink fetch/axios/got/http.get dengan argumen
  property `.url` tersimpan (Trigger.dev `fetch(webhook.url)`)
  dan requests/httpx Python dengan variabel `*url*`
  (MLflow `requests.post(webhook_url)`); guard allowlist/
  hostname tetap mensupresi.
- **Injection**: template interpolation pada SQL builder
  `.append`/`.whereRaw`/`.orderByRaw`/`.selectRaw`
  (OneUptime ClickHouse) dan raw object `findOne/find(req.body
  |req.query)` operator injection (Mongoose sanitizeFilter).
- **Pagination**: parameter `perPage`/`pageSize`/`per_page`/
  `count` selain `limit` (Apostrophe `perPage`); cap
  `Math.min` tetap mensupresi.
- **Tenant**: guard dipersempit dari kata `tenant` di mana pun
  ke bentuk filter `tenantId:`/`tenant_id =`; header client
  `is-multi-tenant-query` tidak lagi mensupresi (OneUptime).

Hasil: **field recall 20/23, FP patched 0/23**, fixture
24/24 + 0/24, recall korpus 138/138, FP clean-code 12 tetap
(118 file, 68 detektor, 8.024 invokasi).

## Miss tersisa (di luar bentuk, tidak dipaksakan)

1. **Langflow CVE-2025-3248** `POST /api/v1/validate/code`
   tanpa auth: pola missing-auth tidak menganggap semua
   `POST /api` sensitif; broadening itu men-flag login dan
   route publik sah. Segment sensitif ad hoc (`validate/code`)
   tidak punya dasar pola bersih.
2. **OpenCode CVE-2026-22812** bare `cors()` wildcard tanpa
   credentials: definisi pola r367 adalah wildcard **plus**
   credentials; bare wildcard pada public API sah.
3. **mcp-searxng CVE-2026-129298** stack lewat MCP logging +
   rethrow, bukan HTTP response `json/send`: broadening ke
   logging akan men-flag log server-side yang sah.

## Unmeasured jujur

- Kasus pagination kedua (hanya 1/1 terukur).
- Subbentuk tanpa kasus quotable ronde ini: JWT tanpa expiry
  murni (kasus JWT yang terambil adalah alg-none-default dan
  fallback secret), OTP rate-limit (kasus terambil login +
  password-reset), NoSQL field-operator bentuk fixture
  (kasus terambil raw-object), tenant list bentuk
  `findAll({})`, webhook provider tanpa route path mengandung
  `webhook`.
- Guard lintas file (middleware global, router-level
  dependency, reverse-proxy rate limit), reachability,
  konfirmasi dua akun/tenant, dan perilaku runtime tetap
  unproven: potongan pendek bukan sampel acak API nyata, dan
  shape-condensed excerpt membuktikan detektor menutup bentuk
  itu, bukan pasti menyala pada file upstream utuh.
