# r367 — Fixture API pertama + detektor `api-unsafe-patterns`

20 Dec 2026, kata user "Fixture api pertama". Celah terukur
r359: api kelas unmeasured prioritas (Go ditutup r364–r365,
mobile r366). Lab lokal saja: tanpa hunting live/submit/
email/akun/X, kode target hanya dibaca sebagai teks.

## Korpus fixture berlabel

`corpus/api/` — 24 positif + 24 negatif sintetis
(Node/Express + Python FastAPI/Flask, bentuk kanonik, ditulis
untuk ronde ini, bukan salinan kode target; semua secret
adalah string fixture), 2 per pola, manifest
`corpus/api/manifest.json`:

| Pola | Positif | Negatif aman |
|---|---|---|
| IDOR tanpa ownership | findById(req.params.id) Express; query(Order).get(id) FastAPI | findOne ownerId; filter owner_id |
| Auth middleware hilang | DELETE /api/admin tanpa middleware; PUT /api/admin/settings Flask tanpa login | requireAuth+requireRole; Depends(require_admin) |
| Mass assignment | findByIdAndUpdate(req.body); setattr loop request JSON | destructure allowlist; ALLOWED_FIELDS |
| JWT lemah | algorithms ['none','HS256']; encode secret "secret" tanpa exp | verify HS256 + sign expiresIn env secret; decode require exp |
| CORS wildcard+credentials | cors origin '*' credentials; CORSMiddleware allow_origins ["*"] allow_credentials | allowlist origin + credentials ×2 |
| Rate limit hilang | POST /api/login; POST /api/otp/verify Flask | express-rate-limit; flask-limiter 5/menit |
| SSRF URL user | fetch(req.body.url); requests.get(request JSON url) | allowlist hostname; host tetap + id int |
| SQL/NoSQL injection | template literal SQL req.params; findOne username/password req.body | query parameter ?; cursor %s parameter |
| Pagination tanpa cap | limit req.query → .limit(limit); Query(50) tanpa le | Math.min(...,100); Query(50, le=100) |
| Error stack bocor | res.json err.stack; jsonify format_exc() | log server + error generik ×2 |
| Webhook tanpa signature | POST /webhooks/billing req.body; Flask /webhook/deploy | constructEvent; hmac compare_digest |
| Tenant filter hilang | Project.find({}); query(Project).all() | find tenantId; filter tenant_id |

Positif masuk `corpus/labels.json` (97→121 label, family
`api` baru di `scripts/measure-recall.cjs`; family api
mencakup ekstensi .js dan .py).

## Celah detektor lama terbukti

Diukur sebelum detektor dibangun, di korpus yang sama: lima
detektor generik r337 masing-masing **0/24** (secret-scan,
dangerous-call, hardcoded-credential, insecure-crypto,
insecure-transport). Keluarga tainted-*: tainted-ssrf
**1/24** dan ikut men-flag negatif allowlist SSRF (guard
hostname tak dikenali), tainted-sql **1/24** (SQL template
literal), tainted-py-ssrf **0/24** (parser subset Python
menolak dekorator — bentuk FastAPI/Flask parse-fail).
Sepuluh dari dua belas keluarga pola tanpa cakupan generik
sama sekali. Detektor API khusus perlu, dan dua keluarga
yang sudah tercakup sebagian tetap masuk detektor API agar
satu gate bahasa + satu pola bukti.

## Detektor

`api-unsafe-patterns` (ke-67, nyata ke-66, API pertama):
regex satu file, komentar di-blank, language gate
.js/.mjs/.cjs/.ts/.py (`api-language-gate.js`), terdaftar
registry/CLI/kedua SKILL.md. Recall fixture **24/24** (2/2
per pola, tepat 1 finding per file), FP **0/24** negatif.
Evidence tidak pernah mencetak nilai secret (literal
di-blank, teruji).

Guard supresi level-file dinyatakan jujur: token ownership/
allowlist/limiter/signature/tenant di file yang sama
menekan aturannya, dan token expiry di file menekan aturan
JWT tanpa-expiry — tukar recall demi presisi. Match
membuktikan bentuk ada di teks; guard lintas file dan
perilaku runtime tidak terbukti, confidence `potential`.

Tetap unmeasured (manifest): guard terdaftar di file lain
(global middleware, router-level Depends, rate limit
reverse-proxy), konfirmasi dua akun live (IDOR/tenant,
preflight CORS, verifier JWT ter-deploy), permukaan
GraphQL/gRPC/Rails/Django/Laravel/Spring, subshape SQL
f-string Python (aturan ada, tanpa fixture), field recall.

## Sweep Keeper (clone lokal r338)

Clone Keeper yang sudah ada lokal (`r338-work/web`, pin
a9f6ac6) dipakai ulang, tanpa clone baru. Permukaan JS/TS
di clone itu: 4.024 file (.js/.mjs/.cjs/.ts/.tsx, tanpa
node_modules/dist/build/coverage). Sweep teks saja: 4.024
invokasi, 0 error, **0 lead**.

Ditriase jujur: clone itu kode klien wallet (tanpa route
server Express/FastAPI/Flask), jadi 0 lead membuktikan
tidak ada lead palsu di 4.024 file klien JS/TS — bukan
presisi lapangan API server. Honestly-empty Keeper untuk
temuan siap submit **bertahan**; tidak ada kandidat, tidak
ada submit/email. Field precision/recall API server tetap
unmeasured sampai sampel server berlabel non-sintetis ada.

## Curriculum + metrik akhir

API measured fixture-proven (24+24 fixture, recall 24/24,
FP 0/24, skor formula 92, celah cross-file/dua-akun/
framework lain/field-recall dinamai); unmeasured tersisa
**npm saja**. Recall korpus **90/90→114/114** (label
97→121), FP clean-code **12 tetap** (118 file/67 detektor/
7.906 invokasi, detektor API skip file Solidity via gate),
suite **4.113** (4.108 pass/0 fail/5 skipped, +9 tes),
crossref 8/8.
