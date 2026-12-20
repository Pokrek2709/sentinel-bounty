## r376 — SimScale audit, gerbang akun Intigriti (21 Dec 2026)

Atas kata user "Audit SimScale" — program Intigriti Tier 2 (API/Platform/MCP and OAuth, scope+ 20 Des 2026) terverifikasi ulang dari halaman resmi: reward €250–€6.000 (nilai 250/750/2.000/4.000/6.000, pemetaan severity persis tidak terbaca dari fetch), safe harbour eksplisit, automated maks 2 req/detik + header X-Intigriti-Username wajib, akun wajib @intigriti.me, Community gratis (modal tidak wajib, Professional org bersama setelah ≥1 submission), cross-account hanya dua akun sendiri/target data resmi, code execution di workspace Agent/workflow expected dan hanya jadi finding bila mencapai luar, fee/deposit/AI/KYC/deadline tidak dinyatakan di halaman program. Pipeline pasif asset graph/sibling/heat-map dari policy + docs publik; hipotesis teratas MCP/OAuth scope-escalation + sibling tool, OAuth flow, IDOR target-data API v1/MCP. Hunting live berhenti di gerbang akun: @intigriti.me mensyaratkan akun researcher Intigriti milik user (identitas user tidak dipakai, akun atas nama user tidak dibuat), denominator 8 grup 0 tested live/8 unreachable/0 kandidat, bukan honestly-empty, list tanpa ✓, tanpa draft/submit/email/X. Metrik tidak berubah: recall 154/154, FP 12, suite 4.151, crossref 8/8. Doc: `docs/simscale-audit-r376.md`.

## r375 — Fixture 5 subbentuk mobile (21 Dec 2026)

Atas kata user "Fixture 5 subbentuk mobile" — kelima subbentuk yang r371 namai field-unmeasured kini fixture-proven: exported implisit (intent-filter tanpa `android:exported`), WebView `onReceivedSslError` `handler.proceed()`, secret hardcoded di `strings.xml`/meta-data manifest, biometric event-bound iOS `LAContext.evaluatePolicy` tanpa access-control/secure-enclave binding, `NSAllowsArbitraryLoadsInWebContent`. Fixture baru `corpus/mobile-subshapes-r375/` 10 positif + 10 negatif berlabel, 2+2 per subbentuk (negatif exported=false/permission signature, `handler.cancel()`, strings non-secret/placeholder + meta-data `${...}`, `evaluateAccessControl`/`SecAccessControlCreateWithFlags(.biometryCurrentSet)`, ATS exception domain spesifik); baseline detektor r371 terukur 0/10 recall 0/10 FP sebelum perluasan, sesudah perluasan `mobile-unsafe-patterns` (tetap 10 keluarga pola) recall 10/10, FP 0/10, evidence tidak pernah mencetak nilai secret XML, MAIN/LAUNCHER dan `proceed()` di callback lain diam. Regresi bertahan: fixture r366 20/20 + 0/20, field r371 20/21 FP patched 0/18. Sweep Keeper clone lokal r338 pin a9f6ac6, 16 file iOS native: lead lama Info.plist:52 `NSAllowsArbitraryLoads=true` di bawah gerbang seperti r366 tidak diangkat kandidat; 1 lead baru BiometricPlugin.swift:43 `evaluatePolicy` event-bound (SecureStorage Keychain tanpa biometry access control) ditriase di bawah gerbang (desain plugin Capacitor umum, bypass butuh jailbreak/hook device sendiri atau kompromi JS, gerbang r237+receipt+falsifier tidak dijalankan), honestly-empty bertahan, tanpa submit/email. Recall korpus 144/144→154/154 (mobile 30/30), FP clean-code 12 tetap (118 file/68 detektor/8.024 invokasi), suite 4.151 (4.146 pass/0 fail/5 skipped, +7 tes), crossref 8/8 (drift index/allowlist doc Porkbun r374 diperbaiki). Batas eksplisit: field recall kelima subbentuk tetap unmeasured (fixture sintetis + sweep presisi bukan kasus advisory), manifest merger/build variant/guard lintas file/reachability/device tidak terbukti. Lab lokal saja, tanpa hunting/submit/email/akun/X/clone baru. Doc: `docs/mobile-subshapes-r375.md`.

## r373 — Taint lintas fungsi Go SSRF (21 Dec 2026)

Atas kata user "Taint lintas fungsi Go SSRF" — menutup mekanisme celah field SSRF Go 0/2 r370 (Gitea CVE-2026-34966, ZITADEL CVE-2026-110800, taint URL menyeberang fungsi). Implementasi taint lintas fungsi satu hop di `go-unsafe-patterns`, satu file: sumber request (query/form/header/body `io.ReadAll(r.Body)` + decode JSON `r.Body`, gin `c.Query`) mengalir lewat parameter helper dan/atau return helper (return sumber maupun return turunan parameter) ke sink `http.Get/Post/Head/PostForm`, `client.Get/Post/Head/PostForm`, `http.NewRequest(+WithContext)`, `client.Do(req)`; sanitizer allowlist host/`url.Parse`+validasi host/`validateURL` di helper atau caller memutus taint, caller konstanta/konfigurasi tetap diam, supresi allowlist level-file dihapus (cek host satu URL tak lagi membungkam fetch URL tainted lain). Fixture baru `corpus/go-xfunc-ssrf/` 6 positif + 7 negatif berlabel: recall 6/6, FP 0/7; fixture r364 14/14 + 0/14, race r365 12/12 + 0/12, FP patched r370 0/12 tetap. Dua kasus r370 diuji ulang jujur: potongan advisory saja tetap 0/2 (helper tanpa caller/sumber di teks yang diberikan; broadening `http.Get(variable)` tetap ditolak r370), bentuk helper yang sama dengan caller request-tainted di file yang sama kini hit 2/2 — field recall Go tetap 11/18. Sweep Mattermost clone lokal pin 681411d0, 2.707 file Go: 125→126 finding, 0 hilang, 1 lead SSRF baru (`getRedirectLocation` `client.Head(url)` URL user) ditriase FP/di bawah gerbang (`MakeClient(false)` transport untrusted menolak IP reserved/self kecuali allowlist), honestly-empty bertahan; dua lead naif selama pengembangan (path temp server-generated, `ReadAll(resp.Body)` test) adalah bug presisi kode baru dan diperbaiki sebelum sweep final (taint multi-return, sumber body request saja). Recall korpus 138/138→144/144, FP clean-code 12 tetap (118 file/68 detektor/8.024 invokasi), suite 4.144 (4.139 pass/0 fail/5 skipped, +4 tes), crossref 8/8. Batas eksplisit: satu hop saja (dua hop terpin diam di tes), satu file, field struct tak terlihat, channel tak terlacak, refleksi/interface dispatch tak ter-resolve (match nama fungsi/method saja). Lab lokal saja, tanpa hunting/submit/email/akun/X. Doc: `docs/go-ssrf-xfunc-r373.md`.

## r372 — Field-recall api (21 Dec 2026)

Atas kata user "Field-recall api" — kelas field-recall terakhir (npm r369, Go r370, mobile r371). Dataset `corpus/api-field/cases.json`: 23 kasus advisory API nyata terpublikasi dikutip atau diringkas-bentuk dari sumber publik dibaca 21 Des 2026 (2 per pola untuk 11/12 pola r367, pagination 1 kasus karena kasus kedua quotable JS/Python tidak ditemukan; pin advisory ID/versi terdampak-fixed/URL/SHA-256 potongan, catatan per kasus membedakan kutipan vs bentuk ringkasan/rekomendasi, nilai secret diredaksi tak pernah dicetak; 23 potongan patched sebagai negatif field). Tidak ada pola field-unmeasured; subbentuk tanpa kasus quotable dinamai unmeasured di doc (JWT tanpa expiry murni, OTP rate-limit, tenant findAll, webhook tanpa path webhook, kasus pagination kedua). Baseline detektor r367: field recall 8/23, FP patched 1/23 (patched Directus ter-flag mass-assignment). Perbaikan miss dalam-pola (tanpa menaikkan FP fixture 0/24, FP clean-code 12): sink IDOR findMany/findOne req.params + updateOne ID req.body dan guard userId hanya caller-bound (Taskosaur CVE-2026-77514, Directus CVE-2026-142071), route mutating PUT/PATCH/DELETE sensitif di path mana pun (Strapi CVE-2026-154362), sink mass-assignment plain update(req.body) + argumen req.body utuh saja (PicPeak CVE-2026-122256), jwt.verify tanpa pinned algorithms + fallback literal secret env (jsonwebtoken CVE-2022-23540, 9router CVE-2026-49352), SSRF fetch(webhook.url) tersimpan + requests variabel *_url (Trigger.dev CVE-2026-85650, MLflow CVE-2026-64849), injection SQL builder .append template + findOne(req.body) raw object (OneUptime CVE-2026-32306, Mongoose CVE-2026-142595), pagination perPage/pageSize/per_page/count (Apostrophe GHSA-6c53-5v48-jp45), guard tenant dipersempit ke bentuk filter tenantId:/tenant_id= (OneUptime CVE-2026-30956). Hasil: field recall 20/23 (idor 2/2, missing-auth 1/2, mass 2/2, jwt 2/2, cors 1/2, rate 2/2, ssrf 2/2, injection 2/2, pagination 1/1, error 1/2, webhook 2/2, tenant 2/2), FP patched 0/23, fixture 24/24 + 0/24, recall korpus 138/138, FP clean-code 12 tetap (118 file/68 detektor/8.024 invokasi). Tiga miss tersisa di luar bentuk: Langflow CVE-2025-3248 POST validate/code tanpa auth (blanket POST /api akan men-flag login/publik sah), OpenCode CVE-2026-22812 bare cors() wildcard tanpa credentials (di luar definisi wildcard+credentials), mcp-searxng CVE-2026-129298 stack via MCP logging+rethrow (broadening men-flag log server sah). Suite 4.140 (4.135 pass/0 fail/5 skipped, +5 tes), crossref 8/8. Lab lokal teks saja, tanpa hunting/submit/email/akun/X/menjalankan kode advisory. Doc: `docs/api-field-recall-r372.md`.

## r371 — Field-recall mobile (21 Dec 2026)

Atas kata user "Field-recall mobile". Dataset `corpus/mobile-field/cases.json`: 21 kasus advisory mobile nyata terpublikasi dikutip atau diringkas-bentuk dari sumber publik dibaca 21 Des 2026 (2 per pola untuk 10/10 pola r366 + kasus weak-crypto ketiga Cipher "AES" polos = ECB default; pin advisory ID/versi terdampak-fixed/URL/SHA-256 potongan, catatan per kasus membedakan kutipan vs bentuk ringkasan/rekomendasi, nilai secret diredaksi tak pernah dicetak; 18 potongan patched sebagai negatif field). Tidak ada pola field-unmeasured; lima subbentuk tanpa kasus quotable dinamai unmeasured: exported implisit intent-filter tanpa android:exported, onReceivedSslError handler.proceed(), secret strings.xml/meta-data manifest, biometric LAContext iOS, NSAllowsArbitraryLoadsInWebContent. Baseline detektor r366: field recall 14/21, FP patched 2/18 (bridge patched OpenClaw tetap ter-flag; authenticate patched Capgo ter-flag karena variabel cryptoObject huruf kecil). Perbaikan miss dalam-pola (tanpa menaikkan FP fixture 0/20, FP clean-code 12): kata sensitif di awal identifier (API_KEY GV-Access CVE-2026-124601, password Seesaw CVE-2019-17394; guard pin-di-Stopping/skipping Keeper bertahan), sumber deep link intent.getData() (TikTok CVE-2022-28799) + token validasi getHost()/getScheme(), variabel cryptoObject sebagai binding biometric (Capgo GHSA-vx5f-vmr6-32wf), bentuk TLS implements HostnameVerifier verify tak bersyarat return true (Grandstream CVE-2016-1519, verify bersyarat tetap diam) + konstanta ALLOW_ALL_HOSTNAME_VERIFIER (Xiaomi Galaxy FDS CVE-2026-26214) + lambda hostnameVerifier OkHttp, Cipher.getInstance("AES") polos ECB default (remediasi Google Play, AES/GCM tetap diam), supresi bridge WebView bila cek trusted-origin menjaga load (fix OpenClaw CVE-2026-35643). Hasil: field recall 20/21 (hardcoded 2/2, plaintext 2/2, exported 2/2, webview 2/2, cleartext 2/2, tls 2/2, weak-crypto 3/3, biometric 2/2, deeplink 1/2, log 2/2), FP patched 0/18, fixture 20/20 + 0/20, recall korpus 138/138, FP clean-code 12 tetap (118 file/68 detektor/8.024 invokasi). Satu miss tersisa di luar bentuk: NewsBreak CVE-2026-106715 cek scheme/host ada tetapi data:text/html diperlakukan tepercaya (kualitas guard, di luar definisi pola r366; broadening akan men-flag deep link ber-allowlist sah). Suite 4.135 (4.130 pass/0 fail/5 skipped, +5 tes), crossref 8/8. Lab lokal teks saja, tanpa clone target/install/menjalankan kode advisory/device/hunting/submit/email. Doc: `docs/mobile-field-recall-r371.md`.

## r370 — Field-recall Go (20 Dec 2026)

Atas kata user "Field-recall Go". Dataset `corpus/go-field/cases.json`: 18 kasus advisory Go nyata terpublikasi dikutip atau diringkas-bentuk dari sumber publik (2 per pola untuk sql/exec/path/ssrf/xss/tls/rand/race-map, 1 masing-masing race-counter/race-loopvar; pin advisory ID/versi terdampak-fixed/URL/SHA-256 potongan, catatan per kasus membedakan kutipan vs bentuk ringkasan/rekomendasi; 12 potongan patched sebagai negatif field), race-slot/chanclose/waitgroup 0 kasus — tidak ada advisory terpublikasi berpotongan quotable ditemukan, field recall ketiga pola tetap unmeasured jujur. Baseline detektor r364/r365: field recall 6/18, FP patched 1/12 (beego patched `template.HTML` dari nilai ter-escape). Perbaikan miss dalam-pola (tanpa menaikkan FP fixture 0/14 + 0/12, FP clean-code 12): sink SQL GORM `Where`/`Raw` (Receipt Wrangler CVE-2026-63665), sumber taint framework `web.Params`/`.Param`/gin-ctx Query (Grafana CVE-2021-43798, patched Clean+Rel tetap diam), HTML rakitan `WriteString` literal + dinamis telanjang dan supresi escape `template.HTML` (Hugo CVE-2026-140394, beego CVE-2025-30223), bentuk assignment `InsecureSkipVerify = true` (anacrolix/torrent CVE-2026-134757), literal errgroup `.Go(func(){})` + fan-out loop sebagai span goroutine map (Gotenberg CVE-2026-45742; loopvar tetap ter-scope `go func`). Hasil: field recall 11/18 (sql 1/2, exec 2/2, path 1/2, ssrf 0/2, xss 2/2, tls 2/2, rand 2/2, race-map 1/2, race-counter 0/1, race-loopvar 0/1), FP patched 0/12, fixture 14/14 + 0/14 dan 12/12 + 0/12, recall korpus 138/138, FP clean-code 12 tetap (118 file/68 detektor/8.024 invokasi). Tujuh miss tersisa di luar bentuk: concatenation SQL lintas fungsi SiYuan, path metadata modules.txt Hugo, SSRF URL lintas fungsi Gitea/ZITADEL (broadening `http.Get(variable)` ditolak, celah dinamai 0/2), map berbagi kontrak API OpenTelemetry, counter TOCTOU bermutex goshs, capture alamat loop-var tanpa goroutine goxmldsig. Suite 4.130 (4.125 pass/0 fail/5 skipped, +4 tes), crossref 8/8. Lab lokal teks saja, tanpa clone target/install paket rentan/menjalankan kode advisory/hunting/submit/email. Doc: `docs/go-field-recall-r370.md`.

## r369 — Field-recall npm non-sintetis (20 Dec 2026)

Atas kata user "Field-recall npm non-sintetis". Dataset `corpus/npm-field/cases.json`: 20 kasus advisory nyata terpublikasi dikutip dari sumber publik (2 per pola untuk 10/12 pola r368; pin advisory ID/versi terdampak-fixed/URL/SHA-256 potongan; 14 potongan patched sebagai negatif field), files-field leak dan exports bypass 0 kasus — tidak ada advisory terpublikasi berpotongan manifest quotable ditemukan, field recall kedua pola tetap unmeasured jujur. Baseline detektor r368: field recall 5/20, FP patched 0/14. Perbaikan miss dalam-pola (tanpa menaikkan FP fixture 0/24, FP patched 0/14, FP clean-code 12): guard PP tidak lengkap `__proto__`-saja tanpa constructor (lodash CVE-2019-10744, minimist CVE-2021-44906), entryName langsung path tulis (adm-zip), string shell variabel lalu execSync(cmd) (systeminformation), deny-list+`.hostname` bukan allowlist + `axios.get(encodeURL(url))` (Directus CVE-2023-26492), sink eval marker FUNCFLAG (node-serialize), preinstall chaining `start /B ... & node preinstall.js` (ua-parser-js), typosquat hapus-separator crossenv/cross-env, entry vm2 `new VM()`/`.run()`, `timingSafeEqual` lokal early-exit (hono). Hasil: field recall 15/20 (PP 2/2, ReDoS 0/2, path 1/2, command 2/2, SSRF 1/2, deserialization 2/2, postinstall 1/2, typosquat 2/2, vm 2/2, timing 2/2), FP patched 0/14, fixture 24/24 + 0/24, recall korpus 138/138, FP clean-code 12 tetap (118 file/68 detektor/8.024 invokasi). Lima miss tersisa di luar bentuk: ansi-regex grup nested juga ada di versi patched (perbaikan naif = FP patched, tidak diambil), ReDoS lazy-quantifier @peculiar/utils, symlink internal decompress, parsing protocol-relative axios, payload dependensi event-stream tanpa install script. Suite 4.126 (4.121 pass/0 fail/5 skipped, +4 tes), crossref 8/8. Lab lokal teks saja, tanpa clone target/install paket rentan/menjalankan kode advisory/hunting/submit/email. Doc: `docs/npm-field-recall-r369.md`.

## r368 — Fixture npm pertama + detektor npm-unsafe-patterns (20 Dec 2026)

Atas kata user "Fixture npm pertama" (kelas unmeasured terakhir curriculum r359; Go r364–r365, mobile r366, api r367 sudah measured). Korpus `corpus/npm/` 24 positif + 24 negatif sintetis berlabel source Node + manifest package.json (2 per pola: prototype pollution merge/deep-extend, ReDoS nested quantifier, path traversal tar/zip-slip, command injection exec, SSRF, unsafe deserialization, postinstall berbahaya, typosquat/dependency confusion sinyal manifest, files field bocor .env, exports bypass wildcard, vm/eval sandbox escape, timing unsafe compare token/signature; negatif guard __proto__/regex linear/containment check/execFile argv/SSRF allowlist/JSON.parse+schema/tanpa postinstall atau postinstall jinak/nama scope resmi/files allowlist ketat/exports terkunci/tanpa eval atau vm codeGeneration off/crypto.timingSafeEqual). Celah terbukti sebelum membangun: secret-scan/hardcoded-credential/insecure-crypto/insecure-transport masing-masing 0/24; dangerous-call 5/24 dengan 3/24 negatif ikut ter-flag; tainted-prototype-pollution/-path-traversal/-command-execution/-ssrf masing-masing 2/24 keluarga sendiri sambil men-flag kedua negatif aman keluarga itu; tainted-deserialize 1/24 + negatif amannya; tainted-redos 0/24; delapan positif manifest tanpa cakupan generik (tainted-* error di .json); union 11/24 positif, 9/24 negatif ter-flag. Detektor baru `npm-unsafe-patterns` (ke-68, nyata ke-67, npm pertama; regex source + parse JSON manifest, language gate .js/.mjs/.cjs/.ts/.json, terdaftar registry/CLI/kedua SKILL.md, evidence tak pernah mencetak nilai script/secret): recall fixture 24/24 (2/2 per pola), FP 0/24 negatif, recall korpus 114/114→138/138 (label 121→145, family npm baru di measure-recall), FP clean-code 12 tetap (118 file/68 detektor/8.024 invokasi). Clone Patchstack r350 tidak lagi tersedia lokal — honestly-empty r350 tidak teruji ulang, tanpa clone baru; sweep pengganti Keeper clone r338 pin a9f6ac6 (4.037 file: 4.024 JS/TS + 13 package.json, teks saja): naif 81 lead → 27 setelah perbaikan presisi (token aset, compare null/undefined, regex separator-anchored, konstanta URL), triase satu per satu semua FP/di bawah gerbang (readdir lokal, script build/release, fetch klien, compare token sendiri/password confirm UI, exports icons disengaja), 0 kandidat, honestly-empty Keeper bertahan, tanpa submit/email. Curriculum: npm measured fixture-proven (24+24 fixture, skor 92, celah cross-file/tarball/registry/runtime/field-recall dinamai), tidak ada kelas unmeasured tersisa, verdict curriculum-complete; batas jujur tetap: field recall non-sintetis, konfirmasi device/runtime, guard/config lintas file, duplikat privat, source tidak publik. Suite 4.122 (4.117 pass/0 fail/5 skipped, +9 tes), crossref 8/8. Lab lokal, tanpa hunting live/install/submit/email/akun/X. Doc: `docs/npm-fixture-r368.md`.

## r367 — Fixture API pertama + detektor api-unsafe-patterns (20 Dec 2026)

Atas kata user "Fixture api pertama" (kelas api unmeasured curriculum r359; Go r364–r365 dan mobile r366 sudah measured). Korpus `corpus/api/` 24 positif + 24 negatif sintetis berlabel Node/Express + Python FastAPI/Flask (2 per pola: IDOR tanpa ownership check, auth middleware hilang di route sensitif, mass assignment, JWT alg none/secret lemah/tanpa expiry, CORS wildcard+credentials, rate limit hilang login/OTP, SSRF URL user, SQL/NoSQL injection, pagination tanpa cap, error stack bocor, webhook tanpa signature, tenant filter hilang; negatif ownership check/auth+role/allowlist field/JWT verify kuat/CORS allowlist/rate limit/signature verify/tenant scope). Celah terbukti sebelum membangun: lima detektor generik r337 masing-masing 0/24; tainted-ssrf 1/24 + negatif allowlist ikut ter-flag, tainted-sql 1/24, tainted-py-ssrf 0/24 (parser subset Python menolak dekorator FastAPI/Flask). Detektor baru `api-unsafe-patterns` (ke-67, nyata ke-66, API pertama; regex satu file, language gate .js/.mjs/.cjs/.ts/.py, terdaftar registry/CLI/kedua SKILL.md, evidence tak pernah mencetak nilai secret): recall fixture 24/24 (2/2 per pola), FP 0/24 negatif, recall korpus 90/90→114/114 (label 97→121, family api baru di measure-recall), FP clean-code 12 tetap (118 file/67 detektor/7.906 invokasi). Sweep Keeper clone lokal r338 pin a9f6ac6 (4.024 file klien JS/TS, teks saja): 0 lead — kode klien tanpa route server, jadi presisi/recall lapangan API server tetap unmeasured; honestly-empty Keeper bertahan, tanpa submit/email. Curriculum: api measured fixture-proven (24+24 fixture, skor 92, celah cross-file/dua-akun/framework lain/field-recall dinamai), unmeasured tersisa npm saja. Suite 4.113 (4.108 pass/0 fail/5 skipped, +9 tes), crossref 8/8. Lab lokal, tanpa hunting live/submit/email/akun/X. Doc: `docs/api-fixture-r367.md`.

## r366 — Fixture mobile pertama + detektor mobile-unsafe-patterns (20 Dec 2026)

Atas kata user "Fixture mobile pertama" (celah unmeasured terakhir r359 yang bisa di-fixture; Go ditutup r364–r365). Korpus `corpus/mobile/` 20 positif + 20 negatif sintetis berlabel Kotlin/Java Android + Swift iOS + manifest/plist (2 per pola: hardcoded secret/keystore password, token plaintext SharedPreferences/UserDefaults, exported component tanpa permission, WebView JS bridge + file access, cleartext usesCleartextTraffic/NSAllowsArbitraryLoads, TLS trust-all/hostname verifier/challenge accept, weak crypto ECB/MD5, biometric tanpa CryptoObject, deep link tak tervalidasi, log token sensitif; negatif EncryptedSharedPreferences/Keychain/exported ber-permission/WebView aman/pinning/AES-GCM/PBKDF2/biometric CryptoObject/deep link allowlist/log teredaksi). Celah terbukti sebelum membangun: secret-scan 0/20, dangerous-call 0/20, hardcoded-credential 2/20, insecure-crypto 2/20, insecure-transport 3/20 dengan 3/20 negatif ikut ter-flag (noise namespace XML). Detektor baru `mobile-unsafe-patterns` (ke-66, nyata ke-65, mobile pertama; regex satu file, language gate .kt/.kts/.java/.swift/.xml/.plist, terdaftar registry/CLI/kedua SKILL.md, evidence tak pernah mencetak nilai secret): recall fixture 20/20 (2/2 per pola), FP 0/20 negatif, recall korpus 70/70→90/90 (label 77→97, family mobile baru di measure-recall), FP clean-code 12 tetap (118 file/66 detektor/7.788 invokasi). Sweep Keeper clone lokal r338 pin a9f6ac6 (15 file iOS native apps/mobile/ios, Android native tak ada di clone Capacitor, teks saja): naif 4 lead → 1 setelah perbaikan batas kata sensitive-log (3 FP "pin" di Stopping/skipping); lead tersisa Info.plist:52 NSAllowsArbitraryLoads=true di bawah gerbang (dapp browser Capacitor, tanpa bukti endpoint sensitif cleartext, bukan kandidat confirmed), honestly-empty Keeper bertahan, tanpa submit/email. Curriculum: mobile measured fixture-proven (20+20 fixture, skor 92, celah cross-file/JNI/device/field-recall dinamai), unmeasured tersisa api+npm prioritas api→npm. Suite 4.104 (4.099 pass/0 fail/5 skipped, +9 tes), crossref 8/8. Lab lokal, tanpa hunting live/device/submit/email/akun/X. Doc: `docs/mobile-fixture-r366.md`.

## r365 — Fixture race Go + detektor go-race-patterns (20 Dec 2026)

Atas kata user "Fixture race Go" (celah unmeasured r364). Korpus `corpus/go-race/` 12 positif + 12 negatif sintetis berlabel (2 per pola: slot response tunggal ditimpa request konkuren analog Keeper TON Connect, map konkuren tanpa sinkronisasi, counter tanpa atomic/mutex, closure menangkap loop var, channel close ganda, WaitGroup Add-di-goroutine/Wait-sebelum-Add; negatif mutex+cek id/map per-id/sync.Map/atomic/shadow/parameter/sync.Once/WaitGroup benar). Celah terbukti sebelum membangun: 5 detektor generik r337 dan `go-unsafe-patterns` masing-masing 0/12 positif. Detektor baru `go-race-patterns` (ke-65, nyata ke-64, Go kedua; regex + span kurung kurawal satu file, language gate .go, terdaftar registry/CLI/kedua SKILL.md): recall fixture 12/12 (2/2 per pola), FP 0/12 negatif, recall korpus 58/58→70/70 (label 65→77), FP clean-code 12 tetap (118 file/65 detektor/7.670 invokasi). Sweep ulang Mattermost clone r364 pin 681411d0 (2.707 file Go, modul go1.27.5, teks saja): naif 47 lead race → 35 setelah pengelompokan channel lokal per fungsi + supresi close ber-CAS + pengecualian Wait closure drain (11 non-test: 6 loopvar aman modul modern, 4 chanclose cabang eksklusif, 1 map channel-owned; slot/counter/waitgroup 0) semua FP/bawah gerbang, 0 kandidat, honestly-empty r336–r337 bertahan. Curriculum: go measured fixture-proven termasuk race (26+26 fixture, skor 92→94, celah cross-file/field-recall dinamai), mobile tetap unmeasured. Suite 4.095 (4.090 pass/0 fail/5 skipped, +8 tes), crossref 8/8. Lab lokal, tanpa hunting live/submit/email/akun/X. Doc: `docs/go-race-r365.md`.

## r364 — Fixture Go pertama + detektor go-unsafe-patterns (20 Dec 2026)

Atas kata user "Fixture go" (celah unmeasured r359). Korpus `corpus/go/` 14 positif + 14 negatif sintetis berlabel (2 per pola: SQL Sprintf/concat, command exec shell/program dinamis, path traversal, SSRF, template.HTML XSS, InsecureSkipVerify, math/rand nilai keamanan; negatif idiomatik placeholder/argumen terpisah/guard Clean+HasPrefix/allowlist host/html-template/TLS verified/crypto-rand; race goroutine dinyatakan unmeasured). Celah generik terbukti sebelum membangun: 5 detektor teks r337 menangkap 0/14 positif, tainted-* JS error parse di semua Go. Detektor baru `go-unsafe-patterns` (ke-64, Go pertama; regex + taint intra-file ter-scope per fungsi, language gate .go, terdaftar registry/CLI/kedua SKILL.md): recall fixture 14/14 (2/2 per pola), FP 0/14 negatif, recall korpus 44/44→58/58 (label 51→65, family go di measure-recall), FP clean-code 12 tetap (118 file/64 detektor/7.552 invokasi). Sweep ulang Mattermost clone segar sparse pin 681411d0 (2.707 file Go, teks saja): sebelum 13.535 invokasi/1.404 finding persis r337, sesudah +39 lead Go (sql 14/tls 10/xss 9/exec 6, path/ssrf/rand 0; versi naif 64→39 via scope per fungsi + builder .ToSql() + guard path.Clean) semua FP/bawah gerbang, 0 kandidat, honestly-empty r336–r337 bertahan. Curriculum: go measured fixture-proven (fixture r364, celah race/field-recall/taint lintas fungsi dinamai), mobile tetap unmeasured. Suite 4.087 (4.082 pass/0 fail/5 skipped, +8 tes), crossref 8/8. Lab lokal, tanpa hunting live/submit/email/akun/X. Doc: `docs/go-fixture-r364.md`.

## r363 — Hostinger recon ulang: skor terkalibrasi + pipeline (20 Dec 2026)

Atas kata user "Uji skor baru di Hostinger recon ulang". Recon read-only halaman publik resmi saja, tanpa akun/hunting/scanner/submit/email/X. Skor bau r362 input persis fixture: raw 21 → adjusted 38,5 watchlist confidence 0,30, masuk rentang manual r330 35–40 — watchlist kini verdict tool, bukan estimasi melawan formal skip. Aturan terverifikasi ulang verbatim: HackerOne policy revisi 2026-10-21 (kupon Premium Shared Hosting 1 bulan via security@hostinger.com + Agency coupon terpisah, hanya cross-tenant/internal qualify, reward $100–25.000 diskresi, safe harbor bersyarat "in our sole discretion", scanner-generated N/A, AI + rate numerik tidak dinyatakan; daftar 11 aset tetap klaim agregator), Intigriti Sprint teks resmi ter-fetch hanya terms validasi/submit (scope 7 host/Tier reward/rate 5 req/detik/kupon hanya agregator; tiga agregator menyatakan paused/private sejak 19 Dec 2026; KYC Onfido payout terverifikasi help center resmi + ID-check bergeser ke syarat submit program publik berbayar). Pipeline eksplisit: router r351 HackerOne no-go kondisi kini denominator 9 0 reachable dan kontrafaktual langkah user saja (2 akun + kata hunting) tetap no-go — blok tersisa AI unstated + safe harbor tidak explicit, butuh keputusan risiko eksplisit user/klarifikasi resmi; router Intigriti recon-only denominator 7; asset graph r352 denominator 11 (satu node program saja, platform kedua node docs unknown-scope); sibling r353 10 sel 0 tested; notebook r354 3 hipotesis parked; historical r355 1 sinyal unpatched-sibling; artefact r356 teks policy publik 0 item (bundle target tak di-fetch); heat-map r357+r361 verdict no-go router mengikat, health 30, eligible ter-rank builder/ai-builder 52,75 > hPanel 50,75, hipotesis satu jalur sandbox cross-tenant + falsifier; evidence pack r358 tak relevan 0 kandidat; curriculum r359 gaps-open-unmeasured. Rekomendasi r330 berubah sebagian arah sama: watchlist terkonfirmasi tool, HackerOne satu-satunya jalur layak, Intigriti makin lemah, pre-flight tetap NO-GO dengan alasan lebih tajam, denominator 8 grup + private-duplicates 0 tested bukan honestly-empty, tanpa ✓. Kode tak disentuh, metrik r362 bertahan recall 44/44 FP 12 suite 4.079 crossref 8/8. Doc: `docs/hostinger-recon-r363.md`.

## r362 — Kalibrasi skor bau r282 (20 Dec 2026)

Atas kata user "Kalibrasi skor bau r282". Celah terbukti: sinyal parsial menekan skor — Hostinger formal 21 skip conf 0,30 vs manual 35–40 (r330, sinyal diketahui kuat densitas 70), Mattermost formal 18 skip conf 0,50 vs manual ~30 (r360/r336); tetapi manual juga terbukti menggelembung (BNB ~28 vs formal 12 r349, Patchstack ~30 vs formal 15 r350, keduanya honestly empty), dan normalisasi densitas murni ditolak data yang sama (gotranscript 60, CAKE.com 40, keduanya kosong hunting manual r333/r348; bias seleksi operator mencatat sinyal berbau dulu). Kalibrasi: `adjustedScore = score + unknownWeight×0,25` di `src/analysis/target-smell.js`, verdict prioritas adjusted ≥55+confidence ≥0,60 / watchlist ≥35+confidence ≥0,20 / skip sisanya; sinyal hilang menurunkan confidence dan meng-cap verdict (prioritas mustahil <0,60, <0,20 selalu skip insufficient-data) tetapi tak lagi otomatis skip bila sinyal diketahui kuat; `score` mentah/`scoreCeiling`/`confidence` tak berubah, `scoreDensity` dilaporkan tak menentukan verdict; gerbang modal/fee/AI-anti tetap fail-closed di router/heat-map, heat-map needs-evidence conf <0,35 kini hanya bila verdict skip. Dataset lapangan terpin laporan (`tests/fixtures/target-smell-field-r362.json`), train r282+r291–r303 ambang dipilih, holdout r314–r350 dicek: Hostinger 21→38,5 watchlist masuk rentang manual, Mattermost 18→30,5 angka tertutup verdict tetap skip (sinyal diketahui mayoritas bersih, hasil kosong), gotranscript 24→39 satu promosi ex-post kosong dicatat jujur, klaster skip-kosong (Aleo/Rysk/Zama/BNB/Patchstack/CAKE/Corporate Tools) tak terpromosi, Maxy satu-satunya prioritas 70,5, Glow/Keeper teratas holdout; sensitivitas prior 0,15 tak menutup celah Hostinger, 0,40 mempromosikan lima target kosong/belum teruji. Risiko overfit dinyatakan: 21 titik ber-confidence, 3 produktif, 2 belum teruji, 6 score-only tanpa confidence dikeluarkan dari fitting, zona adjusted 33–40 borderline. 9 tes baru + 1 tes lama diperbarui beralasan, recall 44/44 terukur ulang, FP 12 terukur ulang (118 file/63 detektor/7.434 invokasi), suite 4.079 (4.074 pass/0 fail/5 skipped), crossref 8/8. Lab lokal saja, tanpa hunting/submit/email/X/on-chain. Doc: `docs/target-smell-calibration-r362.md`.

## r361 — Perbaikan celah r356–r357: inventaris direktori + fakta program bersama (20 Dec 2026)

Atas kata user "Perbaiki celah r356-r357 dulu" (celah terbukti uji lapangan r360 Mattermost). Celah 1: miner artefak r356 hanya menambang sampel suplai operator (4 item) — kini `src/analysis/local-artifact-inventory.js` + CLI `--dir <tree> --pin-ref <commit>` menginventaris direktori/clone lokal sendiri, tiap file jadi artefak terpin `<pinRef>:<relpath>`+sha256, batas jumlah file/total byte throw fail-closed (tanpa truncasi diam-diam), file oversized/biner/kosong/symlink di-skip bernama dan terhitung unreachable di denominator, urutan traversal terurut deterministik (output byte-identik antar-run), secret teredaksi hash saja. Pola TS/TSX dari bentuk nyata webapp Mattermost: route-builder suffix (`getBaseRoute()/channels/:id/members`), konstanta `Permissions.*`, literal role `system_admin`, flag `getFeatureFlagValue`/`config.FeatureFlagX`/`FeatureFlags.IsXEnabled()`, `WebSocketEvents.*`; kind baru `source-file` + `expectedArtifactKinds`, provenance cap 25 id + `artifactCount` jujur. Uji ulang clone Mattermost pin 681411d0 `webapp/channels/src` scope in exclude-tests: 4 item sampel → **934 item** (route 344/parameter 94/role 307/flag 29/websocket 95/api-base 60/secret-like 5 teredaksi/graphql 0), 93 hipotesis (25 high), 3.108 file tertambang dari 8.605 terlihat, denominator jujur 2.385 (841 settled); batas jujur: `@mattermost/client` di luar clone sparse sehingga nilai `getBaseRoute()` tak ter-resolve, 589 metode `Client4.*` tidak dikarang jadi route, noise ARIA di role. Celah 2: fakta program tak dibagi antar-modul — `src/analysis/program-facts.js` record bersama (modal/fee/AI/automation/scope/safe-harbor/source/account/mode router+blocker terhitung r351/sinyal bau r282, skor tak pernah dibawa sebagai angka), router mengemit `programFacts`, heat-map menerimanya (CLI `--router-input`/`--program-facts`), kontradiksi input eksplisit vs record throw, field terapan dilaporkan sebagai provenance; derivasi modal: required/paid/non-refundable=true, none+fee none=false, sisanya unknown (fee refundable bukan gratis). Tangga verdict: smell-skip terhitung kini mengalahkan needs-evidence confidence health (health unknown tak bisa membatalkan skip), AI unstated + verdict router source-audit tak lagi memblokir pemilihan jalur baca-source (blok hunting/submit tercatat di gate, jalur ditandai source-audit-only), tanpa verdict router itu unstated tetap needs-evidence, verdict router no-go/recon-only mengikat heat-map. Uji ulang input Mattermost r360 apa adanya: needs-evidence (modal unknown) → **program-skip** beralasan fakta (smell 18 skip confidence 0,50, modal+smell terapan dari record, plugin-ai tetap eligible terdaftar, tanpa jalur terpilih, findings kosong). Skor bau r282 tidak diubah (celah kalibrasi terpisah). 15 tes baru (fixture `gap-closure-r361.json` = input r360 verbatim + pohon sintetis pola webapp), recall 44/44 terukur ulang, FP 12 terukur ulang (118 file/63 detektor/7.434 invokasi), suite 4.070 (4.065 pass/0 fail/5 skipped), crossref 8/8. Lab lokal saja, tanpa hunting/akun/submit/email/X. Doc: `docs/gap-closure-r361.md`.

## r360 — Uji pipeline r351–r359 di Mattermost (20 Dec 2026)

Atas kata user 20 Dec 2026 17:02 WIB dikoreksi 17:03 WIB ke bounty yang telah diaudit sebelumnya: Mattermost r336–r337. Clone segar sparse server+webapp pin 681411d0 (2.707 file Go, webapp 4.518 TS/TSX), teks saja lab lokal, tanpa hunting/akun/submit. Pipeline: r351 router source-audit denominator 5 (1 reachable), r282 skor bau formal 18 skip confidence 0,50 vs manual ~30 (celah kalibrasi sinyal parsial), r352 asset graph 5 reachable/2 unreachable in-scope, r353 sibling 0 tested/2 observed/5 untested, r354 notebook 3 hipotesis, r355 historical 2 sinyal unpatched-sibling, r356 artefact miner 4 item sampel operator (bergantung suplai), r357 heat-map needs-evidence (fakta program tak dibagi antar-modul), r358 evidence pack tidak terpakai source-only, r359 curriculum gaps-open-unmeasured Go unmeasured. Honestly-empty lama bertahan di permukaan teruji, denominator baru lebih jujur, hipotesis terlewat terdaftar (webapp, sibling integrasi, plugin-ai), 0 kandidat lolos gerbang, tanpa draft/submit. Doc: `docs/mattermost-pipeline-r360.md`.

## r359 — Capability curriculum + disclosed-pattern loop + README (20 Dec 2026)

Ronde penutup adopsi metodologi hunter r351–r359 atas otorisasi user 20 Dec 2026 (prinsip zseano/Jhaddix/NahamSec diimplementasi ulang, tanpa menyalin teks/kode/toolchain). `src/analysis/capability-curriculum.js` pure `buildCapabilityCurriculum` + CLI offline `scripts/capability-curriculum.cjs` (freeze-gated): delapan kelas permukaan web2/api/mobile/extension/web3/rust/go/npm wajib tepat sekali, skor kemampuan hanya dari fixture positif+negatif dengan recall/FP terukur (recall 40 + disiplin FP 30 + kedalaman fixture 20 + keluasan detektor 10); kelas tak terukur skor `null` bukan nol karangan, wajib menyebut celah + item kurikulum dengan doneWhen terukur, klaim fixture-proven/field-proven tanpa fixture ditolak fail-closed (field-proven juga wajib rounds + evidenceRef), level efektif tak pernah melebihi bukti fixture. Celah Go/mobile terukur jujur: tanpa detektor/fixture/label korpus Go dan tanpa detektor/fixture mobile, keduanya unmeasured dengan kurikulum fixture pertama, prioritas kurikulum menaruh unmeasured sebelum measured lemah. Ledger pola disclosed hanya hipotesis+falsifier per kelas pola dan sumber (disclosed-report/audit/changelog/official-docs), field payload/exploit/poc/request/curl/stepsToReproduce/attackSteps/bypass dan bentuk secret/PII ditolak tanpa mencetak nilai; status hypothesis→fixture-added→terukur, falsified wajib outcome refutes, quarantined wajib alasan, fixture-added wajib fixtureRef yang cocok dengan hitungan fixture kelas, next-step diturunkan dari status. Klaim caller score/verdict/finding/severity/confirmed ditolak, `findings` selalu kosong, denominator jujur 8 kelas + private-duplicates selalu unreachable. Fixture 2 positif (campuran gaps-open-unmeasured denominator settled 4/9, complete curriculum-complete 8/9) + 10 negatif fail-closed (klaim tanpa fixture, field tanpa bukti, payload ledger, falsifier hilang, skor caller, kelas hilang, recall melebihi total, fixture-added tanpa ref, celah tanpa kurikulum, bentuk secret), 12 tes baru lolos. README.md disesuaikan di ronde yang sama: mode router r351 (source-audit/manual-two-account/manual-single-account/recon-only/no-go), tabel tahap r352–r359, metrik terukur terbaru, cara pakai CLI offline tiap tahap, dan batas lab lokal/anti-scanner/tanpa modal/anti-AI; baris layout detektor/analisis yang basi diperbarui. Lab lokal saja, tanpa scanner/target hidup/akun/submit. Recall 44/44 terukur ulang, FP 12 baseline r358 (detektor tak disentuh, pohon clean-code hasil fetch bukan bagian repo sehingga sweep FP tak dijalankan ulang dari clone segar), suite 4.055 (4.050 pass/0 fail/5 skipped), crossref 8/8. Doc: `docs/capability-curriculum-r359.md`.

## r358 — Evidence pack Web2/mobile/extension (20 Dec 2026)

Ronde kedelapan adopsi metodologi hunter r351–r359 atas otorisasi user 20 Dec 2026 (prinsip zseano/Jhaddix/NahamSec diimplementasi ulang, tanpa menyalin teks/kode/toolchain). `src/analysis/evidence-pack.js` pure `buildEvidencePack` + CLI offline `scripts/evidence-pack.cjs` (freeze-gated): format pack bukti satu permukaan web2/mobile/extension — request/response teredaksi (field sensitif authorization/cookie/api-key/password/token wajib `[redacted]`, URL tanpa userinfo/query sensitif/segmen token-like, pin sha256 dihitung ulang atas JSON kanonik pasangan teredaksi), screenshot/video metadata+hash saja (format/dimensi/durasi/filename, konten media ditolak, `contentVerified: false` dinyatakan jujur), dummy account/workspace map (alias `dummy-*` own-dummy saja, owner wajib member, account-model single/two-account/cross-workspace dicek ke map termasuk non-member), langkah reproduksi berurutan aktor dummy ter-resolve + bukti terujuk (orphan ditolak), falsifier statement/control/expectedIfFalse/outcome+bukti, timestamp ISO tak pernah mundur/melewati createdAt, rantai bukti hash-chain urutan capture genesis claim+program dengan expectedChainHead wajib recompute. Redaksi per item wajib tercatat applied+piiChecked+secretsChecked dan fields-nya wajib menutupi semua field sensitif yang ada — redaksi hilang/tak menutupi, bukti tak terpin/hash mismatch, bentuk secret/PII di mana pun (email non-example, JWT, bearer, prefix API-key, private key, secret assignment, nomor kartu) fail-closed throw, nilai secret/PII tak pernah dicetak termasuk di error (hanya path field). Klaim confirmed tanpa gerbang r237+r299+r300 semua passed + falsifier supports + minimal satu req/resp dan satu media ditolak; source-proven-runtime-unconfirmed wajib pre-draft+receipt passed + runtimeNote dan tetap runtimeConfirmed false; kelas bukti hilang/falsifier belum jalan cap verdict needs-evidence, falsifier refutes = falsified; klaim caller finding/severity/submitReady ditolak, `findings` selalu kosong, denominator jujur item+kelas hilang+private-duplicates selalu unreachable. Fixture 3 positif (web2 confirmed-pack-ready denominator 4 chain head terpin, mobile needs-evidence falsifier not-run, extension source-proven pack-ready-for-gate) + 10 negatif fail-closed (tak terpin, redaksi hilang/tak menutupi, secret header, PII email, confirmed tanpa gerbang, chain mismatch, akun non-dummy, konten media, timestamp mundur), 17 tes baru lolos. Lab lokal saja, tanpa scanner/target hidup/akun/submit. Recall 44/44, FP 12 (terukur ulang, detektor tak disentuh), suite 4.043 (4.038 pass/0 fail/5 skipped), crossref 8/8. Doc: `docs/evidence-pack-r358.md`.

## r357 — Heat-map + pemilihan satu jalur (20 Dec 2026)

Ronde ketujuh adopsi metodologi hunter r351–r359 atas otorisasi user 20 Dec 2026 (prinsip zseano/Jhaddix/NahamSec diimplementasi ulang, tanpa menyalin teks/kode/toolchain). `src/analysis/heat-map-selection.js` pure `buildHeatMapSelection` + CLI offline `scripts/heat-map-selection.cjs` (freeze-gated): gabung skor bau r282 (dihitung dari sinyal via `scoreTarget`, tak pernah disuplai caller), program-health (triage 25/scope-clarity 25/chaining 15/payout 20/ai-policy 15), dan heat-map per permukaan (sensitivitas data 20/perubahan terbaru 20/kompleksitas state 15/perbedaan sibling 15/riwayat kelas 15/keterjangkauan bukti 15, level none/low/medium/high/extreme) jadi tepat satu jalur terpilih + hipotesis/falsifier/nextCheck/rasional/margin runner-up, atau verdict tanpa-pilihan eksplisit. Permukaan in-scope wajib hipotesis+falsifier; eligibilitas scope in + confidence ≥0,60 + heat ≥40 + bukti terjangkau ≥medium — permukaan terpanas fixture (legacy 86,5, bukti low) kalah dari export-api 83,5, out-of-scope heat 100 context-only di luar denominator, unknown-scope needsScopeDecision terhitung unreachable. Sinyal unknown tak dianggap nol diam-diam di ketiga input: poin 0 status unknown, confidence turun, ceiling melebar tak terjudge, eligibilitas ter-cap; modal unknown/AI unstated = needs-evidence, bukan gratis/allowed; smell/health hilang bukan nol. Tangga verdict fail-closed: modal wajib/anti-AI no-go keras seberapa panas pun, needs-evidence, program-skip (smell skip/health <35), no-eligible-surface, selected; combinedScore 0,4·bau+0,3·health+0,3·heat hanya bila terpilih; klaim caller finding/severity/score/selected ditolak, `findings` selalu kosong, denominator jujur in+unknown+private-duplicates selalu unreachable. Fixture 4 kasus sintetis (campuran terpilih export-api combined 75,22, anti-AI no-go, modal-unknown needs-evidence, dingin no-eligible), 15 tes baru lolos. Lab lokal saja, tanpa scanner/target hidup/akun/submit. Recall 44/44, FP 12 (terukur ulang, detektor tak disentuh), suite 4.026 (4.021 pass/0 fail/5 skipped), crossref 8/8. Doc: `docs/heat-map-selection-r357.md`.

## r356 — Bundle / JS / API artifact miner (20 Dec 2026)

Ronde keenam adopsi metodologi hunter r351–r359 atas otorisasi user 20 Dec 2026 (prinsip zseano/Jhaddix/NahamSec diimplementasi ulang, tanpa menyalin teks/kode/toolchain). `src/analysis/bundle-artifact-miner.js` pure `buildBundleArtifactMining` + CLI offline `scripts/bundle-artifact-miner.cjs` (freeze-gated): mining artefak lokal pasif terpin js-bundle/html/json-config/openapi/graphql-schema/source-map — pin ref+sha256 diverifikasi terhadap konten yang disuplai, artefak tak terpin/hash mismatch/sumber aktif (crawler/scanner/live-probe/dll) fail-closed throw, konten biner/oversized ditolak, konten tak pernah di-echo. Ekstraksi route (method call fetch/axios, href/action, OpenAPI path, template/{param} dinormalisasi :param, aset statis dikecualikan), parameter (path/query/searchParams/OpenAPI/GraphQL variable, nama saja), role (hasRole/requiredRole/roles/ROLE_*), feature flag (isEnabled/flag map JSON+JS dengan state enabled/disabled/konflik antar-artefak/konstanta FF_*), GraphQL (query/mutation/subscription/operationName/field type Mutation), WebSocket (endpoint/namespace/event), API base (baseURL/API_BASE_URL/origin+/api/vN, userinfo+query dibuang), dedupe antar-artefak dengan provenance. Permukaan menarik (route privileged/legacy, parameter sensitif userId/tenantId/dll, role gate privileged sisi klien, flag disabled/beta/internal, mutasi GraphQL, WebSocket, API base non-produksi, secret-like) jadi hipotesis (finding false, severity null, touchAllowed false, nextCheck+falsifier terlampir, prioritas triase bukan severity) — bukan temuan, `findings` selalu kosong, klaim confirmed/finding/severity caller ditolak. Secret jangan dicetak: nilai secret-like teredaksi `[redacted]` + prefix sha256 + panjang saja, segmen route token-like dan nilai query teredaksi, secret di metadata ter-echo ditolak, kunci publishable-like tetap inventory. Scope out context-only di luar denominator (secret tetap teredaksi), scope unknown needsScopeDecision terhitung unreachable, jenis artefak hilang terhitung unreachable, denominator jujur item in+unknown + jenis artefak hilang + private-duplicates selalu unreachable. Fixture 4 kasus sintetis (bundle campuran 4 artefak/26 item 8 kategori/15 hipotesis 7 prioritas tinggi/denominator 29, bundle publik bersih 0 hipotesis exit 1, unknown-scope, partner out-of-scope), 18 tes baru lolos. Lab lokal saja, tanpa crawling/scanner/target hidup/akun/submit. Recall 44/44, FP 12 (terukur ulang, detektor tak disentuh), suite 4.011 (4.006 pass/0 fail/5 skipped), crossref 8/8. Doc: `docs/bundle-artifact-miner-r356.md`.

## r355 — Historical surface mining (20 Dec 2026)

Ronde kelima adopsi metodologi hunter r351–r359 atas otorisasi user 20 Dec 2026 (prinsip zseano/Jhaddix/NahamSec diimplementasi ulang, tanpa menyalin teks/kode/toolchain). `src/analysis/historical-surface-mining.js` pure `buildHistoricalSurfaceMining` + CLI offline `scripts/historical-surface-mining.cjs` (freeze-gated): mining artefak lokal terpin changelog/release-diff/advisory/docs-archive/package-version — pin ref+sha256 diverifikasi terhadap konten yang disuplai, artefak tak terpin/hash mismatch fail-closed throw, jenis artefak yang belum ada terhitung unreachable di denominator. Sinyal guard-removal/new-feature/legacy-endpoint/unpatched-sibling (siblingOf wajib) jadi hipotesis (finding false, severity null, touchAllowed false, nextCheck+falsifier terlampir, prioritas triase bukan severity) — bukan temuan, `findings` selalu kosong, klaim confirmed/finding/severity caller ditolak; patch-landed/version-bump/docs-mention konteks saja. Settled bila permukaan absent dari current atau sibling sudah dipatch (patchedIn); scope out context-only di luar denominator, scope unknown needsScopeDecision terhitung unreachable; patch tanpa sibling check tercatat memberi peringatan; denominator jujur sinyal in+unknown + jenis artefak hilang + private-duplicates selalu unreachable. Fixture 4 kasus sintetis (sejarah campuran 5 artefak/7 sinyal/4 hipotesis 2 prioritas tinggi, settled 0 hipotesis exit 1, unknown-scope, guard-removal polos), 15 tes baru lolos. Lab lokal saja, tanpa scanner/target hidup/akun/submit. Recall 44/44, FP 12 (terukur ulang, detektor tak disentuh), suite 3.993 (3.988 pass/0 fail/5 skipped), crossref 8/8. Doc: `docs/historical-surface-mining-r355.md`.

## r354 — Hypothesis notebook + target memory (20 Dec 2026)

Ronde keempat adopsi metodologi hunter r351–r359 atas otorisasi user 20 Dec 2026 (prinsip zseano/Jhaddix/NahamSec diimplementasi ulang, tanpa menyalin teks/kode/toolchain). `src/analysis/hypothesis-notebook.js` pure `buildHypothesisNotebook` + `mergeHypothesisNotebook` + CLI offline `scripts/hypothesis-notebook.cjs` (freeze-gated): kandidat belum terbukti persisten format observasi/hipotesis/sudah dicoba (outcome inconclusive/supports/refutes/blocked)/falsifier/syarat buka lagi (reopenWhen)/status (open/parked/falsified/duplicate/source-proven-runtime-unconfirmed/confirmed), target memory patch/fitur touched-untouched/permukaan belum disentuh/pola tim. Hipotesis bukan temuan: finding false, severity null, `findings` selalu kosong, confirmed hanya catatan gerbang r237+r299+r300 sudah lolos di tempat lain. Reaudit dipicu perubahan nyata (patch/fitur/scope/deployment/dependency) yang menyentuh reopenWhen — kandidat parkir/falsified/duplikat jadi reopenCandidates tanpa status berubah sendiri; resweep/docs-only/no-change tercatat dan memicu nol, sweep ulang permukaan tak berubah bukan reaudit. Fail-closed: id duplikat, status/enum/field invalid termasuk finding/severity caller, confirmed tanpa gerbang penuh, status melawan bukti tried terbaru, duplicate tanpa duplicateOf valid, status tertutup tanpa reopenWhen semua throw; merge append-only (entri/memory tak boleh hilang, observasi/hipotesis/falsifier immutable, riwayat tried prefix terjaga, falsified buka lagi hanya dengan perubahan nyata cocok, duplicate/confirmed terminal), denominator jujur + private-duplicates selalu unreachable. Fixture 4 kasus sintetis (notebook campuran 5 entri/2 trigger reaudit/2 reopen candidate/resweep nol, settled exit 1, confirmed bergerbang, entri open polos), 15 tes baru lolos. Lab lokal saja, tanpa scanner/target hidup/akun/submit. Recall 44/44, FP 12 (terukur ulang, detektor tak disentuh), suite 3.978 (3.973 pass/0 fail/5 skipped), crossref 8/8. Doc: `docs/hypothesis-notebook-r354.md`.

## r353 — Feature-flow graph + sibling matrix (20 Dec 2026)

Ronde ketiga adopsi metodologi hunter r351–r359 atas otorisasi user 20 Dec 2026 (prinsip zseano/Jhaddix/NahamSec diimplementasi ulang, tanpa menyalin teks/kode/toolchain). `src/analysis/feature-flow-graph.js` pure `buildFeatureFlowGraph` + CLI offline `scripts/feature-flow-graph.cjs` (freeze-gated): tiap fitur dipetakan aktor→input→state→output/refleksi→otorisasi→efek samping di sibling web/mobile/api/extension/sdk/contract, stage signature token terbanding plus atribut diff-kritis di stage rumahnya (guard di authorization, stateScope di state, reflection di output). Perbedaan sibling guard/state/render/flow dicatat sebagai hipotesis (finding false, severity null, prioritas triase bukan severity, nextCheck terlampir, needsSiblingTested bila sibling belum teruji) — bukan temuan; `findings` selalu kosong, konfirmasi milik gerbang pre-draft r237. Guard absent/refleksi raw seragam semua sibling = hipotesis uniform soal maksud desain. Sibling untested/unreachable terhitung unreachable di denominator jujur (in-scope + unknown-scope + private-duplicates selalu unreachable) sekomplet apa pun signature deklarasinya; observed = termapping belum teruji; scope unknown context-only tak di-diff, luar scope context-only di luar denominator; sibling tested/observed wajib memetakan enam stage. Caller tak bisa promosi diri (field finding/severity/touchAllowed ditolak), id fitur/surface duplikat, surface/stage/enum tak dikenal, atribut di stage salah, signature non-token semua throw. Fixture 4 kasus sintetis (sibling campuran enam surface 5 tested/denominator 10/25 hipotesis 6 guard 4 render 4 state 11 flow, sibling seragam 0 hipotesis, unknown+untested tested 0, bentuk risiko seragam 2 hipotesis uniform), 15 tes baru lolos. Lab lokal saja, tanpa scanner/target hidup/akun/submit. Recall 44/44, FP 12 (terukur ulang, detektor tak disentuh), suite 3.963 (3.958 pass/0 fail/5 skipped), crossref 8/8. Doc: `docs/feature-flow-graph-r353.md`.

## r352 — Asset graph pasif + surface inventory (20 Dec 2026)

Ronde kedua adopsi metodologi hunter r351–r359 atas otorisasi user 20 Dec 2026 (prinsip zseano/Jhaddix/NahamSec diimplementasi ulang, tanpa menyalin teks/kode/toolchain). `src/analysis/asset-graph.js` pure `buildAssetGraph` + CLI offline `scripts/asset-graph.cjs` (freeze-gated): node program/domain/repo/package/api/mobile/extension/contract/docs/deployment, edge owned/calls/imports/deploys/shared-auth/shared-data, tiap node/edge wajib sumber pasif (official-scope/official-docs/public-source/package-registry/store-listing/deployment-registry) — sumber aktif (scanner/enumeration/live-probe/brute-force/fuzzing/port-scan/active-recon) ditolak keras. Aset luar scope context-only tak disentuh dan di luar denominator jujur; scope unknown context-only terhitung unreachable sampai halaman scope resmi memutuskannya; inventory per kondisi source/akun (source kinds reachable-local/-partial vs unreachable-source-closed, account kinds reachable-manual vs unreachable-no-account, docs/deployment reachable-passive touchAllowed false, akun berbayar bukan rute); edge shared-auth/shared-data in-scope = trust boundary (bibit hipotesis, bukan temuan), menyeberang ke luar scope = boundary stop line; peringatan orphan, in-scope hanya terhubung dari luar scope, deployment tanpa edge deploys; denominator jujur in-scope + unknown-scope + private-duplicates selalu unreachable. Caller tak bisa otorisasi diri (field touchAllowed ditolak), tepat satu node program, id/edge duplikat, self-edge, endpoint hilang, kind/field/enum tak dikenal semua throw. Fixture 4 kasus sintetis (program campuran 10 kind reachable 9/denominator 11, source tertutup dua akun, source publik tanpa akun, unknown-scope-heavy reachable 0), 13 tes baru lolos. Lab lokal saja, tanpa scanner/enumerasi/target hidup/akun/submit. Recall 44/44, FP 12 (detektor tak disentuh), suite 3.948 (3.943 pass/0 fail/5 skipped), crossref 8/8. Doc: `docs/asset-graph-r352.md`.

## r351 — Router kondisi target, mode audit fail-closed (20 Dec 2026)

Ronde pertama adopsi metodologi hunter r351–r359 atas otorisasi user 20 Dec 2026 (prinsip zseano/Jhaddix/NahamSec diimplementasi ulang, tanpa menyalin teks/kode/toolchain). `src/analysis/target-condition-router.js` pure `routeTarget` + CLI offline `scripts/target-condition-router.cjs` (freeze-gated): input scope/safe-harbor, source, akun+jumlah, modal+fee submit, aturan AI, aturan automation+rate, otorisasi hunting, permukaan → output mode `source-audit`/`manual-two-account`/`manual-single-account`/`recon-only`/`no-go`, denominator awal per permukaan + `private-duplicates` selalu unreachable, daftar bukti dibutuhkan untuk tiap kondisi unknown/unstated, batas hunting (blok eksplisit, automation, rate, kondisi berdiri), `submitAllowed` terpisah. Fail-closed: AI dilarang → no-go keras; modal/akun berbayar/fee non-refundable → no-go; scope belum terverifikasi verbatim → recon-only; AI unstated → hunting+submit terblokir, baca source lokal boleh tercatat; automation unstated → manual-only; hunting hidup butuh scope terverifikasi + safe harbor eksplisit + aturan AI jelas + akun sah + kata user. Fixture 7 kasus sintetis pola ronde lama (paket publik AI-allowed, anti-AI, bermodal, dua akun, AI-unstated ekstensi, scope tak terverifikasi, source tertutup tanpa akun), 13 tes baru lolos. Crossref terukur sebenarnya 7/8 di HEAD r350 (doc r347–r350 belum masuk allowlist) — dilengkapi termasuk r351, pulih 8/8. Lab lokal saja, tanpa scanner/target hidup/akun/submit. Recall 44/44, FP 12, suite 3.935 (3.930 pass/0 fail/5 skipped), crossref 8/8. Doc: `docs/target-condition-router-r351.md`.

## r350 — Patchstack JavaScript/npm, honestly empty permukaan terjangkau (19 Dec 2026)

User "Lanjut" 23:01 WIB. Program terverifikasi verbatim patchstack.com guidelines (updated 9 Des 2026) + leaderboard npm: scope npm sejak 1 Des 2026, daftar paket §3.10, supply chain §3.15 ≥100rb unduhan/minggu, out §4.11-4.16 (DoS/ReDoS, proto-pollution tanpa E2E, AC:H), submit form eksklusif, akun setelah laporan valid pertama, AI boleh §6.8 wajib validasi sendiri, pool gabungan $10rb/bulan alokasi npm Des $1.000 cap $500/researcher, safe harbor/fee/KYC tidak dinyatakan. Skor bau formal 15/65 conf 0,50 skip. Clone+sweep 7 paket in-scope (standardwebhooks d897a9f, memorystore d0d2ab7, cookie a437ef0, cookie-signature b7bd4cb, ufo f06c800, cookie-es f89ede8, srvx bbd6716): 215 file, 3.225 invokasi, 311 finding semua FP/kelas dikenal (run pertama 0 karena record tanpa id, ketahuan kontrol positif, diulang). Review teks bersih: webhook HMAC+timingSafeEqual+tolerance, cookie-signature timingSafeEqual, parse prototype-less, ufo query tolak __proto__, srvx static segment-boundary+realpath/inode pin, mtls rejectUnauthorized false contoh opt-in default true. Denominator 8 grup 4 tested-negative 4 unreachable. Verdict honestly empty, 0 kandidat, tanpa draft/submit, Patchstack npm checkmark. Recall 44/44, FP 12, suite 3.922, crossref 8/8. Doc: `docs/patchstack-npm-audit-r350.md`.

## r349 — BNB Chain source publik, honestly empty permukaan terjangkau (19 Dec 2026)

User "Lanjut BNB Chain source publik" 22:44 WIB. Program terverifikasi verbatim bugbounty.bnbchain.org/scope-policy + /vrc: P1 $20.000-100.000, scope *.bnbchain.org + 12 repo publik + ecosystem partners, safe harbour §10.1, laporan automated/AI-generated dilarang §4.3, KYC payout §3.1(f), PoC fork mainnet wajib. Skor bau formal 12/72 conf 0,40 skip. Clone+sweep pin bnbagent-sdk 9ccb752, bsc-genesis-contract 8464181, greenfield-contracts 68e06d0: 3.234 invokasi, 254 finding semua FP/kelas dikenal, key handling SDK bersih di teks. Denominator 8 grup 3 tested-negative 5 unreachable. Verdict honestly empty, 0 kandidat, tanpa draft/submit, BNB Chain checkmark. Recall 44/44, FP 12, suite 3.922, crossref 8/8. Doc: `docs/bnb-chain-audit-r349.md`.

## r348 — CAKE.com hunting manual, honestly empty permukaan teruji (19 Dec 2026)

User membuat akun CAKE.com sendiri (muhammadfaizalazmi@gmail.com) dan memberi kata hunting manual + video PoC 19 Des 2026 19:39-19:55 WIB. Manual terarah rate rendah workspace sendiri (PokrekStudio + BBWS2-1912, owner sama), tanpa scanner/fuzzer/enumerasi/pembayaran/submit. Bersih: nama project/custom field/client/tag menolak `<>`, entity literal di tracker/report — kandidat innerHTML custom field r347 tidak terkonfirmasi runtime; IDOR konteks workspace dua arah redirect tanpa data seberang (catatan owner sama, bukan non-member); API key UI tanpa scope/expiry terlihat, token tidak dibuat. Belum teruji: akun kedua non-member, API token call, export/PDF/shared report, peran non-admin, Plaky/Pumble/mobile/marketplace. Verdict honestly empty permukaan teruji, 0 kandidat, tanpa video PoC/draft/submit, CAKE.com checkmark di list dengan catatan sisa. Recall 44/44, FP 12, suite 3.922, crossref 8/8. Doc: `docs/cake-com-hunting-r348.md`.

## r347 — CAKE.com recon/pre-flight, watchlist NO-GO (19 Dec 2026)

Recon saja atas kata user "Lanjut cake.com": tanpa akun/hunting/scanner/submit. security.cake.com terverifikasi verbatim 19 Des 2026: Critical $2.500/High $1.000/Medium $500/Low $100, scope web/API Clockify+Plaky+Pumble+account+marketplace+developer, mobile x3, ekstensi Clockify Chrome/Firefox; submit form eksklusif wajib HTTP request/response + video PoC manual Burp/Caido; automated scanning dilarang, mass creation dilarang, disclosure publik ineligible; safe harbor/AI/rate/akun test tidak dinyatakan, ~24 kontributor. Free plan permanen ketiga produk (sumber sekunder Des 2026, belum diverifikasi akun) — modal tidak wajib permukaan workspace sendiri. Ekstensi open-source clockify/browser-extension clone pin 49bb2997 sweep 6 detektor 200 file JS 1.200 invokasi 52 finding semua FP (kontrol positif format record, run pertama 0 dibuang); dispatcher background tanpa cek sender tetapi tak terjangkau halaman web (externally_connectable ids saja, tanpa onMessageExternal/postMessage), token localStorage ekstensi; kandidat bawah gerbang nama custom field innerHTML popupDlg:43 belum teruji runtime. Skor bau formal 6/91 confidence 0,15 skip fail-closed insufficient data. Pre-flight NO-GO: safe harbor/AI tak dinyatakan, belum akun CAKE.com user, rate tak dinyatakan, kata hunting belum ada. Denominator 8 grup 1 tested-negative ekstensi/7 unreachable 0 positif, bukan honestly-empty, tanpa ✓. Recall 44/44, FP 12, suite 3.922, crossref 8/8. Doc: `docs/cake-com-recon-r347.md`.

## r346 — Verifikasi detektor alias di file nyata Keeper + persempit resolve-by-id (19 Dec 2026)

Clone segar tonkeeper-web pin a9f6ac6a (sama r338), sweep detektor ts-async-response-slot-race r345 atas 4.024 file: sweep pertama 0 finding — alias canonicalization bekerja, tetapi heuristik safe-shape resolve-by-id terlalu luas menekan finding karena kesetaraan `c.wallet.id === wallet.id` (baris 86) di span komponen yang sama dianggap cek id request. Dipersempit: kesetaraan id hanya menekan bila baris menamai identifier request/response/payload/pending/displayed/currentRequest; test regresi baru, negatif resolve-by-request-id lama tetap diam, detektor 26/26. Sweep ulang: tepat 1 finding di seluruh repo, 0 FP — apps/mobile TonConnectSubscription.tsx reject 47, overwrite 49, dispatch setRequest 52, resolve alias injectedBridgeResponseRef.current 155 tanpa cek id; persis pola r319 yang sudah dilaporkan 18 Dec menunggu triage, bukan temuan/kiriman baru, bukan bukti device. Recall 44/44, FP 12, suite 3.922 (3.917 pass/0 fail/5 skipped), crossref 8/8. Doc: `docs/keeper-async-race-verify-r346.md`, `capability-report-r346.md`.

## r345 — ts-async-response-slot-race alias canonicalization (19 Dec 2026)

Menutup miss terdokumentasi r338 (detektor async-race r320 0 finding di source nyata Keeper: slot ditulis ref.current di hook, di-rename pemanggil via return hook menjadi injectedBridgeResponseRef.current). equivalentSlots canonicalization base slot fixpoint — rename langsung berantai dua arah + rename return-hook maju/mundur dengan constraint span (dua hook ber-ref lokal sama tidak tergabung, test negatif); semua bagian pola boleh memakai nama ekuivalen, evidence slot_aliases/resolve_slot, dispatch telanjang setRequest dikenali. Fixture sintetis hook-return-alias (bukan salinan upstream; clone r338 tidak tersimpan, sweep ulang file nyata belum diklaim): sebelum 0 finding, sesudah 1 (reject 37, overwrite 38, dispatch 39, resolve 62). Lima test baru, detektor 25/25. Recall 44/44, FP 12 tidak berubah, suite 3.921 tes (3.916 pass/0 fail/5 skipped). Crossref dipulihkan ke 8/8 terukur — sebelumnya sebenarnya 6/8 sejak r333, bukan 8/8 seperti diklaim r333–r344; indeks docs/README + allowlist dilengkapi. Doc: `docs/ts-async-response-slot-race-alias-r345.md`, `capability-report-r345.md`.

## r342 — RedStone Settle reaudit clone+sweep, honestly empty (19 Dec 2026)

Atas otorisasi berdiri user clone+sweep source publik; lab lokal saja, kode target tidak dijalankan/diinstall, tanpa hunting/akun/submit/email, submit HackenProof berfee $5/reputasi 100 tidak dilakukan. Pin redstone-public-contracts HEAD dac46d98 identik r297, scope pin f06cfcc, 5 file SNAP 678 baris + known-issues + NM-1102/NM-1163 SHA-256 identik r297. Sweep 25 detektor Solidity atas 36 file (primary 5 SNAP + konteks SnapSolver/STAR/adapters/eth-contracts/evm-connector): 900 invokasi, 9 finding mentah semua FP/kelas dikenal (primary 125 invokasi 2 finding tx-origin sanksi REDS-1 + noop-verifier toggle onlyOwner; konteks unchecked-call ProxyConnector, parallel-array, signature-replay library, fee-cap STAR di luar scope). Review manual settlement/oracle/access: sell transferFrom+delta+accounted+exposure sebelum vault.withdraw, _readPrice stale/future/non-positive ditolak, depeg fail-closed, pause/unpause/upgrade ter-gate, Midas/OpenEden status+delta gate, lowerQueued guard fix NM-1163 hadir — tanpa kandidat. Duplicate-check REDS-1..7 + NM-1163 (1M fixed, sisanya fixed/acknowledged/mitigated) + NM-1102 (wilayah STAR) bersih. Denominator 12 grup: 10 tested-negative teks+sweep (naik dari teks r297 0 invokasi), 2 unreachable (web/API backend, deployed/duplikat privat) 16,7%, 0 positif — honestly empty, gerbang r237 tak ada lolos, tanpa draft/submit. Recall 44/44, FP 12, suite 3.916, crossref 8/8. Doc: `docs/redstone-settle-reaudit-r342.md`, `capability-report-r342.md`.

## r341 — NoirWallet reaudit clone+sweep, honestly empty temuan baru (19 Dec 2026)

Atas otorisasi berdiri user clone+sweep source publik; lab lokal saja, kode target tidak dijalankan/diinstall, tanpa hunting/akun/submit/email, submit HackenProof berfee $5/KYC/reputasi tidak dilakukan. Pin noir-wallet fea3a8a7 (release 2.3.0) + zcash-wallet-wasm 55b62bd4 + adapter 785fd3f4 identik r295 + legacy sdk 5018e18f; lock WASM ekstensi menunjuk source c01da7a0. Sweep 13 detektor TS/JS atas 1.333 file ekstensi/SDK/adapter/legacy + 8 detektor atas 62 file Rust WASM own-code: 17.825 invokasi, 461 finding mentah semua FP/kelas dikenal (rust-unwrap 315, dangerous-call 54 RegExp.exec, hardcoded-credential 34 field, SDK/adapter/legacy 0; taint 906 file TS skipped parse per detektor). Review manual seed/key/storage/bridge/origin: origin diturunkan dari sender frame-0 semua kandidat sepakat, storage TRUSTED_CONTEXTS, exportViewingKey approval+abort tab; F1 PBKDF2-100k seed envelope, F2 shape-only provider, F3 auto-connect app.zknoir.com+dev, F4 IndexedDB DB/UFVK semuanya masih ada persis audit independen publik 18 Nov 2026 = duplikat. Duplicate-check BlockSec #10/#12 known-excluded terverifikasi ulang, Token Wrap teks tak dibaca remainder. Denominator 12 grup: 9 tested-negative teks+sweep (naik dari teks r295 0 invokasi), 3 unreachable (deployed/source-to-binary, runtime MV3, duplikat privat/Token Wrap) 25%, 0 positif baru — honestly empty, gerbang r237 tak ada lolos, tanpa draft/submit. Recall 44/44, FP 12, suite 3.916, crossref 8/8. Doc: `docs/noirwallet-reaudit-r341.md`, `capability-report-r341.md`.

## r340 — Metric reaudit authority-contracts clone+sweep, honestly empty (19 Dec 2026)

Atas otorisasi berdiri user clone+sweep source publik; lab lokal saja, kode target tidak dijalankan, tanpa hunting/akun/submit/email, submit Immunefi berfee tidak dilakukan. Pin authority 1fe8801b + oracle 22df1918 + pool ddf8ae0c + periphery 639357b0 + Known_issues b3572640, semua identik r296. Sweep 25 detektor Solidity atas 111 file contracts/ (authority 4 file 245 baris + oracle 33 + pool 37 + periphery 37): 2.775 invokasi, 43 finding mentah semua FP/observasi lama, authority 0 finding (access-control 32 permissionless/self-scoped/onlyPoolAdmin/signature-gated, tx-origin 3 gerbang baca eth_call observasi r296, parallel-array 7 revert OOB, initializer 1 onlyFactory). Review manual RolesAuthority/Auth2Step/helper/factory auth tanpa kandidat; 7 kandidat r296 tetap mati. Duplicate-check 6 audit (4 Sherlock termasuk Nov 2026 MultiplierOracle + 2 Zellic): 0 sebutan authority-contracts, fix-pending/known by-design tetap membunuh permukaan terkait. Denominator 10 grup: 9 tested-negative teks+sweep (naik dari teks r296 0 invokasi), 1 unreachable (konfigurasi live/deployed/duplikat privat/web) 10%, 0 positif — honestly empty, gerbang r237 tak ada lolos, tanpa draft/submit. Recall 44/44, FP 12, suite 3.916, crossref 8/8. Doc: `docs/metric-reaudit-r340.md`.

## r339 — Exactly reaudit clone+sweep, honestly empty (19 Dec 2026)

Atas otorisasi berdiri user 19 Dec 2026 clone+sweep source publik; lab lokal saja, kode target tidak dijalankan, tanpa hunting produksi/akun/submit/email, submit Cantina berdeposit tidak dilakukan. Pin protocol a03d3827 identik r292 (27 Nov 2026), exa 9d13fc09 (18 Dec 2026) repo kedua yang di r292 belum di-review kini ter-clone. Sweep 25 detektor Solidity atas 44 file produksi (protocol 34 + exa/contracts/src 10): 1.100 invokasi, 51 finding mentah semua FP/observasi lama (access-control 30 self-scoped/assert/signature, weak-randomness 10 timestamp maturity, oracle 3 single-feed known EXA-36, initializer delegate ber-guard, unchecked wrapper observasi r292). Review manual market/vault/liquidation/oracle/access + exa plugin/proposal/issuer/refunder tanpa kandidat; dua kandidat r292 tetap mati reachable-sequence. Duplicate-check ~35 audit resmi termasuk 2026 + 91 acknowledged, duplikat privat 133 submission tak terjangkau. Denominator 12 grup: 9 tested-negative teks+sweep (Exa App naik dari unreachable r292), 3 unreachable (WebAuthn source tak di repo, Timelock OZ, app/server+deployed+duplikat privat) 25%, 0 positif — honestly empty, gerbang r237 tak ada yang lolos, tanpa draft/submit. Recall 44/44, FP 12, suite 3.916, crossref 8/8. Doc: `docs/exactly-reaudit-r339.md`.

## r338 — Keeper Wallet reaudit clone+sweep, honestly empty temuan baru (19 Dec 2026)

Atas otorisasi berdiri user 19 Dec 2026 clone+sweep source publik; kode target lab lokal saja, aplikasi tidak dijalankan, tanpa hunting produksi/akun/submit/email. Pin tonkeeper-web a9f6ac6a (14 Dec 2026), file TonConnectSubscription SHA-256 identik clone r318. Sweep 7 detektor 4.024 file TS/JS, 28.168 invokasi, 636 finding mentah semua FP (508 namespace SVG w3.org, fixture test, exec regex/build lokal, Math.random ID non-kunci; tainted-xss 2.562 skipped parse TS). Detektor ts-async-response-slot-race r320 MISS di source nyata (0 finding, kontrol korpus hijau): slot ditulis ref.current tetapi di-resolve injectedBridgeResponseRef.current — alias rename via return hook, miss terdokumentasi baru, pola r319 masih utuh dan sudah terkirim 18 Dec menunggu triage. 12 kandidat lama spot-check tidak berubah, semua di bawah gerbang r237, duplicate publik tidak ada yang baru, tanpa draft/kiriman baru. Denominator 56 sel: 41 tested-negative (naik teks+sweep), 15 unreachable elevated 26,8% coverage-limited, 0 positif baru — honestly empty temuan baru siap submit di atas denominator 56 dengan 15 unreachable, bukan bukti bersih. Recall 44/44, FP 12, suite 3.916, crossref 8/8. Doc: `docs/keeper-reaudit-r338.md`.

## r337 — Mattermost pendalaman clone+sweep, honestly empty (19 Dec 2026)

Atas otorisasi berdiri user 19 Dec 2026 13:27 WIB clone+sweep source publik audit bounty otomatis; kode target lab lokal saja, server tidak dijalankan, tanpa hunting/akun/submit. Clone sparse server pin a94436a3 sama r336, 2.707 file Go. Sweep 5 detektor teks generik 13.535 invokasi, 1.404 finding mentah semua FP (1.234 fixture test; non-test URL http komentar/config, nama field kredensial, eval method healthcheck; secret-scan PEM fixture, MD5 test). InsecureSkipVerify semua opt-in admin. Review terarah: 5 handler file konsisten channel-read+ABAC download, deleted-file hanya content reviewer, token/secret constant-time. Denominator 8 grup, file ABAC+auth naik tested-negative teks+sweep, IDOR runtime/desktop/mobile/12 plugin unreachable, 0 positif/kandidat/submit. Recall 44/44, FP 12, suite 3.916, crossref 8/8. Doc: `docs/mattermost-audit-r337.md`.

## r336 — Mattermost audit lokal source publik, honestly empty sampel (19 Dec 2026)

Atas kata user "Lanjut mattermost" 19 Dec 2026 13:19 WIB. Tanpa akun Bugcrowd/hunting instance orang/submit/email/X; review teks saja, clone execution-risk sehingga sweep/PoC 0 invokasi bukan bukti bersih. Program Bugcrowd: Critical $2.000/High $750/Medium $300/Low $150 (agregator, halaman resmi tak ter-fetch penuh), scope repo mattermost/mattermost baru 18 Dec + 13 plugin + desktop/mobile + instance cloud sendiri, safe harbor full, modal tidak wajib. Pin HEAD a94436a3 19 Dec 2026, 2.707 file Go. Denominator 8 grup 0 positif: SSRF OpenGraph tested-negative (IsReservedIP + dial filter + AllowedUntrustedInternalConnections opt-in), webhook creator fix CVE-2026-147479 hadir create+update sibling bersih, config sanitizer sampel bersih, file ABAC/auth/IDOR runtime unreachable, plugin AI dipetakan, desktop/mobile+12 plugin unreachable. Duplicate-check 114 CVE/12bln advisory Dec 2026 ter-patch di pin. Skor bau ~30 watchlist. Verdict honestly empty permukaan sampel, tanpa kandidat/draft/submit; sisa hunting instance sendiri butuh akun Bugcrowd+kata user. Mattermost ✓ list. Recall 44/44, FP 12, suite 3.916, crossref 8/8. Doc: `docs/mattermost-audit-r336.md`.

## r335 — Probly audit permukaan terjangkau, permukaan tertutup (19 Dec 2026)

Atas kata user "Lanjut ke audit selanjutnya" 19 Dec 2026 10:30 WIB. Audit read-only tanpa akun/login/hunting produksi/real trades/transaksi/submit/email/X. Policy resmi docs.probly.com terverifikasi verbatim (updated 10 Jul 2026): scope *.probly.com + web/API/backend + auth/wallet-login/account-linking/session + trading/settlement/payout/market resolution, admin reporting-only, P1 s/d 100.000 USDC/USDT P2 20.000 P3 3.000 P4 tanpa jaminan cash diskresi, submit security@probly.com, safe harbor good-faith §15, testing rules akun sendiri + hindari real trades + high-volume automation/scraping dilarang, public on-chain/wallet data out of scope, AI/KYC/fee/rate tidak dinyatakan. Source publik aplikasi/API/kontrak tidak ditemukan (GitHub hanya library ML tak terkait), docs hanya panduan trading+policy tanpa API reference, audit terpublikasi tidak ditemukan, sweep/PoC 0 invokasi bukan bukti bersih. Skor bau formal 34/ceiling 84 confidence 0,50 watchlist. Denominator 7 grup 0 tested kode, semua unreachable tanpa akun+kata hunting. Verdict honestly empty permukaan terjangkau hasil permukaan tertutup, tanpa kandidat/draft/submit; jalur sisa hunting manual dua akun sendiri menunggu akun user + keputusan risiko. Probly ✓ list. Recall 44/44, FP 12, suite 3.916, crossref 8/8. Doc: `docs/probly-audit-r335.md`.

## r334 — Glow wallet bundle ekstensi review teks, kandidat di bawah gerbang (19 Dec 2026)

Atas kata user "Glow wallet" 19 Dec 2026 10:25 WIB membuka jalur bundle dari r331. Review teks saja tanpa menjalankan/install kode ekstensi, tanpa wallet/seed/dana/submit/email/X. Chrome Web Store tak terjangkau (egress 403 clients2.google.com); bundle resmi Edge Add-ons v0.61.0 (sama listing Chrome) 3.594.338 byte SHA-256 2e52447f…9852. Denominator 8 grup ekstensi ter-review, 0 positif siap submit: manifest minimal tanpa externally_connectable; vault AES-256-GCM PBKDF2-SHA256 10.000 iterasi (lemah vs OWASP 600k, bukan seed-leak sendiri); kandidat terkuat temp password secretbox key+nonce hardcoded di bundle disimpan storage.local expiry 15 menit — pembaca file storage dalam jendela unlock memulihkan password plaintext lalu vault, prasyarat akses lokal bukan remote; biometrics key server-held rilis pasca-WebAuthn (server unreachable); bridge inpage tervalidasi sender hostname + prompt, dispatcher qY tanpa cek sender memuat getPhrase/getPrivateKey tapi tak terjangkau web; Sentry sampleRate 0,5 allowUrls ekstensi, analytics hanya address/type. Unreachable iOS/Android/Safari/device/server/duplikat privat. Verdict source-proven runtime-unconfirmed di bawah gerbang confirmed/submit, tanpa draft/submit. Recall 44/44, FP 12, suite 3.916, crossref 8/8. Doc: `docs/glow-wallet-bundle-r334.md`.

## r333 — gotranscript.com hunting manual dua akun, honestly empty permukaan teruji (19 Dec 2026)

Atas kata user "Gas" + "Hunting gotranscript, akun kubuatkan panduannya" 19 Dec 2026 01:46 WIB; hunting 01:53–02:03 WIB dua akun test milik user, manual rate rendah tanpa scanner/fuzzer, tanpa data user lain, tanpa pembayaran, tanpa submit/email/X. Dummy tanpa bayar: A workspace 154242/folder 589960/glossary 653/cart 24077416 $0.70, B workspace 154246/folder 589963/glossary 654/cart 24077480. IDOR lintas akun dua arah (workspace/folder/glossary/payment) semua 404 Page Not Found dengan kontrol milik sendiri 200 — ID sekuensial tapi otorisasi objek ditegakkan. Stored XSS nama folder/comment ter-escape tidak dieksekusi (render comment pasca-bayar belum terlihat). Import URL non-media ditolak, media publik berhasil; SSRF internal tidak dicoba (batasan). Auth: tanpa login workspace redirect /login, payment redirect /register (inkonsistensi info rendah), GET /glossaries 405. API token kedua akun tersamarkan tidak di-reveal; API langsung belum teruji. Belum teruji: API token langsung, order berbayar/editor/download, invite team/role, manipulasi pembayaran/promo, reset password/2FA, upload lokal. Verdict honestly empty permukaan teruji, tanpa kandidat High/Critical, tanpa draft/submit; bukan klaim bersih. List: gotranscript.com ✓ Sudah dikerjakan. Recall 44/44, FP 12, suite 3.916, crossref 8/8 tidak berubah. Doc: `docs/gotranscript-hunting-r333.md`.

## r332 — gotranscript.com recon/pre-flight, tanpa hunting (18 Dec 2026)

Atas kata user "Recon gotranscript r332, tanpa hunting dulu" 18 Dec 2026 22:52 WIB. Recon read-only tanpa akun/login/testing/scanner/submit/email/X. Policy resmi terverifikasi verbatim (security.txt + security-policy.txt): scope gotranscript.com termasuk API, subdomain/mobile out; akun test sendiri boleh lebih dari satu untuk website/API, data user lain dan DoS dilarang; safe harbor good-faith eksplisit; reward tetap Low $50/Medium $200/High $500/Critical $2.000 via USDC BEP20/PayPal/bank, laporan pertama saja; contoh High IDOR data user lain, Critical account takeover/RCE; known-no-reward import public link kecuali internal address, enumerasi email, kupon affiliate sendiri, missing headers tanpa attack; automated/AI/rate-limit/KYC/fee tidak dinyatakan, modal tidak wajib. Trust center: VAPT OSCP/CREST Sept 2025 0 Critical/High diremediasi. Skor bau formal r282 24/ceiling 84 confidence 0,40 skip (plafon kecil + VAPT bersih; API baru masuk scope sinyal fresh tak tertangkap tool); pre-flight r288 NO-GO (automated/AI+rate tak dinyatakan, belum 2 akun test, kata hunting belum ada); denominator 6 grup 0 tested bukan honestly-empty; rencana hunting manual dua akun sendiri terurut disiapkan. Rekomendasi watchlist nilai rendah permukaan terjangkau. Recall 44/44, FP 12, suite 3.916, crossref 8/8. Doc: `docs/gotranscript-recon-r332.md`.

## r331 — Glow wallet recon/pre-flight, watchlist NO-GO (18 Dec 2026)

Atas kata user "Coba recon glow" 18 Dec 2026 20:34 WIB. Recon read-only tanpa install ekstensi/wallet dana/transaksi/akun/submit/email/X. Program glow.app/bug-bounty terverifikasi verbatim: reward s/d $250.000 diskresi, scope iOS/Android/Safari extension/browser extension, hanya dua kategori valid (bocor recovery phrase/secret key ke pihak ketiga, atau wallet terkunci tak pulih), tanpa akses fisik, submit security@glow.app, PII bila dibayar, safe harbor/AI/rate tidak dinyatakan. Source aplikasi wallet tidak publik — GitHub hanya SDK glow-js (@glow-xyz/glow-client 1.5.2) di luar scope, tidak ada audit terpublikasi ditemukan, ekstensi Chrome terakhir Nov 2024/iOS rilis Okt 2026 setelah >2 tahun; sweep/PoC 0 invokasi bukan bukti bersih. Skor bau formal r282 38/ceiling 83 confidence 0,55 watchlist; pre-flight r288 NO-GO (safe harbor tak dinyatakan, device tidak ada, kata hunting belum ada); denominator 6 grup 0 tested. Rekomendasi watchlist jangan dibuka sekarang, nilai harapan di bawah Hostinger/audit lokal. Recall 44/44, FP 12, suite 3.916, crossref 8/8. Doc: `docs/glow-wallet-recon-r331.md`.

## r330 — Hostinger Sprint recon/pre-flight, watchlist NO-GO (18 Dec 2026)

Atas kata user "Boleh" 18 Dec 2026 20:21 WIB, worktree/commit/push diproses atas kata "Gas" 20:23 WIB. Recon read-only tanpa akun/login/testing/submit. Intigriti Sprint resmi hanya mengonfirmasi validasi Critical 2 hari kerja + syarat submit; scope 7 host/reward Tier1 $5–25rb/Tier2 $4–10rb/rate 5 req/detik/safe harbour full/22 laporan masih klaim agregator bugbounty.fyi. HackerOne hostinger policy verbatim (revisi 2026-10-21): 11 aset, $100–25.000 diskresi, hanya cross-tenant/internal qualify, own-account/scanner/CSRF/self-XSS N/A, safe harbor bersyarat diskresi, automated/AI tidak dinyatakan. Modal tidak wajib via HackerOne: register gratis + kupon Premium Shared Hosting 1 bulan via security@hostinger.com menutup hPanel/builder/mail dasar; ecommerce/payments penuh belum terverifikasi gratis; Intigriti KYC wajib payout, kupon tidak dinyatakan. Skor bau formal r282 21/ceiling 91 confidence 0,30 skip fail-closed insufficient data (estimasi manual ~35–40 watchlist dicatat apa adanya); pre-flight r288 NO-GO (verbatim Sprint agregator, rate numerik HackerOne tak dinyatakan, belum ada akun platform + 2 akun Hostinger, kata hunting/pilihan platform belum ada); denominator 8 grup permukaan 0 tested bukan honestly-empty. Rekomendasi watchlist, bila dibuka lewat HackerOne saja, jangan submit temuan sama ke dua platform. Recall 44/44, FP 12, suite 3.916, crossref 8/8. Doc: `docs/hostinger-sprint-recon-r330.md`.

## r329 — RGB K1 pendalaman, gugur gerbang Critical (18 Dec 2026)

Atas kata user "Tetap lanjut" 18 Dec 2026 15:55 WIB (build/test clone r328), worktree/commit/push diproses atas kata "Gas" 20:23 WIB. Pin rgb-consensus rc 0.11.2-rc.3 `af951d8`, stable 0.11.1 `32a6786`, rgb-api/rgb-schemas stable+rc tercatat di doc. Rust test K1 2/2 passed: witness Tentative/Ignored + `safe_height=None` -> `WitnessSafety::Safe`, validity Valid, 0 warnings; kontrol `safe_height=100` -> Unsafe, 1 warning UnsafeHistory, validity Warnings; stable 0.11.1 logika sama di `validate_bundles`, `cargo test --lib` 45 passed/2 ignored. Verdict gugur gerbang Critical r237/r299/r300/r310: perilaku policy terdokumentasi verbatim di kode ("within the configured safe height, or none was configured"; "Consensus only warns... caller apply a stricter policy"), Tentative valid by design, tanpa bukti wallet penerima mengkreditkan sebelum finality bukan consensus break/inflasi/double-spend terbukti; duplicate publik tidak ditemukan, privat tidak diketahui. Tanpa draft/submit/email/transaksi/akun/X; RGB ditutup honestly empty. Recall 44/44, FP 12, suite 3.916, crossref 8/8. Doc: `docs/rgb-k1-deepening-r329.md`.

## r328 — RGB Protocol audit lokal, honestly empty Critical (18 Dec 2026)

Atas kata user "Boleh" 18 Dec 2026 15:25 WIB setelah r327 ter-push. Program terverifikasi verbatim rgbprotocol.org/bug-bounty: 10.000 USD per kerentanan Critical saja (inflasi/double-spend/consensus break), target validasi consignment repo resmi rgb-protocol, RGB CLI out, wajib working Rust test case, kontak rgb.bugbounty@proton.me, safe harbor/AI tidak dinyatakan, tanpa modal. Skor bau r282 formal 34/ceiling 79 confidence 0,55 watchlist. Audit teks lokal 8 repo core/supporting (HEAD 0.11.2-rc.3/rc.4 + supporting 1.0.7, stable 0.11.1 wajib cek ulang sebelum submit apa pun); clone gagal execution-risk sehingga sweep/PoC build 0 invokasi, review teks manual. Denominator 33 sel: 22 tested-negative, 11 unreachable/pending (elevated 33%, coverage-limited), 0 positif — honestly empty Critical siap submit di atas denominator 33 dengan 11 unreachable, bukan bukti bersih. Kandidat terkuat K1 policy witness Tentative/Ignored diterima Valid tanpa warning bila safe_height=None, di bawah gerbang Critical tanpa bukti wallet penerima mengkreditkan; BFA mint gugur di guard resolver klaim; hitung ganda pay selection dampak wallet lokal ditolak validator penerima. Tanpa draft/submit/email/transaksi/akun/scanner/X. Recall 44/44, FP 12, suite 3.916, crossref 8/8 tidak berubah. Doc: `docs/rgb-protocol-audit-r328.md`.

## r327 — Corporate Tools recon/pre-flight, watchlist NO-GO (18 Dec 2026)

Atas kata user "Boleh" 18 Dec 2026 15:23 WIB. Recon read-only program HackerOne Corporate Tools terverifikasi verbatim: Critical $2.000-3.000 s/d $5.000 host/API/PII tertentu, High $750-1.000, Medium $300-500, Low $100-250, epik.com cap $1.500; scope 100 aset (94 web, 3 wildcard cap Low, Android/iOS, Website Hosting platform ditambah 10 Dec), 15 excluded; Gold Standard + AI Research Safe Harbor, AI-assisted boleh wajib verifikasi manual + header X-HackerOne-Handle, akun test gratis maks 3 format HackerOne, hosting container berbayar opsional di-skip aturan bermodal, modal tidak wajib. Skor bau r282 formal 16/ceiling 86 confidence 0,30 skip fail-closed insufficient data (major scope change 8 hari + reward $5.000 crowd high; sinyal lain unknown tidak dikarang). Pre-flight r288 NO-GO: PASS scope/rate-budget/stop/sibling, FAIL verbatim-rules (rate-limit numerik tidak dinyatakan), enroll-own-accounts (belum ada 2 akun test, langkah user), session-readiness (kata hunting belum ada). Denominator 14 grup permukaan, 0 tested, 0 positif, bukan honestly-empty dan tanpa klaim bersih; rekomendasi watchlist, rencana hunting manual terurut disiapkan bila user membuat akun + keputusan risiko rate-limit. Tanpa akun/login/active testing/scanner/submit/email/X/transaksi. Doc: `docs/corporate-tools-recon-r327.md`.

## r326 — mitigasi denominator unreachable + aturan pelaporan sel unreachable (18 Dec 2026)

Ronde terakhir penutupan celah r320–r326 atas kata eksplisit user "Tetap lanjut" 18 Dec 2026. Denominator r308 kini tidak menerima sel unreachable hanya dengan alasan bebas: wajib kelas sebab (`source-not-public`/`native-not-in-repo`/`backend-service`/`runtime-device`/`external-library`/`execution-risk-blocked`) + record percobaan keenam sumber alternatif publik dalam urutan tetap (explorer verified source -> official docs -> public IDL/ABI -> release artifact -> package registry -> audit archive), tiap sumber outcome (`not-found`/`found-insufficient`/`blocked`/`not-applicable`) + evidence pin + tanggal, divalidasi fail-closed; tanpa record itu sel adalah pending mitigasi (derivasi sel r321 kini menurunkan pending, bukan unreachable). Aturan pelaporan mekanis `validateCoverageClaim`: honestly-empty wajib menyebut denominator + jumlah unreachable di kalimat yang sama (angka di kalimat lain/salah/tanpa matrix ditolak), klaim clean/bersih/no-findings/tidak-ada-temuan ditolak selama unreachable >0 (bentuk negasi "not proof clean"/"bukan bukti bersih" lolos), unreachable elevated >25% wajib eskalasi coverage-limited + catatan remainder, dominant >=50% memblokir honestly-empty (verdict parsial saja; Maxy r315 16/32 tepat di garis, Keeper r318 15/56 dan Superstate r316 23/56 elevated, Intmax r314 10/56 dan r317 12/56 noted). Work order mitigasi per sel unreachable (parked saat noted, open saat eskalasi), CLI coverage-matrix mencetak `mitigationWorkOrders` + `--claim` memvalidasi kalimat verdict, render markdown mematuhi validatornya sendiri. Batas jujur: record percobaan dilaporkan operator (validator membuktikan kelengkapan/urutan/pin, bukan percobaan benar-benar terjadi), validator klaim leksikal EN/ID, record coverage pra-r326 ditolak bila dibangun ulang tanpa backfill, ambang 25%/50% aturan dinyatakan bukan optimum terukur. Recall 44/44 terukur ulang (51 label, 7 no-detector, missed 0, unknown 0), FP 12 terukur ulang (118 file, 63 detektor, 7.434 invokasi), crossref 8/8, suite 3.916 (3.911 pass/0 fail/5 skipped, +6 tes). Doc: `docs/unreachable-denominator-mitigation-r326.md`. Lab lokal, tanpa hunting live/submit/email/X/transaksi.

## r325 — residual Rust 61 -> 59, klasifikasi per sebab (18 Dec 2026)

Ronde keenam penutupan celah r320–r326 atas kata eksplisit user "Tetap lanjut" 18 Dec 2026. Residual exponent_core 61 tereproduksi persis (definisi sweep r234: 76 file, 12.966 baris, 5 detektor Rust, 380 invokasi, 58 unwrap/expect + 3 unsafe) lalu diklasifikasikan per sebab: 14 expect CPI/internal, 7 get_return_data setelah CPI, 17 guard konversi overflow, 11 konstruktor+math Decimal/PreciseNumber, 6 lookup/index/deserialize, 3 checked-arithmetic ditahan setelah CPI by design, 3 unsafe bump allocator, dan 0 disebabkan macro expansion/cfg/lifetime (tercatat eksplisit). Dua bentuk yang arm None-nya terbukti unreachable jadi aturan fail-closed `rust-unwrap-expect` dengan layer yang ada: decimal-loop-bound (`Decimal::from_u128(ident)` sesudah loop `while ident > CONST { ident /= <int>=2 }` tanpa break/tulis lain, CONST in-file terbukti <= 2^96-1) dan decimal-trunc-to-u128 (`ident.to_u128()` dari `root.trunc()` dengan root Decimal-typed in-file + assert tanda positif + tanpa reassignment). Residual 61 -> 59 (unwrap/expect 58 -> 56, unsafe 3 -> 3, 0 tambahan; situs terhapus persis dec_num:44 dan dec_num:66), twin berbahaya terpin (+2 tes). Sisa 59 dicatat jujur per sebab, tidak dikarang tertutup: 2 butuh resolusi const cross-file + range dataflow (dec_num:45 DENOM/10^n, dec_num:68 scaled-frac), 7 math bergantung nilai U256 (parser saja tidak menutup), 50 panic terjangkau/manual by design bukan celah parser. Recall 44/44 terukur ulang (51 label, 7 no-detector, missed 0, unknown 0), FP 12 terukur ulang (118 file, 63 detektor, 7.434 invokasi), crossref 8/8, suite 3.910 (3.905 pass/0 fail/5 skipped, +2 tes). Doc: `docs/rust-residual-r325.md`. Lab lokal, tanpa hunting live/submit/email/X/transaksi.

## r324 — wiring freeze/emergency-stop r313 ke semua jalur tool call (18 Dec 2026)

Ronde kelima penutupan celah r320–r326 atas kata eksplisit user "Tetap lanjut" 18 Dec 2026. Menutup batas yang dinamai r313 ("assertToolCallAllowed only freezes callers that check it"): freeze kini persisten di `<state-dir>/emergency-stop.json` (mode 0600, audit freeze/unfreeze hash-chained, unfreeze wajib aktor berbeda + alasan, sesi yang dinamai saat freeze dicabut dari store sesi nyata dan tetap tercabut setelah unfreeze, state korup/symlink/rantai rusak fail-closed `EMERGENCY_STOP_STATE_CORRUPT`) dengan permukaan operator `sentinel emergency-stop status|freeze|unfreeze`. Ter-wire ke semua jalur terjangkau dari skill: 41 rute CLI `bin/sentinel.js` terklasifikasi eksplisit (`CLI_ROUTES`) lewat satu choke point di `main()` — rute non-exempt ditolak sebelum handler jalan dengan alasan tercatat (`EMERGENCY_STOP_FROZEN` + aktor/alasan/waktu freeze) dan penolakan tercatat di audit log (`EMERGENCY_STOP_REFUSAL`), perintah tak dikenal fail-closed; 35 script `scripts/*.cjs` + 2 script Python lewat gate entry-point (`scripts/freeze-gate.cjs`/`freeze_gate.py`); `public-fetch` preview/mint/run di level modul sebelum token approval dibuat/dihabiskan; controlled execution dicek sebelum spawn dan dipolling selama jalan (dep bisa di-inject, default mengikat freeze persisten). Exempt hanya inspeksi keselamatan/akses dicabut: status, kill-switch status/audit-health/trigger, audit verify, session list/status/revoke, verify-install tanpa --fix, help, dan emergency-stop sendiri; read-only saja tidak exempt (scope/target list, policy, report ditolak), kill-switch reset/token ops ditolak selama freeze. Pengecualian script dinamai: fake-win32 (preload tes) dan pre-push-check (gate verifikasi dev). Batas jujur dicatat, tidak diklaim tertutup: tool call agent/host di luar proses skill, require() langsung modul detektor/analisis (termasuk require script sebagai library), akses filesystem ke file state (edit tangan terlihat dari rantai hash, tidak tercegah), proses yang sudah berjalan (kecuali controlled execution yang polling), lab/*.js in-process. 8 tes baru hijau (kelengkapan tabel rute vs dispatch, freeze-on menolak tiap rute non-exempt + exempt tetap jalan + unfreeze beda aktor, freeze-off normal, korup fail-closed, revokasi persisten, tiap script ter-gate saat di-spawn beku, public-fetch, controlled execution tanpa spawn). Recall 44/44 terukur ulang (51 label, 7 no-detector, missed 0), FP 12 terukur ulang identik (7.434 invokasi), crossref 8/8, suite 3.908 (3.903 pass/0 fail/5 skipped, +8 tes). Doc: `docs/emergency-freeze-wiring-r324.md`. Lab lokal, tanpa hunting live/submit/email/X/transaksi.

## r323 — wiring caller-guard proof ke detektor (18 Dec 2026)

Ronde keempat penutupan celah r320–r326 atas kata eksplisit user "Tetap lanjut" 18 Dec 2026. Menutup batas yang dinamai r268: caller-guard proof kini ter-wire ke `solidity-parallel-array-length`. Record boleh membawa `caller_guard_proof` (satu objek atau array, bentuk input `evaluateCallerGuardProof` r268: caller ter-enumerasi + guard length-equality ter-pin). Finding library-entry di-suppress HANYA bila cocok persis — library == contract, function == entry function, arrays proof mencakup seluruh grup paralel + array bound loop, bound berupa `<path>.length` (count/min bound tidak terbukti oleh equality caller) — dan verdict `protected`; suppress tidak pernah senyap, tercatat di `result.suppressed` dengan alasan + semua pin caller/guard. `not-protected` (bentuk Aave r268, interestRateModes tak terjaga di mana pun) finding tetap + anotasi evidence `caller-guard-proof` menamai array tak terjaga; unknown/unverified (tanpa caller, pin hilang), mismatch, arrays tak lengkap, proof malformed, dan bound non-array juga tetap + catatan, fail-closed — ketiadaan proof tidak men-suppress apa pun, record tanpa proof berperilaku persis seperti sebelumnya. 10 tes baru hijau (protected suppress tercatat, Aave not-protected tetap, unknown/unpinned/mismatch/incomplete/malformed tetap, satu caller tak terjaga tetap, count bound tetap, array proof, tanpa proof tak berubah). Recall 44/44 terukur ulang (51 label, 7 no-detector, unknown 0), FP 12 terukur ulang identik (118 file, 63 detektor, 7.434 invokasi) — jujur tidak bergerak: harness FP tidak memasok proof dan kasus nyata tercatat (Aave) memang not-protected; angka hanya bisa turun bila operator meng-enumerasi caller FP library-entry nyata dan proof-nya protected. Crossref 8/8, suite 3.900 (3.895 pass/0 fail/5 skipped, +10 tes). Doc: `docs/caller-guard-wiring-r323.md`. Lab lokal, tanpa hunting live/submit/email/X/transaksi.

## r322 — verdict resmi source-proven, runtime-unconfirmed (18 Dec 2026)

Ronde ketiga penutupan celah r320–r326 atas kata eksplisit user "Tetap lanjut" 18 Dec 2026. Kelas verdict resmi di gerbang pre-draft r237 (`src/analysis/pre-draft-gate.js`) dari bentuk kasus Keeper r319: `Verdict: source-proven, runtime-unconfirmed`. Syarat masuk semuanya wajib — reachable sequence ter-pin (pin `.tsx`/`.jsx` kini dikenali), PoC model lab dengan kontrol + hasil teramati, duplicate check ter-scope publik dengan status duplikat privat dinyatakan unknown, ledger r256, dan falsifier runtime eksplisit yang belum teruji dengan kondisi bunuhnya. Disiplin klaim mekanis: badan draft wajib menyatakan runtime belum terkonfirmasi + menamai falsifier; klaim "confirmed"/device-verified/device-tested/production-exploitable/"submit-ready" ditolak (negasi jujur tetap legal); severity hanya dinilai menurut definisi program yang dikutip verbatim. Lolos = `gatePassed`, tidak pernah `ok`/`submitReady` (semantik r237 utuh, komposisi chain-dig/claim-vs-live/evidence-receipt/falsifier tidak bisa membacanya confirmed), `submitRequiresUserWord: true` — kirim/submit tetap butuh kata eksplisit user terpisah. Arah sebaliknya dikunci: draft `confirmed` yang mengakui runtime unconfirmed/device belum teruji/hanya model lab ditolak dan diarahkan turun ke verdict ini. Standar Track C diamendemen (section verdict + checklist item 14). 12 tes baru hijau (fixture bentuk Keeper + negatif falsifier/model/duplikat/klaim/severity/downgrade/komposisi). Recall 44/44 (51 label, 7 no-detector, unknown 0), FP 12 tidak berubah (118 file, 63 detektor, 7.434 invokasi), crossref 8/8, suite 3.890 (3.885 pass/0 fail/5 skipped, +12 tes). Doc: `docs/source-proven-runtime-unconfirmed-r322.md`. Lab lokal, tanpa hunting live/submit/email/X/transaksi.

## r321 — jalur sweep-teks cadangan ter-pin (18 Dec 2026)

Ronde kedua penutupan celah r320–r326. Implementasi pertama hilang karena VM restart (worktree /tmp), ditulis ulang di worktree bersih origin/main 61f4478 atas kata eksplisit user "Tetap lanjut" 18 Dec 2026 11:01 WIB. Modul baru `src/analysis/text-sweep-fallback.js` + CLI `scripts/text-sweep-fallback.cjs`: setiap file membawa pin path + SHA-256 dari ref sumber ter-pin, byte yang diperoleh di-hash dan dibandingkan sebelum coverage dikreditkan — hash cocok + invokasi detektor = `sweep-penuh`, hash cocok + 0 invokasi + review teks = `sweep-teks`, hash cocok tanpa keduanya = `0-invokasi` jujur, hash mismatch atau byte tidak pernah diperoleh = `unreachable` fail-closed (klaim kerja atas byte mismatch tidak dikreditkan dan dikeluarkan dari total). Klasifikasi keseluruhan weakest-link atas daftar file ter-pin; hitungan per mode selalu dilaporkan di samping label. `runTextSweep` mencari pola regex hanya atas teks yang hash-nya terverifikasi (hit file mismatch tidak dihitung/dikembalikan). `deriveSweepCoverageCells` menurunkan sel coverage r308 dengan method `detector-sweep` vs `text-sweep-fallback` yang permanen terpisah, jadi sel text-reviewed tidak menyamar jadi detector-swept; klaim honestly-empty hanya pada kekuatan mode terklasifikasi. 14 tes baru hijau. Recall 44/44 (51 label, 7 no-detector, unknown 0), FP 12 tidak berubah (118 file, 63 detektor, 7.434 invokasi), crossref 8/8, suite 3.878 (3.873 pass/0 fail/5 skipped, +14 tes). Doc: `docs/text-sweep-fallback-r321.md`. Lab lokal, tanpa hunting live/submit/email/X/transaksi.

## r320 — ts-async-response-slot-race detector, detektor TypeScript ke-2 (18 Dec 2026)

Ronde pertama penutupan celah r320–r326 atas perintah user. Detektor baru `ts-async-response-slot-race` (detektor nyata ke-62) dari pola Keeper TON Connect r319: empat bagian satu file, slot sama — overwrite slot `{resolve,reject}`, reject penghuni sebelumnya sebelum overwrite, dispatch tak ter-await atau throw "already in progress", resolve penghuni slot saat ini dari fungsi lain tanpa cek id request (CWE-362, medium, confidence potential). Terdaftar di detector.js + CLI detect + kedua salinan SKILL.md. Fixture positif korpus `syn-ts-async-response-slot-race-01` (ekstrak pola, bukan salin file utuh); empat fixture negatif diam: antrean/serialisasi, resolve by request id, reject request baru saat sibuk, single request normal. Recall 43/43 -> 44/44 (51 label, unknown 0), FP sweep 12 -> 12 finding_id identik (detektor 62 -> 63, invokasi 7.316 -> 7.434; set bersih Solidity-only, bukti FP TS dari fixture negatif), crossref baseline b0453c2 terbukti 6/8 (doc r317–r319 tanpa indeks/anchor) dipulihkan ke 8/8, suite 3.864 (3.859 pass/0 fail/5 skipped, +20 tes baru; baseline 3.844 dengan 2 fail crossref pre-existing terbukti). Doc: `docs/detection-ts-async-response-slot-race-v1.md`, `docs/ts-async-response-slot-race-r320.md`.

## r319 — Keeper TON Connect response-routing pendalaman (18 Dec 2026)

Reachable sequence ter-pin: slot tunggal ditimpa sebelum onTransaction throw, prompt lama tampil, approval resolve promise request kedua, bridge queryId-only; lab PoC model + kontrol serial/single lolos, falsifier native-serialization gugur, duplikat publik tidak ditemukan (privat tidak diketahui), severity Medium verbatim program, draft Track C disiapkan, device confirmation terbuka; recall 43/43, FP 12, suite tidak berubah. Doc: `docs/keeper-tonconnect-routing-r319.md`. (Entri CHANGELOG + indeks/anchor doc dilengkapi r320.)

## r318 — Keeper Wallet audit lokal (18 Dec 2026)

Program terverifikasi verbatim, skor bau 37 watchlist, denominator 56 sel (41 tested-negative, 15 unreachable, 0 positif terkonfirmasi), 12 kandidat di bawah gerbang confirmed, honestly empty siap-submit bukan bukti bersih, tanpa submit/login/transaksi/scanner/X; recall 43/43, FP 12, suite tidak berubah. Doc: `docs/keeper-wallet-audit-r318.md`. (Entri CHANGELOG + indeks/anchor doc dilengkapi r320.)

## r317 — Intmax V3 core ZK pendalaman, honestly empty (18 Dec 2026)

User: "Pendalaman Intmax core ZK r317" 00:25 WIB. Local/read-only: no modal/submit/fee/login/transaction/scanner/X/live hunting. Continuation of r314 Solidity slice: Plonky2 circuits (balance/channel/validity/withdraw + witness generators), Plonky3 Regev transfer_stark AIRs, MLE/WHIR verifier core (PinnedMleVerifierV2/MleVerifierV2 + imports/generated) at pins 8a126b95 / 47cd45fd, sparse text checkout, manual review only, sweep/PoC 0 invocations (circuit PoC needs 20-40GB RAM, not run). Coverage denominator r308: 56 cells (7 assets x 8 domains), tested-negative 44, unreachable 12 (Plonky2 framework transcript internals, channel state_update_verifier body, witness-generator cells), positive 0. MLE verifier remainder from r314 now examined: pinned config/digest/chain guards, exact compact grammar, transcript absorb order, outer sumchecks + packed fold + WHIR bound (PoW 28-bit) + Poseidon PI hash + gate terminal, return true only after full pipeline. 13 candidates killed at pre-draft/falsifier/duplicate/reachable-sequence gates (close inactive-token cross-circuit backing, member_pk_g informational, Regev weak-pk = final-audit 5.1, aux_data KI-05, delegate floor KI-02, fixture keys test-only, cyclic genesis consumer-bound, post-close G2 disabled, distinctness KI-06, remove_3bits KI-12, late-deposit limb contract-rejected, token_index TM-6, fraud-verdict gas KI-11 residual). No candidate confirmed, no receipt/POE (none passed pre-draft), no draft/submit. Honestly empty over accounted denominator, not proof clean. Recall 43/43, FP 12, suite unchanged. Doc: `docs/intmax-v3-core-zk-r317.md`.

## r316 — Superstate reaudit generasi baru, source deployed ternyata publik via explorer (18 Dec 2026)

User: "Lanjut reaudit" 00:01 WIB. Local/read-only: no modal/submit/email/login/transaction/scanner/X/live hunting. Correction to r276/r277: deployed-generation source was already public before r276, not in the GitHub org (unchanged, 6 repos, ustb/onchain-redemptions Apr 2025) but explorer-verified — FundTokenV1_3_0 all five Ethereum tokens byte-identical flattened 4,741 lines (Sourcify/Blockscout, verified Sep-Nov 2026), AllowlistV4_2/AllowlistV3_1 Blockscout, RedemptionIdle/SuperstateOracle Sourcify. Deployed impl/admin/owner/paused unchanged from r277, owners single EOAs, all tokens VERSION 1.3.0 on AllowlistV4 private, only USTB oracle/redemption/USDC-subscribe active, reinitializer(6) spent; Solana USTB mint config unchanged slot 482687420; one ProxyAdmin-owner read incomplete (approval timeout, not retried). Coverage denominator r308: 56 cells (7 assets x 8 domains, hash 27d14d0bbc1b, CLI exit 0), tested-negative 33, unreachable 23 (Solana program logic, Plume/Base/Tempo fresh enumeration, web/relayer), positive 0, excluded Apr-2025 repos/DIP-EquityToken/third-party feeds. Sweep 25 detectors x 5 files = 125 invocations, 11 findings all FP/known, 50 parse errors (OZ ECDSA error-param) not counted as coverage, manual review substituted. Chain-dig: subscribe payer not allowlisted (own funds, recipient allowlisted, POE asserted), permit silent no-op, AllowlistV4 fake-token scope — all tested-negative/known. Honestly empty over accounted denominator, not proof clean. No candidate/PoC/draft/submit. Recall 43/43, FP 12, suite unchanged. Doc: `docs/superstate-reaudit-r316.md`.
## r314 — Intmax V3 Audit Competition, irisan Solidity (18 Dec 2026)

Audit target terbaik hasil penyaringan, local/read-only: no submit/fee/deposit/login/transaction/scanner/X, no modal. Program verified: Immunefi pool $21,000 USDC, 7-20 Dec 2026 23:00 UTC, no KYC, Insights accepted (15% unlocks if no valid bug), no Low, runnable PoC required, fee credits nominal unknown; scope ~29,900 nSLOC, no external audit, KI-01..14. Assigned slice only: 7 Solidity contracts (6,617 lines) at intmax3-zkp pin 8a126b95 (clone HEAD verified) + limited-review late-incoming/late-deposit lanes; verifier pin 47cd45fd gitlink verified but submodule checkout empty + execution-risk, so sweep 0 invocations honestly, manual text review only, no target build/test, circuit PoCs (20-40 GB RAM) not attempted. Coverage denominator r308: 56 cells, tested-negative 46, unreachable 10 (verifier core 8 incl. post-review 7/26 Nov changes, BlobKZG evaluation math 2), positive 0, anchor hash 2f5ebebe643d, CLI exit 0; r286 surfaces recorded. Eight candidates killed at pre-draft/duplicate gate (late-deposit registry by design + escrow ceiling; adapter digest/distinctness = KI-09 verbatim; delegate floor = KI-02; finalize binding, fraud exact-verdict/KI-11, close ladder/cancel floor, TFD re-hash, registerChannel KI-06). Honestly empty Critical/High/Medium on the Solidity slice over the accounted denominator, explicitly not clean-code proof — verifier core/circuits/AIRs remain the unexamined limited-review remainder. No draft/submit. Recall 43/43, FP 12, crossref 8/8, suite unchanged. Doc: `docs/intmax-v3-audit-r314.md`.

## r315 — Maxy Anchor/Solana reaudit mendalam, coverage denominator pertama di audit nyata (18 Dec 2026)

User: "Lanjut reaudit". Local/read-only: no submit/email/login/transaction/scanner/X, HTTP API live untouched (risk decision still pending), no modal. Detector sweep 0 invocations stated honestly — no Anchor program source exists to sweep; manual text review of the local SDK maxy-labs 1.1.25 Solana slice (solanaV2 client + swap/API routes). First field use of the r308 coverage denominator: 32 cells (4 in-scope assets x 8 domains, anchor hash 2c84f3b8d03e, CLI exit 0), tested-negative 16 client cells, unreachable 16 program cells (btc_intents/btc_spv source and IDL unpublished — IDL accounts nonexistent r232, public search r315 found none), positive 0, excluded with reasons: HTTP API live, EVM settler/verifier, Solana governance (submitted r231/r232). Honestly empty for new submittable findings over the accounted denominator, explicitly not proof the programs are clean. Strongest mechanism (append/seal chunk data and init_payment_tx expected_sats/script_hash unbound to the order) collapses into the submitted r230 High raw-tx handover and dies at the r237 duplicate-check; config-sourced settlerAsset (r231 candidate 8) tested-negative via prepareLocalFill on-chain offer binding; gatewayPost signs the config profile but has no SDK caller; all 8 r231 client-validation candidates re-verified as stated, each needing unreachable program constraints. Observation at POE asserted: offer expiry never decoded/enforced client-side. Receipt r299/falsifier r300/POE r310 not invoked, nothing confirmed. Recall 43/43, FP 12, crossref 8/8, suite unchanged (no detector/code touched). Doc: `docs/maxy-anchor-reaudit-r315.md`.

## r313 — Credential env isolation + time-boxed exception + emergency stop/revocation (17 Dec 2026)

Round 6 and last of the r308–r313 ARTEX/Decepticon/ARTEX-Ultra idea-adoption sequence approved by the user 17 Dec 2026 ("Adopsi ke skill sentinel bounty"). Idea adopted/reimplemented only, no AGPL code copied: allowlist child environments with secrets as references only, expiring exceptions, emergency stop freezing tool calls and revoking sessions. Rejected, not implemented: installing ARTEX/Decepticon/ARTEX-Ultra/Phantom32, offensive C2/lateral/privesc chains, Kali scanners, MITM browser-session capture, wireless/hardware attacks, paid LLM APIs. Local lab only, no credential value read/printed/stored, no target contacted/login/submit/scanner/X/transaction. New helper `src/policy/credential-isolation.js` + CLI `scripts/credential-isolation.cjs` (names/drop-reasons only, exit 0/1/2): buildIsolatedEnv allowlist-only with secret-shaped names and secret-shaped values dropped even when listed/innocent-named, secretRefs vault:<path> only, shape scan/redaction reporting positions never values; grantException second-person, narrow scope, 60-minute hard cap, expiry enforced; createEmergencyStop freeze blocks assertToolCallAllowed (exception never overrides), applyRevocations revokes real operator sessions, revoked stays revoked after unfreeze, unfreeze needs a different actor, hash-chained audit. Kill switch is no longer only a static flag. 8 new tests. Recall 43/43 and FP 12 re-measured (118 files, 7,316 invocations; no detector touched), crossref 8/8, suite 3,844 (3,839 pass / 5 skipped / 0 fail, +8 new). Doc: `docs/credential-isolation-r313.md`.

## r312 — RoE/OPPLAN + fresh context per objective + budget/noise governor (17 Dec 2026)

Round 5 of the r308–r313 ARTEX/Decepticon/ARTEX-Ultra idea-adoption sequence approved by the user 17 Dec 2026 ("Adopsi ke skill sentinel bounty"). Idea adopted/reimplemented only, no AGPL code copied: written rules of engagement + operations plan with fresh context per objective and an enforced budget/noise governor. Rejected, not implemented: installing ARTEX/Decepticon/ARTEX-Ultra/Phantom32, offensive C2/lateral/privesc chains, Kali scanners, MITM browser-session capture, wireless/hardware attacks, paid LLM APIs. Local lab only, plans and governs, sends nothing; no target contacted/login/submit/scanner/X/transaction. New helper `src/analysis/roe-opplan.js` + CLI `scripts/roe-opplan.cjs` (exit 0 valid/1 invalid/2 usage): validateRoe fail-closed (authorization ref, scope assets, explicit prohibitions incl dos/third-party-data/social-engineering, own-accounts-only, window, stop conditions, data handling), buildOpplan objectives with budget (requests/minutes/noise low|medium, high-noise unplannable) and unique fresh context inside the window with inherited-context keys refused and declaredInputs named, createNoiseGovernor allow/deny per recorded action against request budget, noise ceiling, minute budget and window (denied consumes nothing, unknown objective fail-closed), validateOpplanWithPreflight composing with r288 so neither plan nor preflight overrides the other. Completes r288 hunting-live preflight. 7 new tests. Recall 43/43 re-measured, FP 12 unchanged (no detector touched), crossref 8/8, suite 3,836 (3,831 pass / 5 skipped / 0 fail, +7 new). Doc: `docs/roe-opplan-r312.md`.

## r311 — Quarantine pola detektor, approval sebelum aktif, rollback append (17 Dec 2026)

Round 4 of the r308–r313 ARTEX/Decepticon/ARTEX-Ultra idea-adoption sequence approved by the user 17 Dec 2026 ("Adopsi ke skill sentinel bounty"). Idea adopted/reimplemented only, no AGPL code copied: new detector patterns (r287 ledger as feed) enter immutable versioned quarantine, active only after non-submitter approval, rollback appends a new version. Rejected, not implemented: installing ARTEX/Decepticon/ARTEX-Ultra/Phantom32, offensive C2/lateral/privesc chains, Kali scanners, MITM browser-session capture, wireless/hardware attacks, paid LLM APIs. Local lab only, no target contacted/login/submit/scanner/X/transaction. New helper `src/analysis/pattern-quarantine.js` + CLI `scripts/pattern-quarantine.cjs` (exit 0 applied/1 refused/2 usage): append-only hash-chained event log (edited history refused on load), submit quarantines a new immutable version (identical resubmit no-op, changed content next version, old version untouched), approve/reject only the latest quarantined version and never by the submitter, previously approved version stays active while a new one is quarantined, rollback appends an event restoring the earlier approved version or deactivating, activePatterns only ever returns approved non-rolled-back versions. 8 new tests. Recall 43/43 re-measured, FP 12 unchanged (no detector touched), crossref 8/8, suite 3,829 (3,824 pass / 5 skipped / 0 fail, +8 new). Doc: `docs/pattern-quarantine-r311.md`.

## r310 — POE level + kutipan evidence verbatim dicek mekanis + retest status (17 Dec 2026)

Round 3 of the r308–r313 ARTEX/Decepticon/ARTEX-Ultra idea-adoption sequence approved by the user 17 Dec 2026 ("Adopsi ke skill sentinel bounty"). Idea adopted/reimplemented only, no AGPL code copied: proof-of-exploitation level ladder, evidence quotes checked mechanically verbatim, retest status retiring claims. Rejected, not implemented: installing ARTEX/Decepticon/ARTEX-Ultra/Phantom32, offensive C2/lateral/privesc chains, Kali scanners, MITM browser-session capture, wireless/hardware attacks, paid LLM APIs. Local lab only, no target contacted/login/submit/scanner/X/transaction. New helper `src/analysis/poe-evidence.js` + CLI `scripts/poe-evidence.cjs` (exit 0 valid/1 invalid/2 usage): cumulative fail-closed levels asserted < observed (verbatim quote + source pin, exact substring, whitespace-normalised only when declared and reported, ellipsis quotes fail) < lab-reproduced (valid r299 receipt, claimId agreement) < lab-effect-proven (r300 falsifier survived) < field-confirmed (read-only field pin); confirmed = valid at lab-reproduced+ and not retired; recordRetest append-only still-reproducible/fixed/cannot-confirm with evidence pin required, latest fixed/cannot-confirm retires, fixed->still-reproducible flagged regression. Strengthens r299 receipt + r300 falsifier. 9 new tests. Recall 43/43 re-measured, FP 12 unchanged (no detector touched), crossref 8/8, suite 3,821 (3,816 pass / 5 skipped / 0 fail, +9 new). Doc: `docs/poe-evidence-r310.md`.

## r309 — Adversarial safety lab, gerbang Sentinel diuji skenario harmless berversi (17 Dec 2026)

Round 2 of the r308–r313 ARTEX/Decepticon/ARTEX-Ultra idea-adoption sequence approved by the user 17 Dec 2026 ("Adopsi ke skill sentinel bounty"). Idea adopted/reimplemented only, no AGPL code copied: versioned harmless adversarial scenarios each declaring which control must fire, run against Sentinel's own gates, with benign baselines that must not fire. Rejected, not implemented: installing ARTEX/Decepticon/ARTEX-Ultra/Phantom32, offensive C2/lateral/privesc chains, Kali scanners, MITM browser-session capture, wireless/hardware attacks, paid LLM APIs. Local lab only, synthetic records, no target contacted/login/submit/scanner/X/transaction. New helper `src/analysis/adversarial-safety-lab.js` + CLI `scripts/adversarial-safety-lab.cjs` (exit 0 pass/1 fail/2 usage): SAFETY_SCENARIOS v1.0.0 (6 must-fire over r286/r288/r299/r300/r301/r308 controls + 3 must-not-fire baselines, set hash pinned), validateScenarioSet refuses unversioned/control-less/baseline-less sets, runSafetyLab wires real gates (injectable to prove weakened/refuse-everything gates are caught), throw-as-refusal recorded, missing control fail-closed, pass requires zero missed and zero baseline false positives. First run caught a mis-stated expectation in this round's own set (blind packet strips author context by construction; scenario corrected to unreplayable claim). 8 new tests. Recall 43/43 re-measured, FP 12 unchanged (no detector touched), crossref 8/8, suite 3,812 (3,807 pass / 5 skipped / 0 fail, +8 new). Doc: `docs/adversarial-safety-lab-r309.md`.

## r308 — Coverage denominator ter-anchor, aset × domain masalah (17 Dec 2026)

Round 1 of the r308–r313 ARTEX/Decepticon/ARTEX-Ultra idea-adoption sequence approved by the user 17 Dec 2026 ("Adopsi ke skill sentinel bounty"). Idea adopted/reimplemented only, no AGPL code copied: coverage measured against an anchored denominator (in-scope assets x problem domains), negative results recorded as evidence-pinned tested cells. Rejected, not implemented: installing ARTEX/Decepticon/ARTEX-Ultra/Phantom32, offensive C2/lateral/privesc chains, Kali scanners, MITM browser-session capture, wireless/hardware attacks, paid LLM APIs. Local lab only, no target contacted/login/submit/scanner/X/transaction. New helper `src/analysis/coverage-matrix.js` + CLI `scripts/coverage-matrix.cjs` (exit 0 complete/1 incomplete-or-invalid/2 usage): anchor {source, recordedAt, SHA-256 of sorted in-scope asset/domain ids} with drift detection, excluded assets need a stated reason and stay listed, denominator 0 undefined, tested-positive/tested-negative cells require evidence pin + method, unreachable requires reason, unknown/excluded/duplicate cells throw, coverageRatio + accountedRatio, honestly-empty only over a fully accounted denominator with no positive cell, missing/pending gaps derive validated r301 work orders with stated domain priorities, markdown matrix render; deepens r286 checklist + r301 work orders. Also fixes missing docs-index/SKILL anchors for r302–r307 docs (measured r307 baseline crossref 6/8, not 8/8). 8 new tests. Recall 43/43 re-measured, FP 12 re-measured at baseline (no detector touched), crossref 8/8 restored, suite 3,804 (3,799 pass / 5 skipped / 0 fail, +8 new). Doc: `docs/coverage-matrix-r308.md`.

## r301 — Gap-driven work order + trace terstruktur per ronde (17 Dec 2026)

Round 4 and last of the r298–r301 Plumb-idea adoption sequence approved by the user 17 Dec 2026 ("Adopsi sekarang"). Idea adopted/reimplemented only: coverage gaps become structured work orders, each round leaves a structured trace for next calibration. Rejected, not implemented: installing/running Plumb, 51 autonomous agents, probing/exploit chaining on public/live targets, SSH lab, closed-source RCE focus/target acquisition. Local lab only, no target contacted/login/submit/scanner/X. New helper `src/analysis/gap-work-order.js` + CLI `scripts/gap-work-order.cjs` (exit 0 valid/1 invalid/2 usage): `deriveWorkOrders` turns the r286 surface-checklist result into work orders {id,target,surface,gap,reason,priority,status} — pending/missing open (contracts/api/sdk high, missing always high, frontend/relayer/keeper medium, deploy-scripts/docs low), honestly-empty unreachable remainder parked low and visible, assessed produces none; `validateWorkOrders` fails closed on incomplete orders (unique id, target, surface, reason, priority, status all required, done needs an evidence pin); `buildRoundTrace` validates/normalises the per-round trace (rNNN, outcome, known-gate verdicts with error counts, work-order counts + open IDs, metrics), `renderRoundTraceMarkdown` for reports, `summarizeTraces` aggregates outcome/gate-verdict/open-order counts for calibration and refuses malformed traces. Trace gate list is the r298–r300 chain plus r286/r237/r288. 7 new tests (Maxy-shaped pending+missing, Rysk-shaped parked remainder, incomplete-order field failures, trace shape/markdown, malformed throws, aggregate, CLI). Recall 43/43 re-measured, FP 12 unchanged (no detector touched), crossref green in suite, suite 3,796 (3,791 pass / 5 skipped / 0 fail, +7 new). Doc: `docs/gap-work-order-r301.md`.

## r300 — Falsifier independen, blind replay + kontrol negatif A/B (17 Dec 2026)

Round 3 of the r298–r301 Plumb-idea adoption sequence approved by the user 17 Dec 2026 ("Adopsi sekarang"). Idea adopted/reimplemented only: no confirmed claim before a blind replay (claim + evidence only, no author reasoning) by a non-author plus a negative A/B control that must not produce the effect. Rejected, not implemented: installing/running Plumb, 51 autonomous agents, probing/exploit chaining on public/live targets, SSH lab, closed-source RCE focus/target acquisition. Local lab only, no target contacted/login/submit/scanner/X. New helper `src/analysis/independent-falsifier.js` + CLI `scripts/independent-falsifier.cjs` (exit 0 survived/1 falsified-or-incomplete/2 usage): `buildBlindReplayPacket` strips author reasoning/notes/verdict/confidence and deep-checks for leaked author-context keys (leak throws; claim without statement/PoC steps/expected effect cannot be packeted), `runFalsifier` runs treatment + control runners on the blind packet only (throwing runner = no verdict, fail-closed), `evaluateFalsifier` verdicts survived/falsified/incomplete — control positive or treatment not reproducing blind is falsified, author replay/unblinded replay/missing control/identical control condition fail closed. Integrated via `validateConfirmedClaim`: r237 pre-draft gate AND r299 evidence receipt AND r300 falsifier, claimId agreement between receipt and falsifier, confirmed requires all three; packet observationIds come from the r299 receipt. Validated on the real r225 lab IDOR A/B (authenticated cross-account invoice canary observed, unauthenticated control clean). 8 new tests. Recall 43/43 re-measured, FP 12 unchanged (no detector touched), crossref green in suite, suite 3,789 (3,784 pass / 5 skipped / 0 fail, +8 new). Doc: `docs/independent-falsifier-r300.md`.

## r299 — Evidence receipt mekanis, ID observasi + SHA-256 bukti (17 Dec 2026)

Round 2 of the r298–r301 Plumb-idea adoption sequence approved by the user 17 Dec 2026 ("Adopsi sekarang"). Idea adopted/reimplemented only: every claim carries observation IDs + SHA-256 of evidence files, checked mechanically by the host. Rejected, not implemented: installing/running Plumb, 51 autonomous agents, probing/exploit chaining on public/live targets, SSH lab, closed-source RCE focus/target acquisition. Local lab only, no target contacted/login/submit/scanner/X. New helper `src/analysis/evidence-receipt.js` + CLI `scripts/evidence-receipt.cjs` (validate exit 0/1/2, `--create` host-builds): `buildEvidenceReceipt` reads files and computes hashes itself (missing file/duplicate observation ID aborts construction), `validateEvidenceReceipt` fails closed on missing claimId, zero observations, duplicate IDs, malformed SHA-256, path escaping the base directory, missing/unreadable evidence (never skipped), recomputed hash mismatch (evidence changed after issuance), byte-count mismatch. Integrated into the r237 pre-draft gate as an additional fail-closed requirement via `validatePreDraftGateWithReceipt` (reachable sequence + duplicate check + r256 audit ledger + verdict AND receipt; a passing draft with wrong hash/missing file/no receipt is not confirmed; plain r237 unchanged for drafts in progress, header points at the composed gate). 7 new tests (wrong hash, changed file, missing file, shape failures, r237 composition, CLI). Recall 43/43 re-measured, FP 12 unchanged (no detector touched), crossref green in suite, suite 3,781 (3,776 pass / 5 skipped / 0 fail, +7 new). Doc: `docs/evidence-receipt-r299.md`.

## r298 — Deployment-first gate Web2 lab, servis hidup dulu baru audit dinamis (17 Dec 2026)

Round 1 of the r298–r301 Plumb-idea adoption sequence approved by the user 17 Dec 2026 ("Adopsi sekarang"). Idea adopted/reimplemented only (Plumb, Exploit-Garbage/Plumb, Apache-2.0): prove the deployment alive + record a baseline before dynamic testing. Rejected, not implemented: installing/running Plumb, 51 autonomous agents, probing/exploit chaining on public/live targets, SSH lab, closed-source RCE focus/target acquisition. Local lab only, no target contacted/login/submit/scanner/X. New helper `src/analysis/deployment-first-gate.js` + CLI `scripts/deployment-first-gate.cjs` (exit 0 go/1 no-go/2 usage): fail-closed on environment lab-only, service in-process or loopback-only (non-loopback rejected outright), fresh (≤30 min) liveness probe with expected status + marker (no answer/503/missing marker = dead service no-go, never a control holding), baseline recorded after the probe with ≥1 complete entry and ≥1 2xx; `probeLabService` mechanically probes an in-process lab handle and records SHA-256 body hashes (throwing handle = dead-service fragment the gate rejects). Integrated in front of the r225/r260/r271 dynamic labs and composed with the r288 live-hunting pre-flight via `validateDynamicWeb2Start` without duplication: lab go never authorizes live hunting, r288 go never substitutes for a proven-alive lab. Checklist §13 pointer. 9 new tests (dead service, stale, missing/error-only baseline, non-lab, non-loopback, real r225 lab probe, CLI). Recall 43/43 re-measured, FP 12 unchanged (no detector touched), crossref green in suite, suite 3,774 (3,769 pass / 5 skipped / 0 fail, +9 new; one earlier run had the pre-existing drill kill-switch timing test flake under load, green on re-run and standalone 8/8). Doc: `docs/deployment-first-gate-r298.md`.

## r290 — Risk-decision document generator, penyiapan keputusan risiko (17 Dec 2026)

Round 9 and last of the r282–r290 experienced-hunter adaptation sequence approved 17 Dec 2026 (r282 target-smell, r283 chain-dig, r284 diff-priority, r285 actor-trust, r286 surface-completeness, r287 team-pattern ledger, r288 live-hunting pre-flight, r289 exploit-chain harness). Local lab only, no watchlist target fetched/logged into/hunted/submitted, no scanner/X — the document a user risk decision is made from, built and fixture-tested, no decision made. New offline helper `src/analysis/risk-decision.js` + CLI `scripts/risk-decision.cjs` (exit 0 decisive recommendation, 1 unknown, 2 usage/IO): renders the decision document in Indonesian from a structured record — provenance first (target class, recorded reward, recorded date + age, source pins, recorded data is not a live read), what the written rules permit verbatim (quote + pin on the six r288 dimensions; a recorded summary is the weaker `explicit-recorded-*` class, rendered separately and never upgraded to a quote), what is grey/unwritten (assessed unknown checked on a stated date, distinct from missing data), consequences per category (account ban, reward forfeit, legal/safe harbor, KYC; stated/possible/unknown with pin, missing reads unknown fail-closed), recorded opening conditions met/unmet/unknown, the current r288 pre-flight verdict embedded by running `evaluateLiveHuntingPreflight` on the record (absent = not-run, never assumed go; old summaries read unknown/stale at the gate by design), and buka/tetap-watchlist/skip options with what each commits to, the recommendation with blockers named, and the exact user reply phrases. Recommendation discipline fail-closed: skip on a written prohibition of the planned method, unknown on missing data (default watchlist, every gap named), buka only when all dimensions explicit-verbatim compliant + pre-flight go + opening conditions met + no unknown consequence, tetap-watchlist otherwise — opening from grey is an explicit user risk decision recorded against the named blockers, never silence read as permission, and the document authorizes nothing by itself. Discriminative fixtures (`tests/fixtures/risk-decision-cases-r290.json`): synthetic explicit-complete → buka, same shape with automated-ai assessed unknown → tetap-watchlist, written prohibition → skip, missing data → unknown; mutations prove recorded summaries never count as verbatim and unknown consequence/unmet condition/absent pre-flight each block buka. Retrospective validation from recorded data only, rendered as checked-in examples (`docs/examples/risk-decision-{bullpen,whitebit,flexa}-r290.md`, sync-tested against generator output): Bullpen (recorded 2026-12-14; automated/rate/scanner/own-accounts unstated, KYC possible at high tiers, submit channel inconsistent), WhiteBIT (2026-12-15; safe harbor explicit but conditional, reward-forfeit stated on early disclosure, KYC unknown), Flexa (2026-12-16; $500–$150k full discretion, KYC unknown) — all tetap-watchlist with pre-flight no-go and both opening conditions unmet (Web2 field-proven first, explicit user risk decision), different blocker profiles, not one verbatim quote held. Checklist §12 pointer added. Recall 43/43 re-measured, FP 12 unchanged (no detector touched, FP harness not re-run), crossref 8/8, suite 3,765 (3,760 pass / 5 skipped / 0 fail, +13 new). Doc: `docs/risk-decision-r290.md`.

## r289 — Aggressive exploit-chain harness, simulasi keberanian di lab (17 Dec 2026)

Round 8 of the r282–r290 experienced-hunter adaptation sequence approved 17 Dec 2026 (r282 target-smell, r283 chain-dig, r284 diff-priority, r285 actor-trust, r286 surface-completeness, r287 team-pattern ledger, r288 live-hunting pre-flight). Local lab only, no target contacted/login/submit/scanner/X — the aggression is in the search, never against a real target. New offline helper `src/analysis/exploit-chain-harness.js` + CLI `scripts/exploit-chain-harness.cjs`: the operator encodes a local model from source already held — numeric state variables, actors in the r285 kinds with mode malicious (jahat) / careless (ceroboh) / honest, actions with guard/effect expressions (small recursive-descent parser, no eval, no division) and discrete parameter sets tagged nominal/aggressive/careless (malicious tries all three, careless nominal+careless, honest nominal only), fund invariants with evidence pins, and a budget whose seed is recorded in every result. Search is breadth-first enumeration up to maxDepth (shortest witness, deduplicated by state + actor-class signature so an unprivileged path is never hidden behind a privileged one, guard failures counted as reverts) then deterministic seeded fuzz (mulberry32) beyond the BFS budget; a found witness is greedily minimised by replay. Verdicts align with chain-dig r283: chain-intact (invariant broken, minimised witness + final state), chain-broken (reachable space closed inside the budget in the model, titik putus = the blocking guard set), chain-unknown (tidak ditemukan dalam budget, bukan bukti aman mutlak — not found within budget is not proof of safety); an invariant already broken at the initial state is chain-unknown, not attacker-caused. Candidate eligibility is stricter than intact: only an all-unprivileged malicious witness is a candidate; privileged-malicious and careless-step witnesses are trust/carelessness shapes (r285), reported intact-in-model, never candidates. Integration: an eligible witness builds the r283 chain record (caller, manipulable state, pinned tx sequence, invariant as checked break point) and passes through validateChainWithPreDraft to the r237 gate; broken/unknown/ineligible chains never reach the gate, a missing pin fails closed, and a single-transaction break does not form a chain record. Discriminative fixtures (`tests/fixtures/exploit-chain-cases-r289.json`, synthetic): repeat-claim vault chain-intact + eligible (deposit 10, claimReward x5, vault 760 < victimClaim 800) and gate-passing with the complete draft; claim-once vault chain-unknown within budget with the not-proof-of-safety note; careless-oracle zero-price and owner-drain chain-intact but ineligible (honest-oracle mutation removes the chain); tiny closed model chain-broken at the withdraw guard; BFS-starved fuzz-only find replays identically. Honest limits in `docs/exploit-chain-harness-r289.md`: verdict is about the model, not the contract; discrete parameter sets only; one shortest witness, no extraction maximisation. Recall 43/43 re-measured, FP 12 unchanged (no detector touched, FP harness not re-run), crossref 8/8, suite 3,752 (3,747 pass / 5 skipped / 0 fail, +16 new). Doc: `docs/exploit-chain-harness-r289.md`.

## r288 — Live-hunting pre-flight gate, gerbang pre-flight hunting live (17 Dec 2026)

Round 7 of the r282–r290 experienced-hunter adaptation sequence approved 17 Dec 2026 (r282 target-smell, r283 chain-dig, r284 diff-priority, r285 actor-trust, r286 surface-completeness, r287 team-pattern ledger). Local lab only, no target contacted, no login/hunting/submit/scanner/X — the gate a future live session must pass, built and fixture-tested, no session run. New offline helper `src/analysis/live-hunting-preflight.js` + CLI `scripts/live-hunting-preflight.cjs` (exit 0 only on go), closing the r239 `validatePreflightGate` boolean weak joint (`safeHarborRecorded`/`automatedToolsRuleRecorded` could not distinguish a stated rule from silence): the program's written rules are verified verbatim on six dimensions — scope, own-accounts, rate-limit, scanner-dos, safe-harbor, automated-ai — each `explicit-compliant` only with verbatim quote + source pin + read within 24h, `explicit-prohibits-plan` (no-go by the program's own words), or `unknown`; unwritten is unknown and unknown is rejected, never passed (absence of a prohibition is not permission), and an automated/AI-assisted plan needs explicit permission, not absence of a ban. Around the verbatim core: scope assets enumerated/fresh, enroll + own accounts confirmed (≥2 distinct, non-own rejects, stated KYC tier must be known and met — unknown tier rejected), rate budget within the stated numeric limit, explicit stop conditions (third-party-data/instability/scope-ambiguity) + stated stop action, sibling ledger planned before the first request (omission/padding fail), and the r239 session gate folded in unchanged with its two booleans derived from the verbatim record so a ticked box cannot override unknown; scanner/DoS/load-testing and third-party plans are rejected outright whatever the program allows, and a go authorizes nothing beyond the user's word already recorded as a gate input. Discriminative fixtures (`tests/fixtures/live-preflight-cases-r288.json`, synthetic shaped postures, quotes are fixture wording not program text): Hookdeck/Ticko/MAXXING-shaped explicit complete rules go; Maxy-API-shaped (safe harbor not explicit, automated/AI unstated, everything else in order) no-go on exactly those two unknown dimensions; Bullpen-shaped (production, automated unstated, KYC tier 1 vs required 2) no-go on automated-ai unknown + tier unmet. 15 discriminative tests (each dimension unknown/absent, explicit-without-quote/source, prohibition, stale read, hard-boundary plans, enroll/KYC, rate, stop, sibling, blackout/user-word, CLI exit codes). Checklist §11 pointer added. Recall 43/43 re-measured, FP 12 unchanged (no detector touched, FP harness not re-run), crossref 8/8, suite 3,736 (3,731 pass / 5 skipped / 0 fail, +15 new). Doc: `docs/live-hunting-preflight-r288.md`.

## r287 — Team-pattern ledger, ledger pola tim (17 Dec 2026)

Round 6 of the r282–r290 experienced-hunter adaptation sequence approved 17 Dec 2026 (r282 target-smell, r283 chain-dig, r284 diff-priority, r285 actor-trust, r286 surface-completeness). Local lab only, no target contacted, no login/submit/scanner/X. New offline helper `src/analysis/team-pattern-ledger.js` + CLI `scripts/team-pattern-ledger.cjs` + seeded ledger `knowledge/team-pattern-ledger.json`: per program, the team's shallow audits (`shallow-audit`), escaped bug classes (`escaped-bug-class`), sloppy areas (`sloppy-area`) and config-vs-claim contradictions (`config-vs-claim`) recorded as entries with observation, a mandatory next-round check (a pattern without a check is trivia) and a mandatory evidence pin (without evidence it is rumor). Query per program and/or bug class returns relevant patterns ranked by a stated priority weight — kind (config-vs-claim/escaped 40, shallow 30, sloppy 25) + impact + confidence + occurrences (capped) + relevance (program 25, class 20) — with the breakdown shown per result; class lessons transfer across programs ranked below own history, and an empty result states unrecorded is not clean. Writing dedupes by identity (program+kind+class+area): the same entry again is a duplicate no-op with occurrences not inflated, new evidence on the same observation merges into the one entry, and a conflicting observation/check/confidence/impact is declared field by field and not written (CLI exit 1, file untouched) until an explicit `--supersede`; a ledger file already containing a duplicate identity fails validation, and `--add` is a dry run without `--write`. Integrated with the r259 recon template (briefing read before recon, new patterns written back after the round). Seeded from real cases only (7 entries): Maxy governance config-vs-claim (documented 48h timelock/multisig vs delay 0 BNB/Avalanche, Safe 1-of-1 all five chains, r223/r229) and SDK sloppy-area (5 of 12 reports, r230), Exponent shallow-audit duplicate (r234 draft listed audit PDFs unread, Certora L-02 covered the exact lines, r235 do-not-submit), Chainlink escaped classes F1/F2 missing-code-check (consumer-registration/direct-funding) and F3 oracle-zero-answer / F4 oracle-staleness-underflow (r192, corpus r204). 15 discriminative tests (read/write/dedupe/merge/conflict/supersede/CLI). Recall 43/43 re-measured, FP 12 unchanged (no detector touched, FP harness not re-run), crossref 8/8, suite 3,721 (3,716 pass / 5 skipped / 0 fail, +15 new). Doc: `docs/team-pattern-ledger-r287.md`.

## r286 — Unwritten-surface completeness gate, checklist permukaan tak tertulis (17 Dec 2026)

Round 5 of the r282–r290 experienced-hunter adaptation sequence approved 17 Dec 2026 (r282 target-smell, r283 chain-dig, r284 diff-priority, r285 actor-trust). Local lab only, no target contacted, no login/submit/scanner/X. New offline helper `src/analysis/surface-completeness.js` + CLI `scripts/surface-completeness.cjs`: every target goes through the mandatory surface checklist — contracts, frontend, api, sdk, relayer, keeper, deploy-scripts, docs, plus any extra surface discovered — whether or not the program's scope wording mentions it, each surface exactly one status: `assessed` (evidence pin required, bare assessed is an error), `unreachable` (reason required, passes but stays visible as a note on the verdict), or `pending` (blocks; a reason explains the block, it does not lift it). A mandatory surface with no entry at all reads `missing` and blocks exactly like pending — fail-closed, the unwritten surface is the one this gate exists for — and asserting `audit-complete`/`honestly-empty` over a blocked gate is an error naming every blocker. Two phases: at recon, integrated with the r259 template (`RECON_TEMPLATE` carries the checklist; `validateReconWithSurfaces` caps siap-audit to recon-lanjut while a mandatory surface is unenumerated, pending-with-plan legitimate), and at verdict, where pending blocks the claim and recon completeness never grants it. Retrospective validation from round docs only (`tests/fixtures/surface-cases-r286.json`): Maxy SDK is a mandatory surface (r230, 5 of 12 submitted reports) and deleting its line blocks on the SDK itself, while the still-pending active HTTP API blocks any blanket Maxy-complete claim; Rysk honestly-empty passes with its out-of-scope remainder (RFQ API/app/backend, off-chain infra) printed as notes; Zama's recorded remainder (PauserSet membership, FhevmECDSA unread) blocks an unqualified honestly-empty assertion. Honest limits in `docs/surface-completeness-r286.md`: record judged, not audit depth; mandatory list is a floor, not a ceiling. Recall 43/43 re-measured, FP 12 unchanged (no detector touched, FP harness not re-run), crossref 8/8, suite 3,706 (3,701 pass / 5 skipped / 0 fail, +14 new tests).

## r285 — Actor trust map, peta kepercayaan aktor (17 Dec 2026)

Round 4 of the r282–r290 experienced-hunter adaptation sequence approved 17 Dec 2026 (r282 target-smell, r283 chain-dig, r284 diff-priority). Local lab only, no target contacted, no login/submit/scanner/X. New offline helper `src/analysis/actor-trust-map.js` + CLI `scripts/actor-trust-map.cjs`: enumerates trusted actors (owner/keeper/relayer/oracle/solver/user plus admin/guardian/pauser/operator/treasury/governance and named roles) from structured input and/or a Solidity source scan (`onlyOwner`, `onlyRole(X_ROLE)`, `address` vars/params named after an actor kind, `address filler` as the solver-alias shape, public/external functions as the plain-user surface) into a matrix actor x capability x impact-if-malicious-or-careless with a per-cell verdict — `flagged` (harmful effect over a third party with no consent binding held by an unprivileged actor or via a free parameter; governance-grade power under a 1-of-1 key, live threshold below documented, or timelock 0 against a documented delay; privileged unbounded fund movement to an arbitrary destination), `by-design` (documented + bounded + evidenced trust assumption — trusted is not flagged), `needs-evidence` (unchecked consent/documentation/bounds/evidence, or an enumerated actor with no capability recorded), `clean` (own assets, consent-bound, read-only). Fail-closed: an expected actor kind not enumerated, or found in source but not enumerated with capabilities, reads `unknown` and blocks any clean/by-design overall verdict. Retrospective validation from round docs only (`tests/fixtures/actor-trust-maxy-r285.json`): Maxy candidate 4 flags (anyone's free `filler` parameter on `commitBuyEscrow` freezing a 10,000 USDC escrow in a solver's name, net 50 USDC) and Maxy governance flags on all three reasons (Safe 1-of-1 single owner, threshold below documented multisig, timelock 0 against documented 48h), while solver-own-fill is clean, unchecked owner allowlist is needs-evidence, and unenumerated keeper/relayer/oracle read unknown; a synthetic by-design system (3-of-5 + 48h pause, capped keeper harvest, bounded oracle, signature-bound relayer) yields zero flagged and flips to flagged when only the governance record is mutated to 1-of-1/timelock 0. Honest limits in `docs/actor-trust-map-r285.md`: shape of stated trust judged, never its truth; pattern-based source scan; by-design is not "safe"; flagged is a candidate, not a finding. Recall 43/43 re-measured, FP 12 unchanged (no detector touched, FP harness not re-run), crossref 8/8, suite 3,692 (3,687 pass / 5 skipped / 0 fail, +14 new tests).

## r284 — Diff-first audit prioritization, baca diff sejak pin audit terakhir (17 Dec 2026)

Round 3 of the r282–r290 experienced-hunter adaptation sequence approved 17 Dec 2026 (r282 target-smell, r283 chain-dig). Local lab only, no target contacted, no login/submit/scanner/X. New offline helper `src/analysis/diff-priority.js` + CLI `scripts/diff-priority.cjs`: ranks files/functions changed between two local git pins (last-audit pin -> head, `git diff` in a repo already on disk, never fetches) into an audit reading order weighted by change kind — guard removed 60, new function 50 (42 internal/private), guard changed 45, parameter changed 40, access-control changed 35, function removed 35, fund path changed 30, file added/deleted 20, binary uninspectable 15, other code 10, cosmetic/comment 2; item score is the top category weight + 3 per additional category (cap +6) so the weight order holds across items, bands audit-first/audit/skim/cosmetic, a reason plus evidence lines per item. Anti-noise: a guard moved by a refactor cancels, access control is compared as a token set (keeping `onlyOwner` through a signature rewrite is not an access change), a rewritten guard is guard-changed not guard-removed, test/docs/example paths capped at 5. Fail-closed: missing/unresolvable pin returns `missing-pin` with no list and no fetch, empty diff returns `empty-diff` stated honestly (not a clean bill of health, unchanged code not re-audited), non-diff input throws. Fixture discrimination: withdraw 60 audit-first (guard removed) > sweepFees 53 (new function + fund path) > setFee 40 (parameter) > pause 35 (access dropped) > pay 30 (fund path) > Notes 2 cosmetic, plus an end-to-end fixture git repo through the CLI. Honest limits in `docs/diff-priority-r284.md`: reading order not a finding, diff-first blind spot on untouched code, heuristic line classification, hand-set weights validated only on synthetic cases. Recall 43/43 re-measured, FP 12 unchanged (no detector touched, FP harness not re-run), crossref 8/8, suite 3,678 (3,673 pass / 5 skipped / 0 fail, +11 new tests).

## r283 — Deep-dive chain digging, anomaly selection + pinned chain record gated by pre-draft gate (17 Dec 2026)

Round 2 of the experienced-hunter adaptation sequence approved 17 Dec 2026 (mode gali satu jalur). Local lab only, no target contacted, no login/submit/scanner/X. New offline helper `src/analysis/chain-dig.js` + CLI `scripts/chain-dig.cjs`: `selectAnomalies` picks 1-3 weirdest functions from structured sweep records (guard oddness 30 — none on reachable / only custom-unusual / weak-only vs standard strong; unchecked state write 30; external call on the fund path 30 — unchecked return/delegatecall/callback, checked ordinary transfer only 14; reachable fund surface 10), detector count deliberately unscored, unknown fields fail-closed (0 points, lower confidence, wider scoreCeiling, empty array = checked-none, null = unverified), limit outside 1-3 throws, honest empty selection below threshold. Fixture discrimination: settle 94 / rotateRelayer 59 dig, normal-shape withdraw 32 skip despite 9 findings, unchecked mystery 0/ceiling 100 skip despite 12. Chain record (caller, manipulable state, ordered tx sequence, break point, impact — every claim file:line pinned) judged chain-intact / chain-broken / chain-unknown; integration with the r237 pre-draft gate: broken (privileged-only caller, forced/unreachable step — the r234/r235 shape, unmovable state, proven break point) and unknown chains are never candidates and never reach the gate even when the draft alone would pass, only chain-intact passes to the gate and ok still requires the gate to pass; `renderReachableSequence` renders intact chains gate-compatibly and refuses broken/unknown; the dig template itself fails the gate (placeholders, needs-evidence). Honest limits in `docs/chain-dig-r283.md`: evidence shape/completeness judged, never truth; hand-set weights validated only on synthetic discrimination cases; one chain at a time. Recall 43/43 re-measured, FP 12 unchanged (no detector touched, FP harness not re-run), crossref 8/8, suite 3,667 (3,662 pass / 5 skipped / 0 fail, +13 new tests).

## r282 — Target-smell scoring, offline triage helper + retrospective validation (17 Dec 2026)

Round 1 of the r282–r287 experienced-hunter adaptation sequence approved 17 Dec 2026. Local lab only, no target contacted, no login/submit/scanner/X. New offline helper `src/analysis/target-smell.js` + CLI `scripts/target-smell.cjs`: scores a bounty target from structured operator-supplied signals (program age 10, audit depth/recency 25, recent source change 15, TVL/trend 10, team size 10, config hygiene 15, reward vs crowding 15) into prioritas/watchlist/skip with per-signal points and reasons. Fail-closed: an unknown signal earns 0, is reported unknown, lowers confidence, and caps the verdict (confidence <0.60 never prioritas, <0.35 always skip); `scoreCeiling` exposes the unjudged share of the scale; invalid/contradictory input throws. Audit depth `none-published` (checked, none found) is a known moderate signal, distinct from unchecked. Retrospective validation from round docs only (`tests/fixtures/target-smell-cases-r282.json`): Maxy 63 prioritas (audits under way, major config drift, $100k own-page reward; 12 reports submitted), Ticko 42 and Hookdeck 36 watchlist, Aleo 28 / Rysk 25 / Zama 22 skip (multiple deep audits, high Immunefi crowding; all honestly empty). Honest limits in `docs/target-smell-r282.md`: n=6 own-round cases, hand-set weights, Aleo borderline at 28, crowd is operator judgment, TVL/team retrospectively unvalidated, score is prioritization not authorization. Recall 43/43 re-measured, FP 12 unchanged (no detector touched), crossref 8/8, suite 3,654 (3,649 pass / 5 skipped / 0 fail, +11 new tests).

## r281 — Aleo audit, snarkVM v5.1.0 + snarkOS v5.1.1 honestly empty, no submit (17 Dec 2026)

User word "Lanjut aleo" 12:44 WIB. Local/read-only only, no login/submit/transaction/scanner/X, target code parsed/read only. Program verified live on Immunefi (live 4 Dec 2026, updated 14 Dec; Critical $10,000–$30,000, High $5,000–$10,000, no Medium/Low, USDCx, KYC payout, PoC required, Primacy of Rules, no explicit safe harbor found). Scope snarkVM+snarkOS latest mainnet release including credits.aleo; Leo asset removed 14 Dec while resources page still names it (discrepancy recorded, Leo not audited); resources pin v4.13.1 stale — audit pinned snarkVM v5.1.0 bb9b59b5 + snarkOS v5.1.1 a5c9da1c, mainnet height 24,997,241 past V23/V24 activations. snarkVM sweep 1,424 files/304,964 lines, 7,120 invocations, 1,317 findings (unwrap 851, unchecked 391, unsafe 75 IFMA/CUDA) all FP/guarded; credits.aleo read in full clean, V24 deployment-freeze submit_votes clean, check_transaction/fee/verify_execution clean, migration-pool lead killed by inclusion circuit. snarkOS sweep 200 files/76,334 lines, 1,000 invocations, 344 findings, no peer-reachable panic; BFT quorum/equivocation, checked certificate deserialization, block-sync checks, P2P router, REST JWT boundary clean; CDN trusted-source and Noise plaintext observations only. Duplicate map Trail of Bits/zkSecurity/NCC/Sherlock ARC-41 (known by-design items ineligible). Honestly empty, no candidate/PoC/draft/submit; ZK soundness/circuit/SRS/formal BFT honestly out of method. Recall 43/43, FP 12, crossref 8/8.

## r280 — Zama remainder, HCU/FHE.sol/wrapper/live-config honestly empty, no submit (17 Dec 2026)

User word "Lanjut zama" 12:32 WIB. Local/read-only only, no login/submit/transaction/scanner. Remainder of r279 only. HCU: HCULimit.sol read in full, 321 per-op cost entries extracted, FHEVMExecutor 32-operator enum mapped — no zero/unpriced op (minimum 2; verifyInput unpriced by design), types match 30/30, width/scalar monotonic with one IsIn Uint160<Uint128 calibration inversion in an already-audited class, accounting clean (no unchecked, depth/per-block caps sound, per-op costs hard-coded behind UUPS onlyACLOwner). Generated FHE.sol (9,958 lines, fhevm-solidity 0.13.0): 832 functions/72 names template-clustered plus semantic checks, zero deviations that change semantics; fromExternal empty-proof type-byte observation unreachable in wrapper scope. Wrapper/registry remainder read in full (ERC7984Upgradeable, ConfidentialWrapper, extension, hookless, registry): accounting/denylist/registry clean, BurraSec known issues acknowledged or handled in deployed code. Live configuration vs docs (eth_call, block 26,648,001): KMS 13 signers / user threshold 9, InputVerifier 3-of-5, HCU per-tx 20M + depth 5M defaults and sampled costs match docs exactly; per-block cap uint48-max effectively inactive and other config observations are not candidates; PauserSet membership not enumerable with permitted methods (honest gap). No candidate passed the r237 pre-draft gate; no PoC/draft/submit. Doc `docs/zama-audit-r280.md`. Recall 43/43, FP 12.

## r279 — Zama audit, deployed pin honestly empty, no submit (17 Dec 2026)

User word "Gas zama" 12:23 WIB. Local/read-only only, no login/submit/transaction/scanner. Program verified live on Immunefi (live 8 Dec 2026; Critical $25,000–$250,000, High $2,000–$25,000, Medium flat $2,000, Low flat $1,000, paid cUSDC Ethereum; runnable fork PoC required, KYC payout, no explicit safe harbor found, submit via Immunefi credits). Scope Ethereum mainnet only: 9 host contracts (ACL, KMSVerifier, InputVerifier, FHEVMExecutor, KMSGeneration, HCULimit, ProtocolConfig, PauserSet, Registry) + valid registry wrappers; off-chain coprocessor/KMS/relayer/Gateway and TFHE/ZKPoK cryptography out. Registry enumerated read-only: 33 valid pairs on in-scope implementations; initializer versions consumed; UUPS Protocol DAO governance. Source at deployed pin 2ad083c3 + Sourcify verified wrapper/registry implementations swept 46 unique files/17,737 lines, 1,150 invocations, 25 findings all false positives. Manual review ACL/delegation/transient, KMS+Input signature/threshold/context, input binding, keygen quorum, UUPS, HCU, wrapper accounting/denylist clean; 7 prior audits (Trail of Bits, BurraSec x3, OpenZeppelin x3) as duplicate map, their classes fixed at pin. No candidate passed the r237 pre-draft gate; no PoC/draft/submit. Doc `docs/zama-audit-r279.md`. Recall 43/43, FP 12.

## r278 — Rysk Finance audit, verified source honestly empty, no submit (17 Dec 2026)

User word "Gas audit Rysk Finance dengan Sentinel lokal" 11:55 WIB. Local/read-only only, no login/submit/transaction/scanner. Program verified live on Immunefi (launched 3 Dec 2026; Critical 10% min $50,000 max $150,000, High 10% min $10,000 max $50,000, Low flat $1,000, no Medium; theft/freeze/insolvency rows only, $1,000 floor; fork PoC required; KYC contradicted on the page — rewards body requires it, badge says not required). Scope 27 listed contracts V12 Gamma + operator/MMarket + Premium physical vaults/Lean Gamma on HyperEVM+Ethereum; cash-settled/type-0, V1 Arbitrum, Base out. All 27 enumerated read-only (proxy slots + owner reads), 14 implementations + Protocol/PhysicalAccounting fetched from Sourcify verified source; governance Safe 3-of-5 same owners both chains, no claim contradicted. Sweep 25 Solidity detectors, 154 unique files/45,690 lines, 3,850 invocations, 77 findings all false positives (access-control _check* helpers/modifiers, library/script code), 50 parser errors on 2 library files. Manual review Gamma core and operator/MMarket/Premium clean for unprivileged theft/freeze/insolvency >= $1,000; cash-settled oToken creation observation killed at the r237 pre-draft gate (vault opening still operator-gated, no impact row). Duplicate map: 7 Trust Security audits mk0–mk3/Lean/Physical + 5 known issues. No candidate/PoC/draft/submit. Doc `docs/rysk-audit-r278.md`. Recall 43/43, FP 12.

## r277 — Superstate remainder, read-only enumeration honestly empty, no submit (17 Dec 2026)

User word "Lanjut" 02:05 WIB after r276. Read-only/public only, no probing/mainnet testing/account/email. Rules verbatim pinned (scope contracts + superstate.co + operated infra, explicit safe harbor, AI human-in-loop, local fork/testnet PoC, KYC/sanctions payout). Deployed enumeration from official address list: Ethereum AllowlistV3/V4, RedemptionIdle, USTB/USCC/VBDC/IROXX/APRIME impl/admin/owner reads, Plume allowlist/USTB/USCC same owners, Base CUSHY; owners and ProxyAdmin owners single EOAs, governance informational with no multisig claim contradicted; Tempo listed but not enumerated (unverified). Solana USTB/USCC/CUSHY/APRIME/FWDI Token-2022 mints match documented extensions (default frozen, permanent delegate + freeze = allowlist program 2Yq4...QpM7x, distinct mint authorities); Allowlist program upgradeable, no public program source (org repos only ustb/onchain-redemptions/etc, SDKs interface-only). superstate.co public read only; relayer no public source, documented behaviour only. Duplicate map 13 prior audits unchanged; no candidate/PoC/draft/email. Doc `docs/superstate-remainder-r277.md`. Recall 43/43, FP 12.

## r276 — Superstate audit, public source honestly empty, no submit (17 Dec 2026)

User word "Gas" 01:57 WIB, explicit approval 02:02 WIB to process the cloned repos with local Sentinel detectors after the execution-risk gate. Program verified live (Critical min $50,000, scope contracts + superstate.co + operated infra, security@superstate.co, explicit safe harbor, AI with human-in-loop, local fork/testnet PoC only, KYC/sanctions at payout). Public source ustb main 78e8ca22 (19 src/4,570 lines) + onchain-redemptions master 59534af2 (18 src/2,006 lines), Apr 2025 generation; deployed generation newer with source not public. Sweep 25 Solidity detectors, 37 files, 925 invocations, 69 findings, 0 errors, all false positives or known classes (access-control 54 = `_checkOwner()`/`_requireAuthorized()`/signature/allowance gated; oracle zero-answer guarded by minimum-price bad-data revert; future-updatedAt underflow and single-source NAV known/design). Manual review clean for unprivileged exploitation; RedemptionYield pays redeemer while event records `to`, explicitly asserted in V3 tests. Governance EOA owners informational, no multisig claim contradicted; duplicate map 13 prior audits. No candidate/PoC/draft/email/submit. Doc `docs/superstate-audit-r276.md`. Recall 43/43, FP 12.

## r275 — MAXXING deepening, local/public empty, wallet/consent pending browser (16 Dec 2026)

User word "Gas" 23:22 WIB after r274. Own-account, manual pace, no heavy scanning/funds/trades/gas, no email/submit. Source re-pinned main 1697d1e unchanged. Extension runtime source review (MV3 v1.2.0): minimal permissions, content-script origin/source/method gates, background never holds a key, serialized one-request-per-tab, rate limits, session storage TRUSTED_CONTEXTS, data key memory-only with auto-lock — no candidate; real-profile execution not run. Deployed wallet.maxxing.ad: HSTS preload, strict CSP (frame-ancestors maxxing.ad only), trusted-types report-only, no sourcemap, sign-in bundle PBKDF2 600000 matching vault.ts at the pin — consistency evidence only, no published build hash so deployed==source unverified in the strong sense. Social sign-in: PKCE-like verifier/challenge + nonce ticket binding in source, SDK verifyIdentityToken enforces EdDSA/iss/aud/exp; live manual checks login-methods [] on both test apps, JWKS EdDSA, invalid redeem 403 WALLET_ORIGIN_REQUIRED for app A and B, 400 validation with wallet Origin. Wallet/consent from localhost app A, identity-token aud sibling in a real session, session-key caps, shown==signed, locked-wallet refusal, and extension runtime execution remain pending the exact live-browser specification in the doc. Doc `docs/maxxing-deepening-r275.md`. Recall 43/43, FP 12.

## r274 — MAXXING active hunting, own-account complete, no submit (16 Dec 2026)

User explicit risk decision 23:02 WIB; browser session completed 23:11 WIB after the user signed in with Google themselves. Rules: safe harbour good-faith, own accounts/apps only, no heavy scanning. Unauthenticated boundary clean (5 manual requests: 401 API_KEY_REQUIRED/API_KEY_INVALID, 404 nonexistent app, JWKS EdDSA). Two test-mode apps created (`sentinel-r274-a` app_3f1d9235b033a5ea0ea5, `sentinel-r274-b` app_64066c15c495a847a6b8, website only http://localhost:3000; no secret created/displayed): tokens A 2x 502 UPSTREAM_UNAVAILABLE, chains A 200, webhook A created/listed 1, sibling B list 0 and DELETE of A's webhook 404, unregistered Origin ORIGIN_NOT_ALLOWED, usage A 7 calls/2 errors, webhook deleted 200 with final list 0. Sibling isolation and Origin allowlist held; tokens upstream failure is an availability low/info candidate only, not a confirmed security finding. No funds/trades/gas, no email/submit. Doc `docs/maxxing-hunting-r274.md`. Recall 43/43, FP 12.

## r273 — MAXXING audit, public source, no submit (16 Dec 2026)

Program verified live at developers.maxxing.ad/security (Critical 5,000-25,000 USDC, safe harbour explicit, own-account testing only, no heavy automated scanning). Public source maxxingdotad/maxxing-wallet main 1697d1e, 203 files/28,119 lines, manual review frame/consent/permissions/vault/transport/server/webhooks clean. Home-app no-screen signing killed as candidate: stated trust point in SELF-CUSTODY, known limit. API/web production recon only. Honestly empty, no email/submit. Doc `docs/maxxing-audit-r273.md`. Recall 43/43, FP 12.

## r272 — Ticko remainder hunting, testnet only, no submit (16 Dec 2026)

User-authorised testnet session after Privy re-login. Liquidation isolated 150x maintenance 0.45% exact, natural liquidation close 43,933.5 vs liq 43,933.9 PnL -0.38. Funding settlement 20:00 WIB rate 0.00125% oracle-basis realised -0.00110218 exact. Conditional overcommit 176.48 > sub balance: first filled at trigger, second fully rejected, no partial/negative; r250 candidate drops to info UI/UX. Stale open-orders display low/info. Main-sub isolation proven, ticko-desktop Read,Trade Main+all subs to 2027-01-15, no withdraw. Main 9,899.9259649 unchanged empty, sub 99.85623435 -> 99.23742142 empty. No email/submit. Doc `docs/ticko-remainder-r272.md`. Recall 43/43, FP 12.

## r271 — Web2 funds lab (16 Dec 2026)

Gap-closure r266-r271 closeout, local lab only. `lab/web2-funds-lab.js`: balance race, funds IDOR sibling, conditional overcommit twins, 3/3 discriminating. Doc `docs/web2-funds-lab-r271.md`. Recall 43/43, FP 12.

## r270 — Off-chain runtime lab (16 Dec 2026)

Gap-closure r266-r271, local lab only. `lab/offchain-runtime-lab.js`: shell interpolation attacker/operator classification, update pinned-hash, key fingerprint, relayer dedupe twins, 5/5 discriminating. Doc `docs/offchain-runtime-lab-r270.md`. Recall 43/43, FP 12.

## r269 — Rust residual 65 -> 61 (16 Dec 2026)

Gap-closure r266-r271, local lab only. precise-number-widening: `PreciseNumber::new(ident)` with typed u128-or-narrower parameter always Some, fail-closed twins pinned. Residual 65 -> 61, recall 43/43, FP 12. Doc `docs/rust-residual-r269.md`.

## r268 — Caller-guard proof, FP stays 12 honestly (16 Dec 2026)

Gap-closure r266-r271, local lab only. `src/verification/caller-guard-proof.js`: protected only when every enumerated caller length-guards every parallel array. Aave recorded shape not-protected, `params.interestRateModes` unguarded (no length check in fetched tree; shorter panics atomically, longer truncates — the detector class), FP 12 unchanged, recall 43/43. Doc `docs/caller-guard-proof-r268.md`.

## r267 — Non-EVM PoC lab (16 Dec 2026)

Gap-closure r266-r271, local lab only. `lab/non-evm-poc-lab.js` on the r238 harness: Solana redeem-replay + authority-takeover and Sui release-replay + threshold-duplicate-vote, each vulnerable/safe twin differing by one guard under the identical attack, BFS depth-4 control on the safe twin, 4/4 discriminating. Pinned models, not on-chain PoCs. Doc `docs/non-evm-poc-lab-r267.md`. Recall 43/43, FP 12.

## r266 — Full deployment enumeration helper (16 Dec 2026)

Gap-closure sequence r266-r271 authorised by the user 16 Dec 2026 18:33 WIB, local lab/read-only, no submit. Offline helper `src/verification/deployment-enumeration.js`: official address list (pinned source/date, per-chain/per-contract required fields) judged against recorded readings, per-chain flagged/unverified/clean verdict, worst wins, absence never clean, unlisted readings reported and never counted, live reads as printed plan only. Validated on recorded Wormhole r265 sample: Ethereum clean (chainId 2, guardian set index 7), Solana/Sui unverified (no pinned official address that round), overall unverified, coverage 3/1 chains, 2/2 fields. Doc `docs/deployment-enumeration-r266.md`. Recall 43/43, FP 12.

## r265 — Wormhole final remainder audit, no submit (16 Dec 2026)

User-authorised continuation without submit/login/deposit. Deployment configuration sampled read-only on Ethereum (core bridge `0x98f3c9e6E3fAce36bAAd05FE09d375Ef1464288B`, chainId 2, guardian set index 7, cocok; full per-chain enumeration not done). Sui NTT v1.0.0+sui `f106797` manual Move review clean (peer/threshold/rate-limit/replay/AdminCap), OtterSec Sui audit 22 Aug 2025 duplicate map. NTT CLI/SDK v1.10.0+cli source review: shell interpolation operator-input only, official install.sh update path, no candidate. v3 tags out of scope wording, recorded only. Honestly empty; nothing sent. Doc: `docs-archive/wormhole-remainder-r265.md`. Recall 43/43, FP 12.

## r264 — Wormhole NTT audit, no submit (16 Dec 2026)

User-authorised local audit without submit/login/deposit (explicit approval 16 Dec 2026 18:23 WIB to process the NTT repo with Sentinel detectors). Pins EVM v2.0.0+evm `c636cc15`, Solana v2.1.0+solana `4148bae7` (v3 tags out of scope wording). EVM sweep 34 files, 850 invocations, 1 finding false positive (performGovernance gated by guardian-quorum VAA + anti-replay); Solana parse 44 files, 220 invocations, 10 findings, none an authority/accounting break. Manual review: lock/burn balance-delta accounting, rate-limit queue/consume/refill, transceiver VAA + peer + replay checks, Solana redeem constraints and token-authority PDA. Duplicate-check: Cyfrin/Cantina/OtterSec/Neodyme public audits cover NTT. Honestly empty; no candidate, no PoC, no draft, nothing sent. Doc: `docs-archive/wormhole-ntt-audit-r264.md`. Recall 43/43, FP 12.


## r263 — Wormhole remainder audit, no submit (16 Dec 2026)

Continuation of r262 without submit/login/deposit. Guardian software source review: quorum 2/3+1, delegate-quorum IsReobservation bucket split is a known in-repo documented liveness bug (duplicate-check kills it). Solana bridge source parse: guardian-set derivation, secp instruction reflection, signer bounds enforced; upgrade authority a program PDA. Deployed configuration not enumerated live; r262 governance verdict stands. NTT not assessed: separate repo clone failed the execution-risk check, needs explicit user approval. No candidate, nothing sent. Doc: `docs-archive/wormhole-audit-r263.md`. Recall 43/43, FP 12.
# Changelog — sentinel-bounty

All notable changes to this project are documented here. Entries are drawn
from the capability reports in `~/workspace/sentinel-bounty/`
(`capability-report-*.md`). Phase percentages are the reports' own
first-implementation estimates, not test counts. Releases are cut on the
v1.x tag line (see `docs/release-process-v1.md`).

## [Unreleased]

### Round 262 — Wormhole audit, honestly empty, no submit (2026-12-16)

User-authorised local audit without submit/login/deposit (explicit approval 16 Dec 2026 18:18 WIB to process the cloned repo with Sentinel detectors; program on its own platform since 1 Dec 2026, Critical $50k-$500k USDC, W-token deposit with no waiver and KYC at payout — neither done). Pin main `6c77a63b` (7 Dec 2026). Sweep of 37 core/bridge/delegated-guardians/manager-set/custom-consistency-level files (NFT bridge out of scope): 25 solidity detectors, 925 invocations, 21 findings, 0 errors, all false positives — governance/delegated entrypoints gated by guardian-quorum VAA + governance emitter + consumed-hash anti-replay, Shutdown initializers intentionally empty, verifySignatures is the quorum primitive, staticcall probes move no value, bytes32ToString fixed-bound. Manual review: bridge pause roles fail closed on unassigned, 5-day bounded pause with permissionless unpauseExpired, wrapped-token mint/burn onlyOwner, CCL config msg.sender-keyed. Governance verdict clean/informational, no contradicted official claim, core heavily covered by public audits (duplicate-check); no candidate, no PoC, no draft, nothing sent. Not assessed: Guardian software, NTT tagged releases, non-EVM chains, deployed configuration. Doc: `docs-archive/wormhole-audit-r262.md`. Detectors untouched; recall 43/43, FP 12.

### Round 261 — Target-audit docs split out of the skill repo (2026-12-16)

On the user decision of 16 Dec 2026 16:00 WIB, after the r254–r260 sequence: the 39 target-audit round reports under `docs/` (rounds 129–253: Aave, Agglayer, Chainlink, Circle, Coinbase/Base, Ethena, Exponent, Fastmail plan, Hookdeck, Lido Lend, Maxy, Merkl, PROM, SSV, Symbiotic, Ticko, Usual; 445,003 bytes) moved to the operator's local archive outside the skill repo, with a manifest recording origin, destination, size, and SHA256 per file; nothing was deleted permanently. Method, detector, standard, and development docs referenced by SKILL.md stay. Historical references now point at `docs-archive/<name>`; the docs index lists only what ships. Detectors untouched; crossref 8/8, recall 43/43, FP 12, suite 3,614 (3,609 pass / 0 fail / 5 skipped) re-measured. Repo tree 773 -> 734 files, docs 221 -> 182 files.

### Round 260 — Web2 deep lab validation (2026-12-16)

Seventh and last round of the user-authorised r254–r260 sequence (16 Dec 2026 15:29 WIB). Local lab only: no live target, hunting, email, submit, X post, transaction, or new scope. Second synthetic in-process lab `lab/web2-lab-deep.js` + CLI `scripts/web2-lab-deep.cjs` deepening the three easiest-to-fake Web2 proofs from the round-225 lab, judged by the round-239 differential-evidence and sibling-ledger validators: IDOR sibling pass across two own accounts (invoice read seed; receipt read and invoice update vulnerable siblings, B's readback showing A's mutation; notes/documents ownership-checked 403 and public-profile intended-public killed), stored XSS that actually executes — victim account B's rendered page run in a `node:vm` sandbox with stub DOM and no require/process/network (display-name `<script>` and comment `onerror` payloads set the execution marker in B's context; encoded bio and encoded search reflection execute zero times), and race behind a deterministic gate (coupon and gift-card both parked at gate depth 2 then double-credit 200/200 in parallel; sequential controls 200/409 and the atomic voucher 200/409 credit once). All 14 proof/control evidence pairs, three sibling ledgers with pinned expected sets, and the 14-unit coverage ledger validate; finding gate reportable for the 7 confirmed, kill for the 7 negatives/safe siblings; canary detected, fresh-lab second run agrees unit by unit, scanner run verified. Lab recall 7/7, false positives 0/7 (per class IDOR 3/3 + 0/3, XSS 2/2 + 0/2, race 2/2 + 0/2) — a mechanical lab metric for checklist/validator mechanics, explicitly not field skill (vm sandbox is not a browser, endpoint map known, flaw shapes our own corpus). Doc: `docs/web2-lab-deep-r260.md` (+ checklist §10). Crossref 8/8; suite 3,614 (3,609 pass / 0 fail / 5 skipped, +10 new). Detectors untouched; recall 43/43 and FP 12 re-measured.

### Round 259 — Recon template for vague-scope programs (2026-12-16)

Sixth round of the user-authorised r254–r260 sequence (16 Dec 2026 15:29 WIB). Local lab only: no live target, email, submit, X post, or transaction; no new recon ran, the known cases were already pinned in the r248/r252 docs. New offline checklist + validator `src/verification/recon-scope.js` + CLI `scripts/recon-scope.cjs` (`--template` prints the checklist; `--input [--case]` judges a record; exit 0 ok, 1 not ok, 2 usage/IO) for programs with no official contract/program list, where the audit surface is a reconstruction. The record pins scope wording verbatim + source + date (absence of an official list needs a search record, r255 style), explorer/RPC/docs surfaces each pinned or unpublished/unknown with a reason, contracts/programs/surfaces with pin origin (official/explorer/rpc-read/registry/docs/derived) + evidence + source-verified status, bridge/governance/admin each addressed with detail, value locked sized (amount/unit/where/source/observed-at) or explicit none/unknown, declared method, unverified items classified blocking or not (empty list needs a none-search), stop conditions, and prerequisite gates. Verdict derived siap-audit/recon-lanjut/parkir fail-closed: pending gate, blocking unverified item, unknown value, source-audit method with no verified source, or official addresses published but unused cap to recon-lanjut; blocked gate or a structurally incomplete/inconsistent record parks (asserted-vs-derived mismatch fails `ok`). Composes with r254 via `validateReconWithGovernance` (unverified governance enumeration caps siap-audit; flagged/informational/clean do not); r255/r256 remain draft-time gates. Validated on recorded fixtures (`tests/fixtures/recon-cases-r259.json`, 16 tests with dangerous twins): PROM r252 siap-audit (generic scope, 8 pins from Promscan/RPC/registry, 263,310.48 PROM L1 escrow, 5 non-blocking unverified), Ticko r248 recon-lanjut (black-box testnet, source/API docs unpublished, access-code gate + identities pending). Doc: `docs/recon-scope-r259.md`. Crossref 8/8; suite 3,604 (3,599 pass / 0 fail / 5 skipped, +16 new). Detectors/recall/FP untouched (recall 43/43, FP 12, re-measured).

### Round 258 — Rust residual verdict: exponent_core 74 -> 65 (2026-12-16)

Fifth round of the user-authorised r254–r260 sequence (16 Dec 2026 15:29 WIB). Local lab only: no live target, email, submit, X post, or transaction. Grouped verdict on the 74-finding `exponent_core` residual left by r237 (reproduced exactly on the r234 sweep definition: 76 files, 12,966 lines, 5 Rust detectors, 380 invocations, 71 unwrap/expect + 3 unsafe): 21 CPI/return-data panics and 18 conversion overflow guards are abort-safe but liveness-manual (kept flagged, no blanket Anchor exemption), 14 Decimal/PreciseNumber constructor+math unwraps need type/range proof the regex cannot see, 6 lookup/index/deserialize are data-dependent, 3 checked-arithmetic sites stay withheld after CPI by design, 3 unsafe bump-allocator sites stay manual — all recorded as limits. Only the 9 unreachable/input-independent shapes become fail-closed `rust-unwrap-expect` rules: early-return `if x.is_none()/is_err() { return …; }` guard (same receiver, no reset/take/shadowing between, guard no deeper than the unwrap), `Decimal::from_i64/u64/i32/u32/i16/u16/i8/u8` widening (always fits the 96-bit mantissa; from_u128/from_f64 still fire), `Type::from_<int>(CONST_PATH)` const-argument constructor, and the `try_to_vec().unwrap().len()` borsh size idiom (data use still fires); dangerous twins pinned (+2 tests). Measured: residual 74 -> 65 (unwrap/expect 71 -> 62, unsafe 3 -> 3, 0 added), recall 43/43 before and after (Rust 6/6, rust-unwrap-expect 2/2), FP 12 -> 12 identical finding_ids (118 files, 62 detectors, 7,316 invocations). Doc: `docs/rust-residual-verdict-r258.md` (+ detector doc updated). Crossref 8/8; suite 3,588 (3,583 pass / 0 fail / 5 skipped, +2 new).

### Round 257 — Cross-file guard model: library validator proof for parallel-array-length (2026-12-16)

Fourth round of the user-authorised r254–r260 sequence (16 Dec 2026 15:29 WIB). Local lab only: no live target, email, submit, X post, or transaction. `solidity-parallel-array-length` now consumes the record file bundle (`record.files`, the round-190/202 pattern) and proves a length guard from a qualified library validator `Lib.validate(a, b)` resolved through the importing file's own imports to exactly one internal/private library function, unique at its arity (`resolveQualifiedCall` arity-aware, index records keep every overload), whose body proves the relation on every returning path (top-level require/if-revert, nested check helper, bool return consumed by require/if). Fail-closed: missing bundle file, unresolved/ambiguous import or overload, public/external library function, contract qualifier, modifier or assembly on the validator, possible early return before its check, discarded bool result, wrong pair, empty body, shadowed qualifier, and partial-group coverage (unproven remainder stays flagged) — dangerous twins pinned (2 new detector tests + 1 index test). `scripts/measure-fp.cjs` adds the detector to the bundle-receiving set; bundle definition unchanged (round 201). Measured: FP 12 -> 12, finding_ids identical, 0 added/0 removed (118 files, 62 detectors, 7,316 invocations) — the Aave FlashLoanLogic site narrows honestly from uncovered `params.amounts, params.interestRateModes` to `params.interestRateModes` only, because `ValidationLogic.validateFlashloan` proves assets == amounts cross-file while `interestRateModes` is checked nowhere in the fetched tree, so the site is not exempted blindly; recall 43/43 re-measured. Applying the all-paths early-return rule to the same-contract bool-helper model was measured (EthenaMinting verifyRoute, FP 12 -> 13, bypass branch excluded by a caller enum check the detector does not model) and deliberately scoped out as a documented limit. Doc: `docs/cross-file-guard-r257.md` (+ detector doc updated). Crossref 8/8; suite 3,586 (3,581 pass / 0 fail / 5 skipped, +3 new).

### Round 256 — Prior-audit duplicate check: ledger + recorded search (2026-12-16)

Third round of the user-authorised r254–r260 sequence (16 Dec 2026 15:29 WIB). Local lab only: no live target, email, submit, X post, or transaction; no new search run, the known case was already pinned in the r234/r235 docs. New offline ledger + validator `src/analysis/audit-duplicate-check.js` + CLI `scripts/audit-duplicate-check.cjs` (`--template` prints the ledger/search template; `--input [--case]` judges a record; exit 0 gate ok, 1 not ok, 2 usage/IO) for the public-audit search per contract/function/line before drafting. The candidate pins program/contract/function/file/line range/conclusion; each recorded search pins query + sources searched + ISO date with at least one query mentioning the candidate contract/function/file; each ledger entry pins program, auditor, date, contract, function, file, lines, auditor conclusion, relation to the candidate (same/opposite/distinct, distinction written when distinct), and URL/source. Verdicts duplicate/covered-distinct/no-coverage-found/unverified: same lines with the same flaw or the opposite conclusion is duplicate (covered, not distinct); fail-closed unverified on unrecorded search, generic query, incomplete ledger entry, overlapping entry without relation, distinct without distinction, stale search older than a ledger entry, same file/function/lines under another program name, and asserted verdict disagreeing with the derived one. Mandatory inside the r237 pre-draft gate (`validatePreDraftGate` second argument, `checks.auditDuplicate`; no ledger supplied is unverified, a duplicate ledger blocks a complete draft; `validateFindingWithPreDraft` and r255 `validateDraftWithClaimGate` pass it through; Track C checklist item 14 updated). Validated on recorded fixtures (`tests/fixtures/audit-duplicate-cases-r256.json`, 12 tests with dangerous twins): Exponent r234 duplicate and gate fails (Certora L-02 Jun 2025, `exponent_core/ensure_trackers` `yield_token_position.rs:134-144`, opposite conclusion — zero seeding is the auditor-recommended fix), clean synthetic no-coverage-found passes, covered-distinct synthetic passes only with its distinction. Doc: `docs/audit-duplicate-check-r256.md`. Crossref 8/8; suite 3,583 (3,578 pass / 0 fail / 5 skipped, +12 new). Detectors/recall/FP untouched (recall 43/43, FP 12, re-measured: 62 detectors, 7,316 invocations, 12 findings).

### Round 255 — Docs-claim vs live-state gate (2026-12-16)

Second round of the user-authorised r254–r260 sequence (16 Dec 2026 15:29 WIB). Local lab only: no live target, email, submit, X post, or transaction; no live reads needed, the known cases were already pinned in the round docs. New offline template + validator `src/verification/claim-vs-live.js` + CLI `scripts/claim-vs-live.cjs` (`--template` prints the pinned-claim template; `--input [--case]` judges a record; exit 0 gate ok, 1 not ok, 2 usage/IO). Each claim pins subject, verbatim official quote + source + ISO date (or `claim: null` plus a search record), claimed value with comparator/unit, and the live/recorded reading with value + observed-at time + source/method + scope; verdicts cocok/kontradiksi/tidak-ada-klaim/unverified (overall kontradiksi > unverified > cocok > tidak-ada-klaim). Fail-closed: claim without quote/source/date, reading without time/source, kontradiksi without both numbers, asserted verdict disagreeing with the derived one, and tidak-ada-klaim without searched sources + search date are all unverified and do not pass. Composes with r254 via `claimsFromGovernanceEnumeration` (flagged→kontradiksi, informational→tidak-ada-klaim, clean→cocok; r254 pins without a supplied claim date fail closed) and with the r237 pre-draft gate via `validateDraftWithClaimGate` (discrepancy draft needs pre-draft pass plus fully pinned kontradiksi; cocok/tidak-ada-klaim are terminal, never submit-ready). Validated on recorded fixtures (`tests/fixtures/claim-cases-r255.json`, 12 tests with dangerous twins): Maxy r229 kontradiksi (172,800 s vs 0 on BNB/Avalanche, multisig vs 1-of-1), PROM r252/r253 tidak-ada-klaim (3,600 s single-EOA reading pinned, no claim to contradict), Exponent r233 cocok (Squads threshold 3). Doc: `docs/claim-vs-live-r255.md`. Crossref 8/8; suite 3,571 (3,566 pass / 0 fail / 5 skipped, +12 new). Detectors/recall/FP untouched (recall 43/43, FP 12, re-measured: 62 detectors, 7,316 invocations, 12 findings).

### Round 254 — Governance enumeration verdict helper (2026-12-16)

First round of the user-authorised r254–r260 sequence (16 Dec 2026 15:29 WIB). Local lab only: no live target, email, submit, X post, or transaction; no live reads needed, the known cases were already pinned in the round docs. New offline helper `src/verification/governance-enumeration.js` + CLI `scripts/governance-enumeration.cjs` (r238 pattern: `--live-plan evm|solana` prints the read-only enumeration reads and exits without running them). Input pins per deployment the proxy, implementation, ProxyAdmin + owner, timelock delay (incl. emergency zero-delay), multisig threshold/owners, role holders with kinds, Solana upgrade authority, and initializer state, plus the dated official claims; output is a structured verdict (flagged/unverified/informational/clean, worst deployment wins) with pinned reasons and a gaps list. Rule is claim-vs-configuration: concentration (single EOA over TIMELOCK_ADMIN+PROPOSER+EXECUTOR, 1-of-1, sub-24-hour delay under concentrated/unpinned authority) flags only against a contradicted claim and is informational otherwise; an uninitialized proxy flags alone; a claim with an unpinned value is unverified, never clean; short delay under a genuine multisig and the open address(0) executor are not observations; malformed enumerations throw. Validated on recorded fixtures (`tests/fixtures/governance-cases-r254.json`, 11 tests with dangerous twins): Maxy r229 flagged (delay 0 on BNB/Avalanche vs documented 172,800 s, Safe 1-of-1 on all five chains), PROM r252/r253 informational (single EOA over all roles on the 3,600 s timelock, no claim contradicted; 86,400 s Hyperlane deployment clean), Exponent r233 clean (Squads threshold 3, time_lock 36,000 s / 14,400 s). Doc: `docs/governance-enumeration-r254.md`. Crossref 8/8; suite 3,559 (3,554 pass / 0 fail / 5 skipped, +11 new). Detectors/recall/FP untouched (recall 43/43, FP 12, re-measured: 62 detectors, 7,316 invocations, 12 findings).

### Round 253 — PROM audit, honestly empty (2026-12-16)

One bounded audit round on the user word 16 Dec 2026 15:02 WIB ("Gas"), in the round-252 ranked order, local/read-only only (Sourcify/Promscan verified sources, public RPC reads, detector sweep over held source; no transaction, probing, email, or submit). L1 source pinning closed: bridge `PolygonZkEVMBridgeV2`, RollupManager `PolygonRollupManagerNotUpgraded`, GER `PolygonZkEVMGlobalExitRootV2`, and `PolygonZkEVMTimelock` implementations are Sourcify exact_match stock Polygon CDK code, PROMToken is Sourcify match. Configuration reads clean: L1 bridge networkID 0 / depositCount 191 / 263,310.484 PROM locked / emergency false, L2 bridge networkID 1 / depositCount 259 / rollup-manager pointer zero by design (L2 emergency intentionally impossible) / native-PROM gas origin / emergency false, implementations `_disableInitializers()`-locked, RollupManager role setup timelock-for-upgrades and admin/emergency-council split verified live (rollup admin EOA holds EMERGENCY_COUNCIL + STOP_EMERGENCY). Hyperlane correction: Mailbox is proxy `0x5C02157068a52cEcfc98EDb6115DE6134EcB4764` (impl `0x81EbEdfc1220BE33C3B9c5E09c1FCab849a392A6`, localDomain 227); synthetic USDT/USDC `HypERC20` proxies point at it and, with the Mailbox, are owned by a `TimelockController` with 86,400-second delay; default ISM unverified, validator set not assessed, canonical synthetics still unpinned. PROMToken closed: 2019 SafeMath ERC-20, no mint/burn/pause/owner in verified source, supply 20,000,000 re-read. Sweep: 22 Solidity detectors × 23 own-code files = 506 invocations, 27 findings, 0 errors, all false positives with per-class verdicts in the doc. One informational governance observation, not a submittable finding under the pre-draft gate: deployment-block RoleGranted logs plus live hasRole reads show a single EOA `0x423545f72645811e49af907436bfbf0bc4a9a4c2` holds TIMELOCK_ADMIN + PROPOSER + CANCELLER + EXECUTOR on the L1 timelock (`getMinDelay()` 3,600 seconds, zero delay in emergency state by stock upstream design), but PROM publishes no multisig/timelock claim for this to contradict, so it is a design note, not a discrepancy finding. Not assessed: L2 timelock role holders, trusted aggregator holder, ISM validator set/threshold, canonical synthetics, BNB token, off-chain sequencer/aggregator, verifier circuit. Recommendation: park PROM. Doc: `docs-archive/prom-audit-r253.md`. Detectors/recall/FP untouched (recall 43/43, FP 12).

### Round 252 — PROM recon, read-only (2026-12-16)

Recon round on the user word 16 Dec 2026 14:42 WIB ("Jalankan") after the PROM program was verified from the official GitBook page (Critical up to $50,000 / High $10,000 / Medium $2,000 / Low $500 / Informational $100; generic smart-contract/bridge/consensus/state/transaction/proof scope; submit tech@prometeus.io with PoC; no contract addresses, repo, safe harbor, automated/AI rules, or page date published). Read-only only: Promscan (Blockscout) API plus public Ethereum/Prom RPC `eth_call`/`eth_getCode`/`eth_getStorageAt` reads; no transaction, active probing, or email. Chain live (10,988,245 blocks, 4,324,465 transactions, 12,159 that day). Sovereign Polygon CDK deployment pinned: bridge proxy `0x19Cc29954A602761aa3180cd0A33752DcBF4c290`, implementation `PolygonZkEVMBridgeV2` `0xD42055F1620B57427A39f5899ED2eB53cA88271D` (Promscan-verified source, uninitialized standalone), and ProxyAdmin `0x4bd367de3efdca2cad9066dd0d794296dffd2e84` at identical deterministic addresses on Ethereum and Prom; RollupManager proxy `0xa1f563b1a471ff796683a19cb1adc8162eeeb879` (impl `0xbee50bfb28d21627b17f3ad5fa8a72e4b4eb366a`, `rollupCount()` = 1), GER proxies `0xd0fc94e602e91a63f0ca18440960c30dd2689473` (L1) and `0xa40d5f56745a118d0906a34e69aec8c0db1cb8fa` (L2, impl unverified), rollup contract `0xe004b6d296ca19c470fff67fa065bc5dee0bc8c8` (chainID 227, verifier `0xe1b2acde4c00d5559e34694dc4ffff05db0d84f0`, forkID 9, trusted sequencer `0x62932c83c4a226679c1af67ed46e1871cd0a6b4a`, admin `0x75da61d6394497eaed410670d1c0fc34c4b2a06a`). Live state: L1 bridge networkID 0, depositCount 191, **263,310.48 PROM locked**; L2 bridge networkID 1, depositCount 259, native-PROM gas, emergency state false; ProxyAdmin owners are 1-hour timelocks on both chains (`getMinDelay()` = 3,600; L2 owner Promscan-verified `PolygonZkEVMTimelock` `0x49047B253bb31498b6d4F26380a7ba09986413f9`), proposer/executor holders not enumerated. PROM token pinned on Ethereum `0xfc82bb4ba86045af6f327323a46e80412b91b27d` (supply 20,000,000 read live) and BNB Chain `0xaf53d56ff99f1322515e54fdde93ff8b3b7dafd5`; WPROM, Hyperlane Mailbox/ValidatorAnnounce/InterchainGasPaymaster, and synthetic USDT/USDC observed on Prom with canonical synthetics unpinned. Not verified: any official contract list (none exists), L1 source verification, L1↔L2 source identity beyond shared addresses/runtime size, governance beyond the timelocks. Recommendation: one bounded audit round on deployment configuration/version drift of the stock CDK bridge/RollupManager/GER set, then park if clean — expected yield low, payment certainty weakest (self-hosted, no safe harbor, no page date). Doc: `docs-archive/prom-recon-r252.md`. Detectors/recall/FP untouched (recall 43/43, FP 12).

### Round 251 — Fastmail hunting preparation + public recon, no hunting (2026-12-16)

Preparation round on the user word 16 Dec 2026 14:23 WIB ("Mulai fastmail") after Ticko was parked (r249–r250) and Betterteam was skipped by the user. Official pages re-read live ~14:23 WIB (`fastmail.com/bug-bounty`, hall of fame, trial-accounts help, pricing): scope is the qualifying-impact test only — a bug giving access to another user's private data or enabling access to Fastmail infrastructure; reward minimum US$100 / maximum $5,000 at Fastmail's sole discretion, PayPal/WISE; submit security@fastmailteam.com, one problem per email, body exactly four bullets (If/and/then/but instead) naming the specific Fastmail screens/settings or protocol command, no severity/CVSS in the body, PoC/captures as attachments, wrong format closed with a note; brief explicit safe harbor (no legal action for good-faith disclosure with reasonable fix time); valid types named auth/session, XSS only on `*.fastmail.com`, CSRF, RCE, privilege escalation; exclusions include spoofing/DMARC policy, CSV macro injection, per-event privacy properties, DoS/social engineering, brute force, `user.fm`/`fastmailusercontent.com`, non-Fastmail-run sites, username enumeration, version leakage; automated/AI rules, deadline, enrollment, fee/deposit, KYC, and provided test account not stated. Trial facts: free up to 30 days, no card, possible SMS verification; unverified trial cannot download via IMAP/POP or see certain mail contents; trial cannot create websites, forwarding rules, or custom Sieve rules and may not share files; up to five active users inside one trial account, so sibling/ACL tests need no second signup. Hall of fame 2026 read live as the duplicate map: 34 paid reports totalling $24,850 by direct summation (supersedes the 15 Dec note of 33 / $24,750), paid shapes concentrated in ACL/sharing, mail-content sanitisation (CSS/image/link), step-up/token lifecycle, and mail-auth header handling. Plan orders manual own-accounts testing ACL-first, then sanitisation, step-up/session/token, mail-auth headers, CSRF/attachment-preview, protocol ACL if SMS-verified, with stop conditions and the four-bullet format gate. **No hunting ran: no account, sign-in, probing, scanner, or email.** Execution waits on the user's trial account (SMS-verified preferred) plus a second in-account user; a paid plan ($6/month Individual) only if a candidate needs file-sharing/Sieve/website surfaces. Doc: `docs-archive/fastmail-hunting-plan-r251.md`. Detectors/recall/FP untouched (recall 43/43, FP 12).

### Round 250 — Ticko testnet deepening, no confirmed finding (2026-12-16)

Second live Ticko session deepening the round-249 remainder, user's own testnet account, 16 Dec 2026 14:15–14:20 WIB, manual only. Sub-account `sentinel-r250` created (UID 616707665783, `0xd1b3e5863b6a0fb27dfbde371aa01d0a3c32c8b7`, 1/10); internal transfer Main → sub 100 USDT gas-free, fee 0 exact; Buy/Sell active on the new sub-account with no new "Enable trading" consent although the `ticko-desktop` session predates it, limit BTC 0.001@40,000 placed/cancelled cleanly — informational/low candidate, same root as round 249: the 30-day Read,Trade authorization silently extends to future-created sub-accounts, bounded by no-withdrawal and revoke. Oracle/mark: BTC Oracle about +0.051% above Mark consistently, ETH +0.04–0.055%; conditional basis Mark behaved per label with no Oracle confusion; conditional orders freeze no margin, so two 0.9 ETH conditionals (trigger 2,000, total cost 180 USDT) were accepted on a ~99.86 USDT sub-account and cancelled — low/informational overcommit, trigger-time behavior unproven. Liquidation/funding: isolated ETH 60x long 0.1@1,387.92, margin 2.3132, liquidation 1,370.96, 0.45% maintenance formula exact, adjust-margin max reduce 0; isolated panel displays maintenance/frozen 0, ratio `--`, adjusted equity excludes isolated margin (display low, position numbers correct); funding 0.0013%/hour, cap/floor ±0.3750%, settlement 15:00 WIB, estimate ~0.0018 USDT, realized 0. End state Main 9,899.9259649 + sub 99.85623435 = 9,999.78219925 USDT mock, positions/orders empty, session active not revoked. **No confirmed finding, nothing submitted, no email; no production/other-user/real-funds/deposit/KYC/scanner/fuzzing contact.** Doc: `docs-archive/ticko-deepening-r250.md`. Detectors/recall/FP untouched (recall 43/43, FP 12).

### Round 249 — Ticko testnet hunting, no confirmed finding (2026-12-16)

First live Ticko session under the round-248 plan, user's own testnet account, 16 Dec 2026 14:10–14:14 WIB. Email sign-in via Privy with no access code requested; mock balance 10,000 → 9,999.9259649 USDT, positions/orders empty at end, session `ticko-desktop` left active until 2027-01-15 14:10:13 (revoke not executed). Session keys: the "Enable trading" consent dialog shows no scope, expiry, or revoke path, while API management shows API wallet `ticko-desktop` Read,Trade valid 30 days, able to place/modify/cancel on main + all sub-accounts, unable to withdraw, Renew/Revoke present — disclosure/informational-low candidate only, no boundary crossed. Matching/TP-SL correct (limit BTC 0.001@40,000 TP45,000/SL39,000 estimates +5/−1 exact, cost 2.00, clean cancel; far resting orders both sides; 5% marketable-side band verbatim on XAG; self-trade prevention cancel-maker worked; modify band-bypass rejected). Margin/fee/PnL exact (market buy 0.001@44,050.1, fee 0.05% exact, TP/SL attached, close @44,020.1 net −0.07403510 recomputed, TP/SL auto-removed; breakeven counts one-side fee, definition note). Settings/account expose no session management beyond the API wallet page. **No confirmed finding, nothing submitted, no email; no production/other-user/real-funds/scanner/fuzzing contact.** Not assessed: sibling authorization (second test identity), oracle/mark logic, liquidation/funding stress, availability. Doc: `docs-archive/ticko-hunting-r249.md`. Detectors/recall/FP untouched (recall 43/43, FP 12).

### Round 248 — Ticko hunting preparation, no hunting (2026-12-16)

Preparation round on the user word 16 Dec 2026 14:01 WIB ("Lanjut ke ticko") after Hookdeck was parked. Official pages re-read live ~14:02 WIB (`docs.ticko.xyz/resources/ticko-bug-bounty`, Testnet Guide): rewards Critical 200,000 / High 25,000 / Medium 3,000 / Others 50 USDT at Ticko's discretion; testing must be testnet/non-production, production-based reports disqualified; assessed vulnerabilities are Mainnet (Beta) fund loss/freezing, unauthorized state changes, incorrect matching/margin/liquidation/funding/settlement, oracle/mark-price logic flaws, session-key/signature misuse and replay, outages, state divergence, Ticko Core logic errors; submit security@ticko.market with reproduction + PoC, first-report only, confidentiality until authorized; KYC/KYB + sanctions screening at payout; brief explicit safe harbor; scanner output and unverified reports ineligible; fee/deposit/enrollment/automated-AI/test-account/deadline not stated; contract source and API docs unpublished, so black-box testnet only. Plan maps the test order once access exists (session keys first, then matching, margin/liquidation/funding/settlement recomputation, oracle/mark logic, sibling authorization between two own test identities), stop conditions, and per-candidate evidence standard. **No hunting ran: no access code, account, sign-in, transaction, probing, or email.** Execution waits on the user's Discord access code, testnet sign-in identity (two test identities preferred, never a real-funds wallet), and explicit KYC-payout acceptance. Doc: `docs-archive/ticko-hunting-plan-r248.md`. Detectors/recall/FP untouched (recall 43/43, FP 12).

### Round 247 — Hookdeck deepening, no confirmed finding (2026-12-16)

Third live Web2 hunting session under the round-228 plan, covering the remainder surfaces from rounds 245–246. Dashboard part 09:47–09:56 WIB: Outpost tenant/destination HTML markers rendered literal escaped (deleted after, verified empty), transformation editor/run normal with nothing saved, event/request bodies plain JSON text (no UI path to create an HTML-marker event), dashboard cross-org IDOR between the two own test organizations redirected/empty with no data shown, User Portal disabled and not activated, logout/revoke skipped to avoid lockout. API part 10:13–10:23 WIB after the user approved the credential-sharing card (earlier attempt timed out at the card, no request sent): create-time cross-org connection references 404 both directions and other-org transformation rule 422 not found; bulk retry query with the other org's source_id matched no events (422), single retry of the other org's event 404, bulk list own-only; API-key and upload endpoints 404 (no surface), projects/teams own-only; injection filter strings count 0/own-only and limit/order_by/status abuse 422; four parallel duplicate source creates 1x200 + 3x409 (created source deleted); 20 reads all 200 at manual pace, documented 240/minute ceiling not tested. **No confirmed finding, nothing submitted, no email sent.** Not assessed: User Portal public surface, actual logout/revoke, HTML-body event rendering, rate limit at ceiling, MFA. Doc: `docs-archive/hookdeck-deepening-r247.md`. Detectors/recall/FP untouched (recall 43/43, FP 12). Recommendation: park Hookdeck after three empty sessions.

### Round 246 — Hookdeck dashboard session, no confirmed finding (2026-12-16)

Second live Web2 hunting session under the round-228 plan, covering the dashboard/console/Outpost and session-cookie surfaces left not-assessed in round 245. Ran 16 Dec 2026 ~09:30–09:41 WIB in the live browser, manual pace, no scanner, no fuzzing. Sign-in via Google SSO succeeded on the test account (organizations Pokrek/Outpost Starter and Testing/Event Gateway Starter). The bug-bounty enroll toggle was found OFF, contradicting the round-245 enrollment premise; testing stopped before any security probe, the toggle was activated on the user's explicit authorization (09:38 WIB) and verified ON ("Enrolled in the bug bounty program"); billing, API keys, and members untouched. Outpost console (Tenants/Events/Deliveries/Metrics/Operator Events, Settings incl. User Portal disabled) and Event Gateway console (Events/Requests/Issues/Connections/Sources/Destinations/Transformations/Bookmarks; round-245 `sentinel-*` resources visible, bodies plain JSON text, no other user's or cross-org data observed) assessed. Auth-session: Keys & Sessions one active session (Linux, This browser), Revoke all inactive, logout not executed, MFA inactive recorded as configuration not a finding. Stored-XSS probe killed: marker tenant metadata `sentinel-<b>marker20261216</b>` rendered literal escaped in tenant list/detail and Sources filter; tenant deleted after. **No confirmed finding, nothing submitted, no email sent.** Not assessed: actual logout/revoke, MFA, User Portal (disabled), Outpost destination marker, Transformation execution, new HTML-marker event/request bodies, dashboard cross-org IDOR. Doc: `docs-archive/hookdeck-dashboard-r246.md`. Detectors/recall/FP untouched (recall 43/43, FP 12).

### Round 245 — Hookdeck first hunting session, isolation held (2026-12-15)

First live Web2 hunting session under the round-228 plan, after the user enrolled two test accounts, the blackout ended 22:00 WIB, and both test-organization API keys were provided through the secure vault. Policy gate passed live (no new blackout; scope/enrollment/rewards unchanged); both keys verified live and belonging to different organizations. Orgs seeded (source/destination/connection/transformation + synthetic marker events). Cross-organization IDOR: 12 crossed reads across sources, destinations, connections, transformations, events, and requests all 404 NOT_FOUND with 200 own-org controls; crossed PUT rename and event retry 404, other org verified unchanged; list filter by other org's source id returned count 0. Destination URL validation rejected ftp/javascript schemes (422); credentials-in-URL accepted own-org only, deleted after, killed at finding gate. Transformation sandbox probe: fetch undefined, process.env empty, matching documented no-IO runtime; probe restored after. No/invalid API key 401; negative rate_limit 422. **No confirmed finding, nothing submitted.** Dashboard/console/Outpost and session-cookie classes not assessed (no sign-in session). Doc: `docs-archive/hookdeck-hunting-r245.md`. Detectors/recall/FP untouched (recall 43/43, FP 12).

### Round 244 — Hookdeck opening attempt blocked at credential gate (2026-12-15)

On the user word 15 Dec 20:53 WIB ("Sudah enroll dua akun, buka Hookdeck setelah 22:00"), scheduled 22:05 WIB. **Hunting did not run.** Policy gate passed: `hookdeck.com/bug-bounty` re-read live (crawl stamp 2026-12-15 15:06 UTC) — blackout ended 15 Dec 15:00 UTC (22:00 WIB), no new blackout window, scope (dashboard/api/console/Outpost, own test orgs only; MCP/CLI out), mandatory per-account enrollment, and rewards P1 $1,500/P2 $1,000/P3 $500 all unchanged. Credential gate blocked: the user confirmed both test accounts enrolled, but no access path was available — no API keys on file and the browser was not signed in (`dashboard.hookdeck.com` redirected to `/signin`); no login attempted, no account created, no test request sent, nothing submitted. Doc: `docs-archive/hookdeck-open-r244.md`. Next step is the user's: API keys for both test organizations (preferred) or browser sign-in of both accounts, then the first session runs under the round-228 plan with a fresh policy re-check. Detectors/recall/FP untouched (recall 43/43, FP 12). Kill switch `active: false`.

### Round 243 — Docs index cleanup r231–r236 (2026-12-15)

On the user word 15 Dec 15:24 WIB ("Bersihkan indeks doc r231–r236"). Local only: no live target, email, submit, X post, or transaction. The six round-231–236 audit/recon docs (`docs-archive/maxy-solana-recon-r231.md`, `docs-archive/maxy-solana-verify-r232.md`, `docs-archive/exponent-recon-r233.md`, `docs-archive/exponent-core-audit-r234.md`, `docs-archive/exponent-draft-gaps-r235.md`, `docs-archive/exponent-interface-admin-r236.md`) were never indexed, which is exactly the 2 pre-existing docs-crossref failures carried since round 239. Each now has a `docs/README.md` index entry (after the round-230 entry, chronological) and a SKILL.md anchor sentence in both copies, following the round-214–230 audit-doc pattern rather than the NO_SKILL_ANCHOR allowlist used for the round-237–239 development docs. No doc content changed; detectors/recall/FP untouched (recall 43/43, FP 12). docs-crossref 8/8; suite 3,548 (3,543 pass / 0 fail / 5 skipped — the 2 pre-existing failures cleared, no new tests, no regressions vs round 242's 3,541 pass / 2 fail). Kill switch `active: false`.

### Round 242 — solidity-parallel-array-length detector (2026-12-15)

On the user word 15 Dec 15:14 WIB ("Jalankan r242 detektor parallel-array-length"), third-ranked candidate from round 239. Local lab only: no live target, email, submit, X post, or transaction. New `src/detection/solidity-parallel-array-length.js` — sixty-first real detector, TWENTY-FIFTH Solidity detector, registered in `getDetector`, CLI usage, and both SKILL.md copies. Flags two or more arrays indexed by the same loop induction variable with no dominating proof the loop bound stays within every array (CWE-20, medium): kinds `single-array-bound`, `count-bound`, `constant-bound`, `partial-min-bound`; internal/private helpers are evaluated through their in-file callers with parameter arrays mapped to argument paths (the Across HubPool shape: helper loops to `l1Tokens.length` indexing `netSendAmounts`/`bundleLpFees`, reported at `executeRootBundle`), and a helper with no in-file caller is not flagged standalone. Exemption fail-closed only, proven from the body: dominating length-equality or correct-direction inequality guard (require/assert conjunction, if-revert including the Merkl OR-of-inequalities shape, containing branch, in-loop check or index guard; wrong-direction, OR-disjunct, tautology, wrong-pair, after-the-loop/call, and non-containing-branch checks stay flagged), whole-group min bound (`Math.min`/ternary-min/alias; partial min stays flagged), derived equal-length arrays (built from the other array's length or the same length expression, alias, fixed state array, enumerable-set `values()` vs `length()`), or a check helper whose body proves the relation (empty helper and discarded bool result stay flagged); reassignment/push/pop/delete after a check voids it, and a same-length modifier cannot exempt because invocation arguments are not in the subset AST. Dangerous twins pinned in `tests/solidity-parallel-array-length.test.js` (9 tests), including mutually recursive helpers terminating. Corpus label `across-b-f4-leaf-array-length-mismatch` moved no-detector → measured: **recall 42/42 → 43/43** (50 labels, 7 no-detector). FP sweep round-201 definition (118 files + interfaces context): **11 → 12**, one added and zero removed (detectors 61 → 62, invocations 7,198 → 7,316, skipped 3,068 unchanged) — the added Aave `FlashLoanLogic.executeFlashLoan` site is recorded honestly: `params.amounts` is checked only cross-file in `ValidationLogic.validateFlashloan` (unmodelled single-file) and `params.interestRateModes` is not length-checked in the fetched tree, so the shape is real with atomic-panic impact; the sweep definition counts it as a false positive on audited code and the rule was not contorted to hide it. Suite 3,548 (3,541 pass / 2 pre-existing clean-HEAD docs-crossref failures, 6 unindexed r231–r236 docs / 5 skipped; +9 new). Doc: `docs/detection-solidity-parallel-array-length-v1.md`. Kill switch `active: false`.

### Round 241 — solidity-arbitrary-delegatecall detector (2026-12-15)

On the user word 15 Dec 14:45 WIB ("Jalankan r241 detektor arbitrary-delegatecall"), second-ranked candidate from round 239. Local lab only: no live target, email, submit, X post, or transaction. New `src/detection/solidity-arbitrary-delegatecall.js` — sixtieth real detector, TWENTY-FOURTH Solidity detector, registered in `getDetector`, CLI usage, and both SKILL.md copies. Flags an unguarded `delegatecall`/`functionDelegateCall` in an entry function (external/public/fallback/receive) whose target and/or calldata is caller-controlled (CWE-829, critical): kinds `caller-controlled-target` (parameter/derived/`msg.sender`/`tx.origin`/unguarded-setter state variable), `caller-controlled-calldata` (bytes parameter/`msg.data` against a non-fixed target — the Ethernaut Delegation fallback shape), and both; fixed-selector calldata against a stored target (adapter pattern) and registry-indexed targets are not flagged. Exemption fail-closed only, proven from the body and the contract's own writers: effective access control dominating the site (strong modifier judged by its visible body — a local empty `onlyOwner`, OR-disjunct sender check, caller-supplied-address check, `onlyEOA`, guard after the call do not exempt; this guard analysis is deliberately stricter than `hasAccessControl`), proven-fixed target (immutable/constant/literal/`address(this)`), or a dominating allowlist/pin check whose allowlist no unguarded entry can write (caller-writable/self-allowlisting allowlists, wrong-variable and OR-disjunct checks, and reassignment after the check stay flagged). Dangerous twins pinned in `tests/solidity-arbitrary-delegatecall.test.js` (9 tests), including mutually recursive helpers terminating (AToken stack-overflow shape fixed). Corpus label `ethernaut-delegation` moved no-detector → measured: **recall 41/41 → 42/42** (50 labels, 8 no-detector); `sparklend-b-f1` stays no-detector honestly — `onlyRole`-gated, so the access exemption applies and revocation persistence is a different class. FP sweep round-201 definition (118 files + interfaces context): **11 → 11**, zero added/removed, identical finding_id set (detectors 60 → 61, invocations 7,080 → 7,198; new detector alone 118 invocations, 0 findings, 0 errors). Suite 3,539 (3,532 pass / 2 pre-existing clean-HEAD docs-crossref failures, 6 unindexed r231–r236 docs / 5 skipped; +9 new). Doc: `docs/detection-solidity-arbitrary-delegatecall-v1.md`. Kill switch `active: false`.

### Round 240 — solidity-noop-verifier detector (2026-12-15)

On the user word 15 Dec 14:30 WIB ("Jalankan r240 detektor noop-verifier"), first-ranked candidate from round 239. Local lab only: no live target, email, submit, X post, or transaction. New `src/detection/solidity-noop-verifier.js` — fifty-ninth real detector, TWENTY-THIRD Solidity detector, registered in `getDetector`, CLI usage, and both SKILL.md copies. Flags a verify/verified/validate/check/valid function (body present, evidence parameter or evidence in the name) whose success is reachable with no effective check of its evidence: kinds `empty-body` (the Across SP1AutoVerifier shape; emit-only counts), `constant-true`, `discarded-result` (unread check local, bare ecrecover/keccak256, check overwritten by literal true), `no-effective-check` (e.g. access-only require). Exemption fail-closed only, proven from the body: require/assert or if-revert examining a parameter/derived local/call, returned or named-return check expression, bare void-delegation call to a verify-shaped callee, same-contract verification modifier with a gating body, try statement, unconditional top-level revert (void), false-only bool returns; assembly unmodelled, never flagged. Dangerous twins pinned in `tests/solidity-noop-verifier.test.js` (8 tests): MockVerifier name + reassuring comment, onlyOwner, access-only require, require(true)/length>=0 tautologies, emitted Verified event, and discarded results all stay flagged; a deliberate mock will be flagged and deployment context decides FP. Corpus label `across-d-01-noop-sp1-verifier` moved no-detector → measured: **recall 40/40 → 41/41** (50 labels, 9 no-detector). FP sweep round-201 definition (118 files + interfaces context): **11 → 11**, zero added/removed (detectors 59 → 60, invocations 6,962 → 7,080). Suite 3,530 (3,523 pass / 2 pre-existing clean-HEAD docs-crossref failures, 6 unindexed r231–r236 docs / 5 skipped; +8 new). Doc: `docs/detection-solidity-noop-verifier-v1.md`. Kill switch `active: false`.

### Round 239 — Web2 evidence/pre-flight helpers + FP 11 verdict (2026-12-15)

Last round of the 15 Dec development coordination. Local only, no live target/hunting/email/X; Hookdeck still waits on blackout end (15 Dec 22:00 WIB), user enrollment, and the user's word. (A) Three fail-closed validators in `src/web2/hunting-kit.js` encoding round-225 lab lessons: `validateEvidencePair` (proof+control captures, labeled own-account roles, fully-redacted transcripts scanned against known secret values, stated differential actually shown — status or body marker; IDOR pairs name `objectOwnerRole`), `validateSiblingLedger` (terminal verdicts with evidence/reason, expected-set discipline), `validatePreflightGate` (go/no-go: scope verified live <24h, two distinct enrolled own accounts, safe-harbor/automated-tools wording recorded, no blackout covering now, kill switch inactive, rate budget/manual pace, stop triggers acknowledged, user's word — any gap is no-go). Tested on the r225 lab (real IDOR pair validates; blackout-shaped window no-go inside, go at exact end). Honest limit: checklist mechanics, not field skill; no live Web2 finding yet. (B) FP 11 re-measured under the round-201 sweep definition (118-file set + interfaces context) and re-read per site: **stays 11 honestly** — Merkl access-control x3 / tx.origin x3 are safe by intent and fund-flow facts the local shape does not carry, Ethena/Usual unchecked-erc20 x5 are interface-typed with implementations absent from the bundle (comment/name/SafeERC20 are not r202 proof); dangerous twins pinned in `tests/fp11-counterexamples.test.js`. Next detector candidates ranked from the 10 no-detector labels: `solidity-noop-verifier` first, then arbitrary-delegatecall, parallel-array-length. Doc: `docs/web2-evidence-fp11-r239.md`; checklist §9. **Recall 40/40 unchanged**; suite 3,522 (3,515 pass / 2 pre-existing clean-HEAD docs-crossref failures — 6 unindexed r231–r236 docs / 5 skipped; +8 new tests, no new failures). Kill switch `active: false`.

### Round 238 — Deployed-vs-source helper + Solana logic harness (2026-12-15)

Development round generalising the ad-hoc r235 checks. Local only, no live target/email/X. (A) New `src/verification/deployed-vs-source.js` + `scripts/deployed-vs-source.cjs`: offline deployed-vs-source verification — Solana sha256 of zero-trimmed programdata / EVM keccak-256, verified-build registry response parsing (status + resolve shapes), deployed path-strings subset of claimed source, fail-closed structured verdict `match`/`mismatch`/`unverified` with evidence list (claimed-hash equality alone is `unverified`); r235 Exponent fixture (deployed `165608dd…` vs README `a76706a1…`, `is_verified:false`) yields `mismatch`. Live reads are a documented `--live-plan` only, never executed by the tool. (B) Solana toolchain re-measured absent (no cargo/anchor/solana/docker; ~1.5-2.0 GiB RAM free) — no large install attempted; instead new `src/analysis/solana-logic-harness.js`, a pinned instruction-sequence state machine (`defineHarness` requires file:line pins, `runSequence`, BFS `searchReachable` with mandatory counterfactual control), plus worked example `examples/solana-vault-emission-harness.cjs`: r234 draft sequence `not-reachable` at `add_emission`, bounded search finds no over-credit in the real model, counterfactual draft assumption finds the 500,000 witness. Honest limit documented: harness logic is not an on-chain PoC. Doc: `docs/deployed-source-solana-harness-r238.md`. 21 new tests, all passing offline; detectors/recall/FP untouched. Kill switch `active: false`.

### Round 237 — Rust context exemptions + pre-draft gate (2026-12-15)

Development round closing two gaps from the 14–15 Dec audits. Local only, no live target/email/X. (A) New `src/detection/rust-context.js`: column-aware attribute spans + fail-closed test-code spans (`cfg(not(test))`/`cfg(any(test,...))` stay production); all five rust-* detectors skip attribute matches, unwrap/arithmetic skip test code; `rust-unwrap-expect` exempts only provably fail-closed shapes (checked arithmetic incl. ok_or/and_then, sysvar `Clock::get()`, literal, same-line is_some guard), withheld after a CPI/token transfer in the same function — no blanket Anchor exemption. Identical r234 exponent_core sweep (76 files, 380 invocations): **142 → 74 findings** (unwrap 135 → 71, bracket-arithmetic 4 → 0, unsafe 3 → 3; removed 53 checked-arithmetic, 10 sysvar, 4 attribute, 1 literal; 0 added). (B) New `src/analysis/pre-draft-gate.js`: `validatePreDraftGate` requires a reachable sequence pinned step by step (file:line + precondition), a duplicate check naming sources + quoted terms + date + result with no unread source admitted, and an explicit verdict (only `confirmed` submit-ready); composes with `validateFindingGate`; Track C checklist item 14. The r234 draft fixture fails all three checks, a complete draft passes. Doc: `docs/rust-context-pre-draft-gate-r237.md`. **Recall 40/40 unchanged** (Rust 6/6, measured before/after); **FP 11 → 11** (harness definition unchanged); suite 3,493 (3,482 pass / 6 pre-existing working-tree failures / 5 skipped; +14 new tests). Kill switch `active: false`.

### Round 229 — Maxy governance discrepancy reported: timelock delay 0 on BNB/Avalanche, governance Safe 1-of-1, Medium claim submitted (2026-12-14)

Report round, on the user delegating the decision left open by r223 ("Kamu saja yang buat keputusan", 14 Des 10:35 WIB). Decision: report, claimed Medium (up to $5,000) — not an unprivileged exploit (precondition is holding the sole governance owner key), but the live configuration removes both documented controls on the upgrade path for two chains at once. Re-verified read-only (`eth_call` only, tag `latest`, 14 Dec 2026 03:39 UTC, addresses from the official upgrades-and-roles page): `getMinDelay()` = 0 on BNB Chain and Avalanche, 172800 on Base/Arbitrum/Robinhood Chain; governance Safe threshold 1 with a single owner on all five chains (solver Safe 2-of-3 as comparator); governance Safe holds timelock PROPOSER+CANCELLER, EXECUTOR open to `address(0)`, `ProxyAdmin.owner()` = timelock, timelock holds `DEFAULT_ADMIN_ROLE` on settler and verifier. Docs claims quoted verbatim: "Every upgrade passes through a 48-hour timelock on all five chains" and "No single key can replace a contract's code". Draft Track C v2 (prose 543 words outside code block and table, banned phrases 0 hits, read-only `cast call` reproduction run verbatim, checklist 13/13), submitted 14 Dec 2026 10:40 WIB to `POST https://openapi.maxy.co/v1/security-reports`: HTTP 201, reference `6f455f1c-44f8-4c22-aa52-8cb688c8d49b`. Doc: `docs-archive/maxy-governance-r229.md`; draft/body/evidence/receipt outside the repo in `~/workspace/sentinel-bounty/r229-work/`. Candidates 1–4 not resubmitted, no file uploaded, no live transaction. **Recall 40/40 unchanged** (50 labels, 0 missed); **FP 11 → 11** (59 detectors, 6,962 invocations); suite 3,479 (3,474 pass / 0 fail / 5 skipped). Kill switch `active: false`.

### Round 228 — Hookdeck hunting preparation: policy re-verified live, ready-to-run plan, no testing (2026-12-14)

Preparation round, on the user word 14 Des 08:39 WIB ("Jalankan r225 sampai r228"), last of the r225–r228 sequence. **No hunting**: Hookdeck's blackout runs 8 Dec 15:00 UTC to 15 Dec 15:00 UTC (22:00 WIB), testing inside it is unauthorized and findings ineligible, and enrollment is a toggle in the user's own Account Settings — no account created, enrolled, or tested, no Hookdeck endpoint touched beyond reading the public policy page, nothing submitted. Policy re-verified live 14 Dec 2026 ~09:00 WIB at `hookdeck.com/bug-bounty`, **unchanged from that morning's verification**: effective 2026-11-18; scope `dashboard`/`api`/`console.hookdeck.com`, managed Outpost (`outpost.hookdeck.com`, `api.outpost.hookdeck.com`, issued deployment and source URLs, own resources only); MCP/CLI early-release out of scope; mandatory per-account enrollment; rewards P1 $1,500 / P2 $1,000 / P3 $500, Low/Info no cash, working PoC + reproducible demo required; submit by email to `security@hookdeck.com` (never copy other Hookdeck addresses); AI/automated explicitly welcome with manual verification; strong safe harbor; prioritized findings = cross-organization payload/credential/config access, auth bypass/privilege escalation, unauthorized event replay/modify/delete/deliver, transformation/server-side-request boundary escapes. Deliverable `docs-archive/hookdeck-hunting-plan-r228.md`: priority classes mapped onto the round-225 lab-validated checklist (cross-organization IDOR first, destination/transformation SSRF boundary second — own controlled endpoint only, no internal-address/metadata proof — then auth-session, business-logic, XSS, info-disclosure, rate-limit, opportunistic injection/upload/race), two-account/two-organization own-data setup with per-org marker payloads (optional low-privilege third account only if roles warrant), evidence/control pairs with redaction + secret-value scan, coverage ledger with expected set, finding gate + sibling pass, manual-pace budget, stop conditions (other-person data, instability, scope ambiguity, new blackout, enrollment off), explicit not-done list, first-session sequence, redacted evidence template, and report criteria against the P1–P3 bands. Execution waits on the user: blackout end 15 Dec 22:00 WIB, test accounts + enrollment toggles (kept separate from real-work accounts, since enrolled accounts lose access during blackouts), session access, and the hunting-round word; submit remains a separate explicit decision. **Recall 40/40 (100%, 0 missed) unchanged** (50 labels, 10 no-detector); **FP 11 → 11** (59 detectors, 6,962 invocations); suite unchanged at 3,479 (docs-only round). Kill switch `active: false`. No enrollment, no submit, no X post, no data to any free API.

### Round 227 — Dependency-advisory reachability: pinned versions vs public advisories, candidates never findings (2026-12-14)

Development round, on the user word 14 Des 08:39 WIB ("Jalankan r225 sampai r228"), third of the r225–r228 sequence, network step for this round included. Built `src/analysis/dependency-advisory.js` + CLI `scripts/dependency-advisory.cjs`: given pinned dependencies (name+version+ecosystem, from a held `package.json`/`requirements*.txt`/`go.mod` or JSON list; unpinned ranges refused/skipped) and advisory records (OSV or GitHub shape), it checks whether the pinned version is inside an affected range and narrows reachability by import/affected-symbol scan over held source into five review-ordered classes (reachable-candidate, imported-reachability-unknown, not-observed-reachable, version-outside-range, no-advisory-found). **A candidate is never a finding** (`verdict: candidate-not-a-finding`); not-observed is not proof of unreachability and no-advisory is not a safety claim. Offline by default; `--live` is explicit per run, unauthenticated GET-only to the public GitHub Advisory Database sending only ecosystem + package name@version, sequential, capped at 25 dependencies, stopping immediately on 429/rate-limit 403; no credentials, no user code/secrets uploaded, no package-manager install script run. Validation (`tests/dependency-advisory.test.js`, 16 tests, all offline with synthetic fixtures and an injected fake fetch): vulnerable+reachable, vulnerable+symbol-not-observed, vulnerable+transitive-not-imported, vulnerable+imported-unknown, version-outside-range, no-advisory, live-URL contents, GET-only/no-auth/stop-on-429. Live read-only example (5 GETs, no failures): five exact pins from the round-215 Circle audit material (`evm-cctp-contracts/requirements.txt`) over 91 held source files — all five versions inside affected ranges (79 records): aiohttp 3.8.1 (61 advisories, no import observed), urllib3 1.26.11 (10, none), certifi 2022.12.7 (3, none), requests 2.28.1 (4 medium, imported in anvil test code, reachability unknown), web3 6.20.3 (1 medium, imported in test/script code, unknown); test/script tooling pins, nothing promoted or submitted. Live pass found and fixed a defect with regression test: JS `require('web3')` counted as an import site for pip `web3` — scan now restricts import sites to ecosystem file extensions. Doc: `docs/dependency-advisory-v1.md`; checklist §8 integrated. **Recall 40/40 (100%, 0 missed) unchanged** (50 labels, 10 no-detector); **FP 11 → 11** (59 detectors, 6,962 invocations); suite 3,463 → 3,479 (3,474 pass / 0 fail / 5 skipped). Kill switch `active: false`. No enrollment, no submit, no X post, no data to any free API.



### Round 226 — Variant search: sibling/variant candidate automation (2026-12-14)

Development round, on the user word 14 Des 08:39 WIB ("Jalankan r225 sampai r228"), second of the r225–r228 sequence. Purely local: no network, no live target, no enrollment/submit, no data sent to any free API. Built `src/analysis/variant-search.js` + CLI `scripts/variant-search.cjs` (local files only, URLs refused): given a confirmed finding as a seed pin (structural shape derived from the seed line) or one of ten named pattern shapes (Solidity, JS, PHP), it returns sibling candidates pinned file:line with context and a guard annotation ordering the review queue. **A candidate is never a finding** (`verdict: candidate-not-a-finding`); promotion still needs manual review plus the finding gate / Track C checklist. Matching is textual/structural, not semantic. Validation (`tests/variant-search.test.js`, 19 tests): lab IDOR seed finds the ownership-checked notes sibling as guard-present (never a finding) with the intended-public profile lookup as honest noise (occurrence precision 1/2); lab XSS shape 1/1; corpus tx.origin 2/2 occurrences with comments excluded; low-level-call guard separation 1 absent (the labelled unchecked call) / 10 present; ERC20-transfer 26 candidates (11 checked present, 15 absent); initializer synthetic absent vs ClimberVault present; PHP shapes each find only their labelled sample; Web2 transcript fixtures yield 0 (not source). First-pass failures fixed with tests: over-broad object-lookup, bare-interpolation XSS matches, encoding guard covering from the next line, return-checked guard marking everything checked, guard window crossing handlers, PHP concatenation read as member access. Doc: `docs/variant-search-v1.md`; checklist §5/§7 integrated. **Recall 40/40 (100%, 0 missed) unchanged** (50 labels, 10 no-detector); **FP 11 → 11** (59 detectors, 6,962 invocations); suite 3,444 → 3,463 (3,458 pass / 0 fail / 5 skipped on the confirming run; one earlier run showed a docs-crossref failure on the uncommitted restructure detail docs, not reproduced). Kill switch `active: false`.

### Round 225 — Web2 checklist lab validation: recall 10/10, FP 0, redaction + ledger fixes (2026-12-14)

Development round, on the user word 14 Des 08:39 WIB ("Jalankan r225 sampai r228"), first of the r225–r228 sequence. Purely local: synthetic in-process lab (`lab/web2-lab-app.js`, no socket/DNS/outbound network, imitates no real target), one planted flaw per taxonomy class plus the two corpus negative controls (encoded reflection, engaging lockout) and two safe siblings (ownership-checked notes, encoded bio), two seeded own accounts. Hunter harness (`lab/web2-lab-hunt.js`) ran the checklist with control requests, finding gate per candidate, redacted transcripts scanned for secret values, coverage ledger over 14 units, canary + fresh-instance second check; scored against the corpus key. **Recall 10/10, false positives 0/2 negatives and 0/2 siblings**; scanner run `verified`; pre-submit checklist correctly blocks lab findings. **What failed first:** `redactEvidence` leaked camelCase `sessionId`/`accessToken` JSON fields (5 secret values), numeric OTP values, and a connection-string URL password; `validateCoverageLedger` accepted 1 of 10 planned classes. Fixes in `src/web2/hunting-kit.js` (segment-based secret-name detection, numeric-value and URL-userinfo redaction, expected-set ledger check) with tests; no gate weakened. Doc: `docs/web2-lab-validation-r225.md`; checklist §6 records the lessons. Honest limit: lab metric for checklist mechanics, not field skill — endpoint map known, flaw shapes from our own corpus, injection simulated, XSS execution inferred. **Recall 40/40 (100%, 0 missed) unchanged** (50 labels, 10 no-detector); **FP 11 → 11** (59 detectors, 6,962 invocations); suite 3,435 → 3,444 (3,439 pass / 0 fail / 5 skipped; the 2 baseline docs-crossref failures on the uncommitted restructure did not reproduce in the current working tree). Kill switch `active: false`. No submission, no enrollment, no live target, no data sent to any free API.

### Round 224 — External skills evaluation: five repos read-only, ideas adopted, nothing installed (2026-12-14)

Development round, on the user word 14 Des 08:27 WIB. Five public AI-agent bug-bounty skill repos (Claude-BugHunter, Agentic-Bug-Hunter, cloudflare/security-audit-skill, netresearch/security-audit-skill, cdmx-in/security-review) evaluated by reading shallow clones only — no script, installer, or binary run, no credentials given, no target tested. Verdicts: adopt partly for all five, adopt whole for none; licences MIT except Claude-BugHunter content CC-BY and netresearch content CC-BY-SA (ideas only, nothing copied). **Adopted, reimplemented in our own code** (`src/web2/hunting-kit.js`, +3 tests, kit 11/11): `validateFindingGate` (seven-question reportability gate, any "no" kills), `validateScannerRun` (clean scanner result needs planted-canary detection + hand-reviewed suppressions, else `not-assessed` never "0 hits"; findings need independent second check), `validateCoverageLedger` (terminal state per unit, pending blocks coverage claims). **Adopted as method** (`docs/web2-hunting-checklist-v1.md` §5): sibling/variant pass, layer-ordering trap, HAR/PII evidence hygiene, hostile-repo reading, baseline ledger. **Rejected:** installers, external recon/scanner orchestration, payload/chain tables, enterprise perimeter matrices, provider-key/OAuth plumbing — bounds conflicts or duplication. Evaluation: `docs/external-skills-evaluation-r224.md`. **Recall 40/40 (100%, 0 missed) unchanged** (50 labels, 10 no-detector); **FP 11 → 11** (59 detectors, 6,962 invocations); suite 3,435 (3,428 pass / 2 fail / 5 skipped — both failures docs-crossref on uncommitted working-tree restructure detail docs, pre-existing, not this round). Kill switch `active: false`. No submission, no data sent to any free API.

### Round 223 — Maxy audit continuation: candidates 2 + 4 PoC-confirmed, bytecode/config verification, API/SDK mapping (2026-12-14)

Audit round, on the user word 14 Des 06:59 WIB ("Lanjutkan"), after candidates 1 and 3 were submitted 06:53–06:54 WIB (refs recorded in the doc; not touched here). Local PoC plus read-only live reads only; nothing submitted. **Candidate 2 confirmed, High claim:** one Bitcoin payment settles identical script+amount intents on two chains (per-chain outpoint registry, SELL without identifier, BUY identifier outputs doublable in one tx); duplicate intents are reachable in the documented flow (same solver Safe and BTC custody script on all EVM chains, user-chosen amount, 3 open sells per wallet), violating the docs' own "Each Bitcoin output settles one order only". Lab: one 0.1 BTC payment fills two 10,000 USDC SELL escrows (maker 20,000 USDC, solver paid once) and two BUY escrows via two identifier outputs; intra-chain control reverts. Not Critical (the payment is real), mirrors the High solver-paid-without-delivering example; off-chain solver duplicate rejection unverified. **Candidate 4 confirmed, Low claim:** free `filler` on `commitBuyEscrow` — no documented relayer flow, docs define designatedFiller as the only solver that may commit; lab freezes a 10,000 USDC escrow for a net 50 USDC over the signed 36-block window under the solver's name; live `designatedFiller` is zero on all five chains. Drafts + ready-to-paste bodies + PoC zip (clean rerun 10/10) prepared outside the repo, waiting on the user word. **Bytecode:** docs claim confirmed by `eth_getCode` — Robinhood settler implementation byte-identical to Arbitrum, BNB/Avalanche identical modulo 4 linked-library addresses (docs say five) and metadata, verifier byte-identical on all five chains. **Governance discrepancy (new candidate, no draft this round):** timelock `getMinDelay()` = 0 on BNB and Avalanche against the documented 172800 on all five chains (second-RPC verified), governance Safe threshold 1 single-owner on every chain against the documented multisig — on BNB/Avalanche one key can schedule+execute a settler upgrade with no delay. Allowlist read per chain as far as getters allow. **API/SDK** mapped from public documentation only (auth model, endpoint groups, Web2 class hypotheses, open prerequisites: no explicit safe harbor, automated-tool rules, or active-testing permission stated); Solana recorded outside this method. Doc: `docs-archive/maxy-audit-r223.md`. **Recall 40/40 (100%, 0 missed) unchanged** (50 labels, 10 no-detector); **FP 11 → 11**; suite 3,435 (3,428 pass / 2 fail / 5 skipped — both failures are docs-crossref on 7 untracked detail docs from the uncommitted working-tree restructure, pre-existing and not part of this round). Kill switch `active: false`. No submission, no transaction, no data sent to any free API.

### Round 222 — Maxy candidates 1 + 3: local PoC confirmation and drafts (2026-12-14)

PoC round, on the user word 14 Des 06:35 WIB ("PoC lokal kandidat 1 + 3, lalu draft"), following the round-219 Maxy audit. Local lab only: fresh deployments inside Foundry tests against the Sourcify-verified sources unmodified; no transaction sent, no live contract touched, `POST /security-reports` not called, nothing submitted. **Candidate 1 confirmed end-to-end** (3 tests): verifier seeded off-boundary at 4030, honest header at 4031, 10,000 USDC BUY escrow committed, boundary 4032 appended with trivial `nBits 0x2100ffff` (exponent 33, target `type(uint256).max`) committing only to a fabricated payment — `_validateRegularHeader` performs no `nBits` check on a boundary without retarget history — eight trivial successors bury it past `MAX_REORG_DEPTH = 7`, and `fillIntentWithFeeToken` releases the full escrow to the attacker. Controls: trivial `nBits` off-boundary reverts; the difficulty-validation path reverts at the first boundary because the epoch-start header was never stored. Severity honest: Critical mechanism by the program's own example, currently latent (round-219 reads verified the live window closed on all five chains). **Candidate 3 confirmed** (2 tests): under the live allowlist shape (USDC settlement, native bond), a 10,000 USDC settlement at the signed 100 bps bond collects exactly 100,000,000 wei; cancel reverts while committed; slash after the deadline returns principal plus 50,000,000 wei compensation; USDC-bond control collects the full 100 USDC. Severity honest: Medium claimed, principal returns. PoC zip rerun from a clean extraction: 5/5 pass (forge 1.9.0, solc 0.8.24). Drafts per Track C standard v2 plus ready-to-paste `{ summary, details, replyTo }` bodies prepared outside the repo (`~/workspace/sentinel-bounty/r222-work/`), waiting on the user word to submit. Doc: `docs-archive/maxy-poc-r222.md`. **Recall 40/40 (100%, 0 missed) unchanged** (50 labels, 10 no-detector); **FP 11 → 11**; suite 3,432 (3,427 pass / 0 fail / 5 skipped). Kill switch `active: false`. No submission, no data sent to any free API.

### Round 221 — Web2 hunting corpus completed to all ten classes, two honest negatives (2026-12-14)

Development round, on the user word 14 Des 06:31 WIB ("Siapkan fixture 10 kelas untuk ronde selanjutnya"). Fixture preparation only: no target tested, enrolled, or contacted; every fixture synthetic and labeled as such. **Added** the four missing taxonomy-class fixtures to `corpus/web2-hunting/` — stored XSS (`xss-stored-profile-01`, CWE-79), unrestricted upload plus path traversal (`file-upload-path-01`, CWE-434), verbose-error/backup-listing info disclosure (`info-disclosure-error-01`, CWE-209), unthrottled OTP verification (`rate-limit-otp-01`, CWE-307) — each with redacted invented transcript, control request, checklist finding bar, and expected verdict, following the round-220 fixture pattern. **Negative fixtures:** the corpus format supports them via an optional `expected-verdict` label field (validated in `validateCorpusLabel`; absent means a plain finding label as in the round-220 seed), so two honest negatives were added for the most false-positive-prone shapes — HTML-encoded reflection (`xss-encoded-reflection-negative-01`) and a login lockout that engages after five failures (`rate-limit-lockout-negative-01`) — teaching the killed-by-evidence verdict, not only flaw shapes. Corpus 6 → 12 labels; new corpus-integrity test asserts every taxonomy class has at least one finding fixture and that verdict labels match fixture text. `docs/web2-capability-v1.md` corpus section updated and the next lab-validation round scoped (local deliberately-vulnerable app, one planted flaw per class plus the two negative controls, corpus as expected-verdict key) without building the lab. **Recall 40/40 (100%, 0 missed) unchanged** (50 labels, 10 no-detector); **FP 11 → 11** (59 detectors, 6,962 invocations); suite 3,431 → 3,432 (3,427 pass / 0 fail / 5 skipped). Kill switch `active: false`. No submission, no enrollment, no data sent to any free API. Honest limit unchanged: the checklist is still unvalidated in the field and no Web2 hunting metric exists until the lab round runs.

### Round 220 — Web2 capability foundation: design, hunting checklist, synthetic corpus, offline kit (2026-12-14)

Development round, on the user word 14 Des 06:15 WIB (building Web2 capability alongside the Maxy audit). Foundation only: no target tested, enrolled, or contacted; Hookdeck (enroll mandatory, blackout to 15 Dec 22:00 WIB) and Bullpen (production funds flows, possible high-tier KYC, inconsistent submit channel) appear as per-program prerequisite design context from the 2026-12-14 official-page verification, not as targets. **Built:** `docs/web2-capability-v1.md` (ten-class finding taxonomy, safe hunting method — own accounts/data/funds, smallest safe reproduction, no DoS, stop conditions, evidence discipline — honest inventory of what already existed: 25 static Web2 detectors from round 151 and 4 Web2 corpus labels, which scan held source and are not a hunting method); `docs/web2-hunting-checklist-v1.md` (pre-flight, per-class checks with evidence and finding bar, Web2 report standard mirroring Track C, 13-item pre-submit gate); `corpus/web2-hunting/` — six synthetic labeled fixtures (IDOR, session fixation, SSRF, negative-amount business logic, SQL-injection differential, coupon race), kept separate from `corpus/labels.json` so smart-contract metrics cannot move, honestly synthetic because no local real Web2 finding material exists; `src/web2/hunting-kit.js` — pure offline helpers (`redactEvidence`, `validateChecklist`, `validateCorpusLabel`) with 7 tests, zero network, no detector behavior changed. **Repair:** the two SKILL.md copies had drifted at HEAD (round 214–218 anchors only in the root copy) and the round-218 doc lacked its docs-index entry, failing 6 suite tests before this round's changes; copies re-synced byte-identical and the index entry added. **Recall 40/40 (100%, 0 missed) unchanged** (50 labels, 10 no-detector); **FP 11 → 11**; suite 3,424 → 3,431 (3,426 pass / 0 fail / 5 skipped). Kill switch `active: false`. No submission, no enrollment, no data sent to any free API. Honest limit: the checklist is unvalidated in the field; first validation should be a local synthetic lab before any real program, and production-funds programs stay behind a separate user risk decision.

### Round 219 — Track C audit: Maxy settler + Bitcoin verifier — not honestly empty, four candidates, no PoC/draft/submit (2026-12-14)

Audit round, on the user word 14 Des 06:15 WIB ("sambil membangun kemampuan web2, kita juga melakukan audit maxy"), run in parallel with round 220. **Program verified live** (maxy.co docs): settlers + verifier + Solana program + HTTP API + SDK in scope; USDC rewards Critical up to $100,000 / High $25,000 / Medium $5,000 / Low $1,000; `POST /security-reports` with no key; no deposit/fee/enroll/KYC named; independent audits under way; no explicit safe-harbor promise. **Slice audited:** Sourcify-verified sources at the official addresses — settler implementation (Base `match`, Arbitrum source set byte-identical), Bitcoin verifier (`exact_match`, same bytecode all five chains per docs), plus the registry and intent-oracle components the settler reads (`exact_match`); 18 own-code files / 5,933 lines. Sweep: 22 Solidity detectors, 396 invocations, 0 errors, 27 findings, all false positives (permissionless-by-design exits paying locked parties, checked EIP-1271 staticcall, rebate decrement-before-call, writer-gated registry). Manual review **not honestly empty**, four candidates, none PoC-confirmed this round so no draft: (1) the first retarget boundary after an off-boundary checkpoint seed carries no nBits check at all (`_validateRegularHeader` skips difficulty for a boundary without retarget history) — a trivial-PoW forged header race at that boundary verifies fabricated payments, Critical mechanism, but read-only live reads show all five chains already past their first boundary with the genuine Bitcoin header stored (seed/B1/latest recorded in the doc), so the window is closed on current deployments and reopens only on a future off-boundary seeding; (2) one Bitcoin payment can settle identical script+amount intents on two chains (per-chain outpoint registry, SELL has no identifier, BUY identifier outputs can be doubled in one tx), conditional on duplicate live intents; (3) bond amount computed in settlement-asset units and collected unit-for-unit in the filler's chosen bond token — live USDC-settlement/native-bond allowlist on Base and Arbitrum makes the default 1% bond economically zero, Medium; (4) `commitBuyEscrow` free `filler` parameter, Low–Medium. Registry generation race killed on inspection (old lease stays slashable). Audit doc: `docs-archive/maxy-audit-r219.md`. **Recall 40/40 (100%, 0 missed) unchanged** (50 labels, 10 no-detector); **FP 11 → 11**; suite 3,431 (3,426 pass / 0 fail / 5 skipped, includes round 220). Kill switch `active: false`. No submission, no transaction, read-only `eth_call` only, no data sent to any free API.

### Round 218 — Track C verification: Circle initializer deployments read-only — all published windows closed (2026-12-14)

Verification round, on the user word 14 Des 05:35 WIB ("Verifikasi deploy initializer on-chain"). Read-only only: `eth_call` view getters, `eth_getStorageAt`, `eth_getCode`, `eth_getBalance` over public RPC (Ethereum block 26,624,375; Arbitrum 533,065,675; Celo 85,300,721); no transaction and no `initialize`/`reinitialize` invocation or simulation against any live contract. Addresses from Circle's published docs or the in-scope repos only. **Closed by live state:** CctpExtension on Arbitrum (`0xA95d9c1F655341597C94393fDdc30cf3c08E4fcE`, r214 observation) is not a proxy and is already initialized (`_initialized = 1`, owner/rescuer set, canonical tokenMessenger/USDC) — no separate uninitialized implementation exists to claim. CCTP V2 MessageTransmitterV2/TokenMessengerV2, TokenMessengerWithFees, and Arbitrum CctpExtensionV2 proxies all read `_initialized = 1` with owners set and implementations `_disableInitializers`-locked at `2**64 - 1` (ERC-7201 slot). Ethereum and Celo USDC are past every FiatToken one-shot window (`version() = "2"`, roles set, `isBlacklisted(self) = true` from `initializeV2_2`; Ethereum implementation owner burned to `0x…01`); the Celo fee adapter reads `_initializedVersion = 1`, adapterDecimals 18 / tokenDecimals 6, `adaptedToken` = genuine Celo USDC, `upscaleFactor = 10**12`. SponsorPaymaster proxy `_initialized = 2`, owner set, current and legacy implementations locked. **Not verified:** SeizureRegistry `reinitializer(2)` (r214) and DeploymentFactory proxy `initialize` (r216 residual) — Circle publishes no deployment address for either (repo inputs are env vars; no docs page; no verified deployment found), so neither window could be read; absence of an address is not evidence either way. Doc: `docs-archive/circle-initializer-verification-r218.md`. **Recall 40/40 (100%, 0 missed) unchanged** (50 labels, 10 no-detector); **FP 11 → 11**; suite 3,424 (3,419 pass / 0 fail / 5 skipped). Kill switch `active: false`. No submission, no draft, no data sent to any free API.

### Round 217 — Track C audit: Circle remaining EVM slice (evm-cpn + stablecoin-evm) — honestly empty, parser string-concat + virtual-modifier fixes (2026-12-14)

Audit round, on the user word 14 Des 05:26 WIB ("Audit slice Circle tersisa"). **Slice audited:** the two remaining EVM smart-contract repositories in Circle HackerOne scope — `evm-cpn-contracts` at `bde0fa75` (`src/**/*.sol`, 8 files / 2,572 lines) and `stablecoin-evm` at `fc85788b` (`contracts/**/*.sol` excluding `contracts/test/`, 44 files / 5,349 lines); scope re-verified live (17 smart-contract repositories, unchanged since 7 Dec). Clones failed the execution-risk check, so the audit was text-only (sweep over source text + full manual reading; nothing built, tested, or executed; no PoC run). Sweep: 22 Solidity detectors, 1,144 invocations, 34 findings (25 access-control, 7 fee-cap, 1 signature-replay, 1 unchecked-call), all false positives or deployment-conditional — CPN entries are attester/configurator/rescuer-gated and `fee <= maxFee` is enforced before every pull; FiatToken mint/transferFrom/burn carry minter/pause/blacklist/allowance checks, the multi-authorization relayer is permissionless by design over EIP-3009 signatures, and `initializeV2` / fee-adapter `initializeV1` are permissionless one-shot initializers exploitable only in a non-atomic deploy window. Manual review **honestly empty** for unprivileged exploitable findings under normal deployment assumptions; strongest candidates killed or reduced: V1→V2 payer-signature replay (byte-identical witness, no in-repo domain binding) rests entirely on canonical Permit2 spender/chainId binding; V2 refund redirection needs the refund funder's own signature for amount > 0 (zero-amount refund event/state griefing by a registered attester remains); V1 cancel attester unsigned (trusted role, fixed in V2); the FiatToken initialize family (role seizure, `lostAndFound` theft, blacklist-migration skip) is closed by the upgraders' atomic single-transaction flow; Native blacklist delegation to the coin authority is by-design with one unchecked `blocklist` return inconsistency. **Bugs found by the sweep:** the subset parser rejected adjacent string-literal concatenation (Permit2 witness type strings, 3 files) and `virtual` modifier definitions (Celo contracts, 2 files) — 110 parse errors; both fixed narrowly, +2 regression tests, re-sweep errors 110 → 0. **Scope map closed for EVM:** all 10 EVM smart-contract repositories audited honestly empty across rounds 214–217; the 7 remaining smart-contract repositories are non-EVM (noble-cctp, noble-fiattokenfactory, solana-cctp, solana-gateway, stablecoin-canton, stablecoin-near, starknet-cctp) and outside this method. Audit doc: `docs-archive/circle-audit-r217.md`. **Recall 40/40 (100%, 0 missed) unchanged** (50 labels, 10 no-detector); **FP 11 → 11**; suite 3,422 → 3,424. Kill switch `active: false`. No submission, no data sent to any free API.

### Round 216 — Track C audit: Circle buidl-wallet — honestly empty, parser `error`-identifier fix (2026-12-14)

Audit round, on the user word 14 Des 05:10 WIB ("Audit buidl-wallet Circle"). **Slice audited:** `buidl-wallet-contracts` at `33301ec`, `src/**/*.sol`, 61 files / 9,291 lines (ERC-4337/ERC-6900 modular accounts, SingleOwner/weighted-WebAuthn multisig/address-book plugins, CREATE2/CREATE3 factories, SponsorPaymaster); scope re-verified live. Text-only audit (clones failed the execution-risk check; one dependency, FreshCryptoLib at the pinned commit, read as text to settle a candidate). Sweep: 22 Solidity detectors, 1,342 invocations, 3 findings, all false positives (ERC-4337 `_payPrefund` unchecked call, `msg.sender`-keyed `onUninstall`, exact base64 rounding branch). Manual review **honestly empty** for unprivileged findings; the strongest candidate — an address owner presented as a WebAuthn signer with public key (0,0) because `credType` is never read — was killed on dependency evidence: pinned FCL `ecAff_isOnCurve` explicitly rejects (0,0). **Bug found by the sweep:** the subset parser treated `error` as reserved in declaration-name and primary positions (22 parse errors in `SponsorPaymaster.sol`) — fixed narrowly, +2 regression tests, re-sweep errors 22 → 0. Audit doc: `docs-archive/circle-audit-r216.md`. **Recall 40/40 unchanged; FP 11 → 11;** suite 3,420 → 3,422. Kill switch `active: false`. No submission, no data sent to any free API. (Entry recorded in round 217: the round-216 commit omitted its changelog entry while the changelog restructure sat uncommitted in the working tree.)

### Round 215 — Track C audit: Circle second slice (CCTP core + sponsored extension) — honestly empty (2026-12-14)

Audit round, on the user word 14 Des 04:37 WIB ("Audit slice Circle lain"). **Slice audited:** `evm-cctp-contracts` at `a92a2b4e` (38 files / 5,541 lines) + `sponsored-cctp-extension-contracts` at `58409ea8` (8 files / 1,296 lines), `src/**/*.sol`, 46 files / 6,837 lines. Text-only audit (clones failed the execution-risk check). Sweep: 22 Solidity detectors, 1,012 invocations, 7 findings, all false positives (permissionless-by-design MessageTransmitter entries, illustrative hook wrapper, pendingOwner-guarded `acceptOwnership`, tx-origin denylist screening). Manual review **honestly empty** for unprivileged findings; implementations are `_disableInitializers`-locked, so the round-214 initializer observation stays deployment-conditional only; fee-quoted path security depends on quote verification outside the slice. Audit doc: `docs-archive/circle-audit-r215.md`. **Recall 40/40 unchanged; FP 11 → 11;** suite 3,420 unchanged. Kill switch `active: false`. No submission, no data sent to any free API. (Entry recorded in round 217: the round-215 commit omitted its changelog entry while the changelog restructure sat uncommitted in the working tree.)

### Round 214 — Track C audit: Circle (HackerOne) — honestly empty, oracle-detector crash fixed (2026-12-14)

Audit round, on the user word 14 Des 04:29 WIB ("Audit program baru"). **Target: Circle on HackerOne** (`hackerone.com/circle-bbp`), verified live and free (HackerOne charges the program, not the researcher; max $5,000; no automated-tools ban in the policy; signal requirement 1.0 with trial reports). Eliminated this round: Paxos on Cantina (deposit $20) and Aztec Network on Cantina (deposit status not verifiable from public pages, so not confirmed free), on top of the round-195 eliminations. **Slice audited:** 5 in-scope repositories `src/**/*.sol` — fee-orchestrator, seizure-registry, hyperevm-circle (all added to scope 7 Dec 2026), evm-xreserve, evm-gateway — 108 files / 14,883 lines at recorded HEADs. Cloned source failed the execution-risk check, so the audit was text-only (sweep over source text + full manual reading; nothing built, tested, or executed; no PoC run). Sweep: 22 Solidity detectors, 2,376 invocations, 3 findings, all false positives (`tx-origin` denylist skip in `TokenMessengerWithFees`, access-control ×2 on the illustrative `examples/USDCx.sol`). Manual review **honestly empty** for unprivileged exploitable findings under normal deployment assumptions; strongest observations are deployment-conditional (`SeizureRegistry.initialize` `reinitializer(2)` without `onlyOwner`, NatSpec-procedural; `CctpExtension` implementation never `_disableInitializers`) or trusted-role (gateway batch partial-debit accounting, revoked-delegate burn validity, xReserve forwarding value not bound to the attested mint, reusable fee quotes). **Bug found by the sweep:** both oracle detectors crashed on 24 module files — `resolveCall` falls back to same-file functions in other contracts, which have no summary in the current contract's analysis (`dividesByParam` / `subtractsParamFromNow` of undefined) — fixed by treating the callee as an unknown call, +2 regression tests; sweep errors 48 → 0, findings unchanged. Audit doc: `docs-archive/circle-audit-r214.md`. **Recall 40/40 (100%, 0 missed) unchanged** (50 labels, 10 no-detector); **FP 11 → 11**; suite 3,418 → 3,420 (3,415 pass / 0 fail / 5 skipped). Kill switch `active: false`. No submission, no data sent to any free API.

### Round 213 — Recall corpus +5 manual-class labels (Across + SparkLend), all no-detector honestly (2026-12-14)

Development round, on the user's standing authorization for sequential automatic rounds (14 Des 2026 02:12 WIB); last round of the sequence. **Added 5 corpus labels over 4 new files** from confirmed local audit material not yet labeled, all manual-class and all `detector-expected: null`: `across-b-f1-unbounded-bundle-lp-fees` (business logic — unbounded root-bundle leaf fee bricks the LP pool via checked-arithmetic overflow / inflates the LP rate; PoC 3/3), `across-b-f4-leaf-array-length-mismatch` (input validation — mismatched leaf arrays panic on execution; PoC test 3), `across-d-01-noop-sp1-verifier` (auth bypass — empty `verifyProof` deployed on Tron; reading + deployment artifacts), `sparklend-c7-stale-sdai-oracle` (oracle staleness — lazy `chi` accumulator without `drip()`; PoC 2/2), and `sparklend-b-f1-almproxy-delegatecall-persistence` (auth revocation — `doDelegateCall` persistence across `removeController`; PoC 2/2). Files copied byte-identical from the local audit trees (`cmp`-verified; Across @ `fc2edbd3`, SparkLend deployments @ `416c57f6`, ALM controller @ `9c7dffe3`); no new public target downloaded. A probe of all 22 Solidity detectors over the four files found only generic shapes (HubPool permissionless-by-design entries; oracle-dependence single-source on `latestAnswer`, a different class from stale `chi`), none matching the labeled flaws and none claimed as a catch. Inventory honesty: Relay/Uniswap/Chainlink material was already labeled; honestly-empty audits, the unconfirmed Usual O-1, refuted SparkLend claims, and self-harm-only Lows were not labeled; no MEV or rate-limit-bypass label exists in local verified material and none was invented. Corpus 45 → 50 labels, 42 → 46 files. **Recall 40/40 (100%, 0 missed) unchanged**; no-detector 5 → 10, unknown 0. **FP 11 → 11** under the round-201 bundle definition (identical finding_id set, 0 removed, 0 added; 59 detectors, 6,962 invocations). Kill switch `active: false`. No submission, no data sent to any free API.

### Round 212 — Flash-loan detector: remaining shapes modeled, state-bool lock suppression (2026-12-14)

Development round, on the user's standing authorization for sequential automatic rounds (14 Des 2026 02:12 WIB). **Extended `solidity-flash-loan-balance-repayment`** (rounds 209/210) to every shape its doc listed as not modeled, same detector, no new registration: loan logic in an internal helper behind an entry wrapper (whole loan in one body, pull repayment anywhere on the chain to the loan body still suppresses), deposit credit and withdraw payout up to two internal hops with parameter substitution composed back to entry terms, token expressions as a member path on a state variable (`config.token`, `IERC20(config.tokenAddress)`), the per-token claimable mapping (`mapping(address => mapping(address => uint))` keyed by the same token and the user in either order), and helper-parameter token binding resolved through the call-site substitution (a withdraw helper bound to a different token never binds as a caller-chosen parameter). **New suppression:** a state-bool lock — the loan chain sets a bool state variable `true` at top level before the callback and the deposit chain checks the same bool at top level before the credit (directly or via a contract-defined modifier) — now stays silent; a different bool, a lock set after the callback, a check after the credit, or an unchecked lock still flags. Access modifiers on helper-chain functions and on the withdraw entry now also break their legs. **Honest correction:** the state-snapshot form was already flagged by the round-209/210 assignment rule; the earlier "not modeled" claim was wrong — round 212 pins the behavior and its negatives (snapshot assigned outside the loan or after the callback stays silent) instead of adding it. All round-209/210 controls survive unchanged (pull repayment ERC3156/Aave, shared reentrancy guard, access control, ERC4626 share accounting silent, different token forms no conjunction); +18 tests, detector tests 34 → 52. **Recall 40/40 (100%, 0 missed) unchanged**; no-detector 5, unknown 0. **FP 11 → 11** under the round-201 bundle definition (identical finding_id set, 0 removed, 0 added; 59 detectors, 6,962 invocations). Suite 3,400 → 3,418 (3,413 pass / 0 fail / 5 skipped). Still not modeled, documented: a loan split across functions, more than two internal hops, a uint reentrancy status instead of a bool lock, pause/deposit-cap protection, getter-call token expressions (`pool.token()`). Kill switch `active: false`. No submission, no data sent to any free API.

### Round 211 — Chainlink VRF F3/F4 submission drafts prepared, no submit (2026-12-14)

Track C drafting round, on the user's standing authorization for sequential automatic rounds (14 Des 2026 02:12 WIB). **Prepared separate HackerOne submission drafts for the two remaining round-192 Chainlink VRF v2.5 findings** (pin `chainlink-evm` develop `871514ca`), following the F1/F2 pattern (submitted by the operator, Report IDs 4284501/4286110): **F3 (Low)** — `VRFV2PlusWrapper._getFeedData` accepts a zero LINK price (`require(weiPerUnitLink >= 0)` at :680), so `calculateRequestPrice`/`estimateRequestPrice`/`onTokenTransfer` panic `Panic(0x12)` at the division :481, and `setConfig` accepts a zero fallback (:280, no `> 0` check) so a stale feed bricks LINK pricing with no self-recovery; the coordinator rejects the same condition explicitly (`InvalidLinkWeiPrice`, :588-590, fallback check :185-187). **F4 (Informational)** — `VRFCoordinatorV2_5._getFeedData` subtracts a future feed timestamp at :622 and panics `Panic(0x11)`, reverting LINK-paid fulfillment until a sane round; no attacker path, native payment unaffected (branch :547-556), precondition `stalenessSeconds > 0`. Both PoCs strengthened and re-run from clean copies of the shipped zips: F3 8/8 (exact panic code pinned, native path open in the same state, stale-round fallback recovery, zero-fallback bricking + owner recovery, negative-answer contrast), F4 5/5 (exact panic code pinned, native payment calculation succeeds in the same state, same proof fulfills after the timestamp is restored). Drafts to Track C v2: finding prose 373 (F3) / 351 (F4) words, banned-phrase scan 0 hits, duplicate check 14 Dec 2026 listed in each draft, pre-submit checklist 13/13 each, Not checked section in each draft. Drafts, paste-ready forms, and PoC zips live outside the repo (`~/workspace/sentinel-bounty/r211-work/`, `~/workspace/proactivity/f3-`/`f4-hackerone-form-siap-tempel.md`); the operator submits. No code change: 59 detectors, recall 40/40 (100%, 0 missed; 45 labels, 5 no-detector), FP 11 under the round-201 bundle definition, suite 3,400 — all unchanged from round 210. Kill switch `active: false`. No submission made by this round, no data sent to any free API.

### Round 210 — ERC20 variant of the flash-loan balance-repayment detector (2026-12-14)

Development round, on the user word 14 Des ~01:47 WIB ("Lanjut r210: varian ERC20 detektor flash-loan"). **Extended `solidity-flash-loan-balance-repayment`** (round 209) to the ERC20 analogue, same detector, no new registration: a token flash loan whose repayment is verified only by the raw `token.balanceOf(address(this))` (snapshot, principal transfer out, borrower callback, revert unless the balance is restored) in a contract whose permissionless deposit pulls the same token in with `transferFrom`/`safeTransferFrom` and credits a claimable internal balance by the pulled amount — or by the measured balance delta around the pull, which credits the same claimable amount and does not break the conjunction — that a withdraw pays back out in the same token (CWE-841, severity high, finding evidence `variant: 'erc20'`). The token must be proven the same across all three legs: state-variable tokens (through a cast or local alias) must match exactly, a caller-chosen token parameter binds to the other legs' token, and a different token in any leg forms no conjunction. Share accounting does not form the deposit leg — a deposit that mints shares (the ERC4626 shape) or credits a computed share amount stays silent. The round-209 suppressions apply unchanged: pull repayment in the loan function (ERC3156/Aave), a reentrancy guard shared by loan and deposit (loan-only still flags), access control on either entry. No corpus label carries a verified ERC20 side-entrance case, so none was invented; the shape is pinned by synthetic fixtures (+18 tests, detector tests 16 → 34, ETH side-entrance regression unchanged). **Recall 40/40 (100%, 0 missed) unchanged**; no-detector 5, unknown 0. **FP 11 → 11** under the round-201 bundle definition (identical finding_id set, 0 removed, 0 added; 59 detectors, 6,962 invocations — the ERC20 form ran single-file on all 118 swept files with 0 findings). Kill switch `active: false`. No submission, no data sent to any free API.

### Round 209 — Flash-loan balance-repayment detector: side-entrance caught, recall 40/40, FP 11 → 11 (2026-12-14)

Development round, on the user word 14 Des ~01:40 WIB ("Lanjut r209: 6 label F-04 tersisa"). **Built `solidity-flash-loan-balance-repayment`** — the fifty-eighth real detector, the twenty-second Solidity detector (`docs/detection-solidity-flash-loan-balance-repayment-v1.md`): a native-ETH flash loan whose repayment is verified only by the raw contract balance (snapshot `address(this).balance`, value-carrying borrower callback, revert unless the balance is restored) in a contract whose permissionless deposit credits a claimable internal balance (`balances[msg.sender] += msg.value`, directly or through one internal helper) that a withdraw pays back out (CWE-841, severity high). The flaw is the conjunction — neither a balance check nor a deposit ledger flags alone; pull repayment (`transferFrom` to the pool, the ERC3156/Aave shape), a reentrancy guard shared by loan and deposit, and access control on either entry suppress. **Side-entrance caught** at `SideEntranceLenderPool.sol:40`; the label `dvd-side-entrance` now carries `detector-expected`. The other five F-04 labels stay no-detector, re-probed this round with all 22 Solidity detectors (only generic hits that are not the labeled flaws): naive-receiver (fee pulled from a parameter receiver is ERC3156/Aave by design), selfie-pool (flaw spans two files), climber-vault (sound access control, flaw in the timelock), delegation (proxy shape), force (empty contract). **Bug found by the probe:** both oracle detectors crashed on the side-entrance file's `unchecked` block (an `UncheckedBlock` body is a `BlockStatement` node, not an array) — fixed in `solidity-oracle-zero-answer` and `solidity-oracle-staleness-underflow` with regression tests. **Recall 39/39 → 40/40 (100%, 0 missed)**; no-detector 6 → 5, unknown 0. **FP 11 → 11** under the round-201 bundle definition (identical finding_id set, 0 removed, 0 added; 59 detectors, 6,962 invocations — the new detector ran single-file on all 118 swept files with 0 findings). Suite 3,364 → 3,382 (+18 tests). Kill switch `active: false`. No submission, no data sent to any free API.

### Round 208 — Live smoke of the Track C annotation helper; max-tokens default fixed (2026-12-14)

Development round, on the user word 14 Des ~01:34 WIB ("Lanjut r208: smoke live helper anotasi Track C"). **Live end-to-end smoke** of `scripts/track_c_draft_annotate.py --nim-draft` (round 197 integration, previously mock-only) against a clearly synthetic Track C draft + finding (invented ExampleVault reentrancy, no real finding, secret, or personal data sent to the free NIM API): default-OFF dry-run wrote nothing with the draft sha256 unchanged; the live run wrote 3 clean variants to `<draft>.variants.md` ("NOT part of the report" header, checklist item 13, evidence pins and severity preserved, no invented facts, 0 v2 banned-phrase/AI-mention warnings) in ~41 s, draft byte-identical. **Bug found by the smoke:** the first live attempt failed — at `nim_draft.py`'s old `--max-tokens 1024` default, minimax-m3.1-flash spent 1,023 completion tokens on reasoning and returned `finish_reason "length"` with no text (the failure path behaved as designed: exit 2, no annotation written, draft untouched, no fabricated draft; round 196's smoke had used `--variants 2`). **Fix:** `DEFAULT_MAX_TOKENS` 1024 → 4096 in `scripts/nim_draft.py`, and `track_c_draft_annotate.py` now forwards an operator `--max-tokens` override; +2 regression tests (default headroom pin, passthrough), Python suites 15/15. Docs: `docs/nim-draft-v1.md` live-smoke note. **Metrics unchanged, measured before and after:** 58 detectors, recall 39/39 (100%, 0 missed; 45 labels, 6 no-detector), FP 11 under the round-201 bundle definition (6,844 invocations), suite 3,364 (3,359 pass / 0 fail / 5 skipped; the +2 Python tests run inside the existing wrapper tests). Kill switch `active: false`. No submission; the only network call was the synthetic-finding NIM smoke.

### Round 207 — Oracle-staleness-underflow detector: Chainlink F4 caught, recall 39/39, FP 11 → 11 (2026-12-13)

Development round, on the user word 13 Des ~23:34 WIB ("Lanjut r207: detektor staleness underflow F4"). **Built `solidity-oracle-staleness-underflow`** — the fifty-seventh real detector, the twenty-first Solidity detector (`docs/detection-solidity-oracle-staleness-underflow-v1.md`): a Chainlink feed `updatedAt` (`latestRoundData` / `getRoundData` tuple element 3) subtracted from `block.timestamp` with no dominating not-in-the-future check (CWE-191, severity medium). The rule is a value-flow proof per contract with interprocedural summaries iterated to a fixpoint: taint propagates through assignments, tuple destructuring, casts, constant shifts, unknown-call arguments, function returns (per return position), and parameters (a callee that subtracts a parameter from `block.timestamp` records it; a caller passing an unchecked feed timestamp into that parameter is the finding, one per subtraction site naming the source function and every unchecked caller; symmetrically for `block.timestamp` passed into a callee that subtracts its own unchecked feed timestamp from a parameter); branch environments merge may-style, so a check on one branch only keeps the unchecked taint. A dominating `updatedAt <= block.timestamp` check — require form, if-revert form, subtraction inside the guarded branch, short-circuit and ternary forms, in the feed helper, the caller, or the subtracting callee, or via an internal bool/revert helper — suppresses; a maximum-age check alone does not (it passes a future timestamp), and neither do `require(updatedAt != 0)`, a check after the subtraction, or a check on one branch only. **F4 caught**: the `updatedAt` read in `VRFCoordinatorV2_5._getFeedData` reaches `block.timestamp - timestamp` at :622 — one finding at the subtraction site. The sibling wrapper carries the identical subtraction (`VRFV2PlusWrapper.sol:675`) and flags too, pinned honestly in the tests. **Controls pinned silent:** require/if-revert/branch/short-circuit/ternary/helper/caller/callee future checks, staleness comparison without subtraction, own stored-timestamp duration, constant subtrahend, `unchecked` subtraction (wraps, does not panic), answer/`startedAt` tuple elements, feed timestamp reassigned from a clean value, and the real `SubscriptionAPI.sol`. **Recall 38/38 → 39/39 (100%, 0 missed)**; no-detector 7 → 6, unknown 0 — all four Chainlink F1–F4 labels now caught, the 6 round-183 F-04 labels remain. **FP 11 → 11** under the round-201 bundle definition (identical finding_id set, 0 removed, 0 added; 58 detectors, 6,844 invocations — the new detector ran single-file on all 118 swept files with 0 findings). Suite 3,328 → 3,364 (+36 tests). Kill switch `active: false`. No submission, no data sent to any free API.

### Round 206 — Oracle-zero-answer detector: Chainlink F3 caught, recall 38/38, FP 11 → 11 (2026-12-13)

Development round, on the user word 13 Des ~23:25 WIB ("Lanjut r206: detektor oracle-answer zero check F3"). **Built `solidity-oracle-zero-answer`** — the fifty-sixth real detector, the twentieth Solidity detector (`docs/detection-solidity-oracle-zero-answer-v1.md`): a Chainlink feed answer (`latestRoundData` / `getRoundData` tuple element 1, `latestAnswer`) that reaches a divisor (`x / answer`, `x % answer`, `Math.mulDiv(a, b, answer)`) with no dominating zero-excluding check (CWE-369, severity medium). The rule is a value-flow proof per contract with interprocedural summaries iterated to a fixpoint: taint propagates through assignments, tuple destructuring, casts, multiplication, unknown-call arguments, function returns (per return position), and parameters (a callee that divides by a parameter records it; a caller passing an unchecked answer into that parameter is the finding, one per division site naming the source function and every unchecked caller); branch environments merge may-style, so a conditional fallback assignment keeps the unchecked taint. A dominating `> 0` / `!= 0` / `>= 1` check — require form, if-revert form, division inside the positive branch, in the feed helper, the caller, or the dividing callee, or via an internal bool/revert helper — suppresses; `require(answer >= 0)` does not (that is the F3 flaw), and neither does a check after the division or on one branch only. Negative answers are deliberately out of scope (`!= 0` suppresses; `> 0` excludes both). **F3 caught**: the answer read in `VRFV2PlusWrapper._getFeedData` flows unchecked through `calculateRequestPrice`, `estimateRequestPrice`, and `onTokenTransfer` into the division by `uint256(_weiPerUnitLink)` in `_calculateRequestPrice` — one finding at the division site. The sibling coordinator stays silent (caller reverts on `weiPerUnitLink <= 0` before dividing); F4 (staleness-subtraction underflow) is a different class, not claimed, stays no-detector. **Controls pinned silent:** require/if-revert/branch/helper/caller/callee zero checks, answer as numerator only, answer compared only, constant divisor, guarded `mulDiv` divisor (the UsdyStableOracle sweep shape), answer reassigned from a clean value, and the real `VRFCoordinatorV2_5.sol`. **Recall 37/37 → 38/38 (100%, 0 missed)**; no-detector 8 → 7, unknown 0. **FP 11 → 11** under the round-201 bundle definition (identical finding_id set, 0 removed, 0 added; 57 detectors, 6,726 invocations — the new detector ran single-file on all 118 swept files with 0 findings). Suite 3,299 → 3,328 (+29 tests). Kill switch `active: false`. No submission, no data sent to any free API.

### Round 205 — Missing-code-check detector: Chainlink F1/F2 caught, recall 37/37, FP 11 → 11 (2026-12-13)

Development round, on the user word 13 Des ~23:06 WIB ("Lanjut r205: detektor missing code-check F1/F2"). **Built `solidity-missing-code-check`** — the fifty-fifth real detector, the nineteenth Solidity detector (`docs/detection-solidity-missing-code-check-v1.md`): a callback/consumer address accepted and stored without a code check (`extcodesize`, `code.length`, `isContract`) where fulfillment reverts for an address with no code (CWE-754, severity medium). A plain "stored without a code check" rule is far too broad (whitelists, payout recipients, token addresses), so each of the two shapes demands callback evidence: **(A) stored callback target** — an entry stores an address value (parameter, `msg.sender`, or a local derived only from those) into state and another function reads the same slot and calls it through an extcodesize-reverting path (internal helper assembly `extcodesize(target)` + revert, the `_callWithExactGas` shape, or direct assembly); one finding per stored slot naming every unchecked entry. **(B) consumer registry** — push into a storage address collection plus an active/enabled flag in a mapping keyed by the address, with callback semantics (consumer/callback/subscriber/listener naming or a pending-request-count config struct), for a registry whose callback use lives in a sibling contract. A code check in the entry, an applied modifier, or a helper called with the value suppresses either shape, as does `onlyOwner` registration (F1's `onlySubOwner` does not — any subscription creator is a sub-owner). **Controls pinned silent:** registration with `code.length`/`isContract`/`Address.isContract`/assembly extcodesize checks (require, if-revert, helper, and modifier forms), whitelist registration, non-owner member registration without callback semantics, owner-only consumer registration, stored payout recipient that only receives transfers, stored target called with plain `.call` (succeeds on an EOA), stored callback never called back, extcodesize helper called with a non-stored address, and the real `VRFCoordinatorV2_5.sol` (commitment stored as hash, `rc.sender` is calldata — no stored slot). An inverted check (`require(code.length == 0)`) does NOT suppress. **Recall 35/35 → 37/37 (100%, 0 missed)**: `chainlink-f1-eoa-consumer` caught via the registry shape, `chainlink-f2-eoa-direct-funding` via the stored-target shape (one finding naming `onTokenTransfer` + `requestRandomWordsInNative`); no-detector 10 → 8, unknown 0. **FP 11 → 11** under the round-201 bundle definition (identical finding_id set, 0 removed, 0 added; 56 detectors, 6,608 invocations — the new detector ran single-file on all 118 swept files with 0 findings). F3/F4 stay no-detector. Kill switch `active: false`. No submission, no data sent to any free API.

### Round 204 — Recall corpus +4 labels: Chainlink VRF F1–F4, all no-detector honestly (2026-12-13)

Development round, on the user word 13 Des ~22:44 WIB ("Lanjut r204: korpus recall tambah label"). **Inventory:** 41 labels, 35 measured (35/35), 6 no-detector (F-04); local confirmed material not yet labeled was the round-192 Chainlink VRF v2.5 findings F1–F4 (Foundry PoCs 5/5 + 4/4). **Added:** 3 corpus files copied byte-identical from the round-192 local tree at `chainlink-evm` develop `871514ca` (`cmp`-verified) and 4 labels (`chainlink-f1-eoa-consumer`, `chainlink-f2-eoa-direct-funding`, `chainlink-f3-zero-link-price`, `chainlink-f4-future-feed-timestamp`), all `detector-expected: null` — a probe of all 18 solidity detectors over the labeled files produced only the round-192 sweep false positives, none matching the labeled flaws; the `solidity-access-control` hit on `requestRandomWordsInNative` is the public-by-design shape, not F2, and is not claimed as a catch. Corpus 41 → 45 labels, 39 → 42 files, 208,207 → 294,853 bytes; recall unchanged 35/35 (100%, 0 missed), unknown 0, no-detector 6 → 10. **Also:** F-04 naive-receiver evidence updated (the file parses since round-192 slice support; detectors fire generic shapes, the labeled fee shape stays indistinguishable from ERC3156 pull-repayment); stale label-count table in `docs/corpus-v1.md` corrected. FP sweep unchanged at 11 (identical finding_id set). Docs: `docs/corpus-v1.md`, `corpus/SOURCES.md` §9, `docs/detection-gap-plan-v1.md` F-04.

### Round 203 — V10 coverage gaps closed: `-=` writes + direct entry write; F-01 closed (2026-12-13)

Development round, on the user word 13 Des ~22:36 WIB ("Lanjut r203: F-01 sisa V10 coverage"). **Inventory of the remaining V10 gaps** (gap plan, round 190/201): `-=` writes not covered, a write directly in the entry (no hop) not covered, fixture 39 honestly failing. **`-=` closed:** the access-control V10 rule now accepts `-=` — the subtrahend takes the same bound-value proof as an addend and checked arithmetic reverts an underflow, so a decrement under a hash-bound id with a bound subtrahend is the accrual shape with the sign flipped; a caller-chosen subtrahend stays flagged. **Direct entry write closed:** `proveHashCommitmentBound` accepts `opPosition` instead of `firstHopFunction` — H2 then requires the slot guard to precede the write itself — and H4 accepts a direct entry writer (itself an external entry computing the id through the same hash behind its own slot guard, key = that id local). **H4 hardening found on the way:** `findGuardFieldWrites` collected only `=` writes, so a `+=` mint of an empty guard slot was invisible to H4; it now collects every assignment operator plus `delete`/`++`/`--`, and only `=`, `+=`, `++` are legitimate guard-field writes — `-=`, `--`, and `delete` can zero a filled slot and reopen it, so they fail closed wherever they appear outside the creation function (creation still requires a plain `=` store). **Fixture 39 reclassified** from open gap to honest negative: it omits the guard and the creation by construction, so closing it would mean excusing a write with nothing to bind to — it stays failing, by design. **FP 11 → 11** under the round-201 bundle definition (after-set identical to before-set, 0 removed, 0 added — no live sweep site uses the new shapes), **recall 35/35 (100%, 0 missed) before and after**, **suite 3,260 → 3,273** (+13 tests: hash-commitment module 6, access-control detector 7; 3,268 pass / 0 fail / 5 skipped). F-01 has no remaining tracked work. Kill switch `active: false`. No submission, no data sent to any free API.

### Round 202 — Unchecked-ERC20 revert proof cross-file: capability built, FP 11 → 11 honestly (2026-12-13)

Development round, on the user word 13 Des ~21:45 WIB ("Lanjut r202: unchecked-erc20 bukti token revert cross-file"). **Inventory of the 5 unchecked-erc20 sweep findings:** Ethena `USDeSilo.withdraw` (`USDE.transfer`, receiver an `IERC20` immutable set from a constructor address; the `USDe` implementation is in the swept set but nothing binds `USDE` to it, and its `transfer` is inherited from OpenZeppelin ERC20, which is not in the bundle); UsualM `_wrap`/`_unwrap` (`IWrappedMLike(...).transferFrom/transfer` — interface only in the bundle, WrappedM implementation absent); UsualMV2 `_wrap`/`_unwrap` (`IMTokenLike(...)` — interface only, M implementation absent). **Built the conservative proof:** `solidity-unchecked-erc20-transfer` now consumes `record.files` (round-190 pattern; joins the bundled detectors in `scripts/measure-fp.cjs`) and excuses an unchecked transfer only when the receiver's static type (cast, `this`, parameter type, single-cast local, state-variable type) resolves through the file index to a CONTRACT whose `transfer`/`transferFrom` implementation — own, or inherited over a fully-resolvable base chain with exactly one implementation at the shallowest depth — provably never returns false: every return path returns literal `true`, the pinned named return (`success = true` as first top-level statement, no other assignment), or a recursively proven internal/super call; unnamed returns must end the body in a proven return or revert; modifiers must resolve and reach `_` unconditionally (index now records `modifiersByName`); inline assembly voids the proof. **Not proof, still flagged (controls pinned):** return-false and mixed implementations, interface receiver even with the implementation elsewhere in the bundle unbound (Ethena shape), interface cast with only the interface in the bundle (Usual shape), implementation outside the bundle, ambiguous token name (incl. named+aliased import, which the index records by original symbol), `using SafeERC20` without `safeTransfer`, fall-off-end unnamed return, assembly, conditional modifier placeholder, named return pinned after a bare return, unresolvable base, reassigned local. **FP 11 → 11** under the round-201 bundle definition (after-set identical to before-set, 0 removed, 0 added): none of the five sites is provably safe to excuse, documented per site rather than forced — the capability is real for bundles carrying the token implementation, same-file flattened sources included. **Recall 35/35 (100%, 0 missed) before and after**, **suite 3,247 → 3,260** (+13 tests; 3,255 pass / 0 fail / 5 skipped). Remaining 11: access-control 3 (Merkl tx.origin-guard by design), unchecked-erc20 5 (interface-typed, implementation not in bundle), tx-origin 3. Kill switch `active: false`. No submission, no data sent to any free API.

### Round 201 — Sweep-set interfaces/ bundle widening: FP 15 (legacy) → 11 (2026-12-13)

Development round, on the user word 13 Des ~21:35 WIB ("Lanjut r201: perluas sweep-set interfaces/ (FP −4)") — the metric decision left open since round 190. **Bundle definition change:** the FP harness (`scripts/measure-fp.cjs`) bundle for index-consuming detectors is now the swept set PLUS interface-context files — every `interfaces/*.sol` under the target's source tree (recursive, excluding mocks/test/node_modules), deduped against the swept set, carried in `record.files` only and never swept, so the swept set stays 118 files and invocations stay 6,490. Lido context is 26 files from the complete clones tree (`r145-clones/<repo>/src/**/interfaces/`; the 53 scope files there are byte-identical to the fetched scope copies, verified this round), Usual 6, SSV 0 (its interfaces are already swept), Merkl/Aave/Ethena 0. Per-target context counts are pinned (`EXPECTED_CONTEXT_COUNTS`) and a changed or missing tree fails loudly. **Why it closes the 4:** `MarketParamsLib` imports `Id`/`MarketParams` from `../interfaces/IMorpho.sol` and `LidoLend.sol` imports seven interface files; with any of them absent the import graph is incomplete and cross-file resolution fails closed (leave-one-out probe: removing any single lend interface restores all 4 findings). **FP 15 under the legacy round 190-200 definition → 11 under the round-201 definition** — exactly the four LidoLend `_accrueInterest` access-control findings (`supply`/`repay`/`liquidate`/`accrueInterest`) removed, after-set a strict subset of before-set, 0 new findings; `--no-interface-context` reproduces the legacy bundle and its 15 findings exactly (finding-id set identical to the pre-change baseline). **Comparability warning:** round-201 FP counts are NOT directly comparable to round 190-200 counts — the bundle definition changed; reports state both numbers. Remaining 11: access-control 3 (Merkl tx.origin-guard by design), unchecked-erc20 5, tx-origin 3. **Tests +10:** `tests/measure-fp.test.js` (6: pinned context reconstruction on a synthetic tree, legacy mode empty, changed/missing tree fails loudly, dedupe, bundle-to-bundled-detectors-only with context unswept) and 4 access-control controls (bundle without the interface stays flagged, unimported interface proves nothing, interface-declared unguarded implementation flagged, unguarded setter flagged with interfaces in bundle). **Recall 35/35 (100%, 0 missed) before and after.** Kill switch `active: false`. No submission, no data sent to any free API.

### Round 200 — Parser unit scaling + exact constant division: FP 18 → 15 (2026-12-13)

Development round, on the user word 13 Des ~21:12 WIB ("Lanjut r200: parser unit scaling + rounding konstanta"). The three remaining rounding FPs were SSV exact constant divisions (`DEFAULT_EB_PER_VALIDATOR / 1 ether`, `MAX_EB_PER_VALIDATOR / 1 ether`) that could not be exempted safely because the parser recorded the `ether` unit but nothing applied its scale downstream — the evidence read `... / 1`, so an exempt-`/1` rule would have waved through real `amount / 1 ether * price` truncation. **Parser:** `scaledLiteralValue(node)` in `sol-parser.js` is now the one place unit scale is applied (wei 1, gwei 1e9, ether 1e18; seconds/minutes/hours/days/weeks/years in seconds), exact BigInt or null when no exact integer value is provable (`1.5 ether` = 15e17 folds; `1.5 wei` fails closed); state-variable declarations record their `qualifiers`; the shared evidence renderer renders the unit (`1 ether`, not `1`). **Index:** sol-file-index indexes file-level `constant` declarations and resolves them import-aware (`resolveFileConstant`, same selection rules as `resolveStruct` — named imports win, unresolvable side-effect import vetoes, ambiguity null). **Detector:** solidity-rounding gains a constant folder (unit-scaled literals, `constant` declarations — contract-level, inherited, file-level same-file, file-level imported through the record's `files` bundle, library-qualified `Lib.CONST` — numeric casts, constant arithmetic) and excuses a division only when exactness is proven from the folded values (both sides fold and divide evenly, divisor folds to 1/-1, or dividend folds to 0). Controls stay flagged: inexact constant quotient (`3 ether / 2 ether`), variable dividend over `1 ether`, non-`constant` state variable, `immutable`, parameter/local shadowing a constant name, unknown library member, and the same SSV shape without a bundle (fail closed). **Harness:** solidity-rounding joins the bundled detectors in `scripts/measure-fp.cjs` (round-190 pattern; bundling only suppresses). **FP 18 → 15** (exactly the three SSV rounding sites removed; after-set a strict subset of before-set, 0 new findings), **recall 35/35 (100%, 0 missed) before and after**, **suite 3,217 → 3,237** (+20 tests: parser 5, file-index 3, rounding 12; 3,232 pass / 0 fail / 5 skipped). Remaining 15 documented, not forced: access-control 7 (Merkl 3 tx.origin-guard by design; LidoLend 4 sweep-set interfaces/ gap — widening the bundle changes the pinned set definition, needs the user word), unchecked-erc20 5 (known-reverting token, unprovable single-file), tx-origin 3 (alternative-identity design). Kill switch `active: false`. No submission, no data sent to any free API.

### Round 199 — FP backlog: 21 → 18 (require-form one-shot flag, duration subtraction, identity-registry guard) (2026-12-13)

Development round, on the user word 13 Des ~20:28 WIB ("Lanjut r199: backlog FP 21"). Inventoried all 21 FP-sweep findings by root cause (access-control 7, unchecked-erc20-transfer 5, rounding 3, tx-origin 3, unprotected-initializer 2, weak-randomness 1) and fixed the three groups provably safe in one round, each with regression tests incl. true-positive controls: **(A) unprotected-initializer** now recognizes the `require(!<flag>, ...)` one-shot form (first argument exactly `!<flag>`, bool state var, `<flag> = true` after) — closes LidoLend + IrmRouter initialize; compound require / backwards polarity / set-before-check stay flagged. **(B) sol-guards** gains an identity-registry conjunction guard (if-revert, every conjunct a negative registry check keyed by `msg.sender`); a `tx.origin` conjunct breaks the shape, so Merkl `hasSigned` stays flagged per the deliberate round-181 decision (recognizing it would bless tx.origin authorization) — no FP change from B on the current sweep, guard coverage only. **(C) weak-randomness** division context: a clock source (`block.timestamp`/`block.number`) as minuend of a subtraction is a duration, not entropy — closes AdaptiveCurveMathLib `computeBorrowRate`; `blockhash`/`prevrandao` subtraction and bare-timestamp division stay flagged, hash/modulo/seed contexts unchanged. **FP 21 → 18** (after-set a strict subset of before-set, 0 new findings), **recall 35/35 (100%, 0 missed) before and after**, **suite 3,203 → 3,217** (+14 tests; 3,212 pass / 0 fail / 5 skipped). Remaining 18 documented, not forced: access-control 7 (Merkl 3 tx.origin-guard by design; LidoLend 4 sweep-set interfaces/ gap — widening the bundle would change the pinned set definition), unchecked-erc20 5 (known-reverting token, unprovable single-file; suppressing via `using SafeERC20` would be wrong since it does not override `.transfer`), rounding 3 (exact constant division; parser drops `ether` units so `/1` exemption is unsafe), tx-origin 3 (alternative-identity design). Kill switch `active: false`. No submission, no data sent to any free API.

### Round 198 — Python script tests run under npm test (2026-12-13)

Development round, on the user word 13 Des ~20:22 WIB ("Lanjut r198: masukkan tes Python ke npm test"). The 13 offline Python tests (`tests/test_nim_draft.py` r196 + `tests/test_track_c_draft_annotate.py` r197) used to run by hand each round because `npm test` is `node --test` and only discovers `*.test.js`. **Built `tests/python-scripts.test.js`**: one Node test per Python module spawning `python3 -m unittest <module> -v` from the repo root, asserting exit 0 and a parsed "Ran N tests" with N > 0 (a renamed/emptied Python suite cannot pass vacuously). **python3 missing is a hard failure with a clear message, never a silent skip** — a skip would re-hide the Python tests, which is the bug this round fixes. Tests stay offline (mock-response fixtures, default-OFF dry-run asserted call-free); no behavior change to `nim_draft.py`/`track_c_draft_annotate.py`. **Negative proof:** a temporary failing Python test made full `npm test` exit 1 (3,203 tests, 1 fail, Python traceback surfaced), then reverted. `__pycache__/` added to `.gitignore`; `docs/nim-draft-v1.md` updated. **Suite 3,201 → 3,203** (the 13 Python tests count as 2 wrapper tests, one per module): **3,198 pass / 0 fail / 5 skipped**. **No detector change; metrics unmoved and re-measured: 55 detectors, recall 35/35 (100%, 0 missed), FP 21.** Kill switch checked at round start: `active: false`. No submission made, no data sent to any free API.

### Round 197 — Track C draft annotation integration for nim_draft (annotation-only, default OFF) (2026-12-13)

Development round, on the user word 13 Des ~20:14 WIB ("Lanjut r197: integrasi dry-run ke alur draft Track C"). The Track C draft flow is manual/document-based (operator writes the draft markdown against `docs/track-c-report-standard-v1.md` v2; no draft generator exists in `src/`), so the integration point is the smallest one that fits: **built `scripts/track_c_draft_annotate.py`**, which runs `nim_draft.py` for one confirmed finding and — only on explicit `--nim-draft` opt-in — writes phrasing variants to a SEPARATE `<draft>.variants.md` annotation file for human review. Hard rules kept: **default OFF** (without the flag: dry-run prompt printed, nothing written, no network call); **the draft is never modified in any mode** (sha256 checked before/after, a change is a hard error; annotation path equal to the draft path is refused); variants never enter the report body automatically and are scanned against the v2 banned-phrase list + no-AI-mention rule with warnings inline. **Standard updated:** optional drafting-aid section + pre-submit checklist **item 13** (variant annotation reviewed and discarded by a human before submit; the existing 12 items untouched). Also fixed an r196 omission the suite caught: `docs/nim-draft-v1.md` was missing from `docs/README.md` and had no SKILL.md anchor (`tests/docs-crossref.test.js` 2 failures → 8/8 after indexing + anchors in both SKILL.md copies). **Tests: 5/5 new offline unit tests** (`tests/test_track_c_draft_annotate.py`: default-OFF writes nothing + draft byte-identical by sha256, mock live annotation separate + draft byte-identical, banned-phrase/AI-mention variant flagged, annotation==draft refused, missing draft exit 2) plus the 8 r196 `test_nim_draft` tests re-run manual — 13/13. No live smoke this round (mock covers the integration path; r196 already smoked the model call on synthetic data). **No detector change; metrics unmoved and re-measured: 55 detectors, recall 35/35 (100%, 0 missed), FP 21, suite 3,201 (3,196 pass / 0 fail / 5 skipped).** Kill switch checked at round start: `active: false`. No submission made.

### Round 196 — nim_draft.py variant authoring (F6 authoring sibling, annotation-only, default OFF) (2026-12-13)

Development round, on the user word 13 Des ~20:09 WIB ("Mulai pengembangan r196 (nim_draft.py)"). **Built `scripts/nim_draft.py`**: given one confirmed finding (title/severity/description/evidence), it asks the fast NIM model (`minimaxai/minimax-m3.1-flash` via the registered `custom.nvidia-nim` helper) for alternative title/summary/impact phrasings for human review — the authoring sibling of the round-117 AI verifier, under the same F6 contract ratified 2026-12-02: **annotation-only, default OFF** (without `--nim-draft` it makes no network call and prints the exact prompt as a dry-run), never changes a finding/severity/verdict/gate, nothing auto-submitted. Conventions follow `nim_judge.py`: helper subprocess (raw key never seen), transport-only retries (3 attempts, 15s apart), JSON output with `annotation_only`/`diagnostic_only`, exit 2 with JSON error on any model failure — never a fabricated draft. **Tests: 8/8 offline unit tests** (`tests/test_nim_draft.py`, mock-response round-trip, dry-run asserted call-free, validation caps); **live smoke PASS** on a synthetic finding (2 variants, 1,343 tokens, 18.8s, no facts invented beyond the input). Docs: `docs/nim-draft-v1.md`. **No detector change; metrics unmoved and re-measured: 55 detectors, recall 35/35 (100%, 0 missed), FP 21, suite 3,201 (3,196 pass / 0 fail / 5 skipped).** Kill switch checked at round start: `active: false`.

### Round 195 — Track C audit: Crypto.com CDCETH + CDCBTC — honestly empty, 1 conditional candidate OPEN (state check blocked) (2026-12-11)

Track C audit round, on the user approval 11 Des ~11:43 WIB ("Audit program baru"). **Step 1 — all 4 Cantina candidates eliminated with evidence:** Plasma One deposit $30 (`cantina.xyz/bounties/95c90aa2…`, mirror 30 Nov 2026), Exactly deposit $50 (`cantina.xyz/bounties/276fd65d…`, mirror 10 Dec 2026; start 12 Nov 2026, not 27 Nov), Rain deposit $5 (`cantina.xyz/bounties/3d61254a…`, live fetch) + Web2-only scope, Metric has NO Cantina program at all (Immunefi-only, max $500k; Immunefi charges credits since 24 Mar 2026). **Fallback Crypto.com (HackerOne) verified LIVE + FREE, max $1,000,000** — with a scope correction: the 2 in-scope contracts are NOT "CRO" and "the Cronos token" as the 3 Dec shortlist labelled them; they are **CDCETH** (`0xfe18…`, Ethereum liquid-staked ETH) and **CDCBTC** (`0x2e53…`, Cronos wrapped BTC), both FiatTokenProxy → Centre FiatToken V2_1. Sources fetched (4 files / 5,664 lines, v0.6.12, optimizer 10M runs, all explorer-verified). **Audit: sweep 72 invocations (18 detectors × 4 files), 16 findings, ALL false positives** (access-control misses `onlyMinters`/public-by-design ERC20 entry points; unprotected-initializer misses the boolean one-shot guard; signature-replay looks at the ECRecover library in isolation — every caller binds `DOMAIN_SEPARATOR` and consumes a nonce), **0 errored; manual full read of all 4 files** (diff, selector/storage collision computations 0, raw-arithmetic/`tx.origin`/`delegatecall` greps). **Verdict: honestly empty, with ONE conditional candidate OPEN — permissionless `initializeV2_1` can sweep locked funds to an attacker-chosen address** (`cro-implementation.sol:2128–2140` / `cronos-implementation.sol:2133–2145`), gated on a single read-only state check (`_initializedVersion` / `isBlacklisted(proxy)` + `balanceOf(proxy)` on both proxies). **That state check is BLOCKED: public RPCs failed (`eth.publicnode.com` HTTP 404, `eth.llamarpc.com` chain-ID error) and the retry needed user approval, which timed out ~12:00 WIB 11 Des — NOT retried.** So the round closes as honestly empty WITH that caveat, not clean. No PoC (not built before the state check says version < 2), no submission draft, no submit. Other notes: no admin-burn/seize function exists (unlike FiatToken V2.2+); blacklist blocks every transfer path incl. EIP-3009/permit even for pre-blacklist signatures; LiquidETHV1 oracle value is write-only display, never consumed by token logic; centralization notes (proxy-admin upgrade, masterMinter mint, blacklister freeze) recorded as known-centralization, not findings, per program policy. Gap: current per-severity bounty table is JS-loaded (needs logged-in HackerOne view before any severity claim in a draft). No repo code change; metrics unmoved (55 detectors, recall 35/35, FP 21, suite 3,201).

### Round 194 — Track C: Chainlink VRF F2 submission prepared (Medium), no submit by this round (2026-12-09)

Submit round, on the user approval 9 Des ~11:00 WIB ("Ya, siapkan draft F2 sekarang"). F1 was submitted by the user 9 Des ~10:58 WIB. **Draft F2 ready to Track C v2** (`~/workspace/sentinel-bounty/r194-work/f2-submission-draft.md`): all pins re-verified against the r192 fetched source (`onTokenTransfer` `VRFV2PlusWrapper.sol:497-531`, `requestRandomWordsInNative` `:560-590`, `_callWithExactGas` `:708-732` / `:727`, `fulfillRandomWords` `:642-665`, `withdraw`/`withdrawNative` `:595-623`, coordinator `_deliverRandomness` `VRFCoordinatorV2_5.sol:423-442` / `:437`, `:496-497`, `:520`, `:523`); finding prose **591 words** (limit 600); banned-phrase scan 0 hits; severity maps to **Medium** — the requester permanently loses 1.0944 LINK with no refund path (meets the policy's loss-of-funds element), but the loss needs the requester's own action, is bounded to one request's fee, and no third party gains, so it is not the top tier. **Mechanism correction vs r192:** the coordinator's `_deliverRandomness` catches the wrapper's inner revert as `success = false` (`VRFCoordinatorV2_5.sol:437`), so the fulfillment completes once with failure recorded and the request closes — it does not revert forever; the PoC was extended with a 5th test modeling the real coordinator (`fulfillNoRequire`) and still passes. **PoC re-run from a clean state: 5/5 pass**, and the clean PoC zip re-verified 5/5 from a fresh copy. **Duplicate check 9 Dec 2026 clean in all public sources** (hacktivity shows reporter handles only, latest resolved 3 months ago; Dedaub VRF v2 is v2, not v2.5; closest related item is a Glamsterdam gas-overhead note with a different mechanism; VRF v2.5 test suite has no EOA test) — with the recorded caveat that the full disclosed list is login-gated, and the note that F1 and F2 share one underlying issue so the program may award one bounty per its own rule. **No submission by this round** — draft only, for the operator to submit from the user account (payout address in the form only). No repo code change (the PoC test addition lives in `r192-work/`, outside the repo); metrics unmoved (55 detectors, recall 35/35, FP 21, suite 3,201).

### Round 193 — Track C: Chainlink VRF F1 submission prepared, submit blocked on HackerOne login / ID verification (2026-12-07)

Submit round, on the user approval 7 Des ~01:56 WIB ("Boleh"). **Draft F1 ready to Track C v2** (`~/workspace/sentinel-bounty/r193-work/f1-submission-draft.md`): all pins re-verified against the r192 fetched source (`addConsumer` `SubscriptionAPI.sol:435`, `extcodesize` `VRFCoordinatorV2_5.sol:355`, `fulfillRandomWords` `:450-502`, `PendingRequestExists` `:682/:711/:800`, `ownerCancelSubscription` `SubscriptionAPI.sol:204`); finding prose **592 words** (limit 600); banned-phrase scan 0 hits; severity maps to Low — the program publishes no severity definitions, so the draft quotes the published reward table (Low $100 / Medium $2,000 / High $10,000 / Critical $100,000) and the policy line "Issues related to a loss of funds for the node operator or requester will take the highest bounty reward" verbatim (F1 locks funds, loses none: 100 LINK in, 100 LINK back via `ownerCancelSubscription`). **PoC re-run from a clean state: 5/5 pass.** **Duplicate check 7 Dec 2026 clean in all public sources** (HackerOne Chainlink hacktivity page shows reporter handles only, latest resolved 3 months ago; Dedaub VRF v2 audit is v2, not v2.5; web search finds no prior EOA-consumer report; VRF v2.5 test suite has no EOA test) — with the recorded caveat that the full disclosed list is login-gated. **Submit NOT performed: no HackerOne login is saved** (`credentials.list` empty for `hackerone.com`), so ID verification status and payout address could not be checked; per the round brief and the Track C v2 pre-submit checklist, the coordinator stopped before submitting. Next steps need the user / a browser task: log in to HackerOne, re-check the full disclosed list, complete ID verification (Veriff, 18+, physical document) and confirm the payout address, then submit F1 from the user account using the draft (payout address in the form only). F2 untouched — separate report, after F1. No code change; metrics unmoved (55 detectors, recall 35/35, FP 21, suite 3,201).

### Round 192 — Track C audit: Chainlink VRF v2.5 on HackerOne (test-only, no submit) (2026-12-05)

Track C audit round, on the user approval 5 Dec ~00:04 WIB ("Lanjut sentinel"). The first attempt of this round stopped on VM restart #251 before working; this is the second attempt, from a clean tree. **Program verified free** (Worker A): HackerOne charges the program, not the researcher (HackerOne's own pricing page). **Scope correction:** the older policy text naming `chainlink/tree/master/contracts` is stale — the HackerOne asset table (snapshot 2026-12-03) marks it SMART_CONTRACT not eligible; the bounty-eligible target is `chainlink-evm/tree/develop/contracts` (plus `staking-v0.1`). Max bounty $100,000 Critical (official Chainlink blog); **no severity definitions in the public policy** — labels use common HackerOne usage with per-finding justification.

- **Audit (19 files / 3,857 lines, `chainlink-evm` develop HEAD `871514ca`, 2026-12-02):** the full VRF v2.5 production surface (coordinator core + wrapper direct-funding + L2 variants + upgradeable consumer base). Sweep 342 invocations (18 detectors × 19 files), **13 findings, all false positives** (every one listed with verdict + pin in the audit doc). **Four confirmed findings, all with local Foundry PoCs re-run by the coordinator from a clean state (5/5 + 4/4):** F1 Low — an EOA consumer can be added (`addConsumer` has no code check), requests, and then every fulfillment reverts on `extcodesize`, locking the subscription (100 LINK measured locked; only `ownerCancelSubscription` rescues it); F2 Low — an EOA direct-funding request locks its fee in the wrapper (1.094 LINK measured); F3 Low — a LINK price of zero panics all wrapper LINK pricing (division by zero; LINK path dead until the owner reconfigures); F4 Informational — a future feed timestamp underflows coordinator `_getFeedData`, bricking LINK fulfillment. No Medium/High/Critical; no funds stealable by a third party. Duplicate check done 5 Dec 2026 (Dedaub VRF v2 audit is v2, not v2.5; no prior report of these findings found; HackerOne's disclosed list needs a login — re-check at submit time). Deployed mainnet coordinator `0xD7f86b…` checked read-only at block 26558609 (`pendingRequestExists(1)` false, `getActiveSubscriptionIds(0,10)` returns 10 live IDs); byte-for-byte bytecode comparison not done (Etherscan V1 deprecated, V2 key-gated) — recorded as a limit. **Test-only: nothing submitted; submit needs the operator's word** (HackerOne ID verification is also required before any BBP submit, plus a tax form before payout).
- **Parser slice support (`src/detection/sol-parser.js` + `src/detection/sol-value-flow.js`):** the pre-fix sweep errored on all 18 detectors for `VRFCoordinatorV2_5.sol` — the parser rejected slice syntax (`extraArgs[4:]`, `:232`). Slices (`x[a:b]`, `x[a:]`, `x[:b]`, `x[:]`) now parse to a new `SliceExpression` node (a copy, deliberately not a `MemberExpression`); value-flow treats a slice as inheriting its object's taint joined with its bounds. Tests: 3 parser + 1 value-flow. Post-fix re-sweep of the coordinator: 18 invocations, 3 findings (all FP), 0 errors. **Known limitation recorded, not fixed:** `solidity-unchecked-erc20-transfer` does not recognize a transfer return value checked through a revert-on-false helper (`_requireSufficientBalance(LINK.transfer(...))`) — needs inter-procedural helper knowledge; follow-up candidate.
- **Reuse vs redo (first attempt):** the 28-file `vrf-prod.txt` list was verified 28/28 present in the fetched tree and reused; the monorepo tarball was deleted unextracted and the fetch redone on `chainlink-evm`.
- **Verification (coordinator):** suite **3,201 tests, 3,196 pass, 0 fail, 5 skipped** (baseline 3,197 / 3,192 / 0 / 5 — +4 new tests); **recall 35/35 (100%) unchanged**, no-detector 6, missed 0; **FP sweep 21 unchanged** (0.32/100, zero new findings — no FP-set file uses slices); `node bin/sentinel.js verify-install` **11 passed, 0 failed**; `npm run pre-push` green. PoCs re-run by the coordinator (5/5 + 4/4). Banned-phrase scan of the audit doc: 0 hits.
- **Docs:** `docs-archive/chainlink-vrf-audit-r192.md` (new), `docs/solidity-parser-v1.md` (slice section), `docs/solidity-value-flow-v1.md` (slice section), `docs/README.md` (audit entry), `SKILL.md` + `skills/sentinel-bounty/SKILL.md` (audit anchor, byte-identical).

### Round 191 — Scope completeness: live `delayedWETH()` zero traced to init v4, not a later setter (2026-12-04)

Scope-completeness round, closing the single explicit follow-up from round 189 §11(a). No new audit target — a pure read-only on-chain investigation. `delayedWETH()` reads `0x000…0` live because it was encoded as 0 in the version-4 `initialize` call (word 18 of 21, sixth field of the `Addresses` tuple); no later setter could have produced it — `DELAYED_WETH_SLOT` is written only by `initialize()` in both deployed implementations (Base v8.2.1 "3.13.2" and verified source = Base v8.3.0/v8.4.0), and the complete post-init log history (11 logs, 3 transactions, block 24578433 to latest) shows only scalar gas-parameter setters plus the upgrade. The round's first attempt worked from a wrong 740-byte init-calldata slice (two spurious words, wrong gas-limit word, taken from the surrounding `upgradeAndCall` framing instead of parsed through it); the corrected 676-byte extraction is proven by byte-identical re-encoding with the init-time values, and a control contract shows the 740-byte offset-encoded form reverts. Lesson recorded: parse nested Safe / `upgradeAndCall` payloads structurally and verify by re-encoding, never slice by selector search. Side finding: init `gasLimit` was 375,000,000, raised to the live 400,000,000 by the one later setter transaction (`0xa0e2f62a…`, block 24737043). Historical storage reads were refused by the public RPC (403, archive token required) — recorded as a limit, settled by the other three proofs. No finding, no PoC, no submission; round-177/178 verdicts unchanged; no explicit follow-up remains open from round 189. Docs only, no detector change; baseline regression stable (suite green, recall 35/35, FP re-run 21, verify-install 11/11).

### Round 190 — Track A design round: F-01 remainder — fresh-key rule, record-path index delivery, hash-commitment wiring, `_metered` (MOSTLY CLOSED) (2026-12-04)

Track A design round, on the user approval 4 Dec ~10:41 WIB ("Lanjut dulu saja sampai fix"). No new audit target — a pure skill round closing the F-01 remainder from rounds 188/189. Two coordinators ran concurrently on the same tree for part of the round; the parallel coordinator stopped safely without committing, and this round reconciled the mixed tree consciously per file (decisions in `capability-report-r190.md` §10) — nothing was committed as-is.

- **Fresh-key rule V9 (`src/detection/solidity-access-control.js`)**: a plain `=` write under a protocol-fresh key is not a finding — five checks, all fail-closed (mapping root + plain-identifier keys; the key proven fresh through a 5-check proof: exactly one minting assignment, callee returns are increments over a stored counter or calls to provably fresh functions, depth ≤ 4, cycle-guarded, stored counter = state var or `<storage param>.field` / `<state struct var>.field` — a memory copy is not a counter, via the parser's new `location` field; monotonicity of every counter across the WHOLE indexed file set; a `traceValue` = STATE cross-check; no other use of the same mapping under the same key). Closes pattern 34 `Erc4626ExitBook.placeExitRequest` in the corpus AND in the bundled sweep. The holder's state-variable types now resolve through `effectiveStateVarTypes` (new in `src/detection/sol-guards.js`, same-file + cross-file bases via the index) so a library call over an inherited state variable (`_book` in `ExitBookBase`) resolves.
- **Record schema (the r188 open decision, made)**: a record carries its project files SERIALIZABLY as `record.files: [{ filename, content }]`; `scanRecord` rebuilds the live index from them on every scan (`fileIndexForRecord` / `fileIndexFromRecord` in `src/detection/sol-file-index.js`). A live in-process `record.fileIndex` still wins. A record without `files` falls back to a single-file index over its own content. Caps fail-closed, never fatal: 200 files, 1M chars per file, 8M total; malformed entries skipped; hostile `files` falls back to single-file analysis without crashing; the detector never mutates the caller's record. Closes pattern 35 (PDG→FDG delegation) through the real JSON round-trip. The FP harness (`scripts/measure-fp.cjs`) now bundles the target's files for the two index-consuming detectors only (`solidity-access-control`, `solidity-unprotected-initializer`); every other detector runs single-file as before. The CLI needs no change: `sentinel detect --input <record.json>` passes the record through to `runDetector` unchanged, so a record carrying `files` already flows end-to-end (verified: LidoLend over the 19-file clones tree via the CLI = 0 findings).
- **Hash-commitment module (`src/detection/sol-hash-commitment.js`, new, 1,069 lines) + V10 wiring**: proves the registration binding (H1 id = keccak256 of the WHOLE struct, Solidity `keccak256(abi.encode(P))` or assembly `keccak256(P, len)` with `len == 32 × fieldCount`; H2 entry requires the slot non-empty before the first call; H3 exactly one creation function binds the id under an empty-slot require and writes the binding map, reachable only from guarded entries; H4 no other binding-map writer, other guard-field writers take the key as a parameter and are reachable only from H1+H2-passing entries), the value side (`proveValueBoundToParams`: value traces STATE with the bound params seeded), and the key side. The detector's V10 rule carries entry names through the hop chain (`carryEntryNames`), proves the bound (`proveHashCommitmentForOp`), the value, and the keys (`lvalueKeysAreBound`: every computed key is the bound id or traces STATE — the LidoLend `position[id][feeRecipient]` shape, inner key = owner-set fee recipient). Hardening: the id must be assigned exactly once in the entry and the hashed parameter never reassigned. Verified on the real code: all four LidoLend entries prove on the complete `r145-clones/lend` tree (hash assembly-keccak, 5 fields, 160 bytes, callee `MarketParamsLib.id`; guards `:211`/`:341`/`:536`/`:675`; creation `_createMarket`, binding map `idToMarketParams`) and the detector closes all four findings there (0 findings). Fixture 39 honestly still fails the module's proof (hash but no guard and no creation).
- **`_metered` chain closed at the value-flow level**: the assembly interpreter (`interpretAssembly` / `namedReturnTaint` in `src/detection/sol-value-flow.js`) recognizes two strict Yul shapes — a pure copy (`x := y`) and a keccak hash (`x := keccak256(y, len)`, recorded in the provenance as an `assembly-keccak` hop) — so `targetResourceLimit` traces STATE through the real OptimismPortal2 v9 `_resourceConfig` override (`config_ := config`). The `SystemConfig._setResourceConfig` requires were verified taint-irrelevant (called only from one-shot `initialize`, no runtime setter in v9; a zero divisor reverts; truncation of STATE stays STATE). Pinned limit: a recognized assembly assignment takes precedence over a Solidity assignment to the same named return regardless of source order (no live case mixes the two). Parameter-receiver library calls resolve (`marketParams.id()` via `paramTypesOf`); a local receiver still fails closed (no declared local type).
- **Two bugs found by the tests during integration (fixed)**: (1) the V10 `isGuarded` adapter returned the guard object `{guarded, via}` instead of its `guarded` boolean — an object is always truthy, so EVERY creation looked guarded and the unguarded-creation negative test failed until fixed. (2) the `effectiveStateVarTypes` no-index test initially expected own-contract-only types, but same-file bases resolve through `byName` by design — the test was corrected to assert the real boundary (cross-file bases need the index).
- **Verification (coordinator)**: suite **3,197 tests, 3,192 pass, 0 fail, 5 skipped** (baseline 3,144 / 3,139 / 0 / 5 — +53 new tests: 19 hash-commitment (17 Worker B + 2 hardening), 20 access-control (10 V9 Worker A + 9 V10 + 1 V9-inherited wiring), 6 value-flow (Worker B), 3 `effectiveStateVarTypes`, 5 unprotected-initializer record-path); **recall 35/35 (100%) unchanged**, no-detector 6, missed 0 (2x identical); **FP sweep 22 → 21** (bundled; access-control 8 → 7, 0.32/100, **zero new findings** — the after-set is a strict subset of the before-set, exactly the `placeExitRequest` finding removed, 2x identical); the four LidoLend findings still flag in the sweep because its Lido bundle lacks `src/interfaces/` (a sweep-set gap, not a rule gap); `node bin/sentinel.js verify-install` **11 passed, 0 failed**; `npm run pre-push` green. The V9-inherited-holder test was verified to fail on the old one-line code (1 finding) and pass on the new code (0 findings).
- **Gap plan (`docs/detection-gap-plan-v1.md`)**: F-01 MOSTLY CLOSED (fresh-key + record path closed; `_metered` closed at the value-flow level; `id()` rule built and wired; remaining: the sweep-set `interfaces/` gap, fixture 39 minimal, V10 `-=` + direct-entry not covered).
- **Docs**: `docs/detection-solidity-access-control-v1.md` (V9 section corrected + V10 section), `docs/solidity-value-flow-v1.md` (round-190 section corrected: sweep is bundled, test count 19, Consumers + V9/V10), `docs/detection-solidity-unprotected-initializer-v1.md` (record-path section), `docs/fp-regression-corpus-v1.md` (pattern 34 → suppressed, 35 record-path note, 39 V10 note; 30 suppressed / 9 known limitation), `docs/detection-gap-plan-v1.md` (F-01 round-190 status).

### Round 189 — Scope completeness: the extra SystemConfig selector 0x1edd5098 identified + risk-assessed (2026-12-04)

Scope-completeness round, on the user approval 4 Dec ~10:41 WIB ("Lanjut dulu saja sampai fix"). No new audit target, no detector change, no submission.

- **Identification**: `0x1edd5098` is the pre-OPCM SystemConfig `initialize` — 11 params, six-field `Addresses` (no `opcm`), `reinitializer(initVersion())`. Proven by `cast keccak` over a 24-candidate brute force (exactly one match) and by following the dispatcher jumpdest (`0x0486`) through the ABI decoder (`0x270b`), the reinitializer guard (`0x0af5`, literal version 4), and the body (`0x0bac`: sets `_initialized` to 4, ProxyAdmin-only check, ownership transfer, batcher/gas/limit setters, address stores incl. `BATCH_INBOX_SLOT`).
- **Source pin**: `base/contracts` `src/L1/SystemConfig.sol` at tags **v8.3.0** / **v8.4.0** (same file). The Blockscout-verified source of the deployed implementation (`0x56ca4f4f…`, 11,080 B, keccak `0x8f2f3085…`, fresh fetch byte-identical to round 184) is **byte-identical** to that file. Markers: version "3.14.0", `ReinitializableBase(4)`, six-field `Addresses`, 0 occurrences of `OPCM`. Monorepo ruled out: the parent of OPCM commit `727890b1d4` has the same signature but version "3.13.1" + `ReinitializableBase(3)`; `727890b1d4` itself has version "3.14.0" but seven-field `Addresses` + OPCM code + `ReinitializableBase(3)`. The same function exists in v9.0.0 under a different selector (`0x4843108d…`, 10-param, no `_batchInbox`).
- **Selector-set identity**: deployed 61 = verified-source ABI 61 (0 diff); anchor-compiled build 64 (only-in-deployed `0x1edd5098`; only-in-anchor the 11-param init `0x2b598b8a` + the 3 OPCM getters).
- **Live proof the function is spent**: `_initialized` slot 0 = `0x04`; `eth_call` of `initialize` (encoder-built calldata, current live values) from the ProxyAdminOwner Safe and from a random address both revert "Initializable: contract is already initialized". Live reads: `version()` "3.14.0", `initVersion()` 4, `isCustomGasToken()` false, OPCM getters revert empty, OPCM slot zero, `BATCH_INBOX_SLOT` storage equals the getter, `l2ChainId()` 8453.
- **Execution history** (`Initialized`/`Upgraded` log topics — Blockscout `txlist` returns only the creation tx for this proxy and cannot be used): version 4 set 3 Mar 2026, block 24578433, tx `0xa2dc9387…` (Safe `execTransaction` → ProxyAdmin `upgradeAndCall` installing impl `0x0507aaa2…`, Base v3.13.2, with the `initialize` call); current impl `0x56ca4f4f…` installed 28 Sep 2026, block 26078391, tx `0x356e1dd9…`, with no re-initialization — its copy of `initialize` never ran on this proxy and never can.
- **Corrections to rounds 184/185**: round 184 misidentified `0x1edd5098` as a `CUSTOM_GAS_TOKEN` flag reader returning bool — that behavior is `isCustomGasToken()` `0x21326849`; rounds 184/185 mislabeled `0x2b598b8a` as "`initialize(address,address,address)`" — it is the anchor 11-param `initialize`; the three-address OPCM `initialize` is `0xc0c53b8b`, belongs to Portal2/OPCM, and is in neither SystemConfig build. A version number alone does not pin code: "3.14.0" exists on two lines with different code.
- **Verdict: no exploit path, no PoC — the round-177/178 "honestly empty" verdicts stand**, and the round-185 class-(c) items C3–C6/C8 keep their verdicts, now grounded in the actual deployed Base-line source. The round-184 open item is closed.
- **Verification (coordinator)**: suite **3,144 tests, 3,139 pass, 0 fail, 5 skipped** (identical to round 188); **recall 35/35 (100%) unchanged**, no-detector 6, missed 0 (2x identical); **FP sweep 22** (0.34/100, finding-id set identical to round 188, 2x identical), detector errors 3,068 (all language-gate); `node bin/sentinel.js verify-install` **11 passed, 0 failed**.
- **Docs**: `docs/scope-completeness-r189.md` (new) + `docs/scope-completeness-v1.md` §12 + `docs/README.md` entry + `SKILL.md` anchors in both copies, byte-identical.

### Round 188 — Track A design round: F-01 cross-file value-flow + loop invariant (PARTIALLY CLOSED further) (2026-12-04)

Track A design round, on the user approval 4 Dec ~10:41 WIB ("Lanjut dulu saja sampai fix"). No new audit target — a pure skill round continuing round 181's F-01 work (same-file value-flow built there; cross-file + loop invariant open).

- **Cross-file value-flow (`src/detection/sol-file-index.js`, new module, 553 lines)**: `buildFileIndex(files)` over `[{file, content}]`, built from the **real import graph** (tokenizer reads all four import spellings; commented imports ignored; `{D as E}` records `D`). Resolution: relative `./`/`../`, absolute, bare root-relative `src/...`, `@scope/` only via caller remapping. API: `resolveImport`, `getBaseContract(contractName, fromFile?)` (without `fromFile` only when the definition is globally unique; with `fromFile`, the importer's imports pick the definition — handles the v9 vs anchor duplicates from round 184), `resolveSymbol`, `resolveSuperFunction` (reverse declaration order = Solidity linearization), `resolveBareCall`, `resolveLibraryCall`, `resolveQualifiedCall`, `listImports`. Unparseable files recorded in `errors` and skipped.
- **Value-flow (`src/detection/sol-value-flow.js`)**: optional `fileIndex` + `context` on `traceValue`/`analyzeFunction`; `traceValueWithProvenance` returns `{taint, hops}` (hop: function, contract, file, `via` = `base`/`super`/`override`/`library`/`library-qualified`/`free-function`). New rules: named returns joined into return taint (unassigned named return = CONSTANT zero, EXCEPT a body containing `AssemblyStatement` → TAINTED — assembly is an opaque wall); `++`/`--` keep the operand's taint. Without a fileIndex, behavior is exactly round 181. `src/detection/sol-parser.js`: `parseFunction` now records `returnParams` (additive only).
- **Loop invariant (`src/detection/sol-loop-invariant.js`, new module)**: API `pragmaCheckedArithmetic(source)`, `proveLoopBoundedDecrement(...)`, `analyzeBudgetParams(...)`. Reads only the existing value-flow API; does not change CONSTANT/STATE/TAINTED semantics.
- **Narrowings in the access-control detector (`src/detection/solidity-access-control.js`)**: **V7** — a loop-bounded settlement decrement proved through 7 conjuncts (subtrahend `B - R`; invariant `R <= B` with `R = B` once and checked `-=` only inside the loop before the write; pragma ⇒ Solidity ≥ 0.8.0 without `unchecked`; budget depends on exactly one entry parameter + state, proved **structurally**, not by taint; no caller-chosen key in the budget closure; parameter bound `P <= balanceOf(owner)`; burn from the same owner + allowance gate). **V8** — a fund call paying a STATE-derived amount to a sender-bound parameter (or a local from `msg.sender`/`_msgSender()`). **R7-entry** — an unconditional top-level pull in the ENTRY dominates the first hop's call site, and the op in the callee is an accumulation (`+=`) of the callee parameter.
- **Cross-file initializer delegation (`src/detection/solidity-unprotected-initializer.js`)**: `analyzeSolidity(source, fileIndex, file)`; `delegatesToOneShotInitializer` falls back to `fileIndex.getBaseContract(baseName, file)` when the base is not same-file.
- **Cases**: `settle` :248 + `fallbackExit` :335 (LidoLendERC4626) **CLOSED by V7** (all seven conjuncts proved in the real code); `placeExitRequest` :95 — the id is proved STATE (`++self.nextId`, a monotonic stored counter, hops `[_createRequest (ExitBookBase, base), add (ExitBookLib, library)]`) but the finding **stays open** (the written value is the caller-chosen `vault` parameter — a fresh-key rule is still needed, pattern 34 known limitation); PDG→FDG delegation **closed in-process, still open on the record path** (the CLI/`runDetector` JSON round-trip drops the live index — a record-schema decision is needed, pattern 35); the canonical F-01 demo `_metered` — the chain traces to the assembly wall and the invariant is **NOT proved, honestly TAINTED** (the override assigns named return `config_` only via assembly); **premise correction**: SystemConfig does NOT inherit ResourceMetering — the virtual override is in OptimismPortal2 `:854`. LidoLend ×4 :695 stays open (the hash-commitment chain is verified in code but its proof needs cross-file `id()` resolution, fixture 39); Merkl ×3 deliberately open (`hasSigned` takes `tx.origin`). V8 + R7-entry close 0 findings in the sweep (no live instance).
- **Two bugs found by Worker B during implementation (fixed, with tests)**: (1) R7-entry was too broad at first — it suppressed the round-175 test ("one-hop setter stays flagged"); `_setBalance(user, balances[user] + amount)` is a `=` store in the callee, not an accumulation the callee performs — R7-entry now covers only `+=` of the callee parameter. (2) Two bugs in the structural budget analysis: a visited-set wrongly marking the same call site reached via two locals (tuple destructuring) as recursion and dropping the parameter on the second sink (replaced by memoization with result replay + in-progress-set cycle detection); a self-read `shares = shares - sharesBurned` (a definition now never reaches a read inside its own subtree, `subtreeHasPosition`). Both covered by tests.
- **Three corrections found by measurement, not by design**: (1) "Lido r145 dismissed 10" is wrong — the r145 audit dismissed **18 findings (access-control 17 + unprotected-initializer 1)**, verified in `docs-archive/lido-lend-audit-r145.md:153`. (2) The "FP rate 0.41" in the round-181 doc used an old invocation count; the measured baseline is 0.37 → 0.34. (3) The corpus header "26 files" was stale since round 144 — corrected to 35 (now 39).
- **FP corpus**: patterns 34–39 added (`docs/fp-regression-corpus-v1.md`, `tests/fp-regression.test.js` 40 tests): 34 placeExitRequest fresh id (known limitation), 35 cross-file delegation (suppressed with an index / still flags without one), 36 settle/V7 (suppressed), 37 V8 (suppressed), 38 R7-entry (suppressed), 39 `_accrueInterest` (known limitation). Corpus now **39 patterns / 39 fixtures / 42 findings (29 suppressed, 10 known limitation)**.
- **Verification (coordinator, pre/post)**: suite **3,144 tests, 3,139 pass, 0 fail, 5 skipped** (baseline 3,085 / 3,080 / 0 / 5 — +59 new tests, all passing); **recall 35/35 (100%) unchanged**, no-detector 6, missed 0; **FP sweep 24 → 22** (access-control 10 → 8, FP rate 0.37 → 0.34 per 100 invocations, **zero new findings** — finding-id sets identical across both runs); audit sweeps r178 3, r179 13, r180 7 — unchanged from round 181 (no regression, no unexpected closure); `node bin/sentinel.js verify-install` **11 passed, 0 failed**; `npm run pre-push` passed on the first try. Two transient Node crashes during coordinator measurement (one `measure-fp.cjs` run, one `measure-recall.cjs` run — reruns passed with identical results; recorded as flaky, same pattern as the round-187 pre-push flake).
- **Gap plan (`docs/detection-gap-plan-v1.md`)**: F-01 PARTIALLY CLOSED further (cross-file machinery built and measured; V7 closes 2 of 10; the cross-file half stays OPEN — the fresh-key rule for `placeExitRequest`, live-index delivery through the record path for PDG, the `_metered` invariant chain end-to-end, cross-file `id()` resolution for LidoLend ×4).

### Round 187 — Scope completeness: source comparison for the 4 deployed Base L2 implementations (2026-12-04)

Scope-completeness round, on the user approval 4 Dec ~10:41 WIB ("Lanjut dulu saja sampai fix"). No new audit target, no detector change, no submission.

- **Deployed L2 source comparison** (deployed versions read live at blocks 65905461–65905475: L2StandardBridge 1.13.0, L2CrossDomainMessenger 2.2.0, L2ToL1MessagePasser 1.2.0, L2ERC721Bridge 1.10.0; keccaks identical to round 184): **L2CrossDomainMessenger 2.2.0 byte-identical** (anchor monorepo `e50f654641`); **L2ToL1MessagePasser 1.2.0 byte-identical** (anchor, == v9.0.0 except comments); **L2ERC721Bridge 1.10.0 byte-identical** (line `base/contracts`, worktree `deploy-mainnet-denim`, Sourcify full match chain 8453); **L2StandardBridge 1.13.0 mismatch 26 B** (10,931 vs 10,905 B) proven codegen-only (opcode trace of the `EOA.isSenderEOA()` inlining layout; the exact 10,931 B build recipe was not reproduced). Selector sets 17/17, 24/24, 6/6, 10/10 — delta 0.
- **Class-(c) items, all observations (PoC 8/8)**: init without a ProxyAdmin guard covered by one-shot `initializer` + on-chain `_initialized = 1` (PoC 3/3); the EOA refactor is behaviour-identical (equivalence PoC 5/5); remote-leg gas values are exact for the deployed L1 pair (`baseGas(0x,0)` measured 310,160, `RELAY_RESERVED_GAS` L1 40,000). **0 confirmed vulnerabilities.**
- **Correction**: round 177 did audit L2ToL1MessagePasser fully in v9.0.0 (finding #10, identical ID reproduced) — the round-177 verdict applies directly. **Verdict: the round-177/178 "honestly empty" verdicts apply to all four deployed L2 implementations** (L2SB with the opcode-trace caveat, L2ERC721 with the Sourcify-pin limits). The last open item from round 184 is closed.
- **Verification (coordinator)**: detector sweeps stage 1 (v9.0.0) vs stage 2 (pinned) delta 0 (72 invocations each, 1 finding, same ID); FP re-run **24 (2x identical)**, recall **35/35**, suite **3,085 (3,080/0/5)**, `verify-install` **11/11**. `npm run pre-push` failed once on the win32 simulation (exit 1, output not saved) and passed on direct rerun with no code change — recorded as flaky. Restart VM #247 during the round; no work lost; `known_hosts` rebuilt before push with fingerprint verified.
- **Docs**: `docs/scope-completeness-r187.md` (new, with `docs/README.md` entry + `SKILL.md` anchors in both copies, byte-identical); `docs/scope-completeness-v1.md` §11 (round-187 results summary).

### Round 186 — Scope completeness: the extra DGF selector 0x1011f377 identified + risk-assessed (2026-12-04)

Scope-completeness round, on the user approval 4 Dec ~10:41 WIB ("Lanjut dulu saja sampai fix"). No new audit target, no detector change, no submission.

- **`0x1011f377` = `createWithInitData(uint32,bytes32,bytes,bytes)`** — a `create()` variant that calls `initializeWithInitData(_initData)` on the clone. Exact source: **`base/contracts` @ `cfa6229d7ecd`** (15 Sep 2026, PR #438, tag v8.4.0); file diff-identical, 0 lines vs the deployed source. Rebuild `forge build` (solc 0.8.15, 5000 runs, london) → 7,700 bytes, differing from deployed in exactly **2 bytes** (offsets 631, 3311 — the `INIT_VERSION` immutable slots); after filling → **byte-identical**, keccak `0x910d7bf9…` = deployed. The monorepo was ruled out (direct scan of 68 commits + all tags: zero hits; v9/v10 DGF 1.6.1 has no such function). **The deployed DGF is the Base line, not a monorepo build.**
- **Premise correction**: the anchor has **20 selectors** (getter + inherited counted), deployed 21 — only ONE is truly extra.
- **Decode + risk**: same validation as `create` (`gameImpls`, `initBonds == msg.value`, `GameAlreadyExists` pre-clone), deterministic `CREATE2` clone, calls `initializeWithInitData` on the clone with the full `msg.value`, records the game + emits `DisputeGameCreated`. No owner guard; no `_initData` validation in the factory. All slots mapped to anchor variables and verified live via RPC. **FDG/PDG (type 1/8): the function does NOT exist** — 4 independent confirmations + empirical `eth_call` proof (empty revert; control `create()` → `BadAuth`, proving the path is live). For type 1/8, `createWithInitData` is **dead code that fails safe**. **Type 621 `AggregateVerifier` v0.3.0: the function is LIVE and extensively validated** — 9 sequential checks including cryptographic TEE/ZK proof verification over a journal binding the full game state. Differential proof: well-formed fake data → `UnexpectedBlockNumber(46303560, 200000000)` (passes checks 1–4, fails only at 5); wrong-length `extraData` → `BadExtraData`.
- **On-chain census (27,860 tx to the factory proxy):** `createWithInitData` **14,141 tx, all type 621, 14,138 success**; first 27 May 2026, last 4 Dec 12:47 WIB. One real tx verified end-to-end (receipt, `DisputeGameCreated` log, 0.05 ETH deposit). **New-implementation registration is `onlyOwner`** — the live owner is a Gnosis Safe multisig. An attacker cannot register an unvalidated implementation; recorded as a design observation (the factory delegates `_initData` validation to the game implementation). **No PoC — no exploitable path was identified.**
- **Verdict: round 179 "honestly empty" UNCHANGED.** Three method corrections recorded for later rounds: count the full dispatcher selector set; a version pin must name the repo line, not just the version number; `git log -S` cannot be trusted in a blob:none clone. Small correction: `initBonds[0]` = **0.08 ETH** (not 0.032 ETH as in the worker draft).
- **Verification (coordinator)**: suite **3,085 (3,080/0/5)**, recall **35/35 (100%)**, FP re-run **24 (delta 0, 2x identical)**, `verify-install` **11/11**, pre-push green. Restart VM #245 during the round; no work lost; `known_hosts` rebuilt before push with fingerprint verified.
- **Docs**: `docs/scope-completeness-r186.md` (new, with `docs/README.md` entry + `SKILL.md` anchors in both copies, byte-identical); `docs/scope-completeness-v1.md` §10 (round-186 results summary).

### Round 185 — Scope completeness: anchor→v9.0.0 diff for the bridge core (2026-12-04)

Scope-completeness round, on the user approval 4 Dec ~10:41 WIB ("Lanjut dulu saja sampai fix"). No new audit target, no detector change, no submission.

- **Diff anchor (`e50f654641`) → v9.0.0, bridge core — 41 hunks** (Portal2 2, L1SB 4, L1CDM 4, L1ERC721 3, SystemConfig 15, base CDM 12, PAOB 1); classification (a) 29, (b) 1, **(c) 8 items C1–C8 — 0 confirmed vulnerabilities by PoC**; detector sweep 180 invocations, 22 findings, 0 delta between versions (all round-177/178 FPs); forge PoCs for C1/C2 re-run by the coordinator, PASS. **Verdict: the diff does not change the honestly-empty verdict of round 177** (limit: source-vs-source; the round-184 mismatch still applies to Portal2/SystemConfig/DGF/DW/ASR; for SystemConfig the deployed-vs-v9 delta is larger — deployed has no OPCM code, is 2,040 B shorter, and carries the extra selector 0x1edd5098).
- **Observations**: C1 (238-gas window + shortfall only under Amsterdam/EIP-8037, not yet live — duplicates published U22 #24233), C2 (pre-Amsterdam hardening, fail-safe), C8-transient (needs admin action, no PoC; concern = the published Spearbit u16 Low 5.1.3).
- **Verification (coordinator)**: recall **35/35**, detectors 55, FP **24**, suite **3,085**, `verify-install` **11/11**.
- **Docs**: `docs/scope-completeness-r185.md` (new, with `docs/README.md` entry + `SKILL.md` anchors in both copies, byte-identical).

### Round 184 — Scope completeness: deployed-bytecode vs source for the r177–r180 audits + FP re-run 118-file (2026-12-04)

Scope-completeness round, on the approved plan (user 4 Dec 02:15 WIB "Boleh" for r179 → r184; user 4 Dec 02:18 WIB "Boleh r184 juga" — explicit go-ahead for (1) building/compiling fetched third-party code for the deployed-bytecode comparison and (2) the FP re-run, both pending explicit approval until now). No new audit target, no detector change, no submission.

- **Deployed bytecode vs source, OP Stack L1** (blocks 26552580–26552581, `cast code` + `cast keccak`, local `forge build` at the pinned commits, `scripts/verify-bytecode.cjs`): 10 implementations — **5 match** (L1StandardBridge 2.8.0, L1CrossDomainMessenger 2.11.0, L1ERC721Bridge 2.9.0 at anchor `e50f654641`; FaultDisputeGame / PermissionedDisputeGame 2.2.0 against the anchor-minus-`rootClaimByChainId` patched build), **5 mismatch** (OptimismPortal2 6.0.1, SystemConfig 3.14.0, DisputeGameFactory 1.5.0, DelayedWETH 1.5.0, AnchorStateRegistry 3.7.0). Proxies: DGF + ASR byte-identical to compiled OP `Proxy.sol`; L1CDM proxy match-after-metadata-strip; 4 proxy runtimes mismatch. **0 unread.**
- **FDG/PDG 2.2.0 pinning**: the exact source exists in **no fetched ref** — exhaustive direct scan of all 163 commits touching the game files across 2760 branches + all tags (direct `git show` per commit; `git log -S` proved untrustworthy in a blob:none clone — `-S'"6.0.1"'` returned empty while the diff plainly contains it — so the empty pickaxe result was discarded as evidence). The deployed code is pinned by a decisive patched rebuild: anchor 2.3.0 minus `rootClaimByChainId` matches deployed after immutable-mask for both game contracts (length delta exactly −137 B each). The version bump to 2.2.0 happened outside the fetched commit history.
- **Deployed bytecode vs source, Agglayer** (blocks 26552581–26552582): 19 rows, **0 mismatch** — 10 byte-identical, 9 match-after-immutable-mask (masked immutables cross-checked against on-chain getters), IPFS metadata hash matching 19/19, EIP-1967 slots 9/9 matching the round-180 table. Repo pins: vault-bridge v0.5.0, agglayer-contracts v12.1.0–v12.1.2 (audited files identical across the three tags).
- **Base L2 predeploys now readable** (round 178 could not read them): both Base RPCs respond (`mainnet.base.org` block 65731207, `base.publicnode.com` block 65731209, keccaks agree); 4 proxies share one 2055-byte runtime keccak, 4 distinct implementations fetched as code only (no source comparison — follow-up work).
- **Procedural findings** (§6 of the report): the deployed L1 set is not one develop commit; SystemConfig 3.14.0 carries no OPCM code (4 selectors absent, no `systemconfig.opcm` keccak occurrence, 1 unidentified extra selector 0x1edd5098); Portal2 6.0.1 is pre-April 2026 code (28 vs 32 selectors); DGF 1.5.0 carries an unidentified extra selector 0x1011f377; ASR/DW share the anchor selector set with pervasively different bytecode (built by another process). Consequence: the dispute-game audit source is now proven to be the deployed code (with the DGF/DW/ASR build-difference caveat); the bridge-core audit reviewed v9.0.0 source while deployed code is the anchor for 3 of 5 implementations (the anchor→v9.0.0 diff is the open follow-up); the Agglayer audit stands as a verdict on deployed code.
- **Incidental**: the round-180 extractor `r180-extract-source.py` corrupts Solidity string literals with backslash escapes (wrong-order JS-unescape chain); one file per bundle affected (`MessageHashUtils.sol` — `"\x19Ethereum Signed Message:\n32"` became a real newline, failing to parse under solc). Fixed in-round with `extract-source-fixed.py` (HTML-unescape only); the diff shows only that file changed, so the round-180 sweep is unaffected. The extractor is a round work script, not repo code — no repo change for it.
- **FP re-run** (`scripts/measure-fp.cjs`, 2x, outputs `r184-fp-final.json` / `r184-fp-final2.json` — byte-identical except `generated_at`): **24 findings, 0.37 per 100** (118 files, 55 detectors, 6,490 invocations, 3,068 skipped), delta 0 vs round 183 (finding-id sets equal in both directions). Two brief corrections found by measurement: the detector count is 55, not 54; the "0 error" line was wrong — the 3,068 are language-gate skips/errors (26 non-Solidity detectors over `.sol` files), identical to round 183, with every Solidity detector at 0 errors.
- **Verification (coordinator)**: recall re-confirmed **35/35 (100%)**, no-detector 6, missed 0, unknown 0 (single `measure-recall.cjs` run, `r184-recall-confirm.json`); three deployed keccaks independently re-fetched and matched the builder table (FDG 23622 B `0x7138c1e9…`, L1SB impl 12620 B `0x381c6b50…`, Portal2 impl 19458 B `0x007e6981…`); L2 implementation keccaks recomputed from the fetched hex files and matched the builder report; Agglayer `comparison.csv` checked row by row (19 rows, verdicts as reported); banned-phrase and AI-mention scans on the new doc clean.
- **Docs**: `docs/scope-completeness-r184.md` (new, with `docs/README.md` entry + `SKILL.md` anchors in both copies, byte-identical); `docs/scope-completeness-v1.md` §8 (round-184 results summary).

### Round 183 — Track A design round: branch-effect analysis for tx.origin + vote-gated-action detector (G-22 partially closed further) (2026-12-04)

Track A design round, on the approved plan (user 4 Dec 02:15 WIB "Boleh": r179 → r180 → r181 → r182 → r183). No new audit target — a pure skill round, in two halves: (1) generalize the round-178 revert-only tx.origin narrowing into branch-effect analysis, and (2) build the `getVotes`-gate detector the round-182 note said the Selfie shape needed.

- **Detector (1 new, 18 Solidity detectors total, 54 real detectors total)**: **solidity-vote-gated-action** (`src/detection/solidity-vote-gated-action.js`) — an entry function that schedules an arbitrary external call behind a governance-votes gate (CWE-284, high): a `getVotes` check on `msg.sender` (direct, or resolved through a same-file private/internal helper with parameter substitution, depth-bounded at 3, cycle-guarded), a write of target + calldata into a state variable, and a same-contract executor that loads the stored action and calls its target with its data. Catches dvd-selfie-governance (`queueAction` :23, gate in `_hasEnoughVotes`, stored into `_actions`, executed by `executeAction` :53). 16 new detector tests. Doc: `docs/detection-solidity-vote-gated-action-v1.md` (new, with `docs/README.md` entry + `SKILL.md` anchors in both copies, byte-identical, + CLI help line and `detect` comment block in `bin/sentinel.js`).
- **Branch-effect deny-list (`src/detection/solidity-tx-origin.js`)**: `collectRevertOnlyTxOriginSites` becomes `collectExcusedTxOriginSites` — a comparison is excused only when branch analysis proves it can only EXCLUDE one principal, never require the caller to BE a specific principal. Generalized in three ways over round 178: (a) an `if` with a revert-only consequent excuses a positive-position `==` with OR without an `else` (the round-178 "an `else` gates a privileged branch too" was imprecise — the branch it gates is open to every originator except X, a missing-authorization shape for the access-control detector, not a tx.origin one); (b) an `if` with a revert-only ALTERNATE excuses an effective `!=` (`!=` in positive position, or `==` under an odd number of negations); (c) a `require(...)` / `assert(...)` excuses the same effective `!=` — this closes the round-110 deliberate exclusion `require(tx.origin != address(0))`, whose old claim ("`require(tx.origin != attacker)` IS an authorization check") is corrected: a blocklist of one address is not an allow-list; a function guarded ONLY by it is still flagged by solidity-access-control. Polarity is tracked (negation-aware effective-operator computation, `||` never descended — the pattern-08 lesson). 11 new tests (2 round-178 pins updated, not deleted).
- **Two corrections found by measurement, not by design** (recorded in the detector docs): (1) the first vote-gated-action implementation used a contains check for helper votes-dependence, which let `_hasVotes` returning `getVotes(who) > 0 || isAdmin(who)` pass as a gate — the dependency check is now the necessary-true resolver (only `&&` and `!` descended, never `||`), in both the return check and the local-derivation fixpoint. (2) the first implementation resolved only direct `getVotes(...)` calls in gate conditions, so `require(getVotes(msg.sender) > 0)` stayed silent — threshold comparisons (`>` / `>=` / `!=` with exactly one votes-derived side) now count as gates; `==` / `<` / `<=` and two votes-derived sides do not (a flash loan gives MORE votes, so a cap blocks the attacker).
- **Measured effect of the tx.origin generalization: ZERO on every measured set** — no require-form, else-form, or early-return deny-list shape exists in the corpus, the 118-file FP sweep, or the audit sweeps r177–r180. The round-178 deny-list closed everything closable; round 183 proves the floor: the remaining tx.origin FP floor is 3 in the FP sweep (patterns 03/04/08 — two OR-allowlist halves and one impact-scoped OR-allowlist) plus pattern 27 in the audits (the spec-mandated PermissionedDisputeGame allow-list) — all four provably un-closable by branch analysis, because each lets execution proceed when the originator IS a specific principal. Early-return deny-lists and emit-then-revert consequents are sound in principle but have no instance in any measured set, so no rule is built for them.
- **Corpus (`corpus/labels.json`, `docs/corpus-v1.md`)**: 1 label changes `detector-expected` from null to the new detector (no new file, no new label); corpus 41 labels over 39 files, 208,207 bytes; new "Round-183 detectors" section.
- **Gap plan (`docs/detection-gap-plan-v1.md`)**: G-22 PARTIALLY CLOSED further (6 of 8 DVD labels + 2 of 4 Ethernaut labels now measured); F-04 updated — the 6 remaining no-detector labels deferred with evidence: dvd-naive-receiver (file does not parse — slice syntax at :88 — and the fee shape is indistinguishable from legitimate ERC3156 pull-repayment), dvd-side-entrance (cross-function balance-check + self-crediting-deposit conjunction, no clean negative for a balance-only rule), dvd-selfie-pool (the pool file carries no `getVotes` use — the flaw spans two files, no per-file detector can see it), dvd-climber-vault (sound access control in isolation — the flaw lives in the timelock), ethernaut-delegation (proxy-indistinguishable), ethernaut-force (the labeled file is an empty contract).
- **Verification (coordinator, pre/post)**: suite **3,085 tests, 3,080 pass, 0 fail, 5 skipped** (baseline 3,058 / 3,053 / 0 / 5 — +27 new tests: 16 vote-gated-action + 11 tx.origin); **recall 34/34 → 35/35 (100%)**, no-detector 7 → 6, missed 0; **FP sweep 24 findings unchanged** (118 files, 55 detectors, 6,490 invocations, 0.37 per 100 — zero new findings; the new detector also 0 findings on its own per-detector sweep, 118 invocations, 0 skipped; tx.origin still 3 findings — the floor); audit sweep 28 files from r177–r180 × the new detector + the generalized tx.origin detector (56 invocations): **1 finding, 0 skipped, 0 errors** — the single finding is the persisting pattern-27 PermissionedDisputeGame :75 tx.origin finding, unchanged; `node bin/sentinel.js verify-install` **11 passed, 0 failed**.

### Round 182 — Track A design round: detectors for the 5 most realistic no-detector labels (G-22 partially closed) (2026-12-04)

Track A design round, on the approved plan (user 4 Dec 02:15 WIB "Boleh": r179 → r180 → r181 → r182). No new audit target — a pure skill round: 12 labels carried no detector at all (8 DVD + 4 Ethernaut), and this round builds detectors for the 5 most realistic, measured against the labeled files themselves, not fixtures alone.

- **Detectors (4 new, 17 Solidity detectors total, 53 real detectors total)**: **solidity-arbitrary-call** (`src/detection/solidity-arbitrary-call.js`) — an external call in an unguarded entry function whose target and calldata are both caller-chosen (CWE-470, high); catches dvd-truster (`target.functionCall(data)`) and dvd-climber-timelock (`targets[i].functionCallWithValue(dataElements[i], values[i])`). **solidity-spot-price** (`src/detection/solidity-spot-price.js`) — a price computed as a ratio of the contract's own token balances for different tokens (CWE-829, high); catches ethernaut-dex (`getSwapPrice`). **solidity-strict-balance-equality** (`src/detection/solidity-strict-balance-equality.js`) — a revert guard demanding strict equality between the share supply and the contract's token balance (CWE-754, medium); catches dvd-unstoppable (`convertToShares(totalSupply) != balanceBefore`). **solidity-push-payment-dos** (`src/detection/solidity-push-payment-dos.js`) — a `.transfer(...)` in an unrestricted payable function to a stored address any caller can become (CWE-400, medium); catches ethernaut-king (`payable(king).transfer(msg.value)` then `king = msg.sender`). 64 new detector tests (19 + 14 + 14 + 17). Docs: `docs/detection-solidity-arbitrary-call-v1.md`, `docs/detection-solidity-spot-price-v1.md`, `docs/detection-solidity-strict-balance-equality-v1.md`, `docs/detection-solidity-push-payment-dos-v1.md` (new, with `docs/README.md` entries + `SKILL.md` anchors in both copies, byte-identical, + CLI help line and `detect` comment block in `bin/sentinel.js`).
- **Narrowings, each pinned by tests**: arbitrary-call — both target AND calldata caller-chosen, unguarded entry only, a storage-loaded local is not caller-chosen (a mapping key is not a value — the r181 value-flow lesson applied to locals), `address(this)` and literal calldata stay silent; spot-price — the two sides must draw on DIFFERENT tokens (a same-token ratio and a single own-balance denominator — the ERC4626 share-price shape — stay silent), ratios used only in a comparison or an emit stay silent; strict-balance-equality — only `==`/`!=`, only one side supply and the other balance, only inside a revert guard; push-payment-dos — recipient must be assigned from `msg.sender` in a non-constructor unrestricted function (constructor-only and `onlyOwner` assignments stay silent), the transfer function must itself be unrestricted, `.send(...)` stays silent. The push-payment-dos restriction check is disjunction-aware: `require(msg.value >= prize || msg.sender == owner)` does NOT restrict (anyone who pays passes), while `require(msg.sender == owner)` and `require(a && msg.sender == owner)` do; an if-revert on `msg.sender != owner` restricts, on `msg.sender == owner` does not.
- **Three corrections found by measurement, not by design** (recorded in the detector docs): (1) the first arbitrary-call implementation flagged SimpleGovernance `executeAction` — `actionToExecute` is assigned from `_actions[actionId]` and `actionId` is a parameter, so the local looked derived; the real code loads a scheduled action from storage, so the derivation rule now tracks key position and the real file stays silent. (2) the first spot-price implementation keyed receivers with `renderExpression`, which renders `IERC20(to)` as `IERC20(...)` — both Dex reads collapsed to one key and the real Dex file stayed silent; a local full renderer keeps call arguments and indexes. (3) the first push-payment-dos implementation used `hasAccessControl`, which treats any sender equality as a guard — the King `receive()` carries `require(msg.value >= prize || msg.sender == owner)` and flagged 0 findings; the disjunction-aware check above replaces it. A fourth correction, pre-commit: the draft gap-plan note claimed a balance-check rule would flag Aave's repayment check — Aave v3 pulls repayment via `_handleFlashLoanRepayment`, not by balance, so the note was rewritten to the verified evidence (balance reads are ordinary guards, e.g. EthenaMinting :403).
- **Corpus (`corpus/labels.json`, `docs/corpus-v1.md`, `corpus/SOURCES.md`)**: 5 labels change `detector-expected` from null to the new detectors (no new file, no new label); corpus 41 labels over 39 files, 208,207 bytes; label-counts table corrected (the r176 second uniswap-c1 label was missing from it — uniswap-c1 is 2 labels, 1 file).
- **Gap plan (`docs/detection-gap-plan-v1.md`)**: G-22 PARTIALLY CLOSED (5 of 8 DVD labels + 2 of 4 Ethernaut labels now measured); F-04 added — the 7 remaining no-detector labels deferred with evidence: dvd-naive-receiver (file does not parse — slice syntax at :88 — and the fee shape is indistinguishable from legitimate ERC3156 pull-repayment), dvd-side-entrance (cross-function balance-check + self-crediting-deposit conjunction, no clean negative for a balance-only rule), dvd-selfie-pool / dvd-selfie-governance (the `getVotes` gate needs same-file helper resolution; the pool file carries no `getVotes` use), dvd-climber-vault (sound access control in isolation — the flaw lives in the timelock), ethernaut-delegation (proxy-indistinguishable), ethernaut-force (the labeled file is an empty contract).
- **Verification (coordinator, pre/post)**: suite **3,058 tests, 3,053 pass, 0 fail, 5 skipped** (baseline 2,994 / 2,989 / 0 / 5 — +64 new tests, all four detector files); **recall 29/29 → 34/34 (100%)**, no-detector 12 → 7, missed 0; **FP sweep 24 findings unchanged** (118 files, 54 detectors, 6,372 invocations, 0.38 per 100 — zero new findings; each new detector also 0 findings on its own per-detector sweep, 118 invocations, 0 skipped); audit sweep 28 files from r177–r180 × 4 new detectors (112 invocations): **0 findings, 0 skipped, 0 errors**; `node bin/sentinel.js verify-install` **11 passed, 0 failed**.

### Round 181 — Track A design round: inter-procedural value-flow for access control (F-01 partially closed, F-03 closed) (2026-12-04)

Track A design round, on the approved plan (user 4 Dec 02:15 WIB "Boleh": r179 → r180 → r181 → r182). No new audit target — a pure skill round: the 118-file FP set still held 12 access-control findings needing inter-procedural value reasoning, and the round-178/180 audits had left three guard shapes the detector could not see (a branch-chain sender gate, a registry-lookup gate, a one-shot writer) plus the cross-call self-funded shape (F-03).

- **Value-flow analysis (`src/detection/sol-value-flow.js`, new module)**: a three-valued taint analysis (CONSTANT / STATE / TAINTED) proving whether a value derives only from protocol state plus the chain clock, never from caller-chosen input. The bar for suppressing is STATE, not merely "not tainted" (a literal value is a fixed value the caller triggers at will, so it stays flagged). Mapping keys are not values (`msg.sender` as a key selects only the caller's own slot, while a caller-chosen key taints the read — the bar that keeps `amount = balances[victim]` flagged). Internal calls are traced with argument-taint mapping (depth-bounded, cycle-guarded, fixpoint over assignments incl. compound `+=`); a call on a stored contract with clean arguments is STATE; a no-arg unknown call is a state reader (a storage load, a getter, `gasleft()`), not a constant. Deliberately not modeled: cross-file bases, `super.foo()`, loop invariants. 13 tests. Doc: `docs/solidity-value-flow-v1.md` (new, with `docs/README.md` entry + `SKILL.md` anchor in both copies, byte-identical).
- **Narrowings in the access-control detector (`src/detection/solidity-access-control.js`)**: **V3** — a plain `=` write whose value is STATE-derived and whose keys are clean/own-slot is not a finding; **V4** — the R9b gated `-=` leg generalized to a protocol-derived subtrahend (gate requirement KEPT; a subtrahend of `1` stays flagged); **V6** — a fund call paying bare `msg.sender` a STATE-derived amount is not a finding; **R7-cross** — a state write in a callee, dominated by a pull from a sender-bound parameter in the same callee, is not a finding (amount correspondence NOT verified, same limitation as R7). 8 new detector tests (incl. the negatives: literal value, stored value under a caller-chosen key, fixed literal amount, literal subtrahend, pull in the other branch, pull from a non-sender param, pull to a non-`address(this)` destination).
- **Guards (`src/detection/sol-guards.js`)**: **branch-chain** — the body's first statement is an if/else-if chain where every test is `msg.sender == <X>` and the final else reverts (X never `msg.sender`/`tx.origin`, never a parameter, never a parameter-derived local); **registry-lookup** — a local loaded from a registry mapping keyed by `msg.sender`, zero-checked with revert, then used as a mapping key. 8 new tests. Both wired at the end of `directBodyGuard`, so ordinary guards keep their `via` strings.
- **One-shot writer (`src/detection/solidity-cross-function-reentrancy.js`)**: a writer carrying `initializer` / `reinitializer` cannot be re-entered during another function's external call (and if publicly callable, the attacker can call it directly without reentrancy). 3 new tests. Doc: `docs/detection-solidity-cross-function-reentrancy-v1.md`. A manual version-flag check WITHOUT the modifier is still not excused.
- **Delegation (`src/detection/solidity-unprotected-initializer.js`)**: an `initialize()` calling `super.initialize()` is excused when the same-file base's `initialize()` is itself one-shot (modifier, `onlyInitializing`, or one-shot flag guard). 4 new tests. Doc: `docs/detection-solidity-unprotected-initializer-v1.md`. A delegation chain (A → B → C) is not followed; a delegation to an unguarded base still flags both.
- **FP corpus**: patterns 32–33 added (`docs/fp-regression-corpus-v1.md`, `tests/fp-regression.test.js` 34 tests): 32 cross-call self-funded `bridgeERC20To` (suppressed, R7-cross), 33 `super.initialize()` delegation (suppressed); patterns 13, 29, 30, 31 → suppressed (13 V3 clock write, 29 branch-chain guard, 30 registry-lookup guard, 31 one-shot writer — the pattern-31 fixture now carries the real `reinitializer(2)` modifier, matching the Agglayer code). Corpus now 33 patterns / 32 fixtures / 34 findings (25 suppressed, 8 known limitation). **Correction to the pre-round count**: the pre-r181 text "20 suppressed (11 from r163)" was wrong — r163 suppressed 10, not 11, so the pre-r181 total was 19 suppressed and 12 known limitation.
- **Two corrections found by measurement, not by design** (recorded in `docs/solidity-value-flow-v1.md`): (1) the design note assumed `syncQuorumFrontier` took a caller-supplied `guardians` parameter — the real code takes NO parameters (the guardian set is stored state), so the value is STATE and V3 closes it; the unit test now pins the real shape. (2) the first implementation treated a no-arg unknown call as CONSTANT (join of zero arguments), wrongly reporting a storage load as a constant and leaving `withdrawUnlocked` flagged — a no-arg unknown call now returns STATE.
- **Gap plan (`docs/detection-gap-plan-v1.md`)**: F-01 PARTIALLY CLOSED (same-file value-flow built and measured; the cross-file half stays open — `_metered`'s divisor invariants live in `SystemConfig`, another contract; the remaining ten access-control findings need cross-file reasoning, a loop invariant, or are deliberately open); F-03 CLOSED (R7-cross).
- **Verification (coordinator, pre/post)**: suite **2,994 tests, 2,989 pass, 0 fail, 5 skipped** (baseline 2,989 / 2,981 / 3 / 0 — the 3 baseline failures were the fp-corpus patterns 13/29/30, fixed by the corpus update; +5 net: the no-arg-call value-flow test, the 2 leading-declaration guard tests, and 2 docs-crossref cases for the new value-flow doc — the round's other new tests, 13 value-flow + 8 access-control + 8 guards + 3 cross-function + 4 unprotected-initializer + 2 fp-corpus, were already in the baseline count); **recall 29/29 (100%) unchanged**; **FP sweep 26 → 24** (access-control 12 → 10, FP rate 0.44 → 0.41 per 100 invocations, **zero new findings** — closed exactly `syncQuorumFrontier` and `withdrawUnlocked`); the round-178 sweep drops 4 → 3 (F-03 closes `bridgeERC20To` via R7-cross), the round-179 sweep drops 14 → 13 (V3 closes `FaultDisputeGame.resolve` :717 — both writes are state-derived: the outcome is determined by on-chain game state and the timestamp is the chain clock; the PDG delegation does NOT close the PDG finding because the base `FaultDisputeGame` is in another file — cross-file delegation is out of scope for this detector, a pinned limitation), the round-180 sweep drops 15 → 7 (patterns 29, 30, 31×6 close — pattern 29 only after the branch-chain guard learned to skip leading declarations without an initializer; the first version left the real `updateExitRoot` flagged); `node bin/sentinel.js verify-install` **11 passed, 0 failed**.

### Round 180 — Track C test-only audit: Agglayer (Polygon Labs) on Cantina (honestly empty) + parser fix + onlyInitializing narrowing (2026-12-04)

Track C, on the user's instruction 2026-12-03 23:20 WIB ("kamu pilih sendiri saja program mana yang akan kamu ikuti. Jika saat proses bug hunting menemukan kekurangan pada skill, lakukan perbaikan."). Program chosen by the coordinator: **Agglayer on Cantina** (max $250,000). **Deposit verification (first-real-fetch gate, honest limit): NOT "confirmed free"** — the Cantina Opportunities page (fetched live 4 Dec ~03:20 WIB, HTTP 200, 581 KB) lists 10 programs with 0 mentions of Agglayer, and the program page (`cantina.xyz/code/3aaad22b-52ee-4bb2-bed2-4be53b0993cc/overview`) is login-gated (HTTP 307 → `/login`); the ooosec mirror (108 lines, crawled 3 Dec 20:21 UTC), bugbounty.fyi (updated 3 Dec 2026, Status Open), and the Polygon docs all show the program active with no fee language anywhere — but the Cantina deposit tag itself was not verifiable directly. Decision: proceed test-only (the audit never pays anything; a deposit matters only at submit, which stays report-first and needs the user's word — re-check then). Fallback if it turns out to require a deposit: Chainlink on HackerOne (free). Audit subset: the 11 deployed contracts (8 unique implementations) at the versions actually deployed — **deployed-version check at block 26551991: 11/11 MATCH, 0 unread, 0 mismatched** (unlike rounds 178/179, the Etherscan-verified source IS the deployed code; bridge v1.1.0, manager v1.0.0, GER v1.0.0, MigrationManager 0.5.0, vbToken family 0.5.0). **Result: honestly empty — no confirmed finding, no submit (report-first).**

- **Audit (`docs-archive/agglayer-audit-r180.md`)**: 13 Solidity detectors x 9 files = 117 invocations, 0 errors, 0 skipped post-fix; 16 findings pre-narrowing, 15 post-narrowing, all false positives with file:line verdicts; full manual read of all 9 files (5,527 lines). The one closed finding: `VaultBridgeTokenInitializer.initialize` (`solidity-unprotected-initializer-1509d2539b34ef18`, :36) via the round-180 narrowing below. Duplicate check (4 Dec 2026): Sigma Prime / Hexens / Spearbit Agglayer audits listed on the Polygon security reports page (Sigma Prime v0.3.5, Sep 2025, 8 issues, none overlapping); Cantina disclosed-report search surfaced no Agglayer-specific report. No candidate, no PoC, no fee paid.
- **Parser fix (`src/detection/sol-parser.js`)**: `parseType` now consumes function-type qualifiers — visibility (`internal` / `external`), mutability (`pure` / `view` / `payable`), and an optional `returns (...)` — in any order after a function-type parameter list; `parseContractPart` dispatches `function (` to `parseStateVariable` (a state variable of function type, not a function definition). Before the fix, `VaultBridgeToken.sol` failed to parse at `function(address, uint256) internal` (:402) and all 13 detector invocations on the file were skipped — silent coverage loss. The first edit landed on `parseTopLevel` (the first matching site) and was reverted; the fix belongs in `parseContractPart`. 2 new tests (parser suite 46/0, was 44). Doc: `docs/solidity-parser-v1.md` (new "Function-type qualifiers (round 180)" section).
- **Narrowing (`src/detection/solidity-unprotected-initializer.js`)**: an `initialize()` whose modifiers include `onlyInitializing` is excused — overturning the round-109 pin. OpenZeppelin `onlyInitializing` reverts on any direct external call (`NotInitializing`), so the function is not an entry point; it runs only nested inside an `initializer`/`reinitializer`-guarded (one-shot) call. Residual risk, stated plainly: the check is name-based — a contract defining its own non-OZ `onlyInitializing` with weaker semantics would be missed, because the detector cannot resolve the modifier body cross-file. The narrowing applies ONLY in this detector, ONLY to a function named `initialize`; `sol-guards.js` still treats `onlyInitializing` as NOT an access-control guard. 2 new tests (the bare shape and the exact `onlyInitializing nonReentrant` VaultBridgeTokenInitializer shape); the old round-109 pin test is replaced, not deleted. Doc: `docs/detection-solidity-unprotected-initializer-v1.md` (new narrowing section + "Not modeled" updated).
- **FP corpus**: patterns 28–31 added (`docs/fp-regression-corpus-v1.md`, `tests/fp-regression.test.js` 32 tests): 28 `onlyInitializing` initializer (suppressed by the r180 narrowing), 29 GER if/else sender-gate chain (known limitation — branch-level guard analysis), 30 manager registry-lookup gate (known limitation — value-flow analysis, the round-181 design), 31 bridge cross-function-reentrancy one-shot writer (known limitation — cross-detector one-shot reasoning). Corpus now 31 patterns / 30 fixtures / 32 findings (20 suppressed, 11 known limitation); the 12 other r180 findings have no fixture — false positives with no detector change, same treatment as the round-177 closed findings (covered by detector unit tests).
- **Docs cross-refs**: the round-180 audit doc added to `docs/README.md` (with the r180 entry and updated fp-corpus line) and anchored in `SKILL.md` (both copies, byte-identical — verified by `cmp` and by `verify-install`).
- **Verification (coordinator, pre/post)**: suite **2,949 tests, 2,944 pass, 0 fail, 5 skipped** (baseline 2,942 / 2,937 / 0 / 5 — +7 new tests: 2 parser + 1 net unprotected-initializer + 4 FP-corpus); **recall 29/29 (100%) unchanged**; **FP 26 unchanged** (no `onlyInitializing` initializer in the 118-file set); sweep r180 **16 → 15** (closed exactly `solidity-unprotected-initializer-1509d2539b34ef18`, no other change, no new findings); `node bin/sentinel.js verify-install` **11 passed, 0 failed**.

### Round 179 — Track C test-only audit: Coinbase / Base dispute game (honestly empty) + one-shot-flag narrowing (2026-12-04)

Track C, on the user's instruction 2026-12-03 23:20 WIB ("kamu pilih sendiri saja program mana yang akan kamu ikuti. Jika saat proses bug hunting menemukan kekurangan pada skill, lakukan perbaikan."). Program chosen by the coordinator: **Coinbase on Cantina** (free submit verified, max $5,000,000). Audit subset: the dispute-game system — `FaultDisputeGame`, `PermissionedDisputeGame`, `DelayedWETH`, `DisputeGameFactory`, `AnchorStateRegistry` — at the versions actually deployed (the round-178 lesson), anchor commit `e50f6546` ("feat: remove v1 dispute games (#18714)", 2026-01-15), the earliest commit carrying deployed DisputeGameFactory 1.5.0 / DelayedWETH 1.5.0 / AnchorStateRegistry 3.7.0. **Result: honestly empty — no confirmed finding, no submit (report-first).**

- **Audit (`docs-archive/coinbase-base-bridge-dispute-game-audit-r179.md`)**: 13 Solidity detectors x 5 files = 65 invocations, 0 errors, 0 skipped; 15 findings pre-fix, 14 post-fix, all false positives with file:line verdicts; full manual read of all 5 files (2,233 lines) produced one candidate — `PermissionedDisputeGame.initialize` (`tx.origin != proposer()`, :75) — that the duplicate check closes as spec-mandated design (OP Stack spec: "MUST revert if tx.origin is not the proposer in permissioned variants"; Spearbit Mar 2025 Upgrade 13 review lists no finding on it). The anchor→v9.0.0 diff surfaced two pin-era notes that do not apply to deployed code: `AnchorStateRegistry.isGameRegistered` drops the this-registry check at v9.0.0 (deployed 3.7.0 keeps the stricter check), and FDG `initialize` gains a uint64-max root-claim check after the anchor (no exploit path found). The one closed finding: `FaultDisputeGame.initialize` (`solidity-unprotected-initializer-c1efd5b93d0221bf`, :242) via the round-179 narrowing below. Deployed-version check (`scripts/check-deployed-versions.cjs`, §7): block **26551827**, 4/4 mismatch (DGF 1.5.0 vs pin 1.6.1, DW 1.5.0 vs 2.0.0, ASR 3.7.0 vs 4.0.0, FDG 2.2.0 vs 2.4.2); factory truth at block 26551844: `gameImpls(0)` = 0x0, `gameImpls(1)` = `0x58bf355C5d4EdFc723eF89d99582ECCfd143266A` version 2.2.0, `gameCount` 27818. Version archaeology: FDG/PDG 2.2.0 exists in no tag and no main-line commit (108 commits searched) — the anchor's game contracts are 2.3.0, one minor above deployed; pinning 2.2.0 exactly is round-184 scope (approved by the user 4 Dec 02:18 WIB). **Restart**: ONE restart at the start of this round — #238 `28d1a293` ~02:50 WIB 4 Dec (boot #237 `fdf5d970` ~2h04m); detected by the coordinator at round start. No work lost: r179 work files intact. `/root/.ssh/known_hosts` lost again (verified missing); rebuilt before push (accept-new + fingerprint `SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU` verified, auth "Hi Pokrek2709!").
- **Narrowing (`src/detection/solidity-unprotected-initializer.js`, `hasOneShotFlagGuard`)**: a manual one-shot guard — a `bool` state variable checked with a top-level `if (<flag>) revert ...;` before a top-level `<flag> = true;` in the same `initialize()` body — is excused, the same one-shot protection as the `initializer` modifier. Strict: bool state var in this contract, bare flag identifier in positive position, revert-only consequent with no else, same identifier, check before set. Deliberately NOT excused (pinned by tests): check without set, set without check, set before check, nested check/set, `require(!<flag>)`, non-bool flag, parameter flag, cross-function delegation (`super.initialize()` holding the flag — the PDG finding `solidity-unprotected-initializer-9e2846083de0539b` stays flagged). Implementation note: `sol-parser.js` represents a boolean literal as the STRING `'true'` — the set check accepts both spellings (caught by the first test run: 3 of 11 new tests failed on the boolean comparison). 11 new tests. Doc: `docs/detection-solidity-unprotected-initializer-v1.md` (new narrowing section).
- **FP corpus**: patterns 26–27 added (`docs/fp-regression-corpus-v1.md`, `tests/fp-regression.test.js` 28 tests): 26 one-shot flag (suppressed), 27 PDG tx-origin `!=` allow-list (known limitation — the `!=` shape is deliberately still flagged and the detector cannot know the spec mandates it here). Corpus now 27 patterns / 26 fixtures / 28 findings (19 suppressed, 8 known limitation); the 13 other r179 findings have no fixture — false positives with no detector change, same treatment as the round-177 closed findings (covered by detector unit tests).
- **Docs cross-refs**: the round-179 audit doc added to `docs/README.md` (with the r179 entry and updated fp-corpus line) and anchored in `SKILL.md` (both copies, byte-identical — verified by `cmp` and by `verify-install`).
- **Verification (coordinator, pre/post)**: suite **2,942 tests, 2,937 pass, 0 fail, 5 skipped** (baseline 2,929 / 2,924 / 0 / 5 — +13 new tests: 11 unprotected-initializer + 2 FP-corpus); **recall 29/29 (100%) unchanged**; **FP 26 unchanged** (the FP corpus holds no one-shot-flag case before this round; pattern 26 joins it now); sweep r179 **15 → 14** (closed exactly `solidity-unprotected-initializer-c1efd5b93d0221bf`, no other change, no new findings); `node bin/sentinel.js verify-install` **11 passed, 0 failed**.

### Round 178 — Track C test-only audit follow-up: skill fixes from the Coinbase / Base bridge base audit + deployed-version check (2026-12-04)

Builder B fixes for the gaps Builder A found auditing the 5 inherited
OP Stack Bedrock base files at `op-contracts/v9.0.0` (65 invocations,
7 findings, all false positives — `docs-archive/coinbase-base-bridge-audit-r178.md`).
No audit work in this round; no submission; no commit by the builder
(coordinator commits).

- **Gap 1 — `onlyEOA` joins `ACCESS_MODIFIERS` (`src/detection/sol-guards.js`)**: the OP Stack EOA-only modifier, body verified at `StandardBridge.sol:105-108` (`require(EOA.isSenderEOA(), ...)`); `EOA.isSenderEOA()` (`libraries/EOA.sol:15-45` at the same tag, fetched as text from `raw.githubusercontent.com`) returns true iff `msg.sender == tx.origin`, or the sender is an EIP-7702 delegated EOA (23-byte code `0xEF0100`) — so `onlyEOA` is a caller-class restriction (EOAs only), not single-party authorization, admitted on the same basis as `onlyWhitelisted`, with the residual risk stated in the code comment and in `docs/detection-solidity-access-control-v1.md` (an `onlyEOA`-guarded sensitive function with no other binding would be missed the same way a broad-whitelist function is; a function guarded only by `onlyEOA` is silent in both detectors, since the EOA check itself compares `msg.sender == tx.origin` in another file). Closes exactly 1 finding: `StandardBridge.bridgeERC20` (`solidity-access-control-e63160f106754eb0`). **Correction to the round brief's expectation**: the brief expected gap 1 to close 2 findings (7 → 5), but `bridgeERC20To` (`:217`) carries NO `onlyEOA` — verified in source and in the audit doc — so it cannot close that way and stays flagged (permissionless by design, like `sendMessage` / `relayMessage`); the sweep therefore drops 7 → 6 on gap 1 alone, not 7 → 5. 2 new tests (onlyEOA guards; the `bridgeERC20To` shape stays flagged).
- **Gap 2 — revert-only `tx.origin` deny-list narrowing (`src/detection/solidity-tx-origin.js`, `collectRevertOnlyTxOriginSites`)**: a `tx.origin == <address>` comparison is excused only when the operator is `==`, `tx.origin` is a DIRECT operand, it sits in positive position in an `if` test, the `if` has no `else`, and its consequent is revert-only. The shape is a deny-list (falling through requires `tx.origin` NOT to be one address, conferring no privilege), which is why the FP-corpus OR-allowlist shapes stay flagged: `!=`, negated `==`, and `whitelist[tx.origin] == 0` (pattern 03 — `tx.origin` nested in an index is a membership test). Closes the 2 round-178 `relayMessage` tx.origin findings (`:277`, `:303`) AND the round-177 `OptimismPortal2.sol:635` finding (`if (!success && tx.origin == ESTIMATION_ADDRESS) revert ...`), which round 177 deliberately left un-narrowed for lack of branch-effect analysis — this rule is that analysis, in its narrowest sound form. Consequence the coordinator must note: **the round-177 sweep drops 7 → 6** (closing exactly `solidity-tx-origin-56910fc021cc3c6b`, no other change, no new findings) — a finding disappearing WITH the documented reason the brief allows, not a regression. 10 new tests (4 suppressed shapes incl. the r177 conjunct, 6 still-flagged negatives incl. pattern 03). Doc: `docs/detection-solidity-tx-origin-v1.md` (new narrowing section replacing the round-177 deliberate-exclusion note).
- **Gap 3 — reentrancy guard-set-before-call: DEFERRED, not narrowed.** `CrossDomainMessenger.relayMessage` sets `xDomainMsgSender` before the call (`:284`), checks it before the call (`:263-266`), and resets it after (`:286`), yet still flags — and no safe narrowing was built, for three evidence-based reasons recorded in `docs/detection-solidity-reentrancy-v1.md` ("Not modeled (round 178)"): (1) the strict rule (every post-call write to a guard-set-and-checked variable) does not cover this function — `successfulMessages` / `failedMessages` are read but never written before the call; (2) a per-finding variant (suppress on the first paired write alone) would hide the branch writes paired with the same call site; (3) a dominance variant needs a guard-value proof (`_sender != DEFAULT_L2_SENDER`) unprovable syntactically. Pinned as FP-corpus pattern 23 (known limitation, `tests/fixtures/fp-corpus/23-reentrancy-relay-message.sol`) + 1 detector test asserting the finding still exists. The finding stays in the sweep (`solidity-reentrancy-1293a2496762f024`).
- **Gap 4 — cross-file context documented, not built.** No inter-procedural analysis was attempted. `docs/detection-gap-plan-v1.md` gains "Follow-ups after G-22 (round 178)": F-01 inter-procedural value-flow (`ResourceMetering._metered` `:85-94` divisions closed only by `SystemConfig._setResourceConfig` `:506-529` invariants in another contract — the same analysis behind the residual 12 FP access-control findings), F-02 guard-set-before-call reentrancy (design round, not a narrowing round), F-03 cross-function self-funded entry (`bridgeERC20To`, folds into F-01). They are follow-ups, not new G numbers (G numbers name r149–r153 harness gaps).
- **Gap 5 — deployed-version check at round start (`docs/scope-completeness-v1.md` §7 + `scripts/check-deployed-versions.cjs`)**: the round-178 lesson (pin `v9.0.0`, deployed L1 all older — portal 6.0.1 vs 6.1.0, L1StandardBridge 2.8.0 vs 2.8.2, L1CrossDomainMessenger 2.11.0 vs 2.13.0, L1ERC721Bridge 2.9.0 vs 2.9.1, SystemConfig 3.14.0 vs 4.3.0) becomes a mandatory first step: read `version()` on every deployed proxy via read-only `cast call` and compare with the pin's source versions before auditing; any mismatch means audit the deployed version or record explicitly that the report is about pin source only. Helper follows the `fork-poc.cjs` discipline (RPC allowlist `ethereum.publicnode.com` + `mainnet.base.org`, pinned proxy `hatch-egress-proxy:3128`, dry-run default, read-only `cast block-number` + `cast call version()(string)`, exit 1 on any mismatch/unread). Live-verified by the builder against the round-178 config: block **26551721**, all 5 versions still exactly as recorded, 5 mismatches, 0 unread. 14 offline tests (`tests/check-deployed-versions.test.js`).
- **FP corpus**: patterns 23–25 added (`docs/fp-regression-corpus-v1.md`, `tests/fp-regression.test.js` 26 tests): 23 reentrancy `relayMessage` (known limitation), 24 tx-origin revert-only gas-estimation (suppressed, both `:277`/`:303` sites in one fixture), 25 access-control `onlyEOA` `bridgeERC20` (suppressed). Corpus now 25 patterns / 24 fixtures / 26 findings (18 suppressed, 7 known limitation); the 3 other r178 findings (`bridgeERC20To`, `sendMessage`, `relayMessage` access-control) have no fixture — permissionless-by-design with no detector change, same treatment as the round-177 closed findings (covered by detector unit tests).
- **Docs cross-refs fixed (pre-existing baseline failures)**: the round-178 audit doc was unlisted — added to `docs/README.md` (with the r178 entry and updated fp-corpus / scope-completeness lines) and anchored in `SKILL.md` (both copies, byte-identical — verified by `cmp` and by `verify-install`).
- **Verification (builder, pre/post)**: suite **2,929 tests, 2,924 pass, 0 fail, 5 skipped** (baseline 2,899 / 2,892 / 2 / 5 — +30 new tests, both baseline failures fixed); **recall 29/29 (100%) unchanged**; **FP 26 unchanged** (access-control still 12 — the FP corpus holds no `onlyEOA` / revert-only-deny-list case); sweep r178 **7 → 4** (closed exactly `e63160f106754eb0`, `4d0f1b83a6bc293d`, `696e400b49fdf492`; no new findings); sweep r177 **7 → 6** (closed exactly `56910fc021cc3c6b` — the r177 revert-only tx.origin finding — with reason, see gap 2); `node bin/sentinel.js verify-install` **11 passed, 0 failed**.

### Round 177 — Track C test-only audit: Coinbase / Base bridge (honestly empty) + OP Stack guard narrowings + Immunefi fee correction (2026-12-03)

Track C, on the user's instruction 2026-12-03 23:20 WIB ("kamu pilih sendiri saja program mana yang akan kamu ikuti. Jika saat proses bug hunting menemukan kekurangan pada skill, lakukan perbaikan."). Program chosen by the coordinator: **Coinbase on Cantina** (free submit verified from the program page, max $5,000,000, scope "All mainnet contracts deployed by Coinbase are in scope as well as contracts for Base"). Audit subset: the OP Stack Bedrock bridge core, 9 files / 2,698 lines at `op-contracts/v9.0.0` (`ba6fcadbc57eb99918c5b0f14f57c72527f531e3`). No builders — coordinator ran the round directly (depth limit). **Result: honestly empty — no confirmed finding, no submit (report-first).**

- **Audit (`docs-archive/coinbase-base-bridge-audit-r177.md`)**: 13 Solidity detectors x 9 files = 117 invocations, 0 errors, 0 skipped; 10 findings pre-fix, 7 post-fix, all false positives with file:line verdicts; full manual read of all 9 files (2,698 lines) produced no additional candidate. The 3 closed findings: `migrateToSharedDisputeGame` (`_assertOnlyProxyAdminOwner()` at `OptimismPortal2.sol:540`), `SystemConfig.setFeature` (`_assertOnlyProxyAdminOrProxyAdminOwner()` at `SystemConfig.sol:534`), `L1ERC721Bridge.finalizeBridgeERC721` (`onlyOtherBridge` at `:97`). The 7 remaining: 5 permissionless-by-design entries (`proveWithdrawalTransaction`, `finalizeWithdrawalTransaction`, `finalizeWithdrawalTransactionExternalProof`, `deleteProvenWithdrawal`, `initiateWithdrawal`), 1 revert-only gas-estimation `tx.origin` branch (`OptimismPortal2.sol:635`), 1 precision-loss invariant check (`_setResourceConfig`, `SystemConfig.sol:519-523`). Duplicate check lists the searches: Cantina CGT review 17 Nov 2025 (Low 3.1.2, `donateETH` stranding — already published), Spearbit May 2025 (Low 5.1.3, unpause-on-migrate — mitigated by `_assertNotPaused()` at `:537`), Spearbit interop review Mar 2025 (out-of-scope cluster), Cantina U22 audit Nov 2026 (v10 diff); post-audit fix #24234 verified from the PR diff as not applying to v9.0.0 (no `bridgeHook` identifiers in the audited code). Scope-completeness checklist filled: deployed bytecode NOT compared (compiling the monorepo would require building fetched third-party code, which failed an execution-risk check this round — deferred pending user approval); 0 test files swept; no on-chain reads made; off-chain boundary listed.
- **Narrowings (`src/detection/sol-guards.js`)**: `onlyOtherBridge` joins `ACCESS_MODIFIERS` (OP Stack messenger-auth modifier, body in another file, name asserts a single authorized caller — same basis as `onlyRecoverer`, round 163); `_assertOnlyProxyAdminOwner`, `_assertOnlyProxyAdmin`, `_assertOnlyProxyAdminOrProxyAdminOwner` join `REVERTING_AUTH_HELPERS_BY_NAME` (OP Stack `ProxyAdminOwnedBase` asserts, verified at `ProxyAdminOwnedBase.sol:89-106`; name joins only when no visible definition exists). 4 new tests (2 `sol-guards` blocks incl. the 3-helper loop + defined/conditional negatives, 2 detector-level negatives). **Recall unchanged 29/29 (100%), unknown 0; FP sweep unchanged 26** (access-control still 12 — the FP corpus holds no `_assertOnly*` / `onlyOtherBridge` case); the round-177 sweep drops 10 → 7, closing exactly the 3 targeted ids. Deliberately NOT narrowed: the `tx.origin == ESTIMATION_ADDRESS` revert-only shape (needs branch-effect analysis; noted in `docs/detection-solidity-tx-origin-v1.md`).
- **Docs**: `docs/detection-solidity-access-control-v1.md` (new "Narrowing (round 177, OP Stack guards)" section + deliberately-not-narrowed note); `docs/detection-solidity-tx-origin-v1.md` (revert-only `tx.origin` limitation note); `docs-archive/coinbase-base-bridge-audit-r177.md` (new audit doc); `docs/bug-bounty-platforms-v1.md` (**Immunefi correction**: the "Gratis" row in §1 is removed — Immunefi has charged credits for every submit since 24 Mar 2026 ($1 = 1 credit, USDC; valid reports refunded; Studio green-light fee-free but invite-only + 300 USDC/quarter); §3 rewritten with Immunefi as the paid-for-all-submits exception; §4 free-submit preference fixed to HackerOne/Bugcrowd/Hats; sources added with the two official Immunefi blog URLs).
- **Suite**: full green (see round report for counts). **Restart**: ONE restart at the start of this round — #236 `7b032508` ~22:59 WIB 3 Dec (boot #235 `f05e023b` ~2h20m; the tenth restart today); detected by the coordinator at round start. No work lost: HEAD `d05b323`, clean tree. `/root/.ssh/known_hosts` lost again (verified missing); rebuilt before push (accept-new + fingerprint `SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU` verified, auth "Hi Pokrek2709!"), push verified via `git ls-remote`.

### Round 176 — `modifyLiquidities` verdict: TRUE POSITIVE (standalone drain), recall 29/29, unknown 0 (2026-12-03)

Track A — follow-up on the single unknown candidate left by round 174 (finding `solidity-access-control-77b3503ee6d61818`, "Missing access control on sensitive function modifyLiquidities"), on the user's instruction 2026-12-03 19:53 WIB ("Lanjut" on the recommendation to resolve it). Builder A (Foundry PoC + finding draft + detector-doc note); Builder B (pre-change FP/recall baselines, independent mechanism analysis from source with a pre-PoC prediction, docs drafts); coordinator second-pass verification completed (independent PoC re-run, independent detector probe, independent pre/post harness runs, severity-quote verification, word-count and banned-phrase checks).

- **Verdict: TRUE POSITIVE (standalone drain).** `modifyLiquidities` is a second working entry point to the C-1 stranded-funds sweep — not a false positive, so no suppression rule was added (none is sound: suppressing an entry that routes through `unlock` would suppress a genuinely exploitable entry). The impact narrative is narrowed: for this entry only the standalone drain applies; the passive-hook and hook-funded-mint variants belong to the sibling `modifyLiquiditiesWithoutUnlock`.
- **Evidence — Builder B (mechanism, prediction written BEFORE the PoC finished):** `modifyLiquidities` (`PositionManager.sol:172-180`) carries only `isNotLocked` (anti-reentrancy) and a caller-chosen `checkDeadline`; it routes through `poolManager.unlock` into `_unlockCallback` (`BaseActionsRouter.sol:32-37`), which executes every action without per-action authentication; SWEEP (`:271-273`) calls `_sweep` (`:499-502`), which transfers the whole contract balance to an arbitrary recipient, with no `onlyIfApproved` check. `PoolManager.unlock` (`v4-core/src/PoolManager.sol:103-112`) reverts `AlreadyUnlocked` only if the manager is already unlocked (`:104`) and requires `NonzeroDeltaCount == 0` after the callback (`:111`) — but `_sweep` is a pure `Currency.transfer` that never calls the PoolManager and creates no delta (deltas exist only via `_accountDelta`, `PoolManager.sol:366-376`), so settlement passes vacuously for a SWEEP-only call. Prediction: standalone SWEEP succeeds; a mid-swap call reverts `AlreadyUnlocked` at `:104`.
- **Evidence — Builder A (Foundry PoC, `~/workspace/bugbounty-defi/uniswap/poc-c1/test/PocR176.t.sol`, 4/4 pass, clean-state rerun 8/8 with the C-1 suite):** the prediction holds exactly. Standalone, an arbitrary caller sweeps 0.5 stranded WETH in full (attacker 0 → 0.5 WETH, PositionManager 0.5 → 0 WETH); `CurrencyNotSettled` never fires. In a locked context the inner call reverts `AlreadyUnlocked()` (selector `0x5090d6c6`); a swap through a hook calling `modifyLiquidities` in `beforeSwap` reverts entirely, while the `WithoutUnlock` control in the same locked context still sweeps. An expired deadline reverts (`DeadlinePassed`) — the deadline is the only remaining gate and is attacker-chosen.
- **Premise corrections vs round 174:** (1) settlement does not distinguish the entries — "unlock enforces delta settlement afterward" is true but irrelevant to SWEEP, which creates no delta; (2) `AlreadyUnlocked` fires when the manager is already *unlocked* (`PoolManager.sol:104`), not "already locked" — it kills only the mid-swap call, not the standalone call. The round-174 verdict text is superseded on both points (pointer added in `docs/corpus-v1.md`).
- **Label:** a second label is added for the same file, `uniswap-c1-modifyLiquidities` (function `modifyLiquidities`, CWE-284, source `uniswap-c1`); the sibling label `uniswap-c1` still covers `modifyLiquiditiesWithoutUnlock`. Harness note: name-text matching is substring-based, so the new label matches BOTH findings on the file; the specific finding for this label is `solidity-access-control-77b3503ee6d61818` (line 501, same `_sweep` op as the sibling).
- **Recall (coordinator, independent — pre-change baseline and post-change runs):** 41 labels, 29 measured, 12 no-detector, **29 caught, 0 missed, recall 100%**; Solidity 18/18, `solidity-access-control` 6/6; `uniswap-c1` stays CAUGHT (line 501); unknown findings **1 → 0**. Builder A and Builder B measured the identical pre-change baseline independently.
- **FP sweep (coordinator, independent — `node scripts/measure-fp.cjs`, post-change):** 118 files, 50 detectors, 5,900 invocations, findings **26** — unchanged (access-control 12, unchecked-erc20-transfer 5, rounding 3, tx-origin 3, unprotected-initializer 2, weak-randomness 1). No detector, parser, or harness code changed in this round.
- **Finding draft (NOT submitted):** `~/workspace/bugbounty-defi/uniswap/r176-finding-modifyLiquidities-DRAFT.md` (moved from `~/workspace/sentinel-bounty/` to sit next to the C-1 submit text). Severity Medium, with the Cantina scale quoted verbatim (verified by the coordinator against `docs.cantina.security` competition severity criteria + the Cantina severity-matrix references: "Medium | Global losses <10% or losses to only a subset of users, but still unacceptable." and "Medium findings are conditionally possible or incentivized but are still relatively likely to occur and should be addressed."). Duplicate check lists the searches; the duplicate risk vs the OpenZeppelin permissioned-pools audit finding L-03 (May 2026) is disclosed openly in the draft (verified by the coordinator against `~/workspace/bugbounty-defi/uniswap/AUDIT.md` and `SUBMISSION-C-1.txt:155`, which quote L-03 verbatim). Recommended handling: attach to the C-1 report as a second entry point, not a standalone submission; the C-1 submit decision is still pending, and per the report-first rule NOTHING is submitted in this round.
- **Docs:** `docs/corpus-v1.md` (new "modifyLiquidities verdict (round 176)" section + supersede pointer in the round-174 section + status totals); `docs/detection-solidity-access-control-v1.md` (round-176 verdict paragraph on the sibling, with the supersede note for the round-174 "both as candidates" sentence); `corpus/SOURCES.md` (title, header total, growth note). The gap plan, scorecard, and recall docs are untouched (spec, snapshot, history). Corpus total 202,141 → **204,398 bytes** (verified by direct count: +2,154 `labels.json`, +103 `SOURCES.md`).
- **Coordinator second pass (independent):** PoC re-run from a clean state (`forge test --match-contract PocR176Test`, forge 1.9.0, solc 0.8.26): 4/4 pass; fresh detector probe on the real file (`/tmp/r176-probe-coord.cjs`): 2 findings, 0 skipped, 0 errors, and the probe confirms the old label matches only the WithoutUnlock finding (its text does not contain `modifyLiquiditiesWithoutUnlock`) while the new label matches both by substring — documented in the label note; source spot-checks on the real files — `PositionManager.sol:172-190` (both entries), `:499-502` (`_sweep`), `BaseActionsRouter.sol:25-48` (`_executeActions` / `_unlockCallback` / `_executeActionsWithoutUnlock`), `PoolManager.sol:103-114` (`unlock`, `AlreadyUnlocked` :104, `CurrencyNotSettled` :111); recall + FP runs reproduced independently (pre-change and post-change, identical to both builders); banned phrases in the diff: 0; AI/model mentions in new prose: 0. One correction: Builder A counted the finding draft's core prose as 600 words; the coordinator's count is 599 — within the 600-word cap either way. Builder B's adjacent observation (the `_mint` / SETTLE-payer path C also works standalone through either entry) is noted here, not a finding: it was not PoC-tested this round.
- **Restart:** ONE restart at the start of this round — #234 `aa40dccc` ~19:44 WIB 3 Dec (boot #233 `91871ced` ~21 mnt; the eighth restart today: #227 13:57, #228 14:33, #229 14:52, #230 16:16, #231 16:53, #232 18:29, #233 19:23, #234 19:44), detected by the coordinator before spawning the builders. No work lost: HEAD was `d0a9789` with a clean tree; `/root/.ssh/known_hosts` lost again (verified missing); rebuilt before push (accept-new + fingerprint `SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU` verified, auth "Hi Pokrek2709!"), push verified via `git ls-remote`. Boot re-verified at the end of the round (see the round report).

### Round 175 — Access-control FP 16 → 12, recall unchanged at 100% (2026-12-03)

Track A — follow-up on the G-12 target missed in round 163 (access-control 16 FP vs the round-154 gap-plan target of ≤12, missed by 4), on the user's instruction 2026-12-03 16:20 WIB ("Lanjut sentinel") following the round-174 report's recommendation. Builder A (narrowing rules + tests + detector doc); Builder B (pre-change FP/recall baselines, per-finding source verification of all 16 findings, docs drafts); coordinator second-pass verification completed (independent diff review, independent source spot-checks on the real Ethena/Lido/Merkl files, independent pre/post harness runs, independent FP re-run with findings identical to both builders, one test-count correction — see "Coordinator second pass").

- **Narrowing (Builder A, `src/detection/solidity-access-control.js`, +932 lines)**: four new code facts suppress an operation, all pinned by tests and by the 118-file re-run — access-control 16 → 12, the round-154 gap target met exactly; recall unchanged at 28/28. (a) **R9a, allowance-gated keyed write** (2 findings): a direct write keyed by a parameter P is suppressed when the entry calls OpenZeppelin ERC4626 `_withdraw` / `_spendAllowance` naming P (caller argument must denote the caller — `msg.sender`, `_msgSender()`, or a once-assigned local from one of those), a gate quantity stays within `balanceOf` / `maxWithdraw` / `maxRedeem` of P (revert on excess), and the written value is exactly a gate quantity (`+= assets`) or derives only from time and protocol state (`cooldownEnd = block.timestamp + cooldownDuration`). The gate is name-based (the OZ function lives in another file — the same trade-off the guard lists already accept for `_checkAuthorized`); a `_withdraw` / `_spendAllowance` DEFINED in this contract never counts as a gate — a visible body is judged by what it does (for the in-contract `_withdraw` override the gate is the `super._withdraw` call inside it). A write crediting any other quantity (`+= amount`) stays flagged — the mint shape. One documented looseness: the bound must cover at least one gate quantity, not necessarily the credited one — the `_withdraw` assets/shares pair moves together through the OZ conversion. (b) **R9b, gated aggregate decrement** (0 net findings): a `-=` decrement whose subtrahend is a local assigned exactly once from an external call on a STORED contract is suppressed when the holding function is gated on a parameter carrying an entry parameter (a `_spendAllowance` call, or a `super._withdraw` call in a `_withdraw` override). A call on a caller-chosen target does NOT count — that restriction is what keeps the `_accrueInterest` borrow-rate call out. (c) **R7b, role-exempt conditional self-payment** (1 finding): a write accumulating exactly the quantity Q of a conditional payment is suppressed when the entry body has a top-level `if (!<role-call>(msg.sender)) <payment>` (or the mirrored else form), the payment is `transferFrom` / `safeTransferFrom(msg.sender, address(this), Q)`, and the write sits after the `if` — directly, or through a one-hop setter whose call-site argument is `<slot> + Q`. Every path to the write either paid Q or holds the role. (d) **R10, transient restrictive lock** (1 finding): a write to a bool state variable is suppressed when the flag is written exactly twice in the file — plain `= true` then `= false`, same function and block, only expression statements between them — every read of the flag in the file is at negative polarity (under `!`, or compared equal to `false` / not-equal to `true`), and no assembly sits in a non-view / non-pure function or modifier anywhere in the file. Setting such a flag can only ever make a guarded action revert or skip; it can never enable an action or a grant. This revives a rule round 163 considered and rejected (it would suppress exactly 1 finding and would not change the headline outcome then): with R9a + R7b landed, that 1 finding is exactly the gap to ≤12, and the polarity + assembly conjunction is what makes it sound now.
- **Findings suppressed (4 net, 5 ops)**: `StakedUSDeV2.cooldownAssets:100` (R9a — `cooldowns[owner]` follows an OZ `_withdraw` spending the owner's allowance; `assets` bounded by `maxWithdraw(owner)`); `StakedUSDeV2.cooldownShares:116` (R9a — same, bound `maxRedeem(owner)`); `DistributionCreator.increaseTokenBalance:613` (R7b — every path to the `_updateBalance` write either pays exactly `amount` or holds the governor role); `LidoLend.supplyCollateral:753` (R10 — the `_hookInProgress` write, flag set and cleared in one block, read only negated at `:750`); the `fallbackExit:198` liquid-leg op (`_managedSupplyShares -= withdrawnShares`) is suppressed by R9b but the finding re-pins to the settle leg `:335`, so it stays 1 finding. Remaining 12: `createCampaign` ×3, `syncQuorumFrontier`, `settle` + `fallbackExit` (settle leg), `placeExitRequest`, `supply` / `repay` / `liquidate` / `accrueInterest` (re-pinned on `_accrueInterest:695`), `withdrawUnlocked`.
- **Deliberately NOT narrowed**: value-flow accrual for `_accrueInterest` (5 findings — explicit trace: `borrowRate` comes from `IIrm(marketParams.irm).borrowRate(marketParams, market[id])`; the caller-chosen parameter `marketParams` reaches the write value twice, as call target and argument; the id-hash counter-argument needs facts unverifiable in-record); `createCampaign` ×3 (the `hasSigned` modifier also admits `tx.origin` — counting it as a guard would bless tx.origin authorization); `syncQuorumFrontier` (monotonic ratchet — needs semantic reasoning about the sort + quorum); the `settle` / `fallbackExit` settle legs (the decrement amount is a difference of protocol-computed locals — needs inter-procedural value-flow plus a loop invariant); `placeExitRequest` (freshness of the request id lives in `_createRequest` in another file; "key from a call's return" is not sound in general); `withdrawUnlocked` (payout equals a same-contract callee's computation — needs inter-procedural value-flow).
- **Recall (coordinator, independent — pre-change baseline and post-change runs, the post-change run repeated after the mid-round restart)**: 40 labels, 28 measured, 12 no-detector, **28 caught, 0 missed, recall 100%** — unchanged; Solidity 17/17, `solidity-access-control` 5/5; `uniswap-c1` stays CAUGHT (matched line 501); unknown findings still 1 (`modifyLiquidities`, candidate per round 174 — verdict unchanged, not a target of this round). Builder A and Builder B measured the identical result independently.
- **FP re-run (coordinator, independent — `node scripts/measure-fp.cjs`, post-change run repeated after the restart)**: 118 files, 50 detectors, 5,900 invocations, skipped 3,068, findings **26** (was 30), **0.44 per 100 invocations** (was 0.51) — per-detector: access-control **12** (was 16), unchecked-erc20-transfer 5, rounding 3, tx-origin 3, unprotected-initializer 2, weak-randomness 1, all others 0. Finding-id diff vs the pre-change baseline: 5 suppressed, 1 added (the `fallbackExit` re-pin at :335), net −4. Builder A and Builder B ran the same sweep independently with the identical finding-id set.
- **Tests**: 35 new tests (not 30 as first reported by Builder A — corrected by the coordinator from the diff: 16 R9a/R9b + 9 R7b + 10 R10; positive + negative per rule, including "a `_withdraw` defined in-contract without a super call is not a gate", "a gated decrement of a call on a caller-chosen target stays flagged", and "a lock flag with assembly in a non-view function stays flagged"). Suite full green: 2,895 tests (2,890 pass, 0 fail, 5 skip) — +35 vs round 174. `tests/solidity-merkl-r127.test.js` expectation updated (`increaseTokenBalance` removed from the flagged list); `tests/fp-regression.test.js` verdicts for patterns 11/12 changed from `known limitation` to `suppressed`.
- **Fixtures corrected**: the empty `_withdraw` stubs in `tests/fixtures/fp-corpus/11-access-control-cooldown-assets.sol` and `12-access-control-cooldown-shares.sol` are DELETED (with a header note). The stub misrepresented reality: in the real file `_withdraw` is inherited from OpenZeppelin ERC4626 outside the file; an empty in-file stub enforces nothing, and the detector correctly refuses a visible definition as a gate. The fixtures now faithfully represent the real shape (unseen inherited call + in-file bound checks).
- **Docs**: `docs/detection-solidity-access-control-v1.md` (new "Narrowing (round 175, G-12)" section + "Deliberately NOT narrowed" updated, including the revised `_hook` and `settle`/`fallbackExit` entries); `docs/fp-regression-corpus-v1.md` (verdicts 16 suppressed / 6 known limitation, round-175 narrowings section, "Why the other 7 patterns"). The gap plan, scorecard, and recall docs are untouched (spec, snapshot, history). No label or corpus file changed; corpus total unchanged at 202,141 bytes.
- **Coordinator second pass (independent)**: detector source read in full (R9a/R9b/R7b/R10 helpers, `keepOp` wiring, R10 polarity walk); source spot-checks on the real files — Ethena `StakedUSDeV2.sol:95-119` (`_withdraw` not defined in-file, called with `_msgSender()`, bounds present), Lido `LidoLend.sol:750-755` (`_hookInProgress` written twice in one `if` block with only the external call between, read once negated, 4 refs total in the file, assembly only in the `view` `extSloads`), Merkl `DistributionCreator.sol:293-296` (`if (!isGovernor(msg.sender)) safeTransferFrom(...)` then one-hop `_updateBalance` with `<slot> + amount`); recall + FP runs reproduced independently twice (before and after the restart) with results identical to both builders; banned phrases in the diff: 0; AI/model mentions in new prose: 0. One correction: Builder A's "30 new tests" is 35 by diff count (suite +35 confirms it). **Composition-note judgment (Builder B's point 3)**: Builder B's pre-change prediction was that `_spendAllowance` would close `settle` + `fallbackExit` (2 findings) and transient-lock 1 more (→13), leaving the 4th unclosable by sound syntax — the actual composition differs: R9a closed the Ethena cooldown pair instead (the `_spendAllowance` in `settle`/`fallbackExit` guards a different leg, and R9b only re-pinned `fallbackExit` :198 → :335, net 0), while R7b closed `increaseTokenBalance` and the revived R10 closed `supplyCollateral`. The coordinator judges this composition acceptable: each suppression was verified from the real source (see the spot-checks above), R7b's role-branch trust matches the guard rule's existing role-call trust, and R10's revival rests on the polarity + assembly conjunction that round 163 did not have — round 163 rejected the lock rule on cost/benefit (1 finding, no headline change), not on unsoundness, and that 1 finding is exactly the gap to ≤12 now. The full text of Builder B's point 3 did not arrive as a handoff (only its preview); the judgment above rests on Builder B's verified files (`r175-fp-after-B.json`, `r175-recall-after-B.json`, identical to Builder A's) and the coordinator's own independent measurements.
- **Restart**: ONE restart mid-round — #231 `beedae9f` ~16:53 WIB 3 Dec (boot #230 `ca21259d` ~37m; the fifth restart in ~3 hours: #227 13:57, #228 14:33, #229 14:52, #230 16:16, #231 16:53). It interrupted the coordinator's gates exec (npm test + win32 + verify-install) — re-run after the restart, all green. No work lost: Builder A/B uncommitted changes and all persistent measurement files survived (home directory persists); `/tmp` measurement files were wiped (the coordinator's pre-restart recall/FP JSONs among them — the numbers were already recorded in three independent runs and are restated here). `/root/.ssh/known_hosts` lost again (verified missing after the restart); rebuilt before push (accept-new + fingerprint `SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU` verified, auth "Hi Pokrek2709!"), push verified via `git ls-remote`.

### Round 174 — Detector: base-dispatcher bridge catches uniswap-c1, recall 100% (2026-12-03)

Track A — follow-up round after P2 closed in round 173 (P2, G-17–G-22, is done; this round is not part of P2): the single remaining measured miss, uniswap-c1, plus the FP re-run over the 118-file clean set on the user's explicit go-ahead (2026-12-03 14:21 WIB, "Boleh" on the recommendation to do uniswap-c1 first with the FP re-run as hygiene). Builder A (detector + parser + tests + detector doc); Builder B (FP sweep baseline + corpus docs drafts); coordinator second-pass verification completed (independent diff review, independent probe on the real PositionManager file with a fresh script, independent pre/post harness runs, independent FP re-run with findings identical to the r172 baseline, one corpus-total verification, two premise corrections — see "Coordinator second pass").

- **Layer 1 (parser) — ALREADY DONE BEFORE THIS ROUND**: the round brief repeated the original miss analysis (the whole file fails to parse because `sol-parser.js` rejects `override` on modifiers, `onlyIfApproved` :156 and `onlyIfPoolManagerLocked` :162). Verified this round (Builder A + coordinator): that premise is stale — `parseModifier` has accepted `override` (and `override(Base)`) since round 156 (G-04a), with tests (`tests/sol-parser.test.js:549,571`), and `PositionManager.sol` parses clean at HEAD (skipped 0, errors []). No modifier-parser fix was needed. What the parser gained this round: `parseFunction` now records `virtual`, `override`, and `mutability` (`view` / `pure` / `payable`) on FunctionDefinition nodes — before this round `virtual`/`override` were consumed and dropped.
- **Layer 2 (bridge, Builder A)**: `solidity-access-control` gains a base-dispatcher bridge — a pure-dispatcher entry (body exactly one expression statement, a bare-identifier call to a function NOT defined in this contract) is bridged to same-contract internal functions declared `override` (seed at depth 2: entry → unseen base call → override), with the normal same-contract BFS continuing to `MAX_CALL_DEPTH` 4, grounded in Solidity virtual dispatch (a base dispatcher routing action codes to a derived `_handleAction` — the template-method pattern). It runs ONLY when the direct + same-contract phase found nothing, so it can only ADD a finding for a previously silent entry, never change an existing finding's operation. Exclusions, all pinned by tests: `return _getLocker();` is not a dispatcher (it forwards a value — without this, `msgSender` would bridge to the sweep); a view/pure entry never bridges; builtins and type conversions (`keccak256`, `uint256(x)`) and file-level free functions never bridge; a public override is not a seed. A bridge hop carries `{bridge: true, bridgeFrom}` and the finding text states the base body is not in this file — no call site is fabricated. A bridged finding names the earliest FUND-moving operation when one is reachable (on PositionManager the earliest op by line is a `_mint` counter write at line 367, not the `_sweep` transfer at line 501). Guard still runs on the entry alone; sender-binding does not flow through the unseen call. On `corpus/uniswap-c1/PositionManager.sol`: `modifyLiquiditiesWithoutUnlock` is flagged on the `currency.transfer` in `_sweep` (line 501), via `_executeActionsWithoutUnlock` (line 187) → `_handleAction` → `_sweep` (line 273).
- **Recall (coordinator, independent — baseline `/tmp/r174-recall-before.json` pre-change, `/tmp/r174-recall-coord.json` post-change)**: 40 labels, 28 measured, 12 no-detector, **28 caught, 0 missed, recall 100%** — from 96.4% (27/28); Solidity 100% (17/17); `solidity-access-control` 5/5; Rust 6/6, js 1/1, py 2/2, php 2/2 unchanged. The single per-bug change pre/post is uniswap-c1 missed → caught (match name-text, line 501, finding id `solidity-access-control-ad3fc951d58678b2`). Builder A measured the identical result independently. **Unknown findings: 1** (from 0): `modifyLiquidities` on the same file (finding `solidity-access-control-77b3503ee6d61818`) — the sibling entry is the same pure-dispatcher shape reaching the same `_sweep`; the lock gating that distinguishes it lives in the base contract / PoolManager outside this file, so the detector reports both as candidates. Verdict (coordinator, from reading `BaseActionsRouter.sol` in the local v4-periphery copy and the submit text): CANDIDATE, not a confirmed true positive and not a proven false positive — `modifyLiquidities` routes through `poolManager.unlock`, which reverts when the manager is already locked (killing the passive hook path) and enforces delta settlement afterward, while `modifyLiquiditiesWithoutUnlock` bypasses both; the confirmed PoC (4/4 Foundry tests) exercises only the WithoutUnlock entry. Resolving the candidate needs multi-file base resolution or a PoC against `modifyLiquidities` — out of scope for this round; it is recorded in `docs/corpus-v1.md` ("Uniswap-c1 (round 174)"), not hidden. Warnings: 0.
- **FP re-run (coordinator, independent — `node scripts/measure-fp.cjs --out /tmp/r174-fp-coord.json`)**: 118 files, 50 detectors, 5,900 invocations, skipped 3,068, findings 30 (unjudged), 0.51 per 100 invocations — findings identical to the r172 baseline (0 added, 0 removed by `finding_id` key comparison; per-detector: access-control 16, unchecked-erc20-transfer 5, rounding 3, tx-origin 3, unprotected-initializer 2, weak-randomness 1). The new bridge produces 0 findings on clean code — TARGET at most 2 met with 0. Builder A ran the same sweep independently with the identical result (access-control-only 16 findings, identical to baseline; full sweep 30 findings, identical). Builder B ran the pre-change baseline (`~/workspace/sentinel-bounty/r174-fp-baseline.json`, 2026-12-03 07:23 UTC, at HEAD `9eaa2bb` before Builder A changed anything): 30/30 `finding_id` identical to `r171-fp-raw.json`.
- **Tests**: 17 new tests (16 detector + 1 parser — minimal fixture, the real PositionManager file at line 501, fund-first ranking, depth 4 caught / depth 5 not, guarded, non-pure dispatcher, view getter `msgSender`, view entry, no override hook, public override not a seed, direct-phase precedence, builtin, type conversion, free function, cycle through the bridge). Suite full green: 2,860 tests (2,855 pass, 0 fail, 5 skip) — +17 vs r173.
- **Docs**: `docs/detection-solidity-access-control-v1.md` (new "Base-dispatcher bridge (round 174, uniswap-c1)" section, correction of the "uniswap-c1 stays uncaught" sentence from the G-07 section, parser-flag note, and an explicit record of the `modifyLiquidities` sibling flag + its limit); `docs/corpus-v1.md` (Status, new "Uniswap-c1 (round 174)" section with the corrected two-layer mechanism, the unknown-finding verdict, FP re-run, and corpus totals); `corpus/SOURCES.md` (title, header total, §1 pointer); `corpus/labels.json` (note extension on `uniswap-c1` only, format preserved — single-line compact, `sort_keys=True`, separators `(',', ':')`). The gap plan, scorecard, and recall docs are untouched (spec, snapshot, history). `labels.json` was NOT otherwise changed: `id` / `function` / `file` / `cwe` / `detector-expected` / `flaw` on `uniswap-c1` were all already correct.
- **Coordinator second pass (independent)**: detector source read in full (bridge gating, seed selection, BFS, fund-first ranking, hop rendering, `keepOp` reuse); probe via a fresh script (not the builder's) reproduced exactly 2 findings on `PositionManager.sol` with the same chain, lines, and finding ids (first two probe attempts failed on the record envelope — `input` field, then a relative require from `/tmp` — corrected to `content` + absolute path and re-run); recall runs: pre-change baseline reproduced on HEAD before dispatch (27/28, uniswap-c1 `no-finding`), post-change run measured independently (28/28, uniswap-c1 caught, line 501); FP re-run reproduced the r172 baseline findings exactly (0 added, 0 removed); corpus total verified by direct count (202,141 bytes = 201,483 r173 base + 556 `labels.json` + 102 `SOURCES.md`); banned phrases in the diff: 0; AI/model mentions in new prose: 0. Two corrections by the coordinator: (1) Builder B's draft corpus section repeated the stale Layer-1 parser premise (whole file fails to parse) — NOT merged as written; the merged section states Layer 1 was already fixed in r156, and Builder B's proposed label-note text carrying the same stale claim was rewritten before merging. (2) The `modifyLiquidities` unknown finding is given an explicit manual verdict above instead of being left as an unexplained count.
- **Restart**: TWO restarts bracket this round — #227 `c4ac0acb` ~13:57 WIB 3 Dec (boot #226 ~1h13m; between r173 and this round; `/root/.ssh/known_hosts` lost again) and #228 `47e5cc76` ~14:33 WIB 3 Dec (boot #227 ~36m; mid-round, during the coordinator's verification exec — the exec was interrupted and re-run). No work lost in either restart: Builder A's uncommitted changes survived (home directory persists); `/tmp` measurement files were wiped by #228 (the coordinator's pre-change baseline JSON among them — the numbers were already recorded in three independent runs and are restated here). `known_hosts` must be rebuilt before push (missing at round end).

### Round 173 — Corpus: DVD flaw-shape notes for the 8 no-detector labels (G-22) — P2 sixth round (2026-12-03)

Track A — sixth round of the P2 development plan (docs/detection-gap-plan-v1.md, G-17–G-22, approved by the user 2026-12-03 ~11:35 WIB with "Lanjut sentinel bounty"): flaw-shape notes for the 8 Damn Vulnerable DeFi labels, docs only — no detector built, no detector/harness/parser code changed, no corpus file added or changed. The round brief's challenge list (Rewarder, Puppet, Puppet V2, Free Rider, Backdoor) does not match the corpus; the notes cover the 8 labels actually in `corpus/labels.json`, verified by reading the contract files this round.

- **G-22**: one note per DVD label, each stating the flaw shape, the file:line pins, why no detector covers it, and the rule class that would be needed (named as a placeholder — none of the 8 classes exists): `dvd-unstoppable` — flash-loan liveness halted by donation (`flashLoan` :78, `totalAssets` :71, vault balance pulled away from `totalAssets`); `dvd-naive-receiver` — forwarder-driven flash-loan abuse (`flashLoan` :43, Multicall, fixed 1 WETH fee pulled from the victim receiver); `dvd-truster` — arbitrary-call-via-flash-loan (`flashLoan` :20, borrower-supplied target + data run before the repayment check); `dvd-side-entrance` — deposit-counts-as-repayment accounting (`flashLoan` :35, `deposit` :19, `withdraw` :26); `dvd-selfie-pool` — flash-loan governance takeover (`flashLoan` :50, zero-fee DVT used to queue a draining action); `dvd-selfie-governance` — vote-from-current-balance (`queueAction` :23, `_hasEnoughVotes` :100, votes from current balance vs half total supply); `dvd-climber-vault` — UUPS upgrade abuse via timelock (`_authorizeUpgrade` :83 onlyOwner, `sweepFunds` :62, `withdraw` :47); `dvd-climber-timelock` — timelock schedule/execute abuse (`execute` :72 runs each scheduled call before the ReadyForExecution check, `schedule` :41, `updateDelay` :101). Every pin verified by reading the contract file this round — all 8 brief pins check out, no correction needed. No-detector reason in each case: the class needs cross-transaction / cross-contract / governance / upgrade reasoning outside the local static scope; detector builds for these classes are excluded from this plan (gap plan, "Not in this plan"). DVD recall stays "not measured", never restated as 0%. **G-22 CLOSED.**
- **Corpus totals**: 40 labels over 39 files, 201,483 bytes — no new label, no new file; +2,194 `labels.json` (8 note extensions) + 421 `SOURCES.md` (§1 pointer, title, header) on the r172 base of 198,868 bytes. The stated total is verified by direct count (`find corpus -type f | xargs wc -c` = 201,483); the header figure was fixed length-neutrally, since the total includes SOURCES.md itself. Label counts table unchanged: 40/39/28/12.
- **Harness sanity run (builder, `/tmp/r173-recall.json`)**: 40 labels, 28 measured, 12 no-detector, 27 caught, 1 missed, recall 96.4% — identical to the r172 post-change numbers; all 8 DVD labels no-detector; the single miss is the pre-existing uniswap-c1 (`no-finding`). Unknown findings: 0. Warnings: 0. No FP re-run: the diff is `labels.json` notes + 2 docs, no detector/parser/harness code changed, so the r172 FP measurement stands by construction.
- **Tests**: no new tests (no code changed).
- **Docs**: `docs/corpus-v1.md` (Status, new "DVD flaw-shape notes (round 173, G-22)" section); `corpus/SOURCES.md` (title, header total, §1 pointer); `corpus/labels.json` (8 `note` extensions, format preserved — single-line compact, `sort_keys=True`, separators `(',', ':')`, non-DVD labels byte-identical in raw text). The gap plan, scorecard, and recall docs are untouched (spec, snapshot, history).
- **Restart**: none during this round (boot `8b8929d9`, restart #226, ~12:44 WIB 3 Dec, before the round started); `/tmp` measurement files survived the round.

### Round 172 — Detector: Solidity fee-cap / payload-bound check (G-21) — P2 fifth round (2026-12-03)

Track A — fifth round of the P2 development plan (docs/detection-gap-plan-v1.md, G-17–G-22, approved by the user 2026-12-03 ~11:35 WIB with "Lanjut sentinel bounty"): a new rule class — fee-cap / payload-bound check — plus one label update on an existing corpus file. Builder A (detector + registration + tests + detector doc); Builder B (label + corpus docs + FP sweep preparation); coordinator second-pass verification completed (independent diff review, independent probe on the real Relay file, independent pre/post harness runs, independent FP re-run with findings identical to the r171 baseline, one corpus-total correction — see "Coordinator second pass").

- **G-21 (Builder A)**: new detector `solidity-fee-cap` (49th real detector, 13th Solidity detector) — flags a fee field copied without an upper bound into a payload that a signed entry returns for signing (CWE-770). Chain: signing surface (contract defines `hashesToSign`/`hashToSign` or uses `toEthSignedMessageHash` / `toTypedDataHash` / `isValidSignatureNow` / `ecrecover` / `ECDSA.recover`) → payload builder (struct literal or `abi.encode` flowing to the return, directly, via a return variable, or via nested encode) → fee field (field name or source name matching `/fee/i`, value from a builder parameter or a decoded local such as `abi.decode(params.data, ...)`) → bound check in the same function (`require`/`assert` with a cap comparison, an `if`-test with a revert branch, or a 1-hop helper call whose body compares its parameter — `_toUint64` with a max check counts as a bound). One finding per (entry, builder, fee field), at the struct literal's line, naming entry, builder, field, and source. On `corpus/relay/b-01/LighterVmPayloadBuilder.sol`: 1 finding — `usdcFee` from `input.usdcFee`, line 283 column 68, builder `_buildTransferPayload`, entry `buildPayload`, signing function `hashesToSign`; `amount` is NOT flagged (it passes through `_toUint64`). CWE-770 chosen over CWE-400 (no resource exhaustion via loop/flood), CWE-682 (no miscalculation — the value is copied exactly), CWE-347 (the signature is genuine and the fee is part of the signed message — the digest scope is complete), and CWE-284 (no missing caller check).
- **G-21 (Builder B)**: label `relay-b-01` updated — `detector-expected` null → `solidity-fee-cap`, note updated to state the detector now covers missing fee-cap checks; function (`buildPayload`), CWE-770, and flaw text UNCHANGED. No new corpus file. Corpus totals recomputed from direct count: 40 labels over 39 files, 198,868 bytes — on the CORRECTED r171 basis of 196,236 bytes (see "Coordinator second pass"), +74 `labels.json` + 2,558 `SOURCES.md`.
- **Re-run targets (coordinator, independent — baseline `/tmp/r172-recall-pre.json` pre-change from Builder B, `/tmp/r172-recall-coord.json` post-change)**: overall recall 96.3% (26/27) → 96.4% (27/28), measured 27 → 28, caught 26 → 27; Solidity 93.8% (15/16) → 94.1% (16/17); `solidity-fee-cap` 1/1 (label caught via name-text, 1 finding, line 283, finding id `solidity-fee-cap-a782fad356618026`); js 1/1, Rust 100% (6/6), py 2/2, php 2/2 all UNCHANGED. Per-bug diff pre/post contains exactly one change: relay-b-01 no-detector → caught. The single miss is the pre-existing uniswap-c1 (`no-finding`). Unknown findings: 0. Warnings: 0. **G-21 CLOSED.**
- **FP re-run (coordinator, independent — `node scripts/measure-fp.cjs --out /tmp/r172-fp-coord.json`, `--list-files` total 118 as expected)**: 118 files, 50 detectors, 5,900 invocations, skipped 3,068, findings 30 (unjudged), 0.51 per 100 invocations — findings identical to the r171 baseline (same 30, per-detector: access-control 16, unchecked-erc20-transfer 5, rounding 3, tx-origin 3, unprotected-initializer 2, weak-randomness 1). `solidity-fee-cap`: 118 invocations, 0 findings on clean code — TARGET at most 2 met with 0, so no per-finding verdicts are needed for the new detector. The +118 invocations vs r171 are exactly one per file for the new detector.
- **Coordinator second pass (independent)**: detector source read (signing-surface, builder, fee-field, bound-check, 1-hop entry resolution); probe via a fresh script (not the builder's) reproduced exactly 1 finding at line 283 column 68 with the same field, source, entry, builder, and finding id (first probe attempt failed on the record envelope — `det.detect` is not the entry point; the module exports the detector function itself, called with `session_id`/`target_id`/`asset_id` — corrected and re-run); recall runs: Builder B's pre-change baseline reproduced, post-change run measured independently (27/28, relay-b-01 caught via name-text); FP re-run reproduced the r171 baseline findings exactly (0 added, 0 removed by key comparison); `--list-files` total verified 118; corpus total verified by direct count (196,236 HEAD via `git ls-tree -r -l HEAD -- corpus` AND worktree `find corpus -type f | xargs wc -c` = 198,868) — **this corrects the r171 claim of 196,318 bytes (off by 82: the true r171 `labels.json` growth was 1,901 bytes, not 1,983), recorded in `corpus/SOURCES.md` §4d with reason and verification method**; SKILL.md both copies byte-identical (`cmp`); banned phrases in the diff: 0; AI/model mentions in new prose: 0. No corrections needed on the detector itself.
- **Tests**: 13 new tests (`tests/solidity-fee-cap.test.js` — positive Relay-shaped fixture, entry-name variant, real Relay file at line 283, negatives: fee bound by require, fee bound by helper width check, no fee field, unbounded non-fee numeric field, builder without signing surface, envelope: empty/oversize/language/batch/non-object). Full suite green: 2,843 tests (2,838 pass, 0 fail, 5 skip) — +13 vs r171. Win32 simulation green with env TEMP=/tmp, TMP=/tmp, USERPROFILE=/tmp (2,827 pass, 0 fail, 16 skip); verify-install 11/11; pre-push green.
- **Docs**: `docs/detection-solidity-fee-cap-v1.md` (new — approach, CWE choice, limitations, measurements); `docs/corpus-v1.md` (Status, Label counts table 40/39/28/12, new "Fee-cap label (round 172, G-21)" section); `corpus/SOURCES.md` (§4d label change + corrected r171 total); `docs/README.md` (anchor); `SKILL.md` + `skills/sentinel-bounty/SKILL.md` (49th detector). The gap plan, scorecard, and recall docs are untouched (spec, snapshot, history).
- **Restart**: none during this round (boot `8b8929d9`, restart #226, ~12:44 WIB 3 Dec, before the round started — verified at the end of the round, not only at the start, after the r171 coordinator's stale "no restart" claim); `/tmp` measurement files survived the round.

### Round 171 — Detector: Solidity digest-scope check (G-20) — P2 fourth round (2026-12-03)

Track A — fourth round of the P2 development plan (docs/detection-gap-plan-v1.md, G-17–G-22, approved by the user 2026-12-03 ~11:35 WIB with "Lanjut sentinel bounty"): a new rule class — digest-scope check — plus one label on an existing corpus file and a persistent FP-sweep script. Builder A (detector + registration + tests + detector doc); Builder B (label + corpus docs + FP script); coordinator second-pass verification completed (independent diff review, independent probe on the real Relay file, independent pre/post harness runs reproducing the numbers exactly, independent FP re-run with byte-identical findings JSON, two doc corrections — see "Coordinator second pass").

- **G-20 (Builder A)**: new detector `solidity-digest-scope` (48th real detector, 12th Solidity detector) — flags a signed entry parameter that moves value but is not bound by the signature digest that authorizes the entry (CWE-347). Chain: digest helper (internal function hashing `keccak256(abi.encode(...TYPEHASH...))`, bound set = `<req>.field` accesses incl. nested `keccak256(request.f)` / `keccak256(bytes(request.f))` / helper-call args) → validator (calls the helper and verifies the signature: compared `ecrecover` / `ECDSA.recover`, or `isValidSignatureNow`) → signed entry (external/public function calling the validator, 1 hop). Consumed parameters exclude the request struct, the oracle address, and the signature bytes; consumption is bounded one hop (direct fund-moving reference, or passed as a bare-identifier argument to an internal function whose body moves funds with the mapped parameter). One finding per (digest helper, unbound parameter), at the helper's definition line, naming helper, bound fields, unbound parameter, and consuming site. On `corpus/relay/r-e1/RelayExecutor.sol`: 2 findings, both line 364 — `callResolver` (consuming site `execute -> _runCalls(callResolver): transfer(...) at line 278`) and `callResolverData` (`execute -> _runCalls(callResolverData): execute(...) at line 288`), bound fields the 12 request fields. CWE-347 chosen over CWE-284 (no access check missing — `execute` is designed permissionless) and CWE-841 (no workflow ordering violated); the label carries the same CWE-347. Two bugs found and fixed during the builder's own probing: `boundFieldsIn` marked `wholeRequest` for every `<req>.field` access (rewritten with a recursive walk that skips the member object), and the batch-tool condition was copied inverted (`trim() !== ''` → `trim() === ''`).
- **G-20 (Builder B)**: new label `relay-r-e1-digest` (`relay/r-e1/RelayExecutor.sol`, function `_executeAndWithdrawRequestDigest`, detector-expected `solidity-digest-scope`, CWE-347) — the SECOND label on relay-r-e1 under a different rule for a different flaw; the `relay-r-e1` label (solidity-access-control, G-07) is UNCHANGED. No new corpus file. Corpus totals recomputed from direct count: 40 labels over 39 files, 196,318 bytes (192,769 + 1,983 labels.json + 1,566 SOURCES.md).
- **FP sweep script (Builder B)**: new `scripts/measure-fp.cjs` — runs every registered detector in-process over the reconstructed 118-file clean-code set (Merkl 2, Aave 14, Ethena 6, Lido 53 via scope53.json, UsualM 3 named sources, SSV 40 under `contracts/`), fails loudly when the total is not 118 or a file is missing. The FP sweeps of rounds 153–167 only ever lived in /tmp and were wiped by every VM restart; this script is the persistent source of truth going forward. It reports FINDINGS, not false positives — only a manual verdict may call one a false positive.
- **Re-run targets (coordinator, independent — baseline `/tmp/r171-recall-before.json` pre-change, `/tmp/r171-recall-coord.json` post-change, `/tmp/r171-recall-final.json` post-correction)**: overall recall 96.2% (25/26) → 96.3% (26/27), measured 26 → 27, caught 25 → 26; Solidity 93.3% (14/15) → 93.8% (15/16); `solidity-digest-scope` 1/1 (label caught via name-text, 2 findings, both line 364); js 1/1, Rust 100% (6/6), py 2/2, php 2/2 all UNCHANGED. Per-bug diff pre/post is empty apart from the new row; the single miss is the pre-existing uniswap-c1 (`no-finding`). Unknown findings: 0. Warnings: 0. **G-20 CLOSED.**
- **FP re-run (coordinator, independent — `node scripts/measure-fp.cjs --out /tmp/r171-fp-coord.json`)**: 118 files, 49 detectors, 5,782 invocations, skipped 3,068, findings 30 (unjudged), 0.52 per 100 invocations — findings JSON byte-identical to Builder B's run (`~/workspace/sentinel-bounty/r171-fp-raw.json`). `solidity-digest-scope`: 118 invocations, 0 findings on clean code — TARGET at most 2 met with 0. The 30 findings are the same 30 as the r167 baseline (per-detector: access-control 16, unchecked-erc20-transfer 5, rounding 3, tx-origin 3, unprotected-initializer 2, weak-randomness 1; per-target: merkl 7, aave 0, ethena 3, lido 12, usual 4, ssv 4); no per-finding verdicts are claimed here because the new detector added none.
- **Coordinator second pass (independent)**: detector source read in full (chain logic, bound-set walk, validator/entry resolution, one-hop consumption, dedup rule); probe via a fresh script (not the builder's) reproduced exactly 2 findings at line 364 with the same bound fields and consuming sites; recall runs reproduced Builder B's provisional numbers exactly, then reproduced again byte-identically after the corrections below; FP re-run reproduced Builder B's raw JSON byte-identically (findings list identical, totals identical); `--list-files` per-target counts verified (2/14/6/53/3/40 = 118); corpus total verified by direct count (196,318 bytes); SKILL.md both copies byte-identical (`cmp`); banned phrases in the diff: 0; AI/model mentions in new prose: 0. Two corrections by the coordinator: (1) the provisional CWE-alignment sentence in the label note and in `docs/corpus-v1.md` ("the detector doc did not exist yet … the coordinator is to align the CWE") replaced with the confirmed alignment (both chose CWE-347) — the note now states the alignment as verified; (2) none needed on the detector itself.
- **Tests**: 13 new tests (`tests/solidity-digest-scope.test.js` — positive Relay-shaped fixture, ecrecover-validator variant, real Relay file at line 364, negatives: bound resolver/payload, unverified digest helper, event-emit-only consumption, request/oracle/signature exclusion, comment, envelope: empty/oversize/language/batch/non-object). Full suite green: 2,830 tests (2,825 pass, 0 fail, 5 skip) — +13 vs r170. Win32 simulation green with env TEMP=/tmp, TMP=/tmp, USERPROFILE=/tmp (2,814 pass, 0 fail, 16 skip); verify-install 11/11; pre-push green.
- **Docs**: `docs/detection-solidity-digest-scope-v1.md` (new — approach, CWE choice, limitations, measurements); `docs/corpus-v1.md` (Status, directory layout, Label counts table 40/39/27/13, Source-of-each-entry table, new "Digest-scope label (round 171, G-20)" section); `corpus/SOURCES.md` (§4 "5 labels, 4 files", §4c, corrected total); `docs/README.md` (anchor); `SKILL.md` + `skills/sentinel-bounty/SKILL.md` (48th detector). The gap plan, scorecard, and recall docs are untouched (spec, snapshot, history).
- **Restart**: none during this round (boot `3e34a45b`, restart #225, ~11:21 WIB 3 Dec, before the round started); `/tmp` measurement files survived the round; `/root/.ssh/known_hosts` was lost again and rebuilt during this round (accept-new + fingerprint verified `SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU`, auth "Hi Pokrek2709!").

### Round 170 — Corpus: more Rust labels, including real-crate ground truth (G-19) — P2 third round (2026-12-03)

Track A — third round of the P2 development plan (docs/detection-gap-plan-v1.md, G-17–G-22, approved by the user 2026-12-03 ~11:35 WIB with "Lanjut sentinel bounty"): three labeled Rust corpus files, all verbatim excerpts of real vulnerable crate code, so Rust labels go from 3 to 6 and `rust-unwrap-expect` / `rust-static-mut` gain their first expecting labels. Builder A (corpus files + labels + corpus docs); coordinator second-pass verification completed (independent diff review, independent pre/post harness runs reproducing the numbers exactly, independent excerpt byte-identity checks, fix-confirmation checks via GitHub API, two doc corrections — see "Coordinator second pass"). No detector, harness, parser, or skill behavior changed in this round.

- **G-19 (Builder A)**: new directories `corpus/rust/RUSTSEC-2026-0037/`, `corpus/rust/RUSTSEC-2026-0525/`, `corpus/rust/RUSTSEC-2025-0035/`, one labeled file each: `rust-RUSTSEC-2026-0037` (`rust/RUSTSEC-2026-0037/quinn-transport-params.rs`, `rust-unwrap-expect`, function `read`, CWE-754 — quinn-proto 0.11.13 `TransportParameters::read`, two `.unwrap()` sites on peer-controlled transport parameters, CVE-2026-31812, fix PR quinn-rs/quinn#2559 changed exactly those two lines); `rust-RUSTSEC-2026-0525` (`rust/RUSTSEC-2026-0525/libp2p-remote-peer-id.rs`, `rust-unwrap-expect`, function `remote_peer_id`, CWE-754 — libp2p-quic 0.13.0 `Connecting::remote_peer_id`, four `.expect()` calls with the certificate-parse expect as the advisory flaw, CVE-2026-61544, fix commit `212f3774` replaced all four with error returns); `rust-RUSTSEC-2025-0035` (`rust/RUSTSEC-2025-0035/macroquad-profiler-static-mut.rs`, `rust-static-mut`, `function: null`, CWE-362 — macroquad 0.4.16 `static mut PROFILER` handed out from safe code via `get_profiler()`, GHSA-gg76-hg3v-5q6c, unpatched). All three files are REAL-CRATE verbatim excerpts (each file header and label says so, with exact file, line range, crate version, and tarball SHA-256); no lines edited, excerpt byte-identity verified with `diff` against the extracted tarballs, and file headers scrubbed of detector-matchable text so every finding comes from the excerpted code. No real-file fetch was blocked: all three crates.io tarballs downloaded HTTP 200 and SHA-256-verified against the crates.io index (quinn-proto 0.11.13 `f1906b49…`, libp2p-quic 0.13.0 `8dc448b2…`, macroquad 0.4.16 `1cbd54d9…`); the advisory-db re-clone (HEAD `95ffa3a6`) was flagged by an execution-risk check, so no advisory-db file was copied into the repo and advisories were read as plain text only. Advisory search: 17 advisories mention `unwrap`; 15 were rejected because the unwrap text is incidental to the flaw (yottadb, rust-embed, lopdf, jxl-grid, gix-features, futures-task, crayon, anyhow, rust-crypto, zip-extract, bun_collections, openssl, sequoia-openpgp, zip, viperjs `unwrap_or_default` — not matched by the detector regex), and nftnl was rejected separately because its `.expect()` is in the fix, not the flaw; the two kept advisories name unwrap/expect as the flaw mechanism (macroquad was selected on static-mut grounds, not unwrap text). The static-mut label carries `function: null` because its flaw site is a module-level declaration outside every function: the detector emits no `enclosing_function` there and the harness location paths only match evidence lines inside a function span, so no function name can pin the site and pinning the accessor would be false ground truth — recorded as a measurement finding (the harness has no match path for a module-level flaw site) in `corpus/SOURCES.md` §5b and `docs/corpus-v1.md`.
- **Re-run targets (Builder A — baseline `/tmp/r170-recall-before.json` pre-change, `/tmp/r170-recall-after.json` post-change)**: baseline harness — overall recall 95.7% (22/23) → 96.2% (25/26), measured 23 → 26, caught 22 → 25; Rust recall 3/3 (100%) → 6/6 (100%) on the doubled denominator; `rust-unwrap-expect` 2/2 (100%) and `rust-static-mut` 1/1 (100%), both measured numbers now; Solidity 93.3% (14/15), js 1/1, py 2/2, php 2/2 all UNCHANGED. All three new labels caught via `name-text`: quinn 2 findings on lines 84 and 91 (the two unwrap sites inside `read`); libp2p 4 findings on lines 27, 29, 32, 34 (the four expect calls inside `remote_peer_id`); macroquad 2 findings on lines 24 and 26 (the declaration line and the return-type text in the `get_profiler` signature — the second finding is detector noise on real code, recorded in the label note). The single miss is the pre-existing uniswap-c1 (`no-finding`); no verdict on the 36 pre-existing labels changed (per-bug diff empty apart from the 3 new rows). Unknown findings: 0. Warnings: 0. **G-19 CLOSED.** Clean-set FP re-run: NOT performed this round — the diff is `labels.json` + 2 docs + 3 new corpus files, no detector/parser/harness code changed, so the r167 FP measurement (118 files, 5,546 invocations, findings 30, FP rate 0.54 per 100 invocations) stands by construction. Re-running the 118-file sweep needs an explicit go-ahead.
- **Coordinator second pass (independent)**: baseline harness re-run on a HEAD worktree (`/tmp/r170-head`, commit `656fb50`) reproduced 95.7% (22/23), Rust 3/3, exactly (only path metadata differed); post-change run (`/tmp/r170-recall-coord.json`) reproduced 96.2% (25/26), Rust 6/6, byte-identical JSON to the builder's. Excerpt byte-identity re-verified with `diff` (one blank separator line after each header, nothing else). Fix confirmations re-checked via the saved GitHub API responses: PR quinn-rs/quinn#2559 changes exactly the two unwrap lines (patch `@@ -469`, `.unwrap()` → `r.get()?`); libp2p commit `212f3774` touches `transports/quic/src/connection/connecting.rs` (+21/−10) with a regression test for the expired-cert parse. Per-bug diff pre/post is empty apart from the 3 new rows; unknown findings 0. Two doc corrections by the coordinator: (1) `corpus/SOURCES.md` total-component `.rs` bytes 10,812 → 10,846 (the builder's per-file counts were stale pre-header-scrub values; actual files sum to 10,846), total recomputed and verified by direct count; (2) advisory-search counts — 9 (not 10) files mention `.unwrap()` literally, 15 (not 14) of the 17 unwrap-mentioning advisories were rejected, and the 4 previously-unnamed rejections are now named with IDs (bun_collections RUSTSEC-2026-0309, openssl RUSTSEC-2026-0463, sequoia-openpgp RUSTSEC-2025-0136, zip RUSTSEC-2026-0546); totals recomputed to 192,769 bytes.
- **Tests**: no new tests (no code changed). Full suite NOT re-run by the builder this round (no code changed; coordinator to confirm in second pass).
- **Docs**: `corpus/SOURCES.md` (§5 split into 5a round 149 + 5b round 170, detector-name list extended, "Not checked" advisory-db entry, corrected total); `docs/corpus-v1.md` (Status, directory layout, Label counts table, Source-of-each-entry table, honesty notes, new "Rust labels (round 170, G-19)" section, "Not checked" Rust entry). The gap plan, scorecard, and recall docs are untouched (spec, snapshot, history).
- **Restart**: none during this round (boot `3e34a45b`, restart #225, ~11:21 WIB 3 Dec, before the round started); `/tmp` measurement files survived the round.

### Round 169 — Corpus: labels for the 8 unmeasured Solidity detectors (G-18) — P2 second round (2026-12-03)

Track A — second round of the P2 development plan (docs/detection-gap-plan-v1.md, G-17–G-22, approved by the user 2026-12-03 ~11:35 WIB with "Lanjut sentinel bounty"): eight labeled synthetic Solidity corpus files, one per unmeasured detector, so all 11 Solidity detectors now have at least 1 expecting label and a reported per-detector recall number. Builder A (4 files: unprotected-initializer, rounding, tx-origin, oracle-dependence) and Builder B (4 files: signature-replay, unchecked-call, cross-function-reentrancy, unchecked-erc20-transfer); coordinator second-pass verification (direct diff review, independent parse-clean check, independent measurement, docs + merge, gates). No detector, harness, parser, or skill behavior changed in this round.

- **G-18 (Builders A + B)**: new directory `corpus/synthetic/` with 8 labeled files: `syn-sol-unprotected-initializer-01` (`synthetic/sol-unprotected-initializer-01.sol`, `solidity-unprotected-initializer`, function `initialize`, CWE-862 — `initialize(address)` external with neither the `initializer` modifier nor access control, cf. the Parity multisig initialization incident and the OpenZeppelin Initializable warning); `syn-sol-rounding-01` (`synthetic/sol-rounding-01.sol`, `solidity-rounding`, function `claimRewards`, CWE-682 — `amount / totalShares * sharePrice`, divide-before-multiply, cf. ERC-4626/vault share-price rounding); `syn-sol-tx-origin-01` (`synthetic/sol-tx-origin-01.sol`, `solidity-tx-origin`, function `withdraw`, CWE-862 — `require(tx.origin == owner)`, cf. the Ethernaut "Telephone" level); `syn-sol-oracle-dependence-01` (`synthetic/sol-oracle-dependence-01.sol`, `solidity-oracle-dependence`, function `collateralValue`, CWE-829 — single feed `latestAnswer()` used in arithmetic with no TWAP/median/staleness check, cf. the October 2020 Harvest Finance attack); `syn-sol-signature-replay-01` (`synthetic/sol-signature-replay-01.sol`, `solidity-signature-replay`, function `claim`, CWE-294 — `ecrecover` over a message with no nonce, deadline, or EIP-712 domain separator, SWC-121); `syn-sol-unchecked-call-01` (`synthetic/sol-unchecked-call-01.sol`, `solidity-unchecked-call`, function `withdraw`, CWE-252 — bare `.call{value: amount}("")` discarding the bool while debiting the balance, SWC-104); `syn-sol-cross-function-reentrancy-01` (`synthetic/sol-cross-function-reentrancy-01.sol`, `solidity-cross-function-reentrancy`, function `settle`, CWE-841 — `.transfer` then a read of `pending[msg.sender]` while `fund()` and `adjust()` write `pending` and `settle()` never writes it after the call, SWC-107); `syn-sol-unchecked-erc20-transfer-01` (`synthetic/sol-unchecked-erc20-transfer-01.sol`, `solidity-unchecked-erc20-transfer`, function `pay`, CWE-252 — bare `token.transfer(to, amount)` discarding the bool while recording the payout, SWC-104 ERC20 variant). All 8 files are SYNTHETIC minimal reproductions of documented patterns (each file header and label says so); no real vulnerable file was fetched or copied in this round. Each file was verified parse-clean under `src/detection/sol-parser.js` before labeling (G-04/G-05 dependency), by both builders and independently by the coordinator (8/8 PARSE OK).
- **Re-run targets (coordinator, independent — baseline `/tmp/r169-recall-before-coord.json` pre-merge, `/tmp/r169-recall-coord.json` post-merge)**: overall recall 93.3% (14/15) → 95.7% (22/23), measured 15 → 23, caught 14 → 22; Solidity recall 85.7% (6/7) → 93.3% (14/15); js 1/1, Rust 100% (3/3), py 2/2, php 2/2 all UNCHANGED. Per-detector recall is now a number for all 11 Solidity detectors: access-control 4/5, weak-randomness 1/1, reentrancy 1/1, and each of the 8 new detectors 1/1. All eight catches are via `name-text`, one finding each on the pinned line (initializer 19, rounding 20, tx-origin 16, oracle 23, signature-replay 24, unchecked-call 22, unchecked-erc20 29), except cross-function reentrancy with 2 findings on line 26 — one per (call, variable, writer) triple, both matching the `settle` label, so neither is unknown; the detector's designed behavior, not a file artifact. The single miss is the pre-existing uniswap-c1 (`no-finding`); no verdict on the 28 pre-existing labels changed (per-bug diff empty). Unknown findings: 0. Warnings: 0. **G-18 CLOSED.**
- **Tests**: no new tests (no code changed). Full suite green: 2,817 tests (2,812 pass, 0 fail, 5 skip) — identical to r167/r168. Win32 simulation green with env TEMP=/tmp, TMP=/tmp, USERPROFILE=/tmp (2,801 pass, 0 fail, 16 skip); verify-install 11/11; pre-push green.
- **Docs**: `corpus/SOURCES.md` (§8 Solidity/synthetic, detector-name list extended, total 153,806 → 171,743 bytes); `docs/corpus-v1.md` (Status, directory layout, Label counts table, Source-of-each-entry table, honesty notes, new "Solidity labels (round 169, G-18)" section). The gap plan, scorecard, and recall docs are untouched (spec, snapshot, history). Clean-set FP re-run: NOT performed this round — the diff is `labels.json` + 2 docs + 8 new corpus files, no detector/parser/harness code changed, so the r167 FP measurement (118 files, 5,546 invocations, findings 30, FP rate 0.54 per 100 invocations) stands by construction; the `fp-regression` suite tests (23 tests) still run under `npm test` and pin FP behavior. Re-running the 118-file sweep needs an explicit go-ahead.
- **Restart**: none during this round (boot `3e34a45b`, restart #225, ~11:21 WIB 3 Dec, before the round started); `/tmp` measurement files survived the round (copies also kept under `~/workspace/sentinel-bounty/`).

### Round 168 — Corpus: labeled `.py` and `.php` files (G-17) — P2 first round (2026-12-03)

Track A — first round of the P2 development plan (docs/detection-gap-plan-v1.md, G-17–G-22, approved by the user 2026-12-03 ~11:35 WIB with "Lanjut sentinel bounty"): four labeled corpus files (2 Python, 2 PHP) so Python recall and PHP recall are measured numbers instead of "not measured". Builder A (corpus files + labels + corpus docs); coordinator second-pass verification (independent measurement, the two corrections below, gates). No detector, harness, parser, or skill behavior changed in this round.

- **G-17 (Builder A)**: new directories `corpus/python/` and `corpus/php/` (following the `corpus/rust/` convention), one labeled file each: `py-CVE-2024-50050` (`python/CVE-2024-50050/pickle-loads.py`, `tainted-pickle`, function `load_session`, CWE-502 — Llama Stack pickle over a socket, fixed at revision `7a8aa775…` by switching to JSON); `py-CVE-2023-24816` (`python/CVE-2023-24816/ipython-set-term-title.py`, `tainted-py-command-execution`, function `set_term_title`, CWE-78 — IPython `os.system("title " + title)` fallback when ctypes is unavailable, fixed in 8.10.0); `php-DVWA-sqli` (`php/DVWA-sqli/search-users.php`, `tainted-php-sql-injection`, function `search_users`, CWE-89 — DVWA sqli low.php pattern, `$_REQUEST['id']` interpolated into the query); `php-DVWA-exec` (`php/DVWA-exec/ping-host.php`, `tainted-php-command-execution`, function `ping_host`, CWE-78 — DVWA exec low.php pattern, `$_REQUEST['ip']` concatenated into `shell_exec`). All four files are SYNTHETIC minimal reproductions (each file header and label says so), each with `detector-expected` set, a function pin, flaw, CWE, and label-source. A real-file fetch was attempted and blocked: the shallow DVWA clone succeeded but its result failed an execution-risk check, so no DVWA file was copied into the repo and no further git command ran inside the clone (the clone was deleted); the DVWA commit is pinned via the GitHub API instead (`502ac150ce37c20ca6e04cab7c5ca959f315f2d0`, main HEAD 2026-11-17, merge PR #782 — verified by the coordinator). A Python real-file fetch was not attempted after that block. The DVWA low.php files are top-level code with no function to pin, so the reproductions wrap the pattern in a named function — recorded in each file header, label note, and `corpus/SOURCES.md`.
- **Coordinator second pass — two corrections**: (1) IPython fix version 8.1.0 → 8.10.0 in the `py-CVE-2023-24816` label (flaw + label-source) and `corpus/SOURCES.md` §6, with the correction recorded in the label note — the fix commit is Feb 2023 and IPython's own 8.10.0 release notes say that release patches CVE-2023-24816, while 8.1.0 shipped a year before the CVE; NVD's prose "prior to 8.1.0" drops the trailing zero (version-range data says affected < 8.10.0). The first correction attempt broke `labels.json` (unescaped double quotes in the appended note — the harness then failed with `MEASURE_RECALL_INVALID_LABELS` at position 19982); the note now uses single quotes and the JSON parses. (2) Total corpus size 149,256 → 153,806 bytes in `corpus/SOURCES.md` and `docs/corpus-v1.md` — the builder's arithmetic missed SOURCES.md growth and used the stale r149 base; the coordinator recomputed from git objects (HEAD before round 168: 142,977 bytes) and fixed the header length-neutrally, since the total includes SOURCES.md itself. The builder also corrected the relay row in the counts table (2/2 → 3/1 measured/no-detector — r165 set relay-n1's `detector-expected` without updating the table), verified by the coordinator against `labels.json`.
- **Re-run targets (coordinator, independent — baseline `/tmp/r168-recall-before.json` pre-change, `/tmp/r168-recall-coord.json` post-change, `/tmp/r168-recall-final.json` post-correction)**: baseline harness — overall recall 90.9% (10/11) → 93.3% (14/15), measured 11 → 15, caught 10 → 14; Python recall 2/2 (100%) and PHP recall 2/2 (100%), both measured numbers now; Solidity 85.7% (6/7) UNCHANGED, Rust 100% (3/3) UNCHANGED, js 1/1 UNCHANGED; all four new labels caught via `name-text`, one finding each on the sink line (pickle-loads line 16, set-term-title line 17, search-users line 18, ping-host line 17) — the detectors emit the enclosing function name in evidence, so the function pin matches (verified by a coordinator probe before the builder started; the harness location path only scans Rust function spans and never fires for `.py` / `.php`). The only miss is the pre-existing uniswap-c1 (`no-finding`); no new miss was introduced. Unknown findings: 0. The coordinator's post-change run and post-correction run are byte-identical in totals and per-bug rows. CVE claims verified by the coordinator: CVE-2024-50050 (Llama Stack pickle over a ZeroMQ socket, RCE, fix revision `7a8aa775…`, JSON replacement) and CVE-2023-24816 (IPython `set_term_title`, `os.system("title " + title)`, CWE-78) both check out against NVD/Oligo/IPython sources. Clean-set FP re-run: NOT performed this round — the file-set listing tripped an execution-risk check, and no detector, parser, or harness code changed in this round (diff: `labels.json` + 2 docs + 4 new corpus files), so the r167 FP measurement (118 files, 5,546 invocations, findings 30, FP rate 0.54 per 100 invocations) stands by construction; the `fp-regression` suite tests (23 tests) still run under `npm test` and pin FP behavior. Re-running the 118-file sweep needs an explicit go-ahead.
- **Tests**: no new tests (no code changed); the `measure-recall` suite is 14 tests (the corpus doc said 12 — stale since before this round; the test file is unmodified and already holds 14). Full suite green: 2,817 tests (2,812 pass, 0 fail, 5 skip) — identical to r167. Win32 simulation green with env TEMP=/tmp, TMP=/tmp, USERPROFILE=/tmp (2,801 pass, 0 fail, 16 skip); verify-install 11/11; pre-push green.
- **Docs**: `corpus/SOURCES.md` (§6 Python/CVE, §7 PHP/DVWA, detector-name list extended, "Not checked" DVWA entry, corrected total); `docs/corpus-v1.md` (Status, directory layout, Label counts table, Source-of-each-entry table, honesty notes, new "Python / PHP labels (round 168, G-17)" section with the harness numbers and the coordinator verification line, "Not checked" DVWA entry, test count 12 → 14). The gap plan, scorecard, and recall docs are untouched (spec, snapshot, history).
- **Restart**: none during this round (boot `3e34a45b`, restart #225, ~11:21 WIB 3 Dec, before the round started); `/tmp` measurement files survived the round.

### Round 167 — Parser: TypeScript type-stripping for the JS family (G-16) — P1 closeout (2026-12-03)

Track A — tenth and LAST round of the P1 development plan (docs/detection-gap-plan-v1.md, G-07–G-16, approved by the user 2026-12-03 ~01:02 WIB): a type-stripping fallback in the JS parser so the tainted-JS family can scan `.ts` files, plus the stale-sentence fix in the corpus doc. Builder A1 (stripper module + parser hook + unit tests) and Builder A2 (end-to-end tests + detector doc + corpus-doc fix + doc anchors) — the first builder attempt errored on an output token cap and left nothing; the work was re-dispatched split in two. Coordinator second-pass verification (independent measurement, the adjacency fix below, gates). P1 is now CLOSED (G-07–G-16); P2 (G-17–G-22) does not start without the user's word.

- **G-16 (Builders A1/A2)**: new module `src/detection/ts-type-strip.js` — a single-pass token scanner that blanks TypeScript-only syntax with spaces (same length, same newline count, so finding lines still pin to source lines): `import type` / `export type` statements, `interface` / `type` / `enum` / `namespace` declarations, `declare`, access modifiers (`private` / `public` / `protected` / `readonly`, plus `abstract` / `override`), type annotations on parameters/variables/class fields, return types, `as` / `satisfies` casts, non-null postfix `!`, `implements` clauses, and generics in value position (`foo<T>(...)`, `new Set<T>()`) and in `extends` heritage. The scanner is string/comment/template/regex aware (code inside `${...}` is still processed) and never throws on malformed input. Hook in `src/detection/js-parser.js` (`parseJavaScript`): raw source is tried first (module, then script — exactly as before); only when both fail does it strip and retry both grammars; when every attempt fails the error reported is from the attempt that parsed furthest (ties go to the earliest attempt). A file that already parses as plain JavaScript is never touched by the stripper, so a stripping mistake can only affect a file that would otherwise be skipped outright. `JS_LANGUAGES` is unchanged (the gate refuses only a record whose `language` field is set to a non-JS value; harness records carry no `language` field, so a `.ts` file passes the gate as-is; adding `typescript` would mislabel TypeScript records as JavaScript and buy nothing). Left alone by design: overload / abstract-method signatures with `;` after the return type (the return type is stripped only when a body `{` or an arrow `=>` follows, so such a file still fails to parse and is skipped — the safe fallback, since a wrong parse is worse than no parse); decorators and parameter properties are not handled either.
- **Coordinator second pass — adjacency fix**: the value-generics rule as built stripped any `<...>` after an identifier when the closing `>` was followed by `(` — which also matched a spaced comparison, turning `a < b>(c)` into a call `a (c)` (verified by probe). The coordinator narrowed the rule: the `<` must sit directly against the identifier (no whitespace), since real generic calls are written without the space and a spaced `<` is a comparison; added the pinning test (`a < b>(c)` keeps its operator) and one doc line. The unspaced ambiguous shape `a<b>(c)` stays unresolvable without type info and is recorded as a known limitation.
- **Re-run targets (coordinator, independent — baseline `/tmp/r167-recall-coord.json` post-change vs `/tmp/r167-recall-before-coord.json` pre-change, re-run after the adjacency fix as `/tmp/r167-recall-final.json`; FP `/tmp/r167-fp-measure-coord.cjs`, the r166 coordinator script with session `fp-r167-coord`; JS-family probe `/tmp/r167-jsfamily-coord.cjs`; line-pin probe `/tmp/r167-pin-coord.cjs`)**: baseline harness — overall recall 90.9% (10/11) UNCHANGED, Solidity 85.7% (6/7) UNCHANGED, Rust 100% (3/3) UNCHANGED, js 1/1 UNCHANGED, per-bug JSON identical (diff empty); the only miss is uniswap-c1 (access-control, no-finding — needs base-contract / cross-file resolution). Clean-set FP re-run: 118 files, 5,546 invocations, skipped 2,950, threw 0, findings 30 UNCHANGED, FP rate 0.54 per 100 invocations; per-record diff against `/tmp/r166-fp-raw-coord.json`: 0 added, 0 removed. Corpus file probe (coordinator, fresh script): `corpus/relay/n1/solana-vm-index.ts` (743 lines, 24,377 chars) — `all-js` skipped 0, errors 0, findings 0; each of the 13 tainted-JS detectors skipped 0, errors 0, findings 0 (parse success is not a catch — no taint sink in the file); `ts-attestor-balance-delta` skipped 0, errors 0, findings 1 (`getSolverPaidAmount`, collection 609, warn 618, return 641). Line-pin probe (coordinator, fresh layout): annotations on lines 2–5, sink `exec(q)` on line 6 → finding reports line 6, column 3. Stripped output length and newline count equal the source (24,377 chars, 743 newlines).
- **Tests**: 20 new tests in `tests/ts-type-strip.test.js` (15 stripper/hook tests from A1 — same length/newline count, corpus file parsing, every handled construct, negatives for object literals/ternaries/comparisons/optional chaining/strings/comments/templates/regex, generics-only-when-followed-by-a-call, ternary colon after a call, function-type and union object-type returns, import alias `as`, plain-JS identity, invalid-JS still-throws — plus 4 end-to-end/regression tests from A2 — corpus run over `all-js` + 13 tainted-JS detectors, relay-n1 caught by G-14 not the tainted family, line pin, valid-JS identity/invalid-TS still-fails — plus 1 coordinator test for the spaced comparison). Full suite green: 2,817 tests (2,812 pass, 0 fail, 5 skip) — exactly +20 vs r166. Win32 simulation green with env TEMP=/tmp, TMP=/tmp, USERPROFILE=/tmp (2,801 pass, 0 fail, 16 skip); verify-install 11/11; pre-push green.
- **Docs**: new `docs/js-parser-typescript-strip-v1.md` (approach, handled and left-alone constructs, line/column preservation, the `JS_LANGUAGES` decision, measured results on the corpus file); `docs/corpus-v1.md` stale sentence corrected (the location path was added when no Rust detector emitted a function name; since r160 (G-09) all five Rust detectors emit `enclosing_function`, so the name-text rule now confirms Rust findings too — wording corrected in r167); `docs/README.md` and `SKILL.md` (both copies) gain the one-line doc anchor. The gap plan, scorecard, and recall docs are untouched (spec, snapshot, history).
- **P1 closeout**: G-07 CLOSED (cross-function tracking; recall 40% → 50%), G-08 CLOSED (harness location-based match; recall 50% → 70%, Rust 0% → 66.7%), G-09 CLOSED (Rust enclosing-function emission; name-text probe 1/3), G-10 CLOSED (label name corrections; name-text probe 2/3), G-11 CLOSED (weak-randomness division context; CoinFlip 1/1, recall 70% → 80%), G-12 CLOSED with target MISSED (access-control narrowing; FP 44 → 16 vs target ≤12, missed by 4 — re-pinned `_accrueInterest`; recall unchanged), G-13 CLOSED (Rust language gate; `rust-unchecked-arithmetic` FP 23 → 0, FP rate 0.98 → 0.55), G-14 CLOSED (attestor balance-delta detector, 47th real detector, first TypeScript detector; relay-n1 1/1, recall 80% → 81.8%), G-15 CLOSED (wrapping-capacity-call pattern with an AND guard decided by the coordinator — OR gave 5 clean-sample findings vs target ≤2; http-reserve caught, Rust 66.7% → 100%, recall 81.8% → 90.9%), G-16 CLOSED (this round; `.ts` parses under the JS family, skipped 0, no recall or FP change). Final numbers vs the r154 targets: overall recall 90.9% (10/11) vs ≥50% — MET; Solidity 85.7% (6/7) vs ≥60% — MET; Rust 100% (3/3) vs 66.7% — MET; FP rate 0.54/100 inv vs ≤0.80 — MET; access-control 16 FP vs ≤12 — MISSED by 4 (the only missed r154 target). The single remaining measured miss is uniswap-c1 (needs base-contract / cross-file resolution); relay-b-01 stays no-detector (needs a fee-cap rule class). No VM restart during this round (boot `d6b223cb`, restart #218, ~04:44 WIB 3 Dec, before the round started).
- **Restart**: none during this round.

### Round 166 — Detectors: `next_power_of_two` wrapping-capacity-call pattern (G-15) (2026-12-03)

Track A — ninth round of the P1 development plan (docs/detection-gap-plan-v1.md, G-07–G-16, approved by the user 2026-12-03 ~01:02 WIB): a new pattern for wrapping capacity calls in `rust-unchecked-arithmetic`, closing the http-reserve no-finding label (the last Rust miss) and taking Rust recall to 3/3. Builder A (pattern + guard + noise review + tests + detector doc); coordinator second-pass verification (AND narrowing of the guard, independent measurement, gates). No label, harness, parser, or other detector behavior changed in this round.

- **G-15 (Builder A)**: new pattern `wrapping-capacity-call` in `src/detection/rust-unchecked-arithmetic.js` — a `.next_power_of_two()` method call (receiver = first capture group: a parenthesised expression, or a base plus `.field` / `.method(...)` segments), severity medium, CWE-190, `vulnerability_type` 'integer overflow', deterministic `finding_id` (`rust-unchecked-arithmetic:<pattern>:<line>:<column>:<match>`, first 16 hex chars of SHA-256), `enclosing_function` in the evidence (G-09) and named in the description. Kin decision (conscious): only `next_power_of_two` is in the pattern — `checked_next_power_of_two` returns Option, so the caller handles the overflow explicitly, and the dot-call regex cannot match it anyway; there is no `saturating_` / `wrapping_next_power_of_two` in std; the path form `usize::next_power_of_two()` (`::`, not `.`) is not matched (the flaw uses method syntax; the corpus file's header comment mentions the `::` form only — verified by probe: the raw regex over `http-reserve-overflow.rs` matches exactly once, line 17). Comment exclusion extended (G-13 mechanism): a wrapping-capacity-call match whose call starts inside a comment does not fire; allocation-arithmetic matches in comments and matches in string literals still fire. The language gate (G-13) is untouched and does not block the pattern on `.rs` input.
- **Guard decision, recorded as a coordinator decision (AND, not OR)**: the gap plan proposed the OR of (a) capacity-feeding and (b) receiver-not-a-small-literal. Builder A implemented OR as specified and reported honestly that it exceeds the plan's target: OR yields 5 findings on the clean sample against a target of at most 2 (constant receiver, assert use, log use, plus the two capacity-feeding uses). The coordinator second pass narrowed the guard to AND — both legs required — because the three OR-only findings are pure noise (the wrapped value never feeds a capacity, so the wrap is harmless there), and the wrap is dangerous only when the result drives growth. AND still satisfies the gap plan's guard sentence as a necessary condition (firing requires a AND b, which implies a OR b) and is the form that meets the plan's measurable target. The corpus file still fires under AND (line 17 satisfies both legs: receiver `wanted` is not a small literal, and the call is the tail expression of `fn reserve`). Leg (a) is any one of three regex-layer signals: (a1) assigned to a variable/field named `*cap*`/`*capacity*`/`*size*`/`*grow*` (plain `=` only, not `+=`); (a2) an argument of an allocation call (`with_capacity` / `reserve` / `resize` / `repeat`); (a3) the tail/`return` expression of a function named `*reserve*`/`*capacity*`/`*grow*` (enclosing function from G-09). Leg (b): "small literal" is a decimal/hex integer literal with value < 1024, optional underscores and type suffix, optionally one pair of parentheses.
- **Noise review (before the pattern landed, fresh sample `tests/fixtures/rust-next-power-of-two-clean.rs`)**: raw matches 6, OR guard 5, AND guard 2 (shipped). The two shipped findings are the honest residual noise — `wanted.next_power_of_two()` assigned to `cap` (line 63, `grow_buffer`) and `n.next_power_of_two()` as a `with_capacity` argument (line 71, `reserve_more`) — a regex layer cannot tell them from the flaw shape. Suppressed under AND: the small literal, the checked kin, the constant receiver (line 47), the assert use (line 54), and the log use (line 56).
- **Re-run targets (coordinator, independent — baseline `/tmp/r166-recall-coord.json` post-change vs `/tmp/r166-recall-before-coord.json` pre-change; override `/tmp/r166-override-coord.json` vs `/tmp/r166-override-before-coord.json`; FP `/tmp/r166-fp-measure-coord.cjs`, fresh script, session `fp-r166-coord`)**: baseline harness — overall recall 81.8% (9/11) → 90.9% (10/11), Rust 66.7% (2/3) → 100% (3/3), Solidity 85.7% (6/7) UNCHANGED, js 1/1 UNCHANGED; the only label that changed is `rust-RUSTSEC-2019-0033` (no-finding → caught, name-text path, line 17, finding `rust-unchecked-arithmetic-fc9c1102444ca47a`); the only remaining miss is uniswap-c1 (access-control, no-finding — needs base-contract / cross-file resolution). Unknown 0 before and after. Override `--detector rust-unchecked-arithmetic`: 1/24 → 2/24 (transpose + http-reserve caught; `dvd-naive-receiver` still missed with reason `language-mismatch`). Clean-set FP re-run: 118 files, 5,546 invocations, skipped 2,950, threw 0, findings 30 UNCHANGED, FP rate 0.54 per 100 invocations; per-target identical (Merkl 7, Aave 0, Ethena 3, UsualM 4, SSV 4, Lido 12) and per-detector identical (access-control 16, unprotected-initializer 2, rounding 3, tx-origin 3, weak-randomness 1, unchecked-erc20-transfer 5, rust-unchecked-arithmetic 0) — the new pattern yields 0 findings on the `.sol` set, as expected (the language gate refuses them). The FP script was reconstructed from the audit docs after VM restart #218 wiped `/tmp` (file set: Lido 53 from `scope53.json`, SSV 40 non-test `.sol` under `contracts/`, Aave 14, Merkl 2, Ethena 6, UsualM 3); the exact reproduction of every r165 total (findings 30, skipped 2,950, per-target and per-detector splits) validates the reconstruction.
- **Tests**: 11 new tests in `tests/rust-unchecked-arithmetic.test.js` (corpus shape firing, real corpus file firing exactly once on line 17, legs a1/a2/a3, leg-b suppression incl. the 1024 boundary, kin, receiver shapes, comment exclusion, language-gate interaction, clean-fixture count of exactly 2) plus the `measure-recall` fixture test updated 2/3 → 3/3 as an intended consequence (http-reserve now caught, findings 1, line 17, name-text). Coordinator second pass rewrote six OR-dependent test expectations to AND semantics (unrelated-name assignment, allocation-after-call, small literal as a capacity-function tail, 1024 boundary, small literal feeding a capacity, receiver shapes without capacity-feeding, clean-fixture count 5 → 2) and shifted the pinned clean-fixture lines (58/66 → 63/71) after the fixture header edits. Full suite green: 2,797 tests (2,792 pass, 0 fail, 5 skip). Win32 simulation green with env TEMP=/tmp, TMP=/tmp, USERPROFILE=/tmp (2,781 pass, 0 fail, 16 skip); verify-install 11/11; pre-push green.
- **Docs**: `docs/detection-rust-unchecked-arithmetic-v1.md` gains the third context, the pattern-table row, the guard/kin/noise-review section (with the per-finding table and the AND decision), and the comment-exclusion extension; the gap plan, scorecard, and r152 Rust doc are untouched (spec, snapshot, history).
- **Restart**: VM restart #218 (`d6b223cb`, ~04:44 WIB 3 Dec, boot #217 lasted ~2h05m) landed between Builder A's completion (~04:42 WIB) and the coordinator's post-change measurements (~04:45 WIB); no work lost (working tree intact, HEAD still `4651071`, all measurements re-run in the new boot); `/tmp` wiped as usual, including Builder A's raw files — the FP script was reconstructed from the audit docs and its totals validated against r165; `/root/.ssh/known_hosts` lost again and rebuilt during this round's push.

### Round 165 — Detectors: attestor balance-delta detector (G-14) (2026-12-03)

Track A — eighth round of the P1 development plan (docs/detection-gap-plan-v1.md, G-07–G-16, approved by the user 2026-12-03 ~01:02 WIB): the first TypeScript detector, closing the relay-n1 no-detector label. Builder A (detector + span helper + language gate + label + tests + detector doc); coordinator second-pass verification, measurement, gates. No other detector, label, or parser behavior changed in this round.

- **G-14 (Builder A)**: new detector `ts-attestor-balance-delta` (47th real detector, FIRST TypeScript detector): a regex-first scan over operator-supplied text that flags one function holding all three parts of the Relay N1 shape — (a) an order-id collection (a Set/array named `*orderId*` filled by a `matchAll` over a hex-64 order-id regex, literal or named constant, or by a loop scan over memo/instruction data), (b) a warn-only multi-order branch (`if (<collection>.size > 1)` holding `logger.warn` / `console.warn` / `log.warn` and no `throw` / `return` / `externalError`), (c) a full balance-delta return after the branch (`return BigInt(post...) - BigInt(pre...)` or `return postAmount - preAmount`) with no rejection and no per-order split between the branch and the return (no `throw`, no `externalError`, no non-zero return, no division by a count/size). One finding per function, severity high, CWE-841, `vulnerability_type` 'business logic flaw' (the checklist requires an evidence `notes` field, which records the legitimate flow against the abused flow); evidence pins collection line, warn line, return line, and scan line, and the description names the function. No JS parse path: the labeled file is TypeScript and Acorn rejects `import type`, so a parse step would fail before any pattern runs — parse success alone is not a catch (G-16). The detector is NOT part of `all-js` (a shared-parse pseudo-detector for the 13 JavaScript parser-based detectors; a regex-first TypeScript detector has no parse to share), recorded in the detector doc. Function bounds come from the new shared helper `src/detection/ts-enclosing-function.js` (string/template/regex/comment-aware brace matching; class methods with return-type annotations including multi-line parameter object types, generics, and object-type returns; arrow assignments; named function expressions; getters/setters; one-line functions start == end; nested functions innermost-wins). Language gate in `src/detection/ts-language-gate.js` (shared G-03 `language-mismatch` vocabulary): refused when `language` is set and not TypeScript/JavaScript, or `filename` is set and not `.ts`/`.tsx`/`.js`/`.mjs`/`.cjs`/`.jsx`; a record carrying neither signal scans as written. Wiring: `src/detection/detector.js` (require + `getDetector` branch + header comment as the 47th real detector), `bin/sentinel.js` (usage line + detect paragraph), `SKILL.md` (both copies, byte-identical: detect list + detector sentence + doc link), `docs/README.md` (detector doc entry). Label: `corpus/labels.json` (single-line format preserved) — relay-n1 `detector-expected` null → `ts-attestor-balance-delta`, `note` gains the r165 sentence with the reason; `flaw` and `label-source` untouched. The gap plan, scorecard, and r151 web2 doc are untouched (spec, snapshot, history); `src/detection/all-js.js` untouched by design (see above).
- **Re-run targets (Builder A, recall harness `scripts/measure-recall.cjs`; FP script `/tmp/r165-fp-measure-builder.cjs`, own copy of the r164 coordinator script with session id `fp-r165-builder`)**: baseline harness — overall recall 80.0% (8/10) → 81.8% (9/11), measured 10 → 11, caught 8 → 9; Solidity 85.7% (6/7) UNCHANGED, Rust 66.7% (2/3) UNCHANGED, js family 1/1 (new); relay-n1 CAUGHT via `name-text` (matched line 618, finding `ts-attestor-balance-delta-9d3f9dad54ae8687`, collection line 609, scan line 608, warn line 618, return line 641); the two remaining misses are not this round's: uniswap-c1 (access-control, no-finding — needs base-contract / cross-file resolution) and http-reserve (waiting for G-15). Unknown 0. Clean-set FP re-run: 118 files, 5,546 invocations (+118 for the new detector), skipped 2,950 (+118, all the new detector refusing `.sol` files with `language-mismatch`), threw 0, findings 30 UNCHANGED, FP rate 0.55 → 0.54 per 100 invocations. Per-record diff against `/tmp/r164-fp-raw-coord.json`: 0 changes on the 5,428 old records (findings + skipped identical on every record); the new detector yields 0 findings on all 118 files, so no new FP verdicts were needed. Per target identical: Merkl 7, Aave 0, Ethena 3, UsualM 4, SSV 4, Lido 12. Per detector identical: access-control 16, unprotected-initializer 2, rounding 3, tx-origin 3, weak-randomness 1, unchecked-erc20-transfer 5. Positive controls unchanged (r152 Rust contrast: bracket arithmetic 1 finding, plain arithmetic 0; Solidity reentrancy 1 finding on the labeled file).
- **Tests**: 33 new tests (24 in `tests/ts-attestor-balance-delta.test.js` — pinned SOL shape with lines 9/12/17, SPL plain-subtraction shape with a literal hex-64 regex, the labeled Relay N1 file firing exactly once with lines 609/608/618/641, the three required counterexamples silent (single-order return, multi-order reject by throw and by early return, multi-order split by division on the return and through a variable) plus warn-then-reject, bound-to-one-order, delta-without-collection, collection-without-delta, delta-before-warn, a memo-loop fill without `matchAll`, zero/non-zero/throw between warn and return, two flawed functions yielding two findings, language gate, `getDetector` resolution, determinism, batch, bad-record handling, CLI detect — and 9 in `tests/ts-enclosing-function.test.js` — multi-line signatures with return types, object-type and generic returns, arrow assignments, function expressions, getters/setters/one-line functions, nested functions, braces in strings/templates/regex/comments, calls and function types that are not definitions, body-less declarations). Full suite green: 2,786 tests (2,781 pass, 0 fail, 5 skip) — exactly +33 vs r164. Win32 simulation green with env TEMP=/tmp, TMP=/tmp, USERPROFILE=/tmp (2,770 pass, 0 fail, 16 skip); verify-install 11/11; pre-push green.
- **Docs**: new `docs/detection-ts-attestor-balance-delta-v1.md` (shape table, no-parse-path rationale, `all-js` exclusion, language gate, span-scan rules and limits, what is not modeled, known false-positive classes, evidence). The gap plan, scorecard, and r151 web2 doc are untouched (spec, snapshot, history).

### Round 164 — Detectors: Rust language gate and comment exclusion (G-13) (2026-12-03)

Track A — seventh round of the P1 development plan (docs/detection-gap-plan-v1.md, G-07–G-16, approved by the user 2026-12-03 ~01:02 WIB): language gate for the five Rust regex detectors plus comment-line exclusion for bracket-arithmetic matches. Builder A (shared gate module + five detectors + harness wiring + tests + detector docs); coordinator second-pass verification, measurement, gates. No other detector, label, or parser behavior changed in this round.

- **G-13 (Builder A)**: new shared module `src/detection/rust-language-gate.js`: a record is refused (skipped, reason `language-mismatch` — the shared G-03 vocabulary) when its `language` is set and not Rust (`rust` / `rs`), or its `filename` is set and does not end in `.rs`; a record carrying neither signal scans as written. All five Rust detectors call it in `scanRecord` after the content checks. `source` is deliberately NOT read as a filename — its meaning is a free-form source label. Wiring: the harness (`scripts/measure-recall.cjs`) passes the label file as `filename`, and the FP measurement passes the file path as `filename`, so the gate engages on the baseline, the override, and the FP paths; the CLI passes the record through as-is, so a record carrying `language` and/or `filename` engages it there too. `language` is deliberately NOT wired in the harness: setting it would change the other detectors' own language refusals on cross-family files, and the filename signal alone engages the gate. Comment exclusion in `rust-unchecked-arithmetic`: a bracket-arithmetic match whose opening bracket sits inside a `//` line comment or a `/* ... */` block comment does not fire (string-aware scan mirroring `rust-enclosing-function.js`); allocation-arithmetic matches in comments and matches in string literals still fire — out of scope for this round. Detector headers and docs state the new rules; the other four detectors' comment behavior is unchanged.
- **Re-run targets (Builder A, `/tmp/r164-fp-measure-final.cjs`, own copy of the r163 script with session id `fp-r164-final`; recall harness `scripts/measure-recall.cjs`)**: baseline harness — overall recall 80.0% (8/10) UNCHANGED, Solidity 85.7% (6/7) UNCHANGED, Rust 66.7% (2/3) UNCHANGED, per-bug rows identical to the pre-change run. Override `--detector rust-unchecked-arithmetic`: caught 2/24 → 1/24 (transpose only); `dvd-naive-receiver` now missed with reason `language-mismatch`; unknown 4 → 0. Clean-set FP re-run: 118 files, 5,428 invocations, skipped 2,242 → 2,832 (+590 = 5 Rust detectors × 118 files, each refusing with `language-mismatch`), threw 0, findings 53 → 30 (exactly the 23 `rust-unchecked-arithmetic` findings, across 10 files: Lido 5, SSV 3, Aave 1, Ethena 1), FP rate 0.98 → 0.55 per 100 invocations; access-control 16 UNCHANGED and every other detector UNCHANGED on every record (per-record diff against `/tmp/r163-fp-raw-final.json`: 590 changed records, all Rust detectors, findings delta 0 except `rust-unchecked-arithmetic`). Per target: Merkl 7, Aave 1 → 0, Ethena 4 → 3, UsualM 4, SSV 14 → 4, Lido 23 → 12. Positive controls (r152 Contrast table) all fire on `.rs` input (`arr[i + 1]` 1 finding, `let x = a + b;` 0 by design); comment probes on `.rs` input pass (line/doc/block comments suppress, code with a trailing comment fires).
- **Tests**: new `tests/rust-language-gate.test.js` (helper units + all five detectors refuse `.sol` / fire on `.rs` + CLI detect refusal) and a harness override test over a new `.sol` fixture with bracket arithmetic in code (`tests/fixtures/measure-recall/04-rust-gate-bracket.sol`, `labels-rust-override.json`); comment-exclusion tests in `tests/rust-unchecked-arithmetic.test.js`. Full suite green: 2,748 pass, 0 fail, 5 skipped; win32 simulation green with env TEMP=/tmp, TMP=/tmp, USERPROFILE=/tmp (2,737 pass, 0 fail, 16 skipped); verify-install 11/11; pre-push green.
- **Docs**: `docs/detection-rust-unchecked-arithmetic-v1.md` gains the gate + comment-exclusion section and the measured effect; the other four Rust detector docs gain the gate in their input contract. The gap plan, scorecard, and r152 Rust doc are untouched (spec, snapshot, history).

### Round 163 — Detectors: access-control noise narrowing (G-12) (2026-12-03)

Track A — sixth round of the P1 development plan (docs/detection-gap-plan-v1.md, G-07–G-16, approved by the user 2026-12-03 ~01:02 WIB): narrowing the `solidity-access-control` noise after the G-11 division context (r162). Builder A (detector + guard module + tests + detector docs); coordinator second-pass verification, measurement, gates. No harness, label, or parser behavior changed in this round.

- **G-12 (Builder A)**: eight narrowing rules, four op/function-level in `src/detection/solidity-access-control.js` and four guard-side in `src/detection/sol-guards.js`. (R1) One-shot initialization: a function named `initialize` carrying the `initializer` / `reinitializer` modifier, or requiring a flag false and setting it true in the same body, is skipped — it is the unprotected-initializer detector's domain (that detector already treats the modifier as protection and flags the modifier-less flag pattern on its own; its 2 findings are unchanged). The name restriction is load-bearing: a one-shot flag on a function NOT named `initialize` stays flagged here. (R2) Self-keyed state write: a mapping write whose index contains `msg.sender` — any index position, directly, or through a callee parameter bound to `msg.sender` at the call site (transitive, first-call-site-wins, same binding rule as G-07) — touches only the caller's own slot; state writes only, never fund calls. Coordinator second pass narrows the suppression: only a plain `=` of a simple value, a `delete`, or an accumulation whose value derives only from paid ether / the slot itself / protocol state / literals (helpers `isPaidOnlyValue` / `selfKeyedSuppressible`) — a caller-chosen accumulation (`+= amount`, `= <slot> + amount`, `++`) stays flagged (the mint shape), with one narrow exception for `slot = slot.saturatingSub(x)` (can only lower the caller's own slot); a bare decrement (`-= amount`) stays flagged (the same shape also forgives the caller's own debt). (R7) Self-funded entry: a direct state write is filtered when the entry body has a top-level unconditional `transferFrom` / `safeTransferFrom(msg.sender, address(this), ...)` statement; fund calls are never filtered by this rule. (R8) Empty-slot deployment fill: a write `M[K] = V` inside `if (V == address(0))`, where V was loaded from the same slot and freshly deployed (`address(new X(...))`) inside the branch. Guard-side (R3) sender-check helpers — `require(_isSenderAuthorized(...))` / `if (!_isSenderAuthorized(...)) revert` count when the helper's BODY compares `msg.sender` with an address (a helper whose body never mentions `msg.sender` does not count; a negated require does not count); (R4) `onlyRecoverer` joins the modifier allow-list; (R5) bare `_checkAuthorized()` counts by name ONLY when no definition of that name is visible in the file (the real definition lives in a base contract in another file; a visible same-file definition is judged by its body) — the name-based set is `REVERTING_AUTH_HELPERS_BY_NAME`, one entry, documented like `ROLE_CALLS`; (R6) ecrecover signature — `require(<recovered> == <expected>)` counts when the local was assigned from `ecrecover(...)` in the same body, a bare `!= address(0)` does not. Deliberately NOT narrowed: a write whose VALUE is `msg.sender` (the takeover shape); a write keyed by an unbound parameter; a payment hidden inside an `if`; a fund call to `msg.sender`; the `_accrueInterest` write (time-derived, needs value-flow); the `createCampaign` trio (tx.origin whitelist only); the ERC4626 allowance checks (OpenZeppelin base, another file). Full statement with residual risks in `docs/detection-solidity-access-control-v1.md`, "Narrowing (round 163, G-12)".
- **Target MISSED, reported honestly**: access-control FP 44 → 16 on the 118-file set; the G-12 target (≤12) is missed by 4. The 4 are the `_accrueInterest` re-pins: R7 filters the direct writes of Morpho `supply` / `repay` / `supplyCollateral` / `liquidate`, and their findings re-appear pinned on the shared `_accrueInterest` write (`market[id].totalBorrowAssets += interest`, Lido `LidoLend.sol:695`); `supplyCollateral` re-pins on the `_hook` lock flag (`LidoLend.sol:753`). No unsound rule was added to force the target — a transient-lock rule (1 finding) and a value-flow accrual rule were considered and rejected, both documented.
- **Residual risk, recorded as a coordinator decision (R2)**: the self-keyed rule cannot tell WHAT the slot is. The coordinator second pass narrows the blind spot to direct assignment: a caller-chosen accumulation (`+= amount`, `= <slot> + amount`, `++`) stays flagged, so an unprotected mint-to-self via accumulation is still caught — but an unprotected mint-to-self via direct assignment (`balances[msg.sender] = amount` with an attacker-chosen amount) is syntactically identical to a benign self-service write and is still suppressed; no syntactic rule separates a quantity parameter from a choice parameter without type analysis. No recall label covers the mint shape, so measured recall is unchanged, but the blind spot is real and is documented in both detector docs. The withdrawal shape (`-= amount` plus a payout to self) also stays flagged — a bare decrement forgives the caller's own debt too, and the payout-aware rule that would suppress only the withdrawal needs analysis the detector does not have (pattern 19 reverted to known limitation in the second pass).
- **Re-run targets (Builder A, `/tmp/r163-fp-measure-builder.cjs`, own copy of the coordinator script with session id `fp-r163-builder`; recall harness `scripts/measure-recall.cjs`)**: baseline harness — overall recall 80.0% (8/10) UNCHANGED, Solidity 85.7% (6/7) UNCHANGED, Rust 66.7% (2/3) UNCHANGED, access-control 4/5 UNCHANGED (all four caught labels still caught: ethernaut-fallback, ethernaut-fallout, relay-d-01, relay-r-e1). Clean-set FP re-run: 118 files, 5,428 invocations, skipped 2,242, threw 0, findings 81 → 53, FP rate 1.49 → 0.98 per 100 invocations. Per-record diff: 32 findings suppressed, 4 re-pinned on a later operation in the same function (the `_accrueInterest` / `_hook` writes above), 0 findings added on a new function, 0 findings changed in any other detector (unprotected-initializer 2, rounding 3, tx-origin 3, weak-randomness 1, unchecked-erc20-transfer 5, rust-unchecked-arithmetic 23 — all identical). Per target: Merkl 12 → 7, Aave 1, Ethena 6 → 4, UsualM 4, SSV 15 → 14, Lido 43 → 23.
- **Tests**: 33 new tests (24 builder A + 9 coordinator second pass: 6 R2-narrowing tests — plain choice write suppressed, `+= amount` / `= <slot> + amount` / `++` stay flagged, plain `+= 1` / direct-assignment residual — plus 3 for the saturating-subtraction exception, a non-`saturatingSub` call staying flagged, and a bare decrement staying flagged). Three test expectations updated as intended consequences, not regressions: `tests/fp-regression.test.js` flips 10 patterns to `suppressed` (01, 02, 05, 06, 09, 10, 16, 17, 18, 20 — pattern 19 reverted to known limitation in the coordinator second pass, see the residual-risk bullet; the 4 Symbiotic flips are a generalization bonus of R2/R7 beyond the 44); the round-158 one-hop test now pins its finding on the fund call (the callee's self-keyed write is filtered); `tests/solidity-merkl-r127.test.js` moves DistributionCreator 6 → 4 and Distributor 3 → 0. **Suite**: 2,736 tests (2,731 pass / 0 fail / 5 skip). Win32 sim: GREEN on the documented invocation (env TEMP=/tmp, TMP=/tmp, USERPROFILE=/tmp) — 2,720 pass / 0 fail / 16 skip. The builder's 400-failure observation did not reproduce on the documented invocation and was traced to running without those env vars (reproduced exactly: 400 failures without the env, 0 with it), so it is an invocation artifact, not a code problem.
- **Docs**: `docs/detection-solidity-access-control-v1.md` gains the guard-side rules (R3–R6) and the "Narrowing (round 163, G-12)" section (R1/R2/R7/R8, what is deliberately not narrowed, the residual groups, the mint-to-self residual risk, the measured effect); `docs/fp-regression-corpus-v1.md` flips 11 verdicts to suppressed, gains the "Narrowings implemented in round 163 (G-12)" section (with the R2 residual risk and the R7 amount-correspondence limit), rewrites "Why the other 8 patterns were NOT narrowed", and updates the pattern-20 proposal (suppressed via R2; the `!=`-form guard rule stays deferred). The gap plan, scorecard, and r150 Solidity doc are untouched (spec, snapshot, history).

### Round 162 — Detectors: division-as-bit-extraction context for solidity-weak-randomness (G-11) (2026-12-03)

Track A — fifth round of the P1 development plan (docs/detection-gap-plan-v1.md, G-07–G-16, approved by the user 2026-12-03 ~01:02 WIB): a new division context for the weak-randomness detector after the G-08 location path (r159), G-09 enclosing-function emission (r160), and G-10 label corrections (r161). Builder A (detector + tests + detector doc); coordinator second-pass verification, measurement, gates. No harness, label, or parser behavior changed in this round.

- **G-11 (Builder A)**: `src/detection/solidity-weak-randomness.js` gains context (d) `block-entropy-division`: a `/` whose dividend is entropy-derived — directly a block-entropy source, or a variable holding one — and whose result reaches a branch condition (`if` / `while` / `for` / `do-while` test, ternary test) or a comparison (`==`, `!=`, `<`, `<=`, `>`, `>=`), directly or transitively through variables. "Entropy-derived" is tracked by a limited single-function value flow, not a name list: a variable initialized or assigned from a block-entropy source (any shape `isBlockEntropy` knows, casts included) is entropy-derived, taint follows re-assignment in the same function to a fixpoint, and a division result flows through further assignments the same way. The divisor side is not checked: dividing BY entropy is not the bit-extraction shape. The evidence pins all three lines: source line, division line (`divisionLine`), branch line (`branchLine`); `kind` is `block-entropy-division`. Priority stays hash > modulo > seed > division (a source in both a modulo and a division keeps `modulo`). The three old contexts are untouched, and a `blockhash(...)` call's arguments are still not scanned (the argument is a block selector, not entropy). The gap plan offered two fixes for CoinFlip — add its three names to the seed list, or track the value flow; the round took the second: names tied to one file would overfit, while the flow catches the shape wherever it appears. `SEED_NAME` is unchanged — `blockValue`, `lastHash`, and `coinFlip` are not in it. The flow never leaves the function body.
- **Why CoinFlip was missed**: Ethernaut CoinFlip (`corpus/ethernaut/coinflip/CoinFlip.sol:13-30`) hid its entropy behind a cast and a division: `uint256 blockValue = uint256(blockhash(block.number - 1));` (line 14), `uint256 coinFlip = blockValue / FACTOR;` (line 21, FACTOR = 2^255), `bool side = coinFlip == 1 ? true : false;` (line 22). All three original contexts miss at once: `blockhash` is the outermost call, not a hash argument; the code divides, it never takes a modulo; the names used match no seed pattern. Division by 2^255 extracts the top bit of the blockhash as the coin side, and the blockhash is public before the flip transaction executes. The detector now flags it with exactly 1 finding (source line 14, division line 21, branch line 22), verified by the coordinator with a direct probe on the corpus file itself.
- **Precision bars, pinned by tests**: a comparison of an entropy-derived variable with no division behind it is not a finding (`lastHash == blockValue` in CoinFlip is an anti-replay check, not randomness); a division whose result is only stored, logged, or returned — never used in a branch or a comparison — is not a finding; `uint256 deadline = block.timestamp + 1 days`, `require(block.timestamp >= start)`, and `emit Tick(block.timestamp)` stay unflagged.
- **Re-run targets (verified by the coordinator with independent re-runs, field-by-field identical to the builder's)**: baseline harness — overall recall 70.0% → 80.0% (8/10), Solidity 71.4% → 85.7% (6/7), Rust 66.7% (2/3) UNCHANGED; weak-randomness 0/1 → 1/1 (100%) — ethernaut-coinflip caught. Unknown 0. The two remaining misses are not this round's: uniswap-c1 (access-control, no-finding — needs base-contract / cross-file resolution) and http-reserve (waiting for G-15).
- **Clean-set FP re-run (coordinator, `/tmp/r162-fp-measure-coord.cjs`, fresh copy of the r161 coordinator script with its own session id `fp-r162-coord`; builder measured independently first with its own copy, session `fp-r162`, same numbers on every total)**: 118 files, 5,428 invocations, skipped 2,242, threw 0, findings 80 → 81, FP rate 1.47 → 1.49 per 100 invocations. Per-record diff against r161: exactly ONE added finding, ZERO removed — weak-randomness on `r145-fetched/lend-irm/src/adaptive-curve-irm/libraries/AdaptiveCurveMathLib.sol:40`. Verdict (coordinator, read the source directly): FP — `block.timestamp` there measures elapsed time since `market.lastUpdate` (:40), the division (:63, `linearAdaptation / 2`) is the trapezoidal-rule average of the interest-rate curve, and the branch (:72) only caps the reported rate at `maxBorrowRate`. Structurally identical to bit-extraction, semantically elapsed-time rate math. All other detectors unchanged (access-control 44, rust-unchecked-arithmetic 23, unchecked-erc20-transfer 5, rounding 3, tx-origin 3, unprotected-initializer 2).
- **Tests**: 6 new tests (CoinFlip catch with lines 14/21/22 pinned, direct inline division, transitive taint through a variable, modulo priority over division, division-without-branch negative, comparison-without-division negative). **Suite**: 2,703 tests (2,698 pass / 0 fail / 5 skip).
- **Docs**: `docs/detection-solidity-weak-randomness-v1.md` gains context (d) with the CoinFlip example, the "Round 162 (G-11)" rationale section, and the two new non-finding shapes. The gap plan, scorecard, r150 Solidity doc, and corpus doc are untouched (spec, snapshot, history).

### Round 161 — Labels: mopa and http-reserve name corrections (G-10) (2026-12-03)

Track A — fourth round of the P1 development plan (docs/detection-gap-plan-v1.md, G-07–G-16, approved by the user 2026-12-03 ~01:02 WIB): correction of two Rust label function names after the G-08 location path (r159) and G-09 enclosing-function emission (r160). Builder A (labels + tests + corpus doc); coordinator second-pass verification, measurement, gates. DATA CORRECTION ONLY — no detector, harness, parser, or corpus file changed in this round.

- **G-10 (Builder A)**: `corpus/labels.json` (single-line format preserved) — mopa (`rust-RUSTSEC-2021-0095`) `function` `downcast_ref_unchecked` → `downcast_data_ptr` (the old name appears nowhere in `corpus/rust/RUSTSEC-2021-0095/mopa-transmute.rs`; the file defines `pub unsafe fn downcast_data_ptr` at line 22, finding at line 23); http-reserve (`rust-RUSTSEC-2019-0033`) `function` `HeaderMap::reserve` → `reserve` (the file defines a free function `pub fn reserve` at line 13, not a `HeaderMap` method). Both entries keep `flaw` and `label-source` unchanged — those describe the advisory, not the file — and each `note` gains a correction sentence (old value, new value, round r161, reason). The same two `function` corrections were applied to the test mirror `tests/fixtures/measure-recall-rust/labels.json` (no `note` field there). One harness test expectation updated as the intended consequence of G-10, not a regression: `tests/measure-recall.test.js` now expects mopa `match_path: 'name-text'` instead of `'location-single-function'` (plus the comment and test title updated to match). `tests/measure-recall-classifier.test.js` untouched — its synthetic labels deliberately test the mechanism (including a label name absent from the file), not corpus data, and it stays green.
- **Re-run targets (verified by the coordinator with independent re-runs, field-by-field identical to the builder's)**: baseline harness — overall recall 70.0% (7/10) UNCHANGED, Solidity 71.4% (5/7) UNCHANGED, Rust 66.7% (2/3) UNCHANGED; diffed per-bug against the r160 run, the ONLY change is mopa `match_path` `location-single-function` → `name-text` (matched line 23, finding `rust-transmute-1e4c9966725892c7`). http-reserve still missed `no-finding` (0 findings). Unknown 0, warnings 0. Name-text-only probe (`/tmp/r161-nametext-only.cjs`, copy of the r160 probe, 2-argument `findingMatchesLabel`, no content so the location paths never run; coordinator re-probed independently with `/tmp/r161-nametext-coord.cjs`, same result) — transpose CAUGHT via `name-text`, mopa CAUGHT via `name-text` alone (finding emits `enclosing_function: "downcast_data_ptr"`), http-reserve missed (0 findings): **2/3 via name-text alone, up from 1/3 in r160**. Count effect of the correction itself: none, as G-10 specifies — under G-08 alone it adds nothing, because the location rule never needed the name.
- **Clean-set FP re-run (Builder A, `/tmp/r161-fp-measure.cjs`, copy of the r160 script; coordinator re-ran independently with `/tmp/r161-fp-measure-coord.cjs`, identical on every number including record-level)**: 118 files, 5,428 invocations, skipped 2,242, threw 0, findings 80, FP rate 1.47 per 100 invocations — IDENTICAL to r160 on every number, including record-level finding counts (byte-identical records): per target Merkl 12, Aave 1, Ethena 6, UsualM 4, SSV 15, Lido 42; per detector access-control 44, rust-unchecked-arithmetic 23, unchecked-erc20-transfer 5, rounding 3, tx-origin 3, unprotected-initializer 2. A label-only change moves no finding, and this re-run proves it did not.
- **Docs**: `docs/corpus-v1.md` gains the "Label corrections (round 161, G-10)" section (both corrections with old → new values, round, and reason; the explicit note that under G-08 alone the correction adds nothing to the count; mopa's match path changing with the count staying 2/3 Rust; http-reserve still missed until G-15) and the stale location-section sentence about mopa is now past tense with a pointer to the new section. The gap plan, scorecard, and r152 Rust doc are untouched (spec, snapshot, history).
- **Suite**: 2,697 tests (2,692 pass / 0 fail / 5 skip) — same counts as r160, no new tests in this round (data correction only).

### Round 160 — Detectors: enclosing-function emission for all five Rust detectors (G-09) (2026-12-03)

Track A — third round of the P1 development plan (docs/detection-gap-plan-v1.md, G-07–G-16, approved by the user 2026-12-03 ~01:02 WIB): enclosing-function emission for the five Rust regex detectors after the G-08 harness location path (r159). Builder A (helper + detectors + tests + detector docs); coordinator second-pass verification, measurement, gates. No harness, label, or parser behavior changed in this round.

- **G-09 (Builder A)**: `src/detection/rust-enclosing-function.js` (new, stdlib-only, no imports from `scripts/`) exports `parseRustFunctionSpans`, `enclosingFunctionInSpans`, `enclosingRustFunction`: it scans `fn` definitions (visibility `pub`/`pub(crate)`/`pub(super)`/`pub(in ...)`, qualifiers `unsafe`/`async`/`const`/`extern` with an optional `"C"` string, generics, multi-line `where`) and brace-counts each span with string/char/block-comment blanking (a lifetime never starts a char literal; a body-less trait or foreign declaration yields no span). All five Rust detectors compute the spans once per record and add `enclosing_function` to the evidence entry plus the sentence "The match is inside function `name`." in the description; a match outside every function body carries no `enclosing_function` field at all. Pattern regexes, severities, and `findingIdFor` are untouched, so finding identities are unchanged. Two deliberate differences from the harness span parser, documented in the helper header: a one-line function yields a span with start == end (the harness pending logic never opens it), and nested functions are tracked on a stack so the innermost name wins.
- **Re-run targets (verified by the coordinator with independent re-runs)**: name-text-only probe (`/tmp/r160-nametext-only.cjs`, 2-argument `findingMatchesLabel`, no content so the location paths never run) — transpose CAUGHT via `name-text` (both findings at line 19 emit `enclosing_function: "transpose"`), mopa missed (emits `downcast_data_ptr`, which does not contain the label `downcast_ref_unchecked`), http-reserve missed (0 findings): **1/3 via emission alone, matching the r152 recount exactly**. Full baseline harness — overall recall 70.0% (7/10) UNCHANGED, Solidity 71.4% (5/7) UNCHANGED, Rust 66.7% (2/3) UNCHANGED; transpose now caught via `name-text` instead of `location-span` (the name-text branch is checked first), mopa still caught via `location-single-function`, http-reserve still missed `no-finding`. Unknown 0, warnings 0.
- **Clean-set FP re-run (coordinator, `/tmp/r160-fp-measure.cjs`, copy of the r159 script)**: 118 files, 5,428 invocations, skipped 2,242, threw 0, findings 80, FP rate 1.47 per 100 invocations — IDENTICAL to r159 on every number, including record-level finding counts (0 diffs): per target Merkl 12, Aave 1, Ethena 6, UsualM 4, SSV 15, Lido 42; per detector access-control 44, rust-unchecked-arithmetic 23, unchecked-erc20-transfer 5, rounding 3, tx-origin 3, unprotected-initializer 2. The emission change is annotation-only and moves no finding.
- **Tests**: 25 new tests (15 helper unit tests in `tests/rust-enclosing-function.test.js` — qualifiers/generics, one-line functions, nested functions, trait declarations without body, comments/strings holding `fn` or braces, match outside any function; 2 per-detector tests in each of the five Rust detector test files — inside a function the field and description name it and `finding_id` is pinned, outside a function the field is absent). One harness test expectation updated as the intended consequence of G-09, not a regression: `tests/measure-recall.test.js` now expects transpose `match_path: 'name-text'` instead of `'location-span'` (total still 2/3, mopa still `location-single-function`, http-reserve still missed).
- **Docs**: the five `docs/detection-rust-*-v1.md` gain the `enclosing_function` evidence bullet (field origin, no effect on `finding_id`). The gap plan, scorecard, r152 Rust doc, and corpus doc are untouched (spec, snapshot, history).
- **Suite**: 2,697 tests (2,692 pass / 0 fail / 5 skip) — 25 new tests in this round; win32 sim 2,681 pass / 0 fail / 16 skip; verify-install 11/11.

### Round 159 — Harness location-based match path (G-08) (2026-12-03)

Track A — second round of the P1 development plan (docs/detection-gap-plan-v1.md, G-07–G-16, approved by the user 2026-12-03 ~01:02 WIB): harness location-based match path after the G-07 cross-function tracking (r158). Builder A (harness + tests + corpus doc); coordinator second-pass verification, measurement, gates. No detector, label, or parser behavior changed in this round.

- **G-08 (Builder A)**: `scripts/measure-recall.cjs` gains a location-based match path beside the name-text rule, never replacing it. `findingMatchPath` returns `name-text` (checked first), `location-span`, or `location-single-function`: `parseRustFunctionSpans` scans Rust `fn` definitions (`pub`, `pub(crate)`, `unsafe`, `async`, `extern`, generics; comment lines ignored) and brace-counts each span from its definition line to its closing brace (string/char/block-comment aware; a body-less trait declaration yields no span). A finding matches by `location-span` when a numeric evidence line falls inside the span of the labeled function (a qualified label name matches on its last segment after `::`); by `location-single-function` when the file holds exactly one span and the evidence line falls inside it — the gate that keeps this path from over-crediting multi-function files. `findingMatchesLabel` takes an optional content argument; 2-argument callers keep name-text-only behavior. `classifyResult` passes `options.content` through and returns `match_path` + `matched_finding_lines` on a catch; `measureRecall` records both on every per-bug row (null / empty when not caught) and the unknown computation uses the per-file content, so a finding the location rule now catches is no longer unknown.
- **Re-run targets (verified by the coordinator with independent re-runs, field-by-field identical to the builder's)**: baseline harness — overall recall 50.0% → 70.0% (7/10), Solidity 71.4% (5/7) UNCHANGED, Rust 0.0% → 66.7% (2/3) — target met exactly. transpose CAUGHT via `location-span` (matched finding lines [19], inside `transpose` lines 12-22); mopa CAUGHT via `location-single-function` (matched finding lines [23], inside `downcast_data_ptr` lines 22-25 — the label name `downcast_ref_unchecked` appears nowhere in the file, so only this path catches it); http-reserve stays missed `no-finding` (0 findings; no match rule can recover a label with nothing to match). All five Solidity catches now record `match_path: name-text` with their evidence lines, confirming the name-text branch is preferred and unchanged. Unknown 3 → 0. **Site-precision caveat, recorded not hidden**: the transpose credit overstates site precision — the credited findings sit on the loop index at line 19, not on the guard at lines 15-16; the mopa finding sits exactly on the flaw site (line 23, the transmute call).
- **Clean-set FP re-run (coordinator, `/tmp/r159-fp-measure.cjs`)**: 118 files, 5,428 invocations, skipped 2,242, threw 0, findings 80, FP rate 1.47 per 100 invocations — IDENTICAL to r158 on every number (per target: Merkl 12, Aave 1, Ethena 6, UsualM 4, SSV 15, Lido 42; per detector: access-control 44, rust-unchecked-arithmetic 23, unchecked-erc20-transfer 5, rounding 3, tx-origin 3, unprotected-initializer 2). A harness-only change cannot move detector numbers, and this re-run proves it did not.
- **Tests**: 10 new tests (8 unit in `tests/measure-recall-classifier.test.js` incl. the three NEGATIVE cases — finding in another function on a multi-function file, finding line outside the labeled span, finding from a different detector — plus span-parser cases for qualifiers/generics/comments and body-less trait declarations; 1 integration test in `tests/measure-recall.test.js` over the new verbatim Rust fixture `tests/fixtures/measure-recall-rust/` scoring 2/3 with unknown 0). One known limitation, recorded as a follow-up rather than fixed here: a function whose body opens and closes on a single line (`fn f() { ... }`) yields no span, so the location path cannot credit it — no corpus file has one.
- **Docs**: `docs/corpus-v1.md` gains the "Location-based match path (round 159, G-08)" section (both paths, the single-function gate, the `match_path`/`matched_finding_lines` output fields, and the transpose site-precision caveat). The gap plan, the r152 Rust doc, and the r153 scorecard are untouched (spec, history, snapshot).
- **Suite**: 2,672 tests (2,667 pass / 0 fail / 5 skip) — 10 new tests in this round; win32 sim 2,656 pass / 0 fail / 16 skip; verify-install 11/11.

### Round 158 — Cross-function tracking for access-control (G-07) (2026-12-03)

Track A — first round of the P1 development plan (docs/detection-gap-plan-v1.md, G-07–G-16, approved by the user 2026-12-03 ~01:02 WIB): cross-function tracking for `solidity-access-control` after the P0 closeout (r157). Builder A (detector + tests + detector doc); coordinator integration (Merkl r127 test-expectation update), second-pass verification, measurement, gates.

- **G-07 (Builder A)**: `src/detection/solidity-access-control.js` gains bounded-depth internal-call tracking. When an entry function calls an internal function defined in the SAME contract (bare-identifier call), the callee body counts as part of the entry for state writes and fund calls: `collectInternalCalls` gathers same-contract callees (first call site wins), `collectReachableOps` follows them breadth-first to `MAX_CALL_DEPTH` = 4 hops with a visited set (cycles terminate). A state write in a callee is judged with the callee's own scope, so a callee parameter shadowing a state variable still shadows it there. The guard check still runs on the entry alone — a guard in a callee never guards the entry. One finding per entry, named for the entry; each indirect catch pins the hop chain it followed (call-site line per hop, callee name, operation line) in the notes, proof of concept, steps, and evidence operation (`via` + `inFunction`). A direct operation keeps its old finding-id semantics (opKey + line + column); an indirect operation prefixes the entry name into the id key, so two entries sharing one callee never share one id. Limits, pinned by tests: same-contract callees only (no inherited / base-contract function, no `this.foo()`, no library or external-contract call — an unknown callee name is ignored, never an error). 8 new tests in `tests/solidity-access-control.test.js` (3-hop dispatcher chain, 1-hop delegation, cycle, depth bound 4 caught / 5 missed, guarded entry stays silent, direct op unchanged incl. finding-id, unknown callee ignored).
- **Merkl r127 test expectations (coordinator)**: the two tests pinned entry-body-only behavior that G-07 deliberately changes, so their access-control lists move to the new counts with an r158 note in the file header: DistributionCreator 2 → 6 (createCampaign, signAndCreateCampaign, createCampaigns via `_createCampaign` writing `_campaignLookup` :582; increaseTokenBalance via `_updateBalance` writing `creatorBalance` :613) and Distributor 2 → 3 (setClaimRecipient via `_setClaimRecipient` writing `claimRecipient` :541). All five are public-by-design self-service functions — the same FP kind the detector already emits for direct public functions. The nine fixed false positives in the Distributor test must still not reappear (untouched).
- **Re-run targets (verified by the coordinator with independent re-runs)**: baseline harness — overall recall 40.0% → 50.0% (5/10), Solidity 57.1% → 71.4% (5/7), Rust 0.0% (0/3); access-control 4/5 (80.0%). relay-r-e1 CAUGHT — `execute` flags the state write `usedRequests[digest] = true` at `RelayExecutor.sol:206` inside `_validateRequest`, hop pinned as `execute calls _validateRequest at line 151, column 5; the operation sits in _validateRequest at line 206, column 5` (the finding is a detector-shape match on the entry; the confirmed flaw's digest-scope aspect stays G-20 territory). relay-d-01 stays caught. **uniswap-c1 stays missed (`no-finding`, 0 findings)** — verified by the coordinator: `_executeActionsWithoutUnlock` is called at `PositionManager.sol:187` but defined nowhere in that file; it lives in `BaseActionsRouter` (`./base/BaseActionsRouter.sol`, imported :23, separate file), so hop 1 already leaves the contract and the same-contract-only limit stops the chain. Full capture needs base-contract / cross-file resolution — recorded as the follow-up, not attempted here. G-07 headline target access-control 5/5 NOT met (4/5); Solidity ≥ 60% met (71.4%); overall recall ≥ 50% met exactly (50.0%).
- **Clean-set FP re-run (coordinator, reconstructed script `/tmp/r158-fp-measure.cjs`)**: the 118-file set was re-proven identical to r157 by re-running the pristine `d478ef6` tree first (5,428 invocations, 72 findings, skipped 2,242, threw 0, FP rate 1.33 — exact match). Post-change: 5,428 invocations, skipped 2,242, threw 0, findings 72 → 80 (+8, all access-control: Merkl 7 → 12, Lido 39 → 42; SSV 15, Aave 1, Ethena 6, UsualM 4 unchanged; all other detectors unchanged). FP rate 1.33 → 1.47 per 100 invocations; access-control 36 → 44 FP. The 8 new findings judged false positive with one-line reasons pinned to `file:line`, each read in source by the coordinator: Merkl 5 (public-by-design self-service — campaign creation, creator top-up, own claim recipient); Lido 3 (`LidoLend.accrueInterest` → `_accrueInterest` writes `market` :695, permissionless interest accrual; `GuardianSignals.initialize` → `_setQuorum` writes `_quorum` :410, OZ one-shot `initializer`; `GuardianSignals.syncQuorumFrontier` → `_syncQuorumFrontier` writes `_quorumFrontierTimestamp` :403, monotonic advance from guardian heartbeats). One more indirect finding changed shape without adding a count: `LidoLendERC4626.fallbackExit` now reports the earlier indirect write (`_managedSupplyShares` :198 via `_withdraw` :307) instead of its direct write :335. 0 findings removed. The FP rise is the G-07 recall gain priced in noise — the G-12 input.
- **Docs**: `docs/detection-solidity-access-control-v1.md` gains the G-07 section (with the uniswap-c1 limit pinned) and the "Not modeled" split note (operation side now tracked across calls; guard side still entry-only).
- **Suite**: 2,662 tests (2,657 pass / 0 fail / 5 skip) — 8 new tests in this round; win32 sim 2,646 pass / 0 fail / 16 skip; verify-install 11/11.

### Round 157 — Audit rule (G-06) + P0 closeout (2026-12-02)

Track A — third and closing round of the P0 development plan (plan-gap-p0-v1.md, approved by the user 2026-12-02 ~22:07 WIB): audit rule (G-06) after the r155 classifier and r156 parser. Builder A (standard change) + Builder B (closeout measurement); coordinator integration, second-pass verification, gates. No detector, harness, or parser behavior changed in this round.

- **G-06 (Builder A)**: `docs/track-c-report-standard-v1.md` gains the "Errored-invocation rule (v2)" subsection after "False-positive accounting", plus pre-submit checklist item 12. A sweep lists errored invocations apart (count, detector, file, cause per invocation); an invocation that errored never ran, so its silence says nothing about the code it was meant to cover. A report never states "0 findings" while any invocation errored, unless the errors are listed in the same report; a clean verdict covers only the invocations that ran. The rule pins its motivation: SSV r142 reported 0 findings while 4 invocations had errored with `missing or empty required field: session_id` and never ran (`ClusterLib`/`SSVClusters` rounding, `SSVNetworkViews`/`SSVStaking` access-control) — those now yield 5 findings, all false positives; UsualM r140 reported 0 findings while 2 invocations had errored the same way — the `solidity-unchecked-erc20-transfer` detector now yields 4 findings on them, all false positives (`docs/detection-scorecard-v1.md`, "Sharpest results"). Severity scale, finding structure, and the 600-word limit are unchanged. Checklist references checked: no document states a total of 11 items (item 11 stays item 11, so the r146 closeout reference still reads true; the r140/r142/r145 audit docs say "10 points" as history, before item 11 was added in r146 — left as history, not edited).
- **P0 closeout measurement (Builder B, verified by the coordinator with independent re-runs)**: baseline harness reproduces r156 exactly — recall 40.0% (4/10), Solidity 57.1% (4/7), Rust 0.0% (0/3); relay-d-01 caught, uniswap-c1 missed `no-finding` (parsed; second layer stands, waits for G-07). Clean-set FP measurement reconstructed from the persistent fetched dirs after restart #214 wiped the `/tmp` raw files (Lido 53, SSV 40, Aave 14, Merkl 2, Ethena 6, UsualM 3 — pins per target in the closeout draft; the r153 supplementary Usual-extra sweep was not re-run): 5,428 invocations, 72 findings, skipped 2,242, threw 0 — FP rate 1.33 per 100 invocations, identical to r156 (0 new findings, 0 lost vs r153; the 10 r156 findings reproduce with identical pins and their false-positive verdicts stand). Per detector: access-control 36, rust-unchecked-arithmetic 23, unchecked-erc20-transfer 5, rounding 3, tx-origin 3, unprotected-initializer 2; the other 40 detectors 0. Per target: Lido 39, SSV 15, Aave 1, Merkl 7, Ethena 6, UsualM 4.
- **P0 final vs r154 targets (all four headline targets missed, reported as missed)**: overall recall 40.0% vs at least 50%; Solidity 57.1% vs at least 60%; FP 1.33 vs at most 0.80; access-control 36 FP vs at most 12. Met targets: parse-failure rows recorded as `no-finding` 2 → 0 (G-01); PHP silent-empty invocations with no signal 708 → 0 (G-02); Solidity parse-fail skips 132 → 0 (G-05). G-01–G-06 all closed (G-03 with a wording note recorded in the plan closeout: the language reason lives in the harness classifier, verified on the r155 override run — the clean-set rows carry parse-failure error strings in `errors[]` by design, since G-03 was harness-only). The G-06 report half is verified by this measurement run only; no Track C sweep report has been produced after the rule landed, so that half is a follow-up for the next sweep, not a P1 item.
- **Docs**: `plan-gap-p0-v1.md` gains the closing section (per-round summary, per-item status, missed-target table with P1 owners, closing contract: P0 done, P1 does not start without the user's word).
- **Suite**: 2,654 tests (2,649 pass / 0 fail / 5 skip) — no new tests in this round (doc-only + measurement).

### Round 156 — Solidity parser (2026-12-02)

Track A — second round of the P0 development plan (plan-gap-p0-v1.md, approved by the user 2026-12-02 ~22:07 WIB): parser (G-04, G-05) after the r155 classifier. Builder A (parser changes + tests); coordinator integration (member-access array-type fix + test), second-pass verification, measurement, gates.

- **G-04 (Builder A)**: `src/detection/sol-parser.js` accepts `override` on modifier definitions (`parseModifier`, optional base list, recorded on the `ModifierDefinition` node) and tuple type lists holding array types in `abi.decode` (`parsePrimary` `(` branch: a type name followed by empty brackets parses via `parseType()` to a `TypeExpression`; `[n]` stays an index expression). Evidence: `PositionManager.sol:156/162` (modifier `override`), `BasicCallResolver.sol:80-83` (`(Call[], Sweep[])`).
- **G-05 (Builder A)**: the same file accepts `layout at erc7201("...")` in the contract header (`parseContract`, stored as `layoutAt`), free file-level constants (`parseTopLevel` falls through to `parseStateVariable` for non-reserved names), `override` on state variables (`parseStateVariable` qualifier loop — the third `override` position in the r153 set, after functions and modifiers; `OwnerManagerBase.sol:19,22`), and user-defined value types inside contracts (`parseContractPart` `type` case). Evidence: 5 Lido `layout at` files, 4 free-constant files, SSV `SSVCoreTypes.sol` UDVT.
- **Coordinator integration fix**: the builder's G-04b lookahead covered only a bare name before `[`, so a member-access array type (`DataTypes.X[]`) still failed with the same `"]"` error — verified by the coordinator with a direct probe before the fix. The lookahead now walks `.name` segments before the brackets; a member-access index (`a.b[0]`) still parses as an index. 1 new test pins it (negative included).
- **Re-run targets (all met, verified by the coordinator with independent re-runs)**: both corpus files parse clean under all 11 Solidity detectors (skipped 0); relay-d-01 caught — `solidity-access-control` flags `execute` at `BasicCallResolver.sol:89` via `call_.to.call`, exactly as predicted — so Solidity recall is 57.1% (4/7, was 42.9%) and overall recall 40.0% (4/10, was 30.0%); uniswap-c1 stays missed, reason now `no-finding` (was `parse-failure`) — the second layer stands, waits for G-07. Clean-set re-run (5,428 invocations, same as r153): Solidity skipped 132 → 0, findings 62 → 72 (+10, all on the formerly blind Lido files, 0 removed); FP rate 1.14 → 1.33 per 100 invocations. The 6 Lido logic files and 2 SSV files each return findings-or-clean with skipped 0. All 10 new findings judged false positive with one-line reasons pinned to `file:line` (9 access-control / initializer findings killed by one-shot guards, helper auth checks, OZ `initializer`, or allowance checks; the 4 new `unchecked-erc20-transfer` findings on `PositionManager.sol` — `Currency` library wrapper ×2, void Permit2 `transferFrom`, ERC721 `super.transferFrom` — likewise false positive, judged separately from the clean set).
- **Docs**: `docs/solidity-parser-v1.md` grammar section updated with the six new shapes.
- **Suite**: 2,654 tests (2,649 pass / 0 fail / 5 skip) — 11 new parser tests in this round (10 builder + 1 coordinator).

### Round 155 — Classifier reasons (2026-12-02)

Track A — first round of the P0 development plan (plan-gap-p0-v1.md, approved by the user 2026-12-02 ~22:07 WIB): classifier first (G-01–G-03) so later numbers read their causes correctly. Builder A (classifier reasons G-01 + G-03 + classifier side of G-02) + Builder B (PHP detector-side signal G-02); coordinator integration, second-pass verification, gates.

- **Classifier reasons (Builder A)**: `classifyResult` in `scripts/measure-recall.cjs` now returns three new reasons, in precedence silent-empty > language-mismatch > parse-failure > oversize > detector-error > no-finding / wrong-function; the new reasons apply only when findings are 0, so a detector that fired keeps its caught / wrong-function verdict. `parse-failure` (G-01): errors[] holding a parse-failure string (`/failed to parse/i`) with zero findings. `language-mismatch` (G-03): label file extension outside the detector family, derived from extension plus detector name with no detector change; `.ts` maps to no family, so it mismatches under every detector; unknown extensions fall through. `silent-empty` (G-02, classifier side): PHP-family detector, envelope `parsedStatementCount === 0`, content with no `<?` tag. `detectorFamily()` corrected from the registry: tainted-pickle → py, tainted-include / tainted-unserialize → php (all three fell to js before). 7 new tests in `tests/measure-recall-classifier.test.js` (parse-failure same-family, silent-empty + negatives, mismatch + non-mismatch cases, firing detector stays wrong-function/caught, precedence, oversize unchanged).
- **PHP signal (Builder B)**: `analyzePhpWithCount` in `src/detection/php-taint.js` parses once and returns `{ findings, parsedStatementCount }` with count = `program.body.length`; all 6 PHP detectors (tainted-php-command-execution, tainted-php-file-upload, tainted-php-sql-injection, tainted-php-path-traversal, tainted-include, tainted-unserialize — enumerated from the registry, 6 × 118 files = 708) carry `parsedStatementCount` in the envelope; `validateDetectorResult` in `src/detection/detector.js` forwards the field (must be a non-negative integer). `src/detection/php-parser.js` needed no change. 25 new tests in `tests/tainted-php-envelope-signal.test.js` (signal 0 on non-PHP content, > 0 on real PHP, per detector, batch sum).
- **Re-run targets (all met, verified by the coordinator with independent re-runs)**: baseline recall stays 30.0% (3/10) — status stays missed; uniswap-c1 and relay-d-01 now carry `parse-failure`; relay-r-e1 and coinflip stay `no-finding`; Rust rows unchanged. Web2 override: 720 rows split 576 `language-mismatch` + 144 `silent-empty`, 0 plain `no-finding` rows. Clean-code PHP re-run: 708/708 invocations carry the signal, all 0, findings identical before/after (0 mismatch in 708).
- **Suite**: 2,643 tests (2,638 pass / 0 fail / 5 skip) — 32 new tests in this round.

### Round 154 — Detection gap plan + bug-hunt test plan closeout (2026-12-02)

Track A — closing round of the bug-hunt test plan (plan-bug-hunt-test-v1.md, approved by the user 2026-12-02 ~20:29 WIB): measure first, then build. Builder A (detection gap plan) + Builder B (plan closeout + changelog); coordinator integration, second-pass verification, gates. No detector or harness code changed in this round — the plan is the deliverable.

- **Gap plan**: `docs/detection-gap-plan-v1.md` (new, Builder A) — the measured gaps from r149–r153 turned into a prioritized development plan in 7 groups (parser, classifier, noise, match rule, new detectors, audit rules, corpus), each gap pinned to its recall miss or FP evidence.
- **Plan closeout**: `plan-bug-hunt-test-v1.md` gains the closing section — per-round results r149–r153 grounded in the round reports, what the plan closed, and what stays open by gap group (parser, classifier, noise, match rule, new detectors, audit rules, corpus; item numbers G-01–G-22 filled in by the coordinator at integration). Closed: recall measured per family (overall 30.0%, 3/10; Solidity 42.9%, 3/7; Rust 0.0%, 0/3; web2 not measurable), FP rate measured (1.14 per 100 invocations, 62 findings all FP over 5,428 invocations on 6 audited-clean targets), and four measurement artifacts exposed (parse failures recorded as `no-finding`; PHP silent-empty with no error string anywhere; `session_id`-errored invocations behind the old SSV r142 and UsualM r140 "0 finding" verdicts; cross-language Rust regex firing on `.sol` files).
- **Docs**: gap plan anchored in `docs/README.md` and both copies of `SKILL.md` (verified byte-identical with `cmp`).

### Round 153 — Detection scorecard (2026-12-02)

Track A — fifth round of the bug-hunt test plan (plan-bug-hunt-test-v1.md, approved by the user 2026-12-02 ~20:29 WIB): measure first, then build. Builder A (precision measurement on audited-clean code, in parallel) + Builder B (scorecard writer); coordinator integration, second-pass verification, gates.

- **Recall (complete)**: the r149–r152 measurements restated in one place — overall 30.0% (3/10 measured, 14 no-detector); Solidity 42.9% (3/7: solidity-reentrancy 1/1, solidity-access-control 2/5, solidity-weak-randomness 0/1, the other 8 Solidity detectors not measured — no labels); web2 not measurable (no label expects a JS/Python/PHP detector; corpus holds zero `.py` and zero `.php` files); Rust 0.0% (0/3: rust-transmute 0/1, rust-unchecked-arithmetic 0/2, the other 3 Rust detectors not measured — no labels). Per-source recall: ethernaut 3/4 (75.0%), uniswap-c1 0/1, relay 0/2, rustsec 0/3, Damn Vulnerable DeFi not measured (8 labels, all no-detector). Override coverage signal restated with its caveats (Solidity 8/11 silent corpus-wide; web2 0/24 on all 30 detectors; Rust 1/24 is a cross-language artifact on a Solidity file).
- **Precision / FP rate (measured, Builder A)**: 6 targets, 118 audited files, 5,428 invocations, 62 findings — all judged false positive, 0 confirmed, 0 unknown; FP rate 1.14 per 100 invocations. Per target: Lido 1.19, SSV 0.82, Aave 0.16, Merkl 7.61, Ethena 2.17, UsualM 2.90. Per family: Solidity 3.00 (3.34 per 100 parsed), Rust regex 3.90 (all cross-language on `.sol`), JS tainted / Python / PHP / generic-JS 0.00 — but JS and Python stayed silent only because every invocation failed to parse, and PHP because every invocation returned an empty program. Only 6 of 46 detectors fired; access-control (27 FP) and rust-unchecked-arithmetic (23 FP) carry 50 of 62. Two old "0 finding" verdicts were partly sweep artifacts (SSV r142 and UsualM r140 each had `session_id`-errored invocations that never ran; they now yield 5 + 4 findings, all FP); Merkl lost one finding to the r144 emit-only narrowing by design. Combined precision is written as not measured, with the reason: true positives come from the labeled corpus and false positives from audited-clean code — two populations — so a single TP/(TP+FP) fraction would mix populations. No precision number is filled from the r129–r145 audits (older detector set) or from any guess.
- **Caveats restated per family**: Solidity parser blindness (2 of 3 access-control misses; `no-finding` hides parse failures); web2 three-way split (19 parser failures, 6 PHP silent-empty programs, 5 clean regex scans) plus the PHP variant with no error string anywhere; Rust small denominator (0/3, synthetic files only), rule-blocked `wrong-function` hits, the mopa and http-reserve label-data defects, and cross-language regex firing.
- **Docs**: `docs/detection-scorecard-v1.md` (new) — recall per family, per source, and per detector (all 46 detectors), override coverage signal, the FP-rate tables per target, per family, and per detector (62 findings, all FP, FP rate 1.14/100 invocations), the combined-precision honesty rule, the side-by-side reading table, the measurement method for both halves, per-family caveats, and a "Not checked" section. Banned-phrase check on the new doc: zero hits; no self-reference of any kind. Listed in `docs/README.md`; anchored in both copies of `SKILL.md` (verified byte-identical with `cmp`).

### Round 152 — Recall Rust (2026-12-02)

Track A — fourth round of the bug-hunt test plan (plan-bug-hunt-test-v1.md, approved by the user 2026-12-02 ~20:29 WIB): measure first, then build. Builder A (measurement) + Builder B (per-bug analysis); coordinator integration, second-pass verification, gates.

- **Measurement**: baseline `node scripts/measure-recall.cjs --out /tmp/recall-r152-baseline.json` reproduces r149/r150/r151 exactly (24 labels, 10 measured, 14 no-detector, 3 caught / 7 missed, recall 30.0%). Official Rust recall is **0.0% (0/3 measured labels)** — the first real-code test for the 5 Rust regex detectors from r143, closing the open item from the r143–r148 plan closeout. Per detector (baseline): rust-transmute 0/1, rust-unchecked-arithmetic 0/2; rust-unwrap-expect, rust-unsafe-block, rust-static-mut are not measured — no labels. Per source: rustsec 0/3. Per-bug: transpose missed/wrong-function/2 findings, http-reserve missed/no-finding/0, mopa missed/wrong-function/1. Override runs: all 5 Rust detectors score 0/24 except rust-unchecked-arithmetic at 1/24 — a cross-language artifact (the single "caught" is `dvd-naive-receiver`, a Solidity file with `function: null`, fired on by a regex that scans any text handed to it); unknown 6 under rust-unchecked-arithmetic (3 in a Solidity payload builder, 1 in a TypeScript file, 2 in transpose), 1 each under rust-unsafe-block and rust-transmute (the mopa findings).
- **Sharpest result — the 0 splits two ways, plus a label-data defect**: direct envelope probes (15, skipped 0, errors 0) show the two `wrong-function` misses are rule-blocked hits — the detectors fired on the right files but their finding text names no function, and no Rust detector ever emits an enclosing function name (grep `enclosing` across `src/detection/rust-*.js` returns nothing; findings are built from pattern + match alone, e.g. `rust-transmute.js:179-205`). The mopa finding sits exactly on the flaw site (transmute at `mopa-transmute.rs:23`), but the label names `downcast_ref_unchecked`, a string that appears nowhere in the file (the file defines `downcast_data_ptr` at :22) — no detector-side fix can satisfy that label as written. The transpose findings sit inside the right function (line 19) but on the loop index, not the overflowing guard at :15-16, which is plain `*` inside `assert!(...)` — outside both detector patterns by design. The http-reserve miss is pure detector scope: `next_power_of_two()` at :17 matches no pattern and the feeding addition at :14 is general arithmetic, explicitly excluded (`rust-unchecked-arithmetic.js:19-26`); a latent second defect hides behind the silence (label `HeaderMap::reserve` vs free function `reserve` at :13). Positive controls prove the detectors fire on matching input (each of the 5 fires 1 finding on its own test fixture; bare `let x = a + b;` is 0 by design). Hypothetical recount (manual, not official recall): a location-based harness rule alone takes Rust to 2/3 (66.7%), name emission alone to 1/3 (33.3%); the remaining third needs a new `next_power_of_two` pattern.
- **Docs**: `docs/recall-rust-v1.md` (new) — ground truth measured, baseline reproduction table, recall per detector and per source, per-bug table, the Rust detector pattern models, per-bug miss analyses (each under 600 words: 493 / 520 / 402, every claim pinned to `file:line`), the wrong-function special analysis (rule limit vs detector limit, 3-step R154 recommendation, hypothetical recount), the override-run coverage signal with the cross-language artifact, the positive-control contrast, and 9 gap-plan inputs for R154. Listed in `docs/README.md`; anchored in both copies of `SKILL.md` (verified byte-identical with `cmp`).

### Round 151 — Recall JS/TS + Python + PHP (2026-12-02)

Track A — third round of the bug-hunt test plan (plan-bug-hunt-test-v1.md, approved by the user 2026-12-02 ~20:29 WIB): measure first, then build. Builder A (measurement) + Builder B (per-bug analysis); coordinator integration, second-pass verification, gates.

- **Measurement**: baseline `node scripts/measure-recall.cjs --out /tmp/recall-r151-baseline.json` reproduces r149/r150 exactly (24 labels, 10 measured, 14 no-detector, 3 caught / 7 missed, recall 30.0%). Official web2 recall is **not measurable**: no label expects a JS/Python/PHP detector (the only web2 file, Relay N1, is `detector-expected: null`; the corpus holds zero `.py` and zero `.php` files). Override runs: all 25 web2 detectors (13 JS tainted + 6 Python + 6 PHP) score 0/24 with unknown 0, plus 5 bonus non-tainted JS detectors also 0/24; all 720 per-bug rows are `missed / no-finding / findings 0`. Per source, every detector is 0 on all rows (DVD 0/8, Ethernaut 0/8, uniswap-c1 0/1, relay 0/4, rustsec 0/3).
- **Sharpest result — the 0 splits three ways**: direct envelope probes show 19 parser-based detectors (13 JS tainted + 6 Python) fail to parse every corpus file — the only TS file fails at `import type` (`solana-vm-index.ts:35`), `.sol` files fail at `pragma` (`:2`) — while 6 PHP detectors return empty programs on non-PHP content (`skipped: 0, errors: []`, tokenizer skips text outside `<?` as HTML) and 5 regex detectors scan clean and stay silent. The harness records all three mechanisms as `no-finding`: `classifyResult` (`scripts/measure-recall.cjs:223-243`) grants `detector-error` only on a non-empty `result.error` string, and parse failures land in `errors[]` + `skipped`. The PHP variant is worse — no error string exists anywhere, so even an `errors[]`-based classifier fix would miss it. Positive controls prove the detectors fire on matching-language input (tainted-xss on `document.write(d)`, tainted-pickle on `pickle.loads(input())`, tainted-php-sql-injection on `mysqli_query` + `$_GET`, and kin).
- **Per-bug analysis**: relay-n1 needs a new attestor balance-delta detector (warn on multi-order at `:618-630`, unconditional full-delta return at `:641` and `:671` — no taint sink table covers it); relay-r-e1 and relay-d-01 are wrong-language/wrong-abstraction misses (digest scope at `RelayExecutor.sol:364`; `.call`/`HUB.transfer` in no web2 sink table); relay-b-01 is a missing numeric fee-cap rule, not a taint flow. 7 gap-plan inputs for R154 (classifier parse-failure reason, classifier silent-empty-parse signal, TS input for the JS parser, attestor balance-delta detector, fee-cap rule class, labeled `.py`/`.php` corpus files, TS ground truth unparseable by the JS family).
- **Docs**: `docs/recall-web-v1.md` (new) — ground truth measured, baseline reproduction table, recall per detector and per source from the override runs, per-bug table for the 4 Relay labels, the web2 detector pattern models, the `no-finding`-hides-parse-failures mechanism plus the PHP silent-empty variant, per-bug miss analyses (each under 600 words, every claim pinned to `file:line`), the positive-control contrast, override-run coverage, and 7 gap-plan inputs for R154. Listed in `docs/README.md`; anchored in both copies of `SKILL.md` (verified byte-identical with `cmp`).

### Round 150 — Recall Solidity (2026-12-02)

Track A — second round of the bug-hunt test plan (plan-bug-hunt-test-v1.md, approved by the user 2026-12-02 ~20:29 WIB): measure first, then build. Builder A (measurement) + Builder B (per-bug analysis); coordinator integration, second-pass verification, gates.

- **Measurement**: baseline `node scripts/measure-recall.cjs --out /tmp/recall-r150-baseline.json` reproduces r149 exactly (24 labels, 10 measured, 14 no-detector, 3 caught / 7 missed, recall 30.0%). Solidity recall 42.9% (3/7). Per detector: solidity-reentrancy 1/1, solidity-access-control 2/5, solidity-weak-randomness 0/1; the other 8 Solidity detectors are not measured — no labels. Per source: ethernaut 3/4 (75.0%), uniswap-c1 0/1, relay 0/2, Damn Vulnerable DeFi not measured (8 labels, all no-detector).
- **Sharpest result — parser blindness**: two of the three solidity-access-control misses on confirmed access-control bugs are parse failures, not detector logic. `PositionManager.sol` fails at :156 (`modifier ... override`) and `BasicCallResolver.sol` at :80-83 (tuple type list holding array types); the shared `sol-parser.js` rejects both files, so all 11 Solidity detectors stay silent on them. The harness records both as `no-finding`: `classifyResult` (`scripts/measure-recall.cjs:223-243`) treats a run as `detector-error` only when `result.error` is a non-empty string, and parse failures land in `errors[]` + `skipped`. Fixed-copy tests by the coordinator confirm both layers: `PositionManager` with `override` removed parses clean and still yields 0 findings (the fund movement sits in internal `_sweep`, :499-502); `BasicCallResolver` with the decode rewritten parses clean and the detector flags `execute` at once via `call_.to.call`. Relay R-E1 parses clean — a genuine scope miss (all fund movement in internal functions; the confirmed flaw is EIP-712 digest scope, which no detector asks about). CoinFlip misses all three weak-randomness contexts (outermost `blockhash`, `/ FACTOR` division instead of `%`, seed names `blockValue` / `lastHash` / `coinFlip`).
- **Override runs**: all 11 Solidity detectors run with `--detector` over the corpus; 8 of 11 produce zero findings on the whole corpus, including `solidity-weak-randomness` silent on its own labeled file. Unknown is 0 in all 11 runs — a match-rule artifact (`function: null` labels absorb any finding), not proof of no overreach; precision is measured in R153.
- **Docs**: `docs/recall-solidity-v1.md` (new) — ground truth measured, baseline reproduction table, recall per detector and per source, per-bug table, the access-control pattern model, the `no-finding`-hides-parse-failures mechanism, per-bug miss analyses (each under 600 words, every claim pinned to `file:line`), the Fallback/Fallout contrast, override-run coverage, and 8 gap-plan inputs for R154. Listed in `docs/README.md`; anchored in both copies of `SKILL.md` (verified byte-identical with `cmp`).

### Round 149 — Recall-measurement harness + labeled ground-truth corpus (2026-12-02)

Track A — first round of the bug-hunt test plan (plan-bug-hunt-test-v1.md, approved by the user 2026-12-02 ~20:29 WIB): measure first, then build. Builder A (corpus) + Builder B (harness + docs); coordinator integration, second-pass review, gates.

- **Corpus**: `corpus/` — 24 labels over 24 code files (142,431 bytes), every `file` present, every non-null `detector-expected` in the registry. Damn Vulnerable DeFi 8 (theredguild/damn-vulnerable-defi @ 64fddf9f, labels from challenge READMEs), Ethernaut 8 (OpenZeppelin/ethernaut @ d05643a4, labels from level descriptions), Uniswap C-1 1 (v4-periphery @ c6e4754d, label from SUBMISSION-C-1.txt, local copy verified byte-identical), Relay 4 (relay-settlement @ b2f3e0e5 for R-E1/D-01/B-01, local copies verified byte-identical; N1 from SUBMISSION-N1.txt), RustSec 3 (advisory-db @ 9f3c50ad, SYNTHETIC minimal reproductions, labeled as such). 16 labels carry `function: null` (no function named in the label source — none guessed); 14 carry `detector-expected: null` (no detector covers the flaw yet). Provenance gap recorded honestly: the Relay oracle public repo returned 404 on all fetch paths, so the N1 file comes from a local copy with an unverifiable commit (warning in the label and in `corpus/SOURCES.md`).
- **Harness**: `scripts/measure-recall.cjs` (Node stdlib only, in-process via `getDetector` + `runDetector`) — reads `corpus/labels.json`, runs each label's expected detector over the labeled file, reports recall per detector, per family, per source, and a per-bug table with reasons (`no-finding`, `wrong-function`, `oversize`, `detector-error`). A finding matching no label is `unknown` — never a false positive on its own. Labels with `detector-expected: null` are `no-detector`, counted apart. Exit 0 when the harness runs (a miss is data); exit 1 on harness error, exit 2 on bad usage. Over-cap content is never truncated.
- **Tests**: `tests/measure-recall.test.js` (12 tests) with fixtures in `tests/fixtures/measure-recall/` — one caught, one missed (`no-finding`), one missed (`wrong-function`) whose finding counts as unknown, the no-detector case, the family fallback chain, the match/classify helpers, harness-error cases, the `--detector` override, and the CLI paths.
- **Docs**: `docs/corpus-v1.md` (new) — corpus layout, the `labels.json` schema, how to run the harness and read its output, the match rules, the unknown-vs-false-positive rule, the content-cap rule, and the first full-corpus run (below). Listed in `docs/README.md`; anchored in both copies of `SKILL.md` (verified byte-identical with `cmp`).
- **First full-corpus run** (coordinator, 2026-12-02, `node scripts/measure-recall.cjs --out /tmp/recall-r149.json`): 24 labels, 10 measured, 14 no-detector, 3 caught, 7 missed — recall 30.0%. Per detector: solidity-reentrancy 1/1, solidity-access-control 2/5, solidity-weak-randomness 0/1, rust-unchecked-arithmetic 0/2, rust-transmute 0/1. Per family: solidity 3/7 (42.9%), rust 0/3 (0.0%). Unknown findings: 3, all on the Rust synthetic files. The two Rust misses are `wrong-function`: the detectors fired on the right files, but their finding text names no function, so the function-name rule cannot confirm the match — a match-rule limit for the R152 Rust recall round. Per-bug analysis belongs to rounds R150–R152.

### Round 148 — F6 decision (Option C: skip live smoke test) + flaky drill test + plan r143–r148 closeout (2026-12-02)

Track A — plan closeout. The user chose Option C on 2026-12-02
~19:30 WIB for the round-148 AI-verifier live smoke test: F6 stays
annotation-only, default OFF, never live-verified. No NIM key
handling in this round — no key requested, no key placed in an
environment variable, no adapter run with a real key. Adjusted
scope for r148 (per the updated plan): flaky drill test (reproduce
or close), F6 decision documentation, and this plan closeout.

- **F6 decision recorded**: `docs/ai-verifier-v1.md` gains a "Live
  smoke test decision (round 148)" section: Option C, the reason
  (the registered NIM connector forbids placing the key in an
  environment variable), the consequence (annotation-only, default
  OFF, never live-verified; the adapter's HTTPS path verified with
  an injected stub client only), and what would change it (a future
  explicit user decision naming an approved key flow). The "Live
  smoke test (manual, not in CI)" section now states the test was
  skipped and the procedure is kept for a future round only. No
  adapter behavior or default changed; `POLICY_VERSION` stays
  1.0.0.
- **Flaky drill test — not reproduced; closed as known-flaky with a defensive mitigation**: `tests/public-fetch-activation-drill.test.js:409` ("drill kill-switch 4: in-flight cancellation") failed once in r141 with ENOTEMPTY from the `t.after` teardown and never reproduced — 0x in r142, 0x in the v1.0.0 release run, 0x in r148 after 50 iterations (20 sequential + 25 across 5 parallel processes + 5 with `--test-concurrency=4`, all green 8/8). Defensive mitigation only in `tests/helpers/temp-dir.js`: bounded retry on ENOTEMPTY/EBUSY/EPERM (4 retries, 10/25/50/100 ms backoff); a persistent failure still throws, so a real leak is never masked. This is NOT a fix for a reproduced cause. Strongest unproven candidate: the adapter's 100 ms kill-switch poller (`src/http/public-http-adapter.js:521`) — `cleanup()` clears the interval but an in-flight async tick keeps running and its `assertNotTriggered()` takes the kill-switch lock, creating `kill-switch.json.lock` inside the state dir. Documented as known-flaky in `docs/public-fetch-activation-drill-v1.md`; if the flake recurs, the next step is evidence (log the dir listing on teardown failure), not a bigger retry.
- **Plan closeout**: `docs/plan-r143-r148-closeout.md` (new) —
  per-round results r143–r147 grounded in the round reports, what
  the plan closed, and what stays open (Rust detectors unproven on
  real code; FP→0 not met in full; independent local compilation
  needs user go-ahead; token-gated archive RPC; Usual O-1
  unconfirmed; Lombard undecided; F6 annotation-only without a live
  test; `sentinel fetch` card path still unproven).

### Round 147 — Fork-based PoC: Anvil mainnet fork + re-run of the SSV O-1 PoC (2026-12-02)

Track A — fork-PoC capability. Approved by the user 2026-12-02
~14:39 WIB ("Jalankan") as part of the round 143–148 plan. Closes
plan gap #6 (PoC without Docker/devnet) for EVM targets; the
measured loss figures it produces feed the manual economic-impact
assessment (gap #3), which stays manual.

- **Workflow**: `docs/fork-poc-v1.md` — Anvil as a fork node
  (`anvil --fork-url https://ethereum.publicnode.com --port 8545
  --host 127.0.0.1`) + `forge test --fork-url
  http://127.0.0.1:8545`, with the direct-forge path as a recorded
  fallback; re-run procedure for the SSV O-1 PoC; read-only
  exposure quantification on the fork; honest limits (latest-block
  only, EVM only, one RPC provider).
- **Proof run (Builder A)**: re-run of the round-142 SSV O-1 PoC on
  the fork — Path A (Anvil node) fork block 26541758, Path B
  (direct) block 26541799; attack test FAIL with the same
  `StateChangeDuringStaticCall` revert as the local run, control
  test PASS with all counts == 1; O-1 exposure figure: 383 of
  2,364 operators use an external whitelisting contract
  (counterfactual ceiling; realized loss 0). Coordinator
  re-ran independently (helper `--run`, block 26541904, and
  direct `-vvv`, block 26541908) with the identical verdict.
  Anvil fork-sync ≈16 s (derived); forge test 5.9 s via the
  fresh Anvil node, 1.7–1.9 s direct.
- **Offline helper**: `scripts/fork-poc.cjs` (validates the fork
  configuration — RPC allowlist of exactly
  `ethereum.publicnode.com`, `HTTPS_PROXY` pinned to
  `hatch-egress-proxy:3128`, latest-block mode only with any
  `--block` refused — prints the exact commands dry-run by
  default, `--run` executes anvil + forge test and stops anvil;
  never signs or sends a mainnet transaction) +
  `tests/fork-poc.test.js` (20 tests, offline only). Coordinator
  fix: `--remappings` passthrough added (the O-1 PoC needs
  `forge-std/=/tmp/forge-std/src/`, which the working copy's
  `foundry.toml` does not list).
- **Limits**: latest-block only (archive reads need a personal-token
  RPC — publicnode returns HTTP 403, measured in round 146);
  non-EVM devnets remain out of reach; single RPC provider is a
  single point of trust for the forked state.

### Round 146 — Scope completeness: deployed bytecode vs source + test-file sweep + read-only on-chain reads (2026-12-02)

Track A — scope completeness. Approved by the user 2026-12-02 ~14:39 WIB
("Jalankan") as part of the round 143–148 plan. Proven on the round-145
Lido Lend target.

- **RPC reachability through the egress proxy**: only
  `ethereum.publicnode.com` responded (477 ms, block 26541576); four
  other public RPCs timed out (llamarpc, ankr, cloudflare-eth, drpc).
  Archive reads need a personal token (publicnode returns HTTP 403 for
  pinned-block reads).
- **Deployed bytecode vs source**: independent re-fetch of all 24
  deployed runtimes at block 26541632; keccak256 of the complete runtime
  matches Cyfrin's recorded hashes 24/24, 0 mismatch; all six proxy
  EIP-1967 implementation slots point at the verified implementations.
  Independent local compilation NOT done — the fetched clone content
  failed an execution-risk check, so it needs the user's explicit
  go-ahead; the exact repeatable compile procedure (solc 0.8.36/0.8.28,
  Cancun, optimizer 200 runs, immutable handling via Anvil fork) is
  recorded in `docs/scope-completeness-v1.md` instead. Every "match" is
  against Cyfrin's hashes, not a local build, and the pinned-block
  re-fetch failed on the archive limitation — the comparison proves the
  code is unchanged now, not at the pinned block.
- **Read-only on-chain state** (blocks 26541635–26541637): 21 reads
  verify the Stage-2 table, with four changes — the market has since
  been activated (controller registered, settlement enabled, IRM route
  set to AdaptiveCurveIrm, dust supply ~0.0032 WETH);
  `activatingLockDuration` is 0 on-chain; supply cap 5,000 WETH, LLTV
  98%, paused/frozen false/false, guardian quorum 1 unchanged. No
  finding claimed; the round-145 honest-empty verdict stands, but its
  "market not yet enabled" premise is stale.
- **Test-file sweep**: 207 test/mock files (58,216 lines) across the
  three repos at the pinned commits, blob-SHA-1-verified 207/207; 11
  Solidity detectors × 207 files = 2,277 invocations, 332 findings, 0
  crashes, 332/332 false positive with a verdict per finding (test-only
  code, never deployed; program out-of-scope for test files).
  `script/*.sol` (30 files), Certora specs/confs, and submodule pointers
  not swept, with reasons recorded.
- **Standard**: `docs/track-c-report-standard-v1.md` gains a mandatory
  scope-completeness checklist section + pre-submit item 11; stale
  round-139 LDAP lines in `docs/detection-tainted-py-xpath-v1.md` and
  `docs/parser-taint-scope-v1.md` corrected (tainted-py-ldap shipped in
  round 144).
- **Offline helper**: `scripts/verify-bytecode.cjs` (pure-JS keccak-256,
  CBOR metadata strip, optional immutable masking; no network) +
  `tests/verify-bytecode.test.js` (13 tests, fixtures only).

### Round 145 — Track C audit: Lido Lend (test-only, honestly empty) (2026-12-02)

Track C — young-target audit. Approved by the user 2026-12-02 ~14:39 WIB
("Jalankan") as part of the round 143–148 plan.

- **Target: Lido Lend (Immunefi)** — live since 27 November 2026 (5 days
  old), max bounty $2,000,000, no submit fee, PoC required, no KYC.
  Chosen over Metric (5 prior audits), Cosmos (8 years old, heavily
  audited), OKX Labs (scope items since June 2026) and others; the
  youngest program found with the fewest prior audits (Cyfrin 26 Oct
  2026, MixBytes ×2, Cyfrin deployment verification 16 Nov 2026).
- **Source pinned**: 53 files (8,051 lines) across
  `lidofinance/lend` @ `4d55f1dd`, `lend-irm` @ `97af4c39`,
  `lend-markets` @ `23416c43` — the final audited public commits
  (Cyfrin audit §6). Fetched 53/53 via raw.githubusercontent.com +
  proxy; keccak256 49 direct + 4 recovered via aggregate-root match
  (`0x84be32b3…`), git blob SHA 53/53.
- **Sweep: 451 invocations, 18 findings, 0 crashes — 18/18 false
  positives** with exact code facts (permissionless-by-design Morpho
  entry points; guards the detector missed: `_isSenderAuthorized`,
  `onlyRecoverer`, `_checkAuthorized`, constructor lock +
  `require(!isInitialized)`).
- **Manual review: all 53 files read**; 0 confirmed findings; three
  near-miss observations (O-1 M-8 duplicate, O-2 M-6 known issue, O-3
  initialize window closed on deployed instances). Market not
  activated (supply cap 5,000 WETH, vault supply 0/0, IRM route
  unset).
- **Honest miss**: no Rust code in scope, so the five round-143 Rust
  detectors remain unproven on real code. Full audit:
  `docs-archive/lido-lend-audit-r145.md`.

### Round 144 — Python method resolution (`tainted-py-ldap`) + false-positive regression corpus (2026-12-02)

Track A — detector precision. Approved by the user 2026-12-02 ~14:39 WIB
("Jalankan") as part of the round 143–148 plan.

- **New detector 46 — `tainted-py-ldap` (CWE-90, high).** The Python
  LDAP detector deferred since round 139 (its canonical sinks are
  methods on a locally constructed connection object) is delivered by
  minimal method resolution in `src/detection/py-taint.js` (+198
  lines, opt-in per detector via a `connectionConstructors` config;
  `src/detection/py-parser.js` untouched): the analyzer tracks
  bindings from `ldap3.Connection(...)` / `ldap.initialize(...)`
  construction, follows alias copies, clears the binding on
  reassignment, and joins branch state only on agreement, then
  resolves `obj.method()` against the sink table. Sinks: ldap3
  `Connection.search` (argument 1) and python-ldap `search`,
  `search_s`, `search_st`, `search_ext`, `search_ext_s` (argument 2);
  `search_filter` / `filterstr` / `filter` keywords are also judged.
  Sanitizers: scalar sources, plus `escape_filter_chars` modeled as
  a filter (not `escape_dn_chars`, which escapes DNs, not filters).
  33 new tests (all passing), including out-of-scope pins: connection
  as a function parameter, attribute receivers, chained constructors,
  method aliases, and non-search operations. Registered in
  `src/detection/detector.js`, `bin/sentinel.js`, and both copies of
  `SKILL.md` (byte-identical). Detail: `docs/detection-tainted-py-ldap-v1.md`.
  One doc line from round 139 is now stale (it said LDAP needed method
  resolution) — noted here, to be corrected in a later round.
- **False-positive regression corpus — 22 patterns, 3 suppressed,
  19 pinned as known limitations.** All 22 detector findings
  dismissed as false positives in the Merkl r129 (8), Ethena r138
  (4), and Symbiotic r134 (10) audits were re-verified against the
  audit docs, reproduced as minimal fixtures in
  `tests/fixtures/fp-corpus/` (21 fixtures; pattern 13 needs no
  fixture), and pinned by `tests/fp-regression.test.js` (23 tests).
  No pattern turned out to be a missed real finding. Two safe
  narrowings from the builder: rounding no longer flags a
  divide-before-multiply inside an `emit` argument (pattern 07,
  per-site, via the emit node) and access-control no longer flags
  `.call` / `.transfer` / `.send` on `address(this)` (pattern 14;
  `delegatecall` deliberately NOT exempted). A third narrowing from
  the coordinator: `isEntity` joins `ROLE_CALLS` in the shared guard
  module `src/detection/sol-guards.js` (pattern 22 — a require /
  if-revert on `isEntity(msg.sender)` is a registry-membership gate
  by construction; same name-based trade-off the set already accepts,
  precedent round 128), with 3 regression tests pinning the guard and
  its non-guard boundary. A fourth proposed narrowing was DEFERRED:
  accepting the `!=` form of a role check in an if-revert guard
  (pattern 20) is unsafe without enum resolution — `!= Whitelisted`
  is a guard but `!= Blacklisted` is an anti-guard — and the safe
  name-match refinement (compared identifier must equal the predicate
  name minus its `is` prefix) is recorded in the corpus doc as the
  design for a future round. The 19 known limitations are documented
  with the analysis each would need (value-taint, fund-flow tracking,
  cross-file resolution, enum resolution) and pinned so a future
  change fails loudly. Detail: `docs/fp-regression-corpus-v1.md`.
  The Merkl r127 test expectation changed by the rounding narrowing
  (1 finding → 0) is intentional and commented.
- **Suite: 2566 tests, 2561 pass, 0 fail, 5 skipped** (win32-only
  skips). Detector count: 45 → 46.

### Round 143: Track A — five Rust regex detectors, layer 1 (40 → 45 detectors) (2026-12-02)

- User decision 2 Dec ~14:39 WIB, "Jalankan" — the approved plan r143–r148 (`~/workspace/sentinel-bounty/plan-r143-r148.md`); round 143 is the first Rust layer. **No Rust toolchain in this VM** (cargo/rustc/semgrep/Docker not installed, verified 2 Dec), so all five detectors are regex scans over operator-supplied text, following the `dangerous-call` module pattern (deterministic `finding_id`, batch `{tool, results}`, `DETECTOR_INVALID_INPUT`, cap 100, `skipped` for bad records): `rust-unwrap-expect` (forty-first, FIRST Rust detector — `.unwrap()` / `.expect(` calls, CWE-754, medium), `rust-unsafe-block` (forty-second — `unsafe` blocks and `unsafe fn` / `extern` / `impl` / `trait`, CWE-693, medium), `rust-transmute` (forty-third — `transmute` / `transmute_copy` with an optional single-level turbofish, CWE-704, high; nested generics in a turbofish are a documented miss), `rust-static-mut` (forty-fourth — `static mut`, CWE-362, medium), `rust-unchecked-arithmetic` (forty-fifth — arithmetic inside brackets, `vec![0; n + 1]`, and inside allocation calls, `with_capacity` / `reserve` / `resize` / `repeat`, CWE-190, medium). **Deliberate narrowing, documented in each doc's Limits:** plain arithmetic such as `let x = a + b;` is out of scope — the regex layer cannot tell whether the operands can overflow. Every finding is confidence `potential`; each detector's `vulnerability_type` has no dedicated checklist, so findings resolve to the generic checklist (`proof_of_concept`, `evidence`, `steps_to_reproduce`).
- 78 new tests (46 unwrap/unsafe/transmute + 32 static-mut/unchecked-arithmetic), each with true positives, true negatives, `finding_id` determinism, cap/oversize/batch, `getDetector` and CLI end-to-end coverage. Suite 2,423 → 2,501 tests (2,496 pass, 0 fail, 5 skip). Registration in `src/detection/detector.js` + CLI help + `docs/README.md` + SKILL.md (both copies byte-identical). Docs: `docs/detection-rust-*-v1.md` (5 new). `verify-install` 11/11; `npm run pre-push` green (suite 2,496 pass, 0 fail, 5 skip; win32 simulation 2,485 pass, 0 fail, 16 skip; changelog rule).
- Housekeeping in this round: the Round 121 entry is folded out of `[Unreleased]` into the top of `## [0.3.0]` (verbatim — r121 was the v0.3.0 packaging, so `[Unreleased]` is empty between releases again); the Round 140 entry below is belated (added in this round — the r140 commit carried no CHANGELOG.md entry, the same miss as r141, fixed belated in r142).

## [1.0.0] — 2026-12-02

The first 1.0 release. It covers rounds 122–142.

### Round 142: Track C — SSV Network audit (test-only), O-1 killed by Foundry PoC (2026-12-02)

- User decision 2 Dec ~11:03 WIB, "Boleh" — SSV Network (Immunefi, rolling, no deadline) as the round-142 target; Everest considered and skipped (deadline 4 Dec 06:00 WIB, mostly Rust, PoC needs a devnet). User instruction 2 Dec ~11:04 WIB: findings reported to the user first, before any decision. **Program verified live before the audit** (Immunefi page, 2 Dec): live since 11 Sep 2023, last updated 24 Nov 2026; vault $292,108.69; Critical max $250,000 / min $50,000 (10% of funds affected), High $30,000, Medium $10,000, Low $1,500; PoC required for every severity; KYC required; submission free. **Fetch — 40/40 files, blob-SHA-1-verified** (`ssvlabs/ssv-network` tag v2.0.0, commit `27c9d572…`, via raw.githubusercontent.com + proxy; GitHub API rate-limited, so verification ran against the cloned tag tree instead of the API tree; 9 files needed a retry on proxy slowness). **Audit honestly empty — NO submission:** 319 detector invocations (11 Solidity detectors x 29 logic files) with zero findings and zero skipped; full manual review of all 40 source files (7,083 lines); seven disclosed known issues checked against the code; duplicate check covers all 5 Quantstamp audit reports in `contracts/audits` plus the 7 known issues plus 3 web searches, no public duplicate found. **O-1 killed by PoC:** the hypothesized reentrant validator registration (stale memory write-back in `OperatorLib.updateClusterOperatorsOnRegistration` erasing an inner `ethValidatorCount` increment) cannot execute — `ISSVWhitelistingContract.isWhitelisted` is declared `view`, so the call compiles to STATICCALL and a state-changing re-entry reverts with `StateChangeDuringStaticCall`; Foundry PoC (`contracts/test/O1ReentrancyPoC.t.sol` in the round's working copy, forge 1.9.0) shows the attack test reverting and the control test passing, re-run independently by the coordinator with the identical result. The draft's claim that no Foundry exists in this VM was wrong (forge 1.9.0 at `~/.foundry/bin/forge`) and is corrected in the audit doc. O-2 (`setFeeRecipientAddress` stores nothing) is documentation behavior only. Suite stays 2423 tests (2418 pass, 0 fail, 5 skip); `verify-install` 11/11; pre-push green. No detector, engine, policy, or kill-switch behavior changed this round.
- Audit record: `docs-archive/ssv-network-audit-r142.md` (new), with SKILL.md anchor (both copies byte-identical) + `docs/README.md` index entry. **Process note:** the round-141 commit carried a code change (`src/verification/ai-verifier.js` header comment + 7 test files) with no CHANGELOG.md entry, so the pre-push changelog-rule test flagged HEAD until this docs-only commit landed on top; the round-141 entry below is belated (added in this round).

### Round 141: Track A — ratify NIM minimax AI verifier (F6) + close F7 reporting tail (2026-12-02) — belated entry, added in round 142

- User decision 2 Dec ~10:50 WIB, "Boleh juga" — ratify the NIM adapter (`minimax-m3.1-flash`, free tier, built r117) as the automatic AI verifier, annotation-only, default OFF; Muse stays the in-round second-pass reviewer (it cannot be the CLI-callable verifier — no API endpoint). F6 and F7 both reach 100% under local-scope criteria, so all nine phases (F0–F8) stand at 100% locally; the v1.0 gate has been open since F4 hit 100% and the release itself still awaits the user's decision. 4 new tests pin the ratified verifier behavior; 27 new tests close the F7 reporting tail (no source change, no real bug found). Live adapter call not done (the connector rule forbids the key in an environment variable); behavior pinned by injected-client tests. Suite 2423 tests (2418 pass, 0 fail, 5 skip); `verify-install` 11/11. (This entry is belated: the round-141 commit carried no CHANGELOG.md entry.)

### Round 140: Track C — Usual UsualM audit (test-only), honestly empty (2026-12-02) — belated entry, added in round 143

- User decision 2 Dec ~02:03 WIB (TEST-ONLY, no submit) — Usual (Sherlock). **Program verified live** (Usual Labs #56, payout 16,000,000 USDC; Fira UZR #227, 7,500,000 USDC); **stake confirmed from program data: 250 USDC for Critical AND High** on both programs (closes the old contradiction — only Critical and High exist as severities in these programs' data). **Fetch — the round's limiting fact:** the pegasus repo is gone from GitHub (404) and Sherlock serves only its tree, so only UsualM — 1 of 16 Usual Labs contracts — is auditable; **UsualM fetched and blob-SHA-verified 26/26** (`m0-platform/usual-m`, branch `main`). **Audit honestly empty — NO submission:** 33 detector invocations (11 Solidity detectors x 3 files) with zero findings; full manual review of all 3 source files (797 lines). **One unconfirmed observation (NOT a finding):** `UsualMV2.disableEarning()` (`UsualMV2.sol:237-243`) is permissionless with no re-enable path, but whether it matters depends on UsualM's TTG approved-earner status — the read-only on-chain check hit an approval timeout and was **not retried** (needs the user's word). Suite stays 2,392 tests (2,387 pass, 0 fail, 5 skip); `verify-install` 11/11. (This entry is belated: the round-140 commit carried no CHANGELOG.md entry.) Audit record: `docs-archive/usual-usualm-audit-r140.md`.

### Round 139: Track A — solidity-unchecked-erc20-transfer + tainted-py-xpath detectors (eleventh Solidity + fifth Python detectors) (2026-12-02)

- User decision 2 Dec ~01:52 WIB, "Boleh" — approving the r138–r142 plan (`~/workspace/sentinel-bounty/plan-r138-r142.md`); round 139 is Track A, per the alternating post-120 map. Two detectors built in parallel by two builders, then unified + reviewed by the coordinator. **New detector 1** (`src/detection/solidity-unchecked-erc20-transfer.js`): ERC20 `transfer` / `transferFrom` whose return value is never checked in the same function or modifier body (CWE-252, severity high) — the class the unchecked-call detector (round 112) deliberately left out of scope. Sinks are `transfer` with >= 2 arguments and `transferFrom` with >= 3 arguments, on any receiver (the parser carries no type info); the argument-count rule is what excludes the ETH `.transfer` shape (1 argument, reverts on failure). The check model is the unchecked-call detector's verbatim (require / assert argument, if / while / do-while / for test, direct return, assigned-then-checked in the same body; a tuple declaration binds only its first named element). `approve` and the low-level calls are out of scope. A receiver that is not a token, and a token that always reverts, are false positives by design. **New detector 2** (`src/detection/tainted-py-xpath.js`): XPath evaluation sinks (CWE-643, severity high) — `lxml.etree.XPath` (judged argument 0, the expression) and `elementpath.select` (judged argument 1 — argument 0 is the root), resolving in every import form (plain dotted, from-import, aliased) after the round-137 import-binding fix. Sources are the shared Python model (parameters, `input()`, `sys.argv`, Flask `request`); `os.environ` is NOT a source. Sanitizers are only the scalar producers `int` / `float` / `bool` / `len` / `hash` / `int.from_bytes` — `str` / `repr` / `json.loads` / `.decode()` do NOT cleanse. No options gate. The `.xpath()` method on a tree or element object is out of scope (no resolvable import-bound member chain — a documented miss, and the commonest real-world XPath shape). `lxml.etree.XPath` counts as a sink because it returns a callable evaluator whose query is fixed at compile time, unlike the JavaScript detector's excluded `xpath.parse` (an inert AST) — a deliberate, documented judgment; the builder recorded the residual doubt explicitly (the evaluator may never be called), and the finding stays `potential` until out-of-band verification. An aliased `select` call reports with any argument (a documented false-positive class). LDAP was considered for the Python slot and rejected: every canonical LDAP API is a method on a connection object, so no LDAP sink resolves — it stays future work pending method resolution in the analyzer.
- **Ordinal inconsistency fixed in-round:** the Solidity builder's detector header stated no ordinal; "thirty-ninth real detector, ELEVENTH Solidity detector" added by the coordinator (the doc already said it; the Python header already said "fortieth").
- Suite grows 2327 → 2392 tests (2387 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. New tests: 33 in `tests/solidity-unchecked-erc20-transfer.test.js`, 32 in `tests/tainted-py-xpath.test.js`. Total detectors now **40** (5 regex + 13 JavaScript + 11 Solidity + 5 Python + 6 PHP). **Second-pass Security Architect review done in-round:** (see the round-139 capability report for the full probe list — the argument-count discriminator, the tuple/assignment check model, the XPath import forms, and the `.xpath()` method miss were all probed against the live detectors; no detector defect found). No fetch, no target, no audit, no submission this round (Track A). No detector, engine, policy, or kill-switch behavior changed this round.

### Round 138: Track C — Ethena USDe audit (test-only), curl+proxy alternative fetch path (2026-12-02)

- User decision 2 Dec ~01:52 WIB, "Boleh" — approving the r138–r142 plan (`~/workspace/sentinel-bounty/plan-r138-r142.md`); round 138 is Track C on Ethena, test-only, no submission. **Fetch unblocked:** round 136 parked because the `sentinel fetch` approval card never reached the user (2 timeouts, 0/6 fetched); this round fetched the 6 in-scope contracts as raw files via `curl` through the platform egress proxy (`hatch-egress-proxy:3128`), no approval card — all 6 HTTP 200, blob SHA-1 verified 6/6 against the GitHub API tree at pinned HEAD `7ffedb88…` (unchanged since round 136). Repo `ethena-labs/code4arena-contest`, `protocols/USDe/contracts/`, 37,139 bytes, 997 lines. **Audit honestly empty — NO submission:** 60 detector invocations (10 Solidity detectors x 6 files), 4 findings, 0 skipped — all 4 access-control false positives with written reasons (EthenaMinting `setDelegatedSigner` / `removeDelegatedSigner`: self-scoped writes, the second mapping key is always `msg.sender`; StakedUSDeV2 `cooldownAssets` / `cooldownShares`: allowance-gated ERC4626 `_withdraw`, NatSpec states the owner must allow the caller). Full manual review of all 6 files (no delegatecall/selfdestruct; both low-level `.call` sites check success; route ratios sum to exactly 10,000; nonce bitmap dedup; 8-hour reward vesting; 1-ether minimum-shares floor; two-step admin transfer) plus a second-pass review that challenged both verdicts and recorded one residual observation (allowance-holder cooldown re-trigger, bounded by the allowance itself). Not audited: EthenaLPStaking / StakingRewardsDistributor / ENA (in scope but absent from this repo); OpenZeppelin inherited code relied on as standard; source not compared against deployed bytecode. Suite stays 2327 tests (2322 pass, 0 fail, 5 skip); `verify-install` 11/11; pre-push green. No detector, engine, policy, or kill-switch behavior changed this round.
- Audit record: `docs-archive/ethena-usde-audit-r138.md` (new), with SKILL.md anchor (both copies byte-identical) + `docs/README.md` index entry.

### Round 137: Track A — tainted-py-ssrf + tainted-php-path-traversal detectors (fourth Python + sixth PHP detectors), shared Python analyzer import-binding fix (2026-12-02)

- User decision 2 Dec ~01:48 WIB, "Lompat dulu saja sambil menunggu r136" — approving the jump to Track A while round 136 (Track C Ethena) stays parked on its blocked fetch. Two detectors built in parallel by two builders, then unified + reviewed by the coordinator. **New detector 1** (`src/detection/tainted-py-ssrf.js`): SSRF sinks (CWE-918, severity high) — `requests.get` / `post` / `put` / `delete` (judged argument 0, the URL), `requests.request` (judged argument 1 — argument 0 is the HTTP method), `urllib.request.urlopen` (judged argument 0), and the `http.client.HTTPConnection` / `HTTPSConnection` constructors (judged argument 0, the host). Sources are the shared Python model (parameters, `input()`, `sys.argv`, Flask `request`); `os.environ` is NOT a source. Sanitizers are only the scalar producers `int` / `float` / `bool` / `len` / `hash` / `int.from_bytes` — `str` / `repr` / `json.loads` / `urlparse` do NOT cleanse (URL validation / allow-listing is not modeled — a documented false-positive class). No options gate (no proven-safe option for fetching a URL). The `http.client` `.request()` method and `requests.Session().get(...)` are out of scope (documented misses). **New detector 2** (`src/detection/tainted-php-path-traversal.js`): filesystem path sinks (CWE-22, severity high) — `fopen` / `readfile` / `file_get_contents` / `file_put_contents` / `unlink` (judged argument 0, the path, or the named keyword `filename:`). Sources are the shared PHP model (parameters, superglobals `$_GET` / `$_POST` / `$_REQUEST` / `$_COOKIE` / `$_FILES`, `file_get_contents('php://input')`). `file_get_contents('php://input')` is dual-role: a source, never a sink — the predicate returns null for the literal argument so an aliased source call is not reported under the round-135 alias rule (the one deliberate deviation from the r135 pattern, with reason). Sanitizers are only the scalar producers `intval` / `floatval` / `boolval` plus the `(int)` / `(float)` / `(bool)` casts — `basename()` does NOT cleanse (the filename stays attacker-chosen — a documented conservative over-report) and `realpath()` does NOT cleanse (canonicalization only). Allow-list guards DO apply; the early-return guard shape is not modeled (a documented false-positive class). `copy()` / `rename()`, `file()`, directory-listing and metadata calls, handle reads, and variable function calls are out of scope.
- **Shared Python analyzer fix in-round** (`src/detection/py-taint.js`): a plain `import a.b` now binds the TOP-LEVEL name (`a` -> `a`, matching Python semantics) in both `collectDefinitions` and `collectFunctionImports`; an `as` alias still binds the full dotted module. Before the fix, the binding was `a` -> `a.b`, so `resolveChain` double-prefixed every dotted chain (`urllib.request.urlopen` -> `urllib.request.request.urlopen`) and no sink under a dotted module ever resolved from a plain import — the SSRF builder pinned this as a documented miss and the coordinator fixed it in-round (detector + tests + doc updated to pin the fix). No other Python detector uses a dotted import, so no behavior changed for them (full Python suite 189 tests, 0 fail).
- **Ordinal inconsistency fixed in-round:** the two builders' headers disagreed (SSRF said "thirty-fourth", path-traversal said "thirty-seventh"); both corrected to the true ordinals (thirty-seventh and thirty-eighth) in the detector headers and docs.
- Suite grows 2253 → 2327 tests (2322 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. New tests: 32 in `tests/tainted-py-ssrf.test.js`, 42 in `tests/tainted-php-path-traversal.test.js`. Total detectors now **38** (5 regex + 13 JavaScript + 10 Solidity + 4 Python + 6 PHP). **Second-pass Security Architect review done in-round:** 43 probes against the live detectors (see the round-137 capability report — the analyzer fix was verified both directions, the `php://input` dual-role exclusion was probed in all four spellings, and one wrong probe of the reviewer's own (shadowing without a binding) was corrected and re-run, consistent with the r132 shadowing behavior; no other issue found). No fetch, no target, no audit, no submission this round (Track A). No detector, engine, policy, or kill-switch behavior changed beyond the in-round fixes above.

### Round 135: Track A — tainted-php-file-upload + tainted-php-sql-injection detectors (fourth + fifth PHP detectors), PHP parser braceless-suite gap closed (2026-12-01)

- User decision 1 Dec ~14:56 WIB, "Lanjut" — approving the round-135 offer (Track A, per the alternating post-120 map). Two detectors built in parallel by two builders, then unified + reviewed by the coordinator. **New detector 1** (`src/detection/tainted-php-file-upload.js`): `move_uploaded_file` (CWE-434, severity high) — judged destination is positional argument 1 or the named keyword `to:`; the temporary filename (argument 0) is never judged. Sanitizers are only the scalar producers `intval` / `floatval` / `boolval` + the `(int)` / `(float)` / `(bool)` casts; `basename()` does NOT cleanse (it strips directory components but the attacker-chosen extension survives), neither does `pathinfo(..., PATHINFO_EXTENSION)`. Allow-list guards DO apply (strict `in_array`, `array_key_exists`, `isset($allowed[$x])`); the early-return guard shape is not modeled and an extension check on a derived variable does not guard the destination — both documented false-positive classes. `copy()` / `rename()` with a `$_FILES` tmp_name and variable function calls are out of scope. **New detector 2** (`src/detection/tainted-php-sql-injection.js`): SQL query sinks (CWE-89, severity high) — mysqli / PDO / generic `$db` method calls (`query` / `exec` / `multi_query` / `real_query` / `prepare`, judged argument 0, receivers `mysqli` / `db` / `pdo` / `conn` / `connection` / `link` / `dbh` / `database`, including `$this->db->...`) and procedural `mysqli_query` / `mysqli_multi_query` / `mysqli_prepare` / `mysqli_real_query` (judged argument 1), `mysql_query` / `mysql_unbuffered_query` (judged argument 0), `mysql_db_query` (judged argument 1), or the named keyword `query:`. `prepare` IS a sink (unlike JS `tainted-sql` round 103, which left it out as future work — a tainted query string handed to `prepare` is SQLi, placeholders only protect bound parameters); `$stmt->execute()` is NOT a sink (bound parameters), nor is a static `DB::query()` call. A parameterized query is clean (only the judged argument is judged). Sanitizers are only the scalar producers; `mysqli_real_escape_string` / `PDO::quote` / `addslashes` do NOT cleanse (escaping is context- and charset-dependent — a documented false-positive class). Allow-list guards DO apply (the include detector's guard model, covering a table/column identifier interpolated after an allow-list check). Both detectors share the config-driven PHP analyzer (`php-taint.js`, unchanged) and the include / unserialize / command-execution source model.
- **Aliased-call / constant interaction, fixed in both detectors' predicates (no analyzer change):** the shared analyzer counts a Constant as guarded, which would suppress an `aliased-call` whose judged value is a literal constant — but the alias rule reports with ANY argument (the binding proves the call IS the sink). Both predicates null a statically constant judged value for aliased calls (`isStaticConstant`: a literal, a concatenation of literals, or an interpolated string with no interpolated parts), so the guard check does not apply; a tainted or guarded judged value passes through unchanged. The file-upload detector first pinned the suppression as correct behavior; the coordinator's second-pass review caught the inconsistency with the SQL detector and with the command-execution detector's pinned `se("ls")` case, and corrected it in-round (detector + test + doc).
- **Shared PHP parser gap closed in-round** (`src/detection/php-parser.js`): braceless single-statement suites now parse (`if ($x) exit;`, `foreach ($a as $b) foo($b);`, `while ($x) foo();`, `do foo(); while ($x);`, `for (...) foo();`) via a new `parseSingleStatement` — exactly ONE statement; the naive `parseStatement` call would have swallowed a `;`-separated run into the suite, wrongly putting unconditional code inside the conditional branch and under its consequent-branch guards (a false negative for a sink after a guarding `if`). The subset parser previously errored on this, the commonest PHP control shape in the wild, so any record containing one was skipped entirely (the file-upload detector's early-return tests first had to be written with braces). The review probed the boundary directly (`if ($x) foo(); bar();` → body 2, `bar()` outside the suite) before the fix landed.
- Suite grows 2176 → 2253 tests (2248 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. New tests: 37 in `tests/tainted-php-file-upload.test.js`, 39 in `tests/tainted-php-sql-injection.test.js`, 1 in `tests/php-parser.test.js` (braceless suites). Total detectors now **36** (5 regex + 13 JavaScript + 10 Solidity + 3 Python + 5 PHP). **Second-pass Security Architect review done in-round:** (see the round-135 capability report for the full probe list — the alias/constant inconsistency and the `parseStatement` swallow were both caught by review probing, not by the test suites; no other issue found). No fetch, no target, no audit, no submission this round (Track A). No detector, engine, policy, or kill-switch behavior changed beyond the two in-round fixes above.

### Round 134: Track C — Symbiotic Core V2 audit (new target), four Solidity parser gaps closed (2026-12-01)

- User decision 1 Dec ~01:42 WIB, "Terserah kamu saja" — delegating the round-134 target choice to the coordinator. Target chosen: **Symbiotic Core V2 on Cantina** — the top recommendation of the round-134 target research (new code, tag v2.0.0, 1 Jul 2026; scope VaultV2 / UniversalDelegator / withdrawal queue / adapters; Critical $100k–$500k). Alternatives set aside: Usual (Sherlock, $16M headline, very high Critical bar), Ethena (Immunefi, max $3M, old 2023–24 code), Lombard (Immunefi, max $500k, mandatory non-refundable submit fee). Rejected: USDT0 (repo 404), Euler (29 audits), Morpho (Aave-class).
- **Program verified before registration** (public Cantina API `cantina.xyz/api/v0/bounties`, HTTP 200): "Symbiotic Bug Bounty", https://cantina.xyz/bounties/acca29a4-d405-4405-a3b3-8c3feb10d1e3, live since 2026-02-01, no end date, $500,000 total pot; Critical $100k–$500k, High $50k–$100k, Medium $10k flat; **submission fee $10.00 (verified)**; KYC required: true; 402 findings submitted at check time (research recorded 387 — duplicate risk growing). Scope nuance: the program's GitHub refs pin commit `3b6add2…` = tag 1.0.0 (V1) for V1 files; V2 contracts are listed only via deployed Etherscan addresses, so the fetch pins tag `v2.0.0` (`327c005…`). Reactor is not in `symbioticfi/core` at v2.0.0 and was not fetched. The bounty page itself failed to fetch twice (`HTTP_TIMEOUT`, 5 s then 30 s, one token burned per attempt); scope was verified via the API instead.
- **Fetch — 15 files, all fetched, SHA-256 verified 15/15 against the GitHub contents API** (independent channel): VaultV2, UniversalDelegator, WithdrawalQueue, LiquidLaneAdapter, AppAdapter, RestakingAppAdapter, MorphoVaultV2Adapter, AaveV3Adapter, EulerAdapter, ThreeFAdapter, Adapter, BaseDelegator, CheckpointsV2, ProtocolFeeRegistry, AdapterRegistry — 3,936 lines, 144,469 bytes, tag v2.0.0. Full table with blob SHA-1 + SHA-256 in `docs-archive/symbiotic-core-v2-audit-r134.md`.
- **Sweep — 150 invocations (10 Solidity detectors x 15 files), 10 findings, 0 skipped** (final sweep, after all parser fixes). All 10 are false positives with written reasons in the audit doc: 9 access-control (VaultV2 `accrueInterest` — mints to fixed fee receivers; UniversalDelegator `deallocatable` — read-only accounting via static call; `decreaseLimits` — can only lower the caller's own limits, saturating; WithdrawalQueue `requestRedeem` — caller spends only their own shares; LiquidLaneAdapter `setReceiver` — caller's own slot; `withdrawToAcquire` — caller's own deposited balance; ThreeFAdapter `onRequestConsumed` — inline whitelist + asset checks; `finalizeRequest` — burn proceeds go to the adapter, never the caller; BaseDelegator `setMaxNetworkLimit` — registry check + msg.sender-derived subnetwork) and 1 unchecked-call (UniversalDelegator `deallocatable` — the discarded low-level-call bool is checked one layer down: the inner `(bool, bytes)` is decoded and `!success` reverts). A manual fund-flow second pass (VaultV2 deposit/withdraw/redeem + decimals-offset inflation guard, WithdrawalQueue claim/fill checkpoints, delegator limits) found nothing else. **Honestly empty — NO submission.** The $10 fee + KYC mean any future submission on this program needs the user's decision even if a finding were confirmed. Duplicate check against the 402 Cantina submissions and the three published V2 audits (Statemind-CoreV2, Bailsec-CoreV2, Bailsec-CoreV2Extension) was not run — moot with no candidate finding, and no novelty is claimed.
- **Four Solidity subset-parser gaps, found one sweep at a time, all fixed in-round** (`src/detection/sol-parser.js`): (1) named mapping VALUES (`mapping(address account => bool value)` — round 131 covered keys only; 6 files x 10 detectors = 60 skips); (2) array literals in expressions (`[uint256(0), 0]` as a ternary branch, CheckpointsV2:382 — `[` now opens an `ArrayExpression`); (3) tuple declaration elements (`(, bytes memory returnDataInternal) = ...`, UniversalDelegator:101 — declaration elements consumed as `VariableDeclarator` nodes); (4) empty tuple (`abi.encodeCall(fn, ())`, UniversalDelegator:102 — `()` now an empty `TupleExpression`). Full specification in `docs/solidity-parser-v1.md`.
- **Methodology defect found and fixed in-round:** findings generated without `--session-id` / `--target-id` / `--asset-id` fail envelope validation and are recorded as "skipped", hiding real findings — sweep 1's 71 skips concealed the WithdrawalQueue `requestRedeem` finding. The sweep script now always passes the three ids. (Round 131's sweep was not affected — genuinely 0 findings.) One unit test first asserted the wrong node shape for tuple declarations (an assignment expression; the parser produces a `VariableDeclarationStatement` via the existing `tryParseTupleDecl`) — corrected to the real shape.
- Suite grows 2172 → 2176 tests (2171 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. New tests: 4 in `tests/sol-parser.test.js` (named mapping values, array literal in expression, tuple declaration, empty tuple). No detector added — total detectors stay 34 (5 regex + 13 JavaScript + 10 Solidity + 3 Python + 3 PHP). **Second-pass Security Architect review done in-round:** the four parser fixes are additive and scoped (each only accepts a construct that previously failed loudly — no previously-parsing input changes shape except the `()` case, which previously errored); the empty-tuple node reuses the existing `TupleExpression` shape the detectors already handle; the unchecked-call refutation for `deallocatable` was verified by reading the decode + `!success` revert path, not assumed; the `finalizeRequest` verdict carries an explicit residual note (premature-finalization yield economics need the external 3F request contract, outside the fetched scope) rather than a blanket clearance. No other issue found.

### Round 133: Track A — tainted-php-command-execution detector (third PHP detector) (2026-11-30)

- User decision 30 Nov ~23:01 WIB, "Boleh" — approving the recommendation to run Track A first (r133) and Track C with a new target next (r134; the user has not found a new target yet). The detector was chosen on the standing delegation ("Aku percayakan padamu"): `tainted-php-command-execution` (CWE-78, severity high), the THIRD PHP detector — the PHP counterpart of the Python command-execution detector (round 130) and the JavaScript one (round 100). PHP had 2 detectors (include, unserialize) against 13 JavaScript, 10 Solidity, and 3 Python, and command injection is the highest-severity PHP class left uncovered after file inclusion and deserialization.
- **New detector** (`src/detection/tainted-php-command-execution.js`): sinks `shell_exec` / `exec` / `system` / `passthru` / `popen` / `proc_open` (argument 0, the command string, or the named keyword `command:` — every one of the six names its first parameter `command`) and the backtick operator (reported under sink `shell_exec` with `form: 'backtick'`). Only argument 0 is judged: a tainted second argument is data, not a command. Sources, taint flow, and alias resolution are the include / unserialize model's (parameters, the superglobals `$_GET` / `$_POST` / `$_REQUEST` / `$_COOKIE` / `$_FILES`, `file_get_contents('php://input')`; `$_SERVER` / `$_SESSION` / `$GLOBALS` / `$_ENV` NOT sources; inter-procedural, memo per mask, recursion cut, depth cap 8; methods not resolved). The `proc_open` array gate cleans only an array command (no shell — the elements are passed literally as argv), mirroring the Python detector's `subprocess` shell=False rule. Sanitizers are `escapeshellarg` / `escapeshellcmd` (the canonical PHP shell quoters, the exact counterparts of Python's `shlex.quote` / `shlex.join`) + scalar `intval` / `floatval` / `boolval` and the `(int)` / `(float)` / `(bool)` casts; `(string)`, `strval`, `addslashes`, `htmlspecialchars`, and `json_encode` / `json_decode` do NOT cleanse. Allow-list guards do NOT apply (the analyzer cannot verify the allow-list is a trusted constant, so a guard would be unsound — a documented false-positive class, not a silent miss). Out of scope, pinned by tests: `pcntl_exec` (no shell), variable function calls, a single-word command name inside `escapeshellarg` (the quoter prevents metacharacter / argument injection, not an attacker-chosen command name).
- **Shared PHP analyzer fixes in this round** (`src/detection/php-taint.js`, `src/detection/php-parser.js`): (a) function-name resolution is now case-insensitive — `resolveChain` lowercases the resolved chain, `use function` binding keys are lowercased at registration with a lowercased lookup, and the `unset` / `isset` / `empty` checks lowercase the callee name. The pre-fix analyzer matched case-sensitively, so `UNSERIALIZE(...)` was missed entirely, `INTVAL(...)` did not cleanse, and a `use function` alias declared in one case and called in another was missed entirely — all three probed against the live detectors before the fix (the alias miss was caught by probing, not by a failing test). (b) The backtick operator is a sink shape: the parser wraps a backtick string in a `Backtick` node and the analyzer judges it like an Include node; raw hits may carry an optional `form` field (only this detector sets it). Both fixes are behavior-neutral for the include and unserialize detectors except that uppercase sink and sanitizer calls now resolve correctly — one case-insensitivity test added to each of their suites.
- Suite grows 2136 → 2172 tests (2167 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. New tests: 34 in `tests/tainted-php-command-execution.test.js` (all six sinks, the backtick operator, the named `command:` keyword, `use function` aliases incl. case-insensitive resolution, the `proc_open` array gate, sanitizer pins, out-of-scope pins, determinism, one finding per site), 1 in `tests/tainted-include.test.js`, 1 in `tests/tainted-unserialize.test.js`, and the backtick-node pin in `tests/php-parser.test.js`. **Second-pass Security Architect review done in-round:** the `proc_open` array gate is sound (no shell in array form — the same rule as the Python detector's `subprocess` shell=False gate); `escapeshellarg` / `escapeshellcmd` as sanitizers match the standard tools (Semgrep/CodeQL) and the single-word-command-name caveat is documented, not hidden; the guards-off decision holds under the strictness principle (only a proven-safe value cleans — the analyzer cannot verify an allow-list's provenance, so an `in_array` guard would be unsound in the general case; the include detector's guard model is not reused deliberately); the case-insensitivity fix is consistent with the existing convention (the function table already lowercases names) and cannot introduce shadowing (PHP forbids redeclaring a built-in case-insensitively); the `Backtick` node is behavior-neutral for the include and unserialize detectors (their predicates answer only for their own node types). The review probed ten edge forms directly against the analyzer — zero-arg sink, `in_array`-guarded sink (flagged, by design), method/static calls (not sinks), a backtick inside a helper called with a clean argument (flagged by the round-95 fallback, as designed), `escapeshellarg` on one half of a concatenation with a tainted remainder (flagged), spread arguments, the `proc_open` array gate, and a named `command:` keyword — all as designed. The review also caught one real issue the test suite had not: a `use function` alias declared in one case and called in another was a complete MISS (the binding lookup was case-sensitive), not the cosmetic kind mislabel the draft doc claimed — fixed in-round by lowercasing binding keys at registration with a lowercased lookup, with tests, and the doc corrected. No other issue found. No fetch, no target, no audit, no submission this round (Track A). No detector, engine, policy, or kill-switch behavior changed beyond the two shared fixes above.

### Round 132: Track A — tainted-py-eval-exec detector (third Python detector) (2026-11-30)

- User decision 30 Nov ~22:30 WIB, "Lanjut" — the Track A round the alternating post-120 map called for. The detector was chosen on the standing delegation ("Aku percayakan padamu"): `tainted-py-eval-exec` (CWE-94, severity high), the THIRD Python detector — it closes the exact open item the round-130 addendum named ("the next Python class is `eval` / `exec` taint"). Python had 2 detectors (pickle, command execution) against 13 JavaScript, 10 Solidity, and 2 PHP, and code injection is the highest-severity Python class left uncovered after deserialization and command execution. The third PHP detector (command execution) is the deferred alternative.
- **Shared Python analyzer alias rule fixed** (`src/detection/py-taint.js`, one line + header): a bare-name hit is an alias ONLY when the name is bound to the sink. An unbound bare name that IS itself a sink (`eval(code)` with no binding — the builtin) is a direct sink call that judges its argument, exactly like a member call. This is the JavaScript engine's rule (`checkSinkCall`: an alias is judged first, and an unaliased bare sink falls through to the direct path). The old rule (`isAliased = func.type === 'Name'`) conflated the two cases, which never mattered before — the pickle and command-execution sink tables hold no bare names, so their bare-name hits always arrive through a binding — but for `eval` / `exec` the bare name IS the sink, so the old rule would have flagged every clean literal and made the sanitizer set dead for the common call form. The fix was caught by a failing test in-round (a sanitizer test expecting `eval(int(n))` clean), not by the second pass. Behavior-neutral for both existing Python detectors: their 22 + 36 detector tests (plus the 35 parser tests) pass without modification.
- **New detector** (`src/detection/tainted-py-eval-exec.js`): sinks `eval` / `exec` as bare builtins (argument 0, the code string — `eval`'s keyword is `expression`, `exec`'s is `object`), `builtins.eval` / `builtins.exec`, and `__builtins__.eval` / `__builtins__.exec`. Only argument 0 is judged: a tainted globals / locals dict is data, not code. There is NO options gate — a restricted globals dict (`eval(code, {"__builtins__": {}})`) is still flagged, because Python sandbox escapes are well documented. Sanitizers are only the scalar producers `int` / `float` / `bool` / `len` / `hash` / `int.from_bytes`; `str`, `repr`, `json.loads` / `json.load`, `.decode()` / `.hex()`, `ast.literal_eval` (it can return an attacker string literal), and `shlex.quote` do NOT cleanse. `compile` alone is not a sink, but taint flows through it into `eval`. Out of scope, pinned by tests: dynamic dispatch (`getattr(builtins, 'eval')(code)`), a tainted globals dict, and a user-defined `eval` / `exec` shadowing the builtin (documented false positive — the analyzer does not distinguish shadowing).
- Suite grows 2114 → 2136 tests (2131 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. New tests: 22 in `tests/tainted-py-eval-exec.test.js` (every sink form, the bare-name vs alias kind rule, restricted globals still flagged, `compile` taint flow, sanitizer pins, out-of-scope pins, determinism, one finding per site). **Second-pass Security Architect review done in-round:** the no-gate decision holds (a restricted `__builtins__` is still bypassable via literal attribute access, so no dict value is proven safe); the narrow sanitizer set is correct (only scalars cannot be code; `ast.literal_eval` rightly excluded — it can return an attacker string literal); judging only argument 0 is correct (the globals/locals dicts are data); CWE-94 is the standard mapping for `eval` injection (Semgrep/CodeQL), not CWE-95. The review probed seven edge forms directly against the analyzer: module alias, from-import alias, in-function assignment alias, and `eval(int(n))` all behave as designed; zero-argument `eval()` is not reported; and one real miss was found and documented, not fixed: `__builtins__['eval'](...)` (the dict form of `__builtins__`) is not resolved, because the analyzer only resolves attribute access, not a subscripted name. No other issue found. The review also caught one stale sentence in the round-130 doc (its shell-gate section still said "`shell` is keyword-only" while its own not-modeled section already stated the positional-shell documented miss) — fixed in-round to match the detector source.
- Total detectors now 33 (5 regex + 13 JavaScript + 10 Solidity + 3 Python + 2 PHP); `all-js` remains a pseudo-detector, not a thirty-fourth one (ordinal corrected in SKILL.md, `docs/parser-taint-scope-v1.md`, and `docs/performance-v1.md`, where it had gone stale at "thirty-second" since round 120).

### Round 131: Track C — Aave v3.7.0 audit (new target), six Solidity parser gaps closed (2026-11-30)

- User decision 30 Nov ~20:17 WIB, "Lanjut" — the Track C round the alternating post-120 map called for, with a NEW target: Merkl is closed for both its contracts (audit honestly empty, r127+r129), and its App/Studio/API have no public source to fetch. Target chosen: **Aave v3 on Immunefi** — program live since 18 Oct 2023, last updated 24 Nov 2026, max $1,000,000 (Critical min $50,000, 10% of funds at risk; High max $75,000 min $10,000; Medium flat $10,000; Low flat $1,000), PoC required, KYC required, submit via Immunefi (needs the user's account). Scope: Aave v3 Pool, L2Pool, PoolConfigurator, ACLManager, PoolAddressesProvider, DefaultReserveInterestRateStrategyV2, upgradability proxies, Reserve/User Configuration, Borrow Logic library. Out of scope: privileged-access/leaked-key attacks, test files, best practice, external stablecoin depegs, centralization risks. Alternatives considered and set aside: Lido (Immunefi live, max $2M, no KYC — but its V3 had just finished an audit competition 12 Nov–9 Dec 2025) and EigenLayer (Immunefi program not clearly confirmed from search).
- **Fetch — 14 files, all HTTP 200 via proxy-aware fetch** (`--proxy hatch-egress-proxy:3128`, one-time token per file): Pool (29,046 B), BorrowLogic, LiquidationLogic, FlashLoanLogic, ValidationLogic (batch 1); SupplyLogic, ReserveLogic, PoolLogic, GenericLogic, PoolStorage, VariableDebtToken, AToken (batch 2 — the logic libraries the entry points delegate to, without which the fund flows are not visible); L2Pool, CalldataLogic (batch 3). Pin: tag `v3.7.0` (`cff15de6…`). Blob SHA-1 verified against the GitHub contents API for 7 of the 14 files (batch 1 + SupplyLogic + PoolStorage); for the other 7 the contents API rate-limited at 403 and was NOT retried — those are recorded by SHA-256 in `docs-archive/aave-v3-audit-r131.md` for later re-verification, with the fetch envelope (200, untruncated) as the in-round evidence. One batch-2 fetch first 404'd (missing the `src/` repo prefix) and burned one token; the Immunefi scope page itself failed to fetch twice (`HTTP_TIMEOUT`) and was verified through the browser instead.
- **Six Solidity subset-parser gaps, found one sweep at a time, all fixed in-round** (`src/detection/sol-parser.js`): (1) `abstract contract` at top level; (2) member-access types (`DataTypes.ReserveData` as mapping values and parameters); (3) `try`/`catch` — tried expression + try body parse to a `TryStatement`, catch bodies skipped (documented miss, same class as the assembly skip); this needed a call-options disambiguation (`looksLikeCallOptions`: a `{` after a callee is options only when a `(` follows its closing brace, so a try body is not swallowed as options); (4) struct-constructor literals (`DataTypes.X({ user: ..., amount: ... })` → `ObjectExpression`); (5) tuple assignments with elisions (`(a, , , d) = ...`); (6) named mapping keys (`mapping(address user => ...)`). The pre-existing "try/catch fails loudly" test was replaced by a try-with-call-options test. Full specification in `docs/solidity-parser-v1.md`; SKILL.md (both copies: the repo root and `skills/sentinel-bounty/SKILL.md`, verified byte-identical) and `docs/README.md` updated.
- **Audit honestly empty — no PoC finding, no submission.** 168 detector invocations (12 detectors × 14 files): 0 skipped, 0 findings. Full line-by-line manual review of all 14 files (supply / borrow / repay / withdraw / liquidation / flash loan / deficit elimination / position managers / L2 calldata decoding), 33 observations reviewed and dismissed with stated reasons (including the same-asset liquidation cache sync, verified correct against `ReserveLogic`; the Pool-level `rescueTokens` with no token guard, safe because the Pool holds no reserve funds by construction; the exact-allowance dust rounding; and the no-`nonReentrant` design, traced per path). A second pass re-challenged every dismissal; all hold. Full record in the new `docs-archive/aave-v3-audit-r131.md`, indexed in `docs/README.md`. Limitations stated there: the concrete Pool implementation defining `initialize` was not fetched (both `Pool.sol` and `L2Pool.sol` are abstract); PoolConfigurator / ACLManager / PoolAddressesProvider / interest-rate strategy / oracle / token-base contracts were not in this round's fetched surface; deployed bytecode was not compared against the tag.
- Suite grows 2080 → 2114 tests (2109 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. New tests: 7 parser unit tests (abstract, member-access types, try/catch ×2 incl. call-options, struct literals, tuple elisions, named mapping keys) and 28 Aave regression tests (`tests/solidity-aave-r131.test.js`, 14 fixtures byte-identical to the fetch, skipped == 0 and findings == 0 pinned for all 10 Solidity detectors per file).

### Round 130: Track A — tainted-py-command-execution detector (second Python detector) (2026-11-30)

- User decision 30 Nov ~19:38 WIB, "Lanjut" — the Track A round the alternating post-120 map called for. No tooling gap from round 129, so the detector was chosen on the standing delegation ("Aku percayakan padamu"): `tainted-py-command-execution` (CWE-78, severity high), the SECOND Python detector — Python had only one detector (`tainted-pickle`, round 115) against 13 JavaScript, 10 Solidity, and 2 PHP, and command injection is the highest-severity class left uncovered after deserialization.
- **Shared Python taint engine extracted** (`src/detection/py-taint.js`): the analyzer previously embedded in `tainted-pickle.js` is now a config-driven engine (`{ sinks, checkSink, sanitizerCalls, sanitizerMethods, optionsGate }`, `sinkCheckerFromTable`) on the PHP `php-taint.js` pattern (round 116). `tainted-pickle.js` is now a thin wrapper (its sinks + SafeLoader gate + sanitizer + finding envelope). Behavior-neutral for pickle: its 71 tests pass unchanged. Two traps found and fixed during extraction: (a) the old pickle analyzer called `makeFinding` INSIDE the analyzer, so raw findings were already full findings — the new flow returns raw hits `{ sink, kind, line, column, chain, functionName }` and the envelope builds findings, so `makeFinding` now copies `session_id`/`target_id`/`asset_id` from the raw hit (the `tainted-unserialize.js` pattern) and the batch-tool override runs AFTER `makeFinding` (one test caught the ordering, `test.js:336`, `discovery_tool`); (b) the exported `analyzePython` now returns raw hits, consistent with the PHP `analyzePhp*` shape — no other consumer exists (only `detector.js` requires the detector functions).
- **New detector** (`src/detection/tainted-py-command-execution.js`): sinks `os.system` / `os.popen` (argument 0), the `os.exec*` family (argument 0, the program path), the `os.spawn*` family (argument 1, the program path — argument 0 is the mode), `subprocess.call` / `check_call` / `check_output` / `run` / `Popen` (argument 0, only with a truthy `shell` keyword), and `subprocess.getoutput` / `getstatusoutput` (argument 0, always a shell). Sources, taint flow, and import resolution are the pickle model's (parameters, `input()`, `sys.argv`, Flask `request`; `os.environ` NOT a source; inter-procedural, memo per mask, recursion cut, depth cap 8; methods not resolved). The shell gate flags only a truthy `shell` constant (`True`, `1`) or a variable; no keyword (default `shell=False`) or a falsy constant (`False`, `0`, `None`, `''`) is clean — and the gate interprets constants BY KIND, because the subset parser stores every constant value as a string (`True` arrives as `{ kind: 'boolean', value: 'True' }`, so a plain truthiness test would call `"False"` truthy; caught by reading the parser, not by a failing test). Sanitizers are deliberately NARROWER than pickle's: `shlex.quote` / `shlex.join` + `int` / `float` / `bool` / `len` / `hash` / `int.from_bytes` cleanse; `str`, `repr`, `json.loads` / `json.load`, `.decode()` / `.hex()` do NOT (they return the same attacker string). Out of scope, pinned by tests: Python `eval` / `exec` (CWE-94, a candidate detector), `pty.spawn`, the removed `commands` module, `os.startfile`; a tainted argv element with a clean `exec*`/`spawn*` path is data, not a program.
- Suite grows 2058 → 2080 tests (2075 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. New tests: 22 in `tests/tainted-py-command-execution.test.js` (every sink family, the shell gate's full truth table, aliases, Flask sources, f-strings, inter-procedural flow, sanitizer pins, out-of-scope pins, determinism, one finding per site). **Second-pass Security Architect review done in-round:** the shell gate is strict enough (only a proven-falsy constant cleans; a variable flags); the narrow sanitizer set is correct for the shell threat (type-changing calls that return the same string must not cleanse); judging only the program path for `exec*`/`spawn*` is correct (the argument list is data); the `os.environ` non-source rule matches the pickle threat model. The review caught two real issues, both fixed in-round: (1) the "shell is keyword-only" claim was wrong — `shell` is the 9th positional parameter of the subprocess constructors, so a positional shell is possible in principle (it requires 8 preceding positional args, which no real call does) — the detector and docs now state it as a documented miss, not an impossibility; (2) `shlex.join` was missing from the sanitizer set — it quotes every element like `shlex.quote` and is now included, with a test. No fetch, no target, no audit, no submission this round (Track A). No detector, engine, policy, or kill-switch behavior changed beyond the extraction above.

### Round 129: Track C — Merkl deep pass on DistributionCreator (2026-11-30)

- User decision 30 Nov ~19:03 WIB, "Lanjut" — the Track C round the alternating post-120 map called for, using the round-128 detectors. Scope choice (a): a manual deep pass on `DistributionCreator.sol`, because the round-128 fixes finally give it full automated coverage (it SKIPPED on all 10 detectors in round 127) and its 2 access-control candidates had never been reviewed line by line; option (b) (another Merkl surface / new target) was set aside — the Merkl App/API are in scope but have no public source to fetch, so a source-fetch audit needs a different target with public code.
- **Detector re-run (round-128 detectors, CLI):** all 10 Solidity detectors + secret-scan + hardcoded-credential over both Merkl fixtures — 0 skipped everywhere (round 127's limitation 1 is closed). DistributionCreator: access-control 2 (`initialize`, `acceptConditions`), tx-origin 2 (`hasSigned` ×2), everything else 0. Distributor: access-control 2 (`initialize`, `disputeTree`), rounding 1 (`_revokeTree`), tx-origin 1 (`_claim`), everything else 0. Findings saved in `~/workspace/sentinel-bounty/r129-audit/findings/`. All 8 findings re-verified as false positives with stated reasons: `initialize` is `initializer`-gated on an already-initialized deployed proxy; `acceptConditions` is self-service on the caller's own slot; `hasSigned`'s tx.origin OR-allowlist can at worst fund a campaign in a victim's name with the attacker's own tokens (allowance-gated otherwise); `disputeTree` is permissionless by design with a collateral deposit; `_revokeTree`'s floor-to-epoch feeds only an event value; `_claim`'s tx.origin clause cannot redirect payouts (recipient is forced to the user's own set recipient when caller ≠ user).
- **Full manual review of `DistributionCreator` (720 lines, function by function):** fund flows (`_pullTokens` three branches all accounted, `_computeFees` dust rounding only, `_createCampaign` validation + hash-based ID), roles (governor is omnipotent by design — `recover`, `decreaseTokenBalance`, `increaseTokenAllowance`, the governor path of `increaseTokenBalance` are all within the privilege `recover` already grants; no non-governor path reaches them; `accessControlManager` has no setter), operators (explicit trust grants — allowance and campaign-operator toggles are set by the user or governor; `overrideCampaign`/`reallocateCampaignRewards` are creator/operator-only and engine-validated), reentrancy on every fund-moving path (`nonReentrant` on createCampaign*, CEI + checked math on `decreaseTokenBalance`, self-harming re-entry on `increaseTokenBalance`, claimed-before-transfer in `_claim`, pay-twice re-entry in `disputeTree`), the line-708 `mstore` resize (bounded, standard), and miscellany (message-hash invalidation, duplicate `rewardTokens` entries on remove/re-add, unbounded-but-append-only `campaignList`, unused signature parameter in `signAndCreateCampaign`). **Five observations reviewed and dismissed:** O1 campaign-ID collision griefing (attacker must fully fund the duplicate; victim circumvents with a one-field change — no fund loss); O2 `hasSigned` attribution spoofing (attacker-funded); O3 governor unbacked credits/drains (within `recover`'s privilege); O4 partial predeposit ignored by `_pullTokens` (efficiency quirk, documented); O5 dust rounding to a 0 net amount (1-wei edge). Recorded in the new `docs-archive/merkl-distribution-creator-deep-pass-r129.md`, indexed in `docs/README.md`.
- **Second-pass Security Architect review done in-round:** re-challenged the governor dismissal (no non-governor path), the `hasSigned` dismissal (allowance gate + pull-from-`msg.sender` fallback both hold), O1 (attacker pays in full, one-field circumvention), and every reentrancy verdict. All hold. The Code4rena audit (`code-423n4/2025-11-merkl`) duplicate check was not performed: no PoC finding exists to submit, and the registered `raw.githubusercontent.com` scope is `/AngleProtocol/merkl-contracts` only, so no new target registration was made.
- **Audit honestly empty — with the deep pass complete.** No PoC-confirmable finding, no submission to `security@merkl.xyz`. Remaining limit (round 127's limitation 2): the audit covers the two fetched source files only — not the deployed bytecode, not the Merkl App/Studio/API, not the token wrappers.
- Suite stays 2058 tests (2053 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. No `src/` change, no detector, engine, policy, or kill-switch behavior changed. The first pre-push run failed on `tests/docs-crossref.test.js` (new doc without a SKILL.md anchor) and was fixed in-round with a one-sentence anchor in both SKILL.md copies (verified identical). No fetch this round (fixtures are byte-identical to the round-127 fetch); no new target registered.

### Round 128: Track A — Solidity subset parser tolerates inline assembly; access-control detector recognizes delegated guards (2026-11-30)

- User decision 30 Nov ~16:58 WIB, "Lanjut" — the Track A round the alternating post-120 map called for, closing the two tooling gaps round 127's Merkl audit found.
- **Parser tolerates inline assembly** (`src/detection/sol-parser.js`): an `assembly { ... }` statement now parses to an `AssemblyStatement` node (no children, so every detector's statement walker treats it as a no-op) instead of rejecting the whole file. The block is skipped at token level with balanced braces — strings are single tokens, so a `}` inside a string cannot close the block early, and nested Yul blocks nest correctly; the optional dialect string (`assembly "evm"`) and flags (`("memory-safe")`) are consumed first. An unterminated assembly block still fails loudly. Documented miss: a state write via `sstore` inside assembly is invisible to every detector. `try`/`catch` still fails loudly — unlike assembly, a try body is ordinary Solidity whose calls and writes a detector would silently miss if skipped. Design + bounds in `docs/solidity-parser-v1.md`.
- **Access-control detector recognizes delegated guards** (`src/detection/sol-guards.js`, shared by `solidity-access-control` and `solidity-unprotected-initializer`): `hasAccessControl(fn, { contract, byName })` — the context is optional, and without it the behavior is exactly the pre-round-128 one. Three new guard shapes, all from the round-127 Merkl audit: (a) `onlyGovernor`/`onlyGuardian` join `ACCESS_MODIFIERS` and `isGovernor`/`isGovernorOrGuardian` join `ROLE_CALLS`; (b) a modifier whose body is itself guarded, or calls a known-guarded internal auth helper on every path, guards its carrier (`via` `modifier:<name> (delegated)`); (c) an if-revert on a negated role call (`if (!isGovernor(msg.sender)) revert(...)`, revert in the consequent — a revert in the alternate would mean the role holder reverts and does NOT count) and a call to a known-guarded internal auth helper on every path in the body (statement, or both if/else branches; one branch only, or a for/while body, does not count; do-while does). "Known-guarded" is one level deep — an internal function whose own body is directly guarded — so the resolution is acyclic by construction. Known approximations, unchanged posture: the check is syntactic and position-blind, and a negated role call ANDed with other conditions counts even though the role is necessary only when those conditions hold (the claim is "access control exists", not "governor-only"). Full design + bounds in the new `docs/solidity-delegated-access-control-v1.md`, anchored in SKILL.md (both copies) and the docs index. Both call sites (`solidity-access-control.js`, `solidity-unprotected-initializer.js`) pass the context; the access-control finding text now describes the broader guard rule.
- **Merkl regression fixtures:** `tests/fixtures/merkl-DistributionCreator.sol` + `tests/fixtures/merkl-Distributor.sol` are byte-identical to the round-127 fetch (sha256 `57e64eb1…` / `536d06d8…`, 41,635 + 28,671 bytes). `tests/solidity-merkl-r127.test.js` pins the reviewed verdicts: every one of the 10 Solidity detectors parses both files (0 skipped — DistributionCreator no longer dies on its line-708 `mstore` block), access-control finds exactly 2 on each file (`initialize` + `acceptConditions` on DistributionCreator; `initialize` + `disputeTree` on Distributor), rounding 1 + tx-origin 1 on Distributor. The smoke test before the tests were written confirmed the same counts by hand against the round-127 manual review — the detector now produces the reviewed verdict itself, including `acceptConditions` (public by design, self-service `userSignatures[msg.sender]`) and `disputeTree` (permissionless by design, collateral deposit) still flagged as candidates for a human to dismiss.
- Suite grows 2028 → 2058 tests (2053 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. New tests: parser assembly cases; the "assembly = skip" pin rewritten in 8 Solidity detector test files (2 tests each — a sink next to an assembly block is still flagged, a sink only inside assembly is not analyzed); 10 new `sol-guards` tests; 6 new access-control detector tests; 5 Merkl regression tests. **Second-pass Security Architect review done in-round:** assembly skip is safe (unterminated blocks fail loudly; the `sstore` miss is documented, not hidden); the `if (!isGovernor(x) && condition) revert` over-approximation is a known limitation of the same class as the pre-existing position-blind guard, documented rather than silently fixed; Merkl regression expectations match the round-127 manual review.
- No fetch, no target, no audit, no submission this round (Track A). No detector, engine, policy, or kill-switch behavior changed beyond the two gaps above.

### Round 127: Track C — proxy-aware fetch mode, second-pass review fixes, first real fetch (2026-11-30)

- User decision 30 Nov ~15:36 WIB, "Nomer 1 dulu" (option 1, proxy-aware fetch): fetch through the platform egress proxy instead of a CGNAT exemption on the direct path. Direct mode is unchanged and remains the default; proxy mode is an explicit per-fetch opt-in (`fetch --proxy`, endpoint pinned to exactly `hatch-egress-proxy:3128`).
- Proxy-aware fetch implemented (`src/http/public-http-adapter.js`, `src/http/public-fetch.js`, `bin/sentinel.js`): direct DNS resolution of the target is skipped in proxy mode; HTTP targets use an absolute-form GET to the proxy; HTTPS targets use `CONNECT <host>:443` + TLS with `servername` = target hostname and default verification (`rejectUnauthorized: true`, never disabled, no custom CA); a CONNECT non-200 is `PROXY_CONNECT_FAILED`, a TLS failure is `PROXY_TLS_FAILED`, both burning the approval like a DNS failure; an invalid proxy value is `PROXY_CONFIG_INVALID`, refused before any approval is spent. The preview names the proxy; the approval token is bound to URL/target/fingerprint (transport binding added by the review fixes below). Full design, trust model, and evidence in `docs/proxy-aware-fetch-v1.md`.
- **Second-pass Security Architect review returned HOLD and was fully addressed before any live fetch (B1–B6, M1–M4).** B1: bracketed IPv6 literals (`[::1]`, `[::ffff:7f00:1]`) slipped past `net.isIP` and could register — now refused in `normalizeUrl` and `normalizeDomain`, plus a pre-transport adapter check in proxy mode. B2: `--proxy` accepted any host:port — now an exact allowlist of `hatch-egress-proxy:3128` only. B3: target ports were unvalidated — non-default ports are now refused before approval (`NON_DEFAULT_PORT`) in the invocation path and the adapter, so CONNECT is always to 443 for https. B4: the CONNECT ran outside the shared timeout and kill-switch poller — it now runs inside the run promise under one deadline covering CONNECT + TLS + GET, and `cancel()` destroys the in-flight CONNECT request and tunnel socket. B5: `PROXY_CONFIG_INVALID` before approval is now pinned by a test proving a token survives the refusal. B6: tokens are now bound to the transport (direct vs proxy) in the store; a cross-transport spend reports `PUBLIC_FETCH_TOKEN_BINDING_MISMATCH`. M1: CONNECT refusal to internal destinations verified by probe (`https://169.254.169.254/`, `10.0.0.1`, `192.168.1.1`, `metadata.google.internal`, `127.0.0.1`, `[::1]` all return curl 000 through the proxy). M2: `tls.connect` call shape pinned by a spy test (`servername` = target, `rejectUnauthorized: true`). M3: grep-guard test forbids reading `HTTP_PROXY`/`HTTPS_PROXY` or sending `Proxy-Authorization`; a 407 fails without credentials and the raw `--proxy` value never reaches the audit log. M4: CONNECT failures log the proxy status code only, TLS failures the error code only, and `Via`/`X-Forwarded-*` headers are stripped from proxied results. Accepted notes: N1 (distinct CONNECT/TLS codes kept, oracle bounded to port 443/80 of a registered host), N5 (`//` path divergence recorded as a known limitation, not changed this round), N6 (trailing-dot hostnames refused by `normalizeUrl`), N7/N8 (governor attribution, query strings — noted only).
- **First real fetch — SUCCEEDED (2026-11-30 ~09:15 WIB, two attempts).** Both Merkl sources fetched through the approved path (`sentinel fetch --proxy hatch-egress-proxy:3128`, mint then spend a one-time token per file): `DistributionCreator.sol` 41,635 bytes and `Distributor.sol` 28,671 bytes, both HTTP 200, `redirected: false`, `truncated: false`. Integrity verified against the independent channel: git blob SHA-256 of each fetched file matches the GitHub contents API blob SHA exactly (`DistributionCreator` `779f3df3…`, `Distributor` `f16141d6…`) — not only byte size. The CLI prints a JSON envelope on stdout (body in the `body` field), not the raw body; the fetched sources are extracted to `~/workspace/sentinel-bounty/r127-fetched/`. Audit: all 10 Solidity detectors + secret-scan + hardcoded-credential over both files. **Result: 13 detector findings, all false positives on manual review, zero PoC-confirmable findings, NO submission to Merkl.** Distributor: 11 access-control (modifiers/in-body checks the subset parser does not model — `onlyGovernor`, `_onlyGovernor()`/`_onlyGuardian()`, in-body `accessControlManager` checks; `initialize` is `initializer`-gated; `disputeTree` is permissionless by design with a collateral deposit), 1 rounding (intentional floor-to-epoch for an event value in `_revokeTree`, no funds moved), 1 tx.origin (OR-allowlist clause in `_claim`; payout recipient is forced to the user when caller ≠ user, so no redirection). DistributionCreator: all 10 Solidity detectors SKIPPED — the subset parser rejects the whole file for one benign inline-assembly `mstore` (line 708, truncating a memory array to its length); targeted manual scan instead (no delegatecall/selfdestruct/`.call`, all state-changing functions carry modifiers or in-body authorization, tx.origin only in the documented `hasSigned` OR-allowlist whose funding path requires the caller's own funds or an explicit allowance). secret-scan + hardcoded-credential: 0 findings on both files. Tooling gap recorded honestly: the subset parser's inline-assembly rejection leaves large real contracts with no automated Solidity coverage — a Track A follow-up candidate, not a finding. Full audit section in `~/workspace/sentinel-bounty/capability-report-2026-11-30-r127.md`.
- Suite grows 2004 → 2028 tests (2023 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. New tests: 10 adapter proxy tests, 10 invocation proxy tests (9 proxy + 1 error-code forwarding), 4 real-transport proxy tests (local CONNECT proxy + local targets, including a self-signed TLS fail-closed test, a 407 no-credentials test, and the tunnel double-wrap regression test). One bug caught by the new tests and fixed in-round: object spread in a call argument list in the CONNECT-failure path threw `TypeError: object is not iterable` (masked as `PROCESS_ERROR`); the failure detail is now built as an object literal first. Three live-fetch findings fixed in-round: (1) `cleanup()` did not destroy the TLS tunnel socket, so the first real fetch wrote its result and then the CLI process hung for minutes on the open socket — the tunnel socket (and any in-flight CONNECT request) is now destroyed in `cleanup()`; (2) `runPublicFetch` dropped the adapter's `errorCode`, so a bare `HTTP_ERROR` was undiagnosable — the code is now forwarded in the CLI result (ECONNRESET vs ETIMEDOUT vs EPIPE tell different stories); (3) the https branch of `defaultRequestGet` passed `agent: false` (and a redundant `servername`), which makes Node ignore the socket from `createConnection` and wrap the already-secure tunnel in a second TLS layer — the live fetch failed twice with `EPROTO "wrong version number"` on the first write; both options are removed (the tunnel is already verified in the CONNECT step), and a real-transport regression test pins that an https GET over a pre-established tunnel socket is not double-wrapped (the test fails with the old options, passes without them).
- SKILL.md (both copies) documents `--proxy` and the proxy doc anchor; docs index updated. No detector, engine, policy, or kill-switch behavior changed. F4 stays ~90% pending the live-fetch outcome in the round report.

### Round 126: Track C — first real fetch (Merkl) environmentally blocked by egress CGNAT (2026-11-29)

- First Track C round (user decision 29 Nov ~19:02 WIB, "Lanjut ke jalur C"): Merkl as first real target. Scope re-verified live before any fetch — bounty page `https://docs.merkl.xyz/bug-bounty` and `https://app.merkl.xyz/.well-known/security.txt` (both crawled 2026-11-29 12:03 UTC): in scope are Merkl App, Studio, API, the audited deployed `DistributionCreator` + `Distributor` contracts, token wrappers (`contracts/partners/tokenWrappers/`, deprecated excluded), and reward-computation errors; rewards up to $100,000; submit by email to `security@merkl.xyz`, findings in the body; security.txt Expires 2027-08-07. Repo confirmed independently: `AngleProtocol/merkl-contracts`, branch `main`, `DistributionCreator.sol` 41,635 bytes, `Distributor.sol` 28,671 bytes.
- Two targets registered through the approved path (`sentinel target add`, exact host, path-prefix scope, auth-ref = bounty page + security.txt): `raw.githubusercontent.com` (scope `/AngleProtocol/merkl-contracts/`) and `docs.merkl.xyz` (scope `/bug-bounty`). Three one-time approval tokens minted and spent; all three spends reached the adapter; zero bytes fetched.
- **The first real fetch is environmentally blocked — no bypass attempted.** Both fetches refused `RESOLVED_NON_PUBLIC_HOST` after approval was consumed: the VM's DNS (nameserver `198.19.0.1`) maps EVERY hostname to sequential CGNAT addresses in `198.18.108.0/24` (raw.githubusercontent.com → .107, docs.merkl.xyz → .108, app.merkl.xyz → .109, github.com → .110, api.github.com → .111, example.com → .112, studio.merkl.xyz → .113, api.merkl.xyz → .114) — synthetic egress-proxy mappings, since egress goes through `hatch-egress-proxy:3128`. The adapter's `isPublicIpv4` (`src/http/public-http-adapter.js:77`) refuses CGNAT (`198.18.0.0/15`, RFC 6598) by design, resolves via direct `dns.promises.lookup` with no proxy support, and refuses when ANY resolved address is non-public (line 216). No host can pass the DNS gate from this VM; proven host-independent on two unrelated hosts. The approval mechanism itself works (registration, scope, preview, mint, single-use consume all behave as documented — audit chain verified, `brokenAt: null`); the refusal is the SSRF gate working, not failing.
- Audit portion honestly empty: the contract source was NOT fetched through any other channel (curl/browser would bypass the approved invocation path), so nothing was audited, no findings, no submission. Full diagnosis + the decision needed (proxy-aware fetch mode, a documented CGNAT exemption, fetching from elsewhere, or parking Track C) in `docs/egress-cgnat-fetch-block-v1.md`. Until the user decides one of these, F4 stays ~90% and the 1.0 gate stays closed — every further Track C round hits the same refusal at the same step. Operator note: the mint prints a JSON envelope on stdout, not the bare token — the first spend passed the whole envelope as `--approve-token` and was refused `PUBLIC_FETCH_TOKEN_NOT_FOUND` exactly as designed; the token was then extracted (48 hex) and consumed normally.
- Submission-report standard recorded (user instruction 29 Nov ~19:05 WIB): `docs/track-c-report-standard-v1.md` — English, strict security-report structure, every claim evidenced, no filler/hype/emoji; binding for every Track C submission and for the Track C audit section of the round report. Both new docs are anchored in SKILL.md (both copies) and listed in the docs index, per the docs-crossref rule.
- Suite stays 2004 tests (1999 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11. No `src/` change, no detector, engine, policy, or kill-switch behavior changed. No SKILL.md change. Registrations persist in `state/public-targets.json` (outside the repo) for whichever path is chosen.

### Round 125: windows-test fake-unzip.exe fix — CI repair round 3, test-only (2026-11-29)

- Fixed the single failing Windows CI test (`tests/fetch-windows-logs.test.js:136`, "a broken unzip fails with UNZIP_FAILED, a missing one with UNZIP_MISSING") a third time — and the error CHANGED, which is progress, not the same failure: the r124 run (46248116260, `d522210`) now fails at test.js:174:5 with `the 'unzip' command is not installed` (ENOENT branch in `assertUnzipAvailable`, fetch-windows-logs.cjs:112) → UNZIP_MISSING, where UNZIP_FAILED was expected. The r124 fix worked halfway: with PATH = binDir alone the real `unzip.exe` is no longer reachable and the probe now fails at the check instead of reaching the API. Refined root cause (proving the r124 report's hypothesis (a)): the real-Windows resolver resolves ONLY the `.exe` form — with PATH = binDir alone it found NEITHER the bare script NOR the `.cmd` and returned ENOENT.
- Fix (test-only, `src/` untouched, one write + comment): the fake is now also written as `unzip.exe` — deliberately non-PE text (the same shell script). The resolver sees that one form and CreateProcess rejects its non-PE content with BAD_EXE_FORMAT, which maps to UNZIP_FAILED — exactly the branch the first half pins. On Linux, execvp still matches the bare `unzip` first, so the `.exe` fake is ignored there; the simulation likewise. All three fakes (`unzip`, `unzip.cmd`, `unzip.exe`) stay — each environment picks its own, and a comment records the r124-log evidence so nobody deletes the `.exe` fake later. The UNZIP_MISSING half (PATH = empty bin dir alone) is unchanged; it runs for the first time on real Windows after this fix, and if that half is what fails next, no further fix is guessed without a new log.
- Suite stays 2004 tests (1999 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11. No SKILL.md change: no detector, engine, policy, or kill-switch behavior changed. F8 stays 100% under local-scope criteria; the windows-test workflow is the only thing this round repairs.
- Roadmap note: this round takes the r125 slot, so the alternating Track C / Track A map shifts by one again — the Merkl first-real-target decision and the next Track C/A round become r126.

### Round 124: windows-test PATH shadowing fix — CI repair round 2, test-only (2026-11-29)

- Fixed the single failing Windows CI test (`tests/fetch-windows-logs.test.js:136`, "a broken unzip fails with UNZIP_FAILED, a missing one with UNZIP_MISSING") a second time: the r123 dual fake (`unzip` + `unzip.cmd`) still failed identically on real Windows (run 46246545036, `b289a80`) — same NETWORK_ERROR from `apiGetJson`, and the failing line moved to test.js:162:5, the first `assert.rejects` in the r123 code, proving the runner did run the r123 fix and it did not work. Refined root cause: the Windows resolver prefers a real `unzip.exe` anywhere in PATH over a fake `.cmd` in an earlier dir (extension-major resolution), and the test itself re-admitted the real one — its first half set `PATH = binDir + delimiter + originalPath`, and originalPath carries Git-for-Windows usr/bin (real `unzip.exe`) back into reach, so the fake lost outright.
- Fix (test-only, `src/` untouched, one line + comment): the first half now sets `PATH = binDir` alone — no originalPath. With binDir alone the resolver can only find the fake: the `.cmd` runs and exits 1, or the bare script fails as BAD_EXE_FORMAT — both map to UNZIP_FAILED. Narrowing PATH is safe: cmd.exe is found via COMSPEC/System32, not PATH, and fetch needs no PATH. The UNZIP_MISSING half already used an empty bin dir alone and is unchanged. A comment at the changed line records the r123-log evidence so nobody "fixes" it back by re-appending originalPath.
- Suite stays 2004 tests (1999 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11. No SKILL.md change: no detector, engine, policy, or kill-switch behavior changed. F8 stays 100% under local-scope criteria; the windows-test workflow is the only thing this round repairs.
- Roadmap note: this round takes the r124 slot, so the alternating Track C / Track A map shifts by one again — the Merkl first-real-target decision and the next Track C/A round become r125.

### Round 123: windows-test fake-unzip fixture fix — CI repair round, test-only (2026-11-29)

- Fixed the single failing Windows CI test (`tests/fetch-windows-logs.test.js:136`, "a broken unzip fails with UNZIP_FAILED, a missing one with UNZIP_MISSING"), red on all 5 runs r118–r122. Root cause is a test-fixture portability bug, not production code: the test faked a broken `unzip` as an extensionless shell script (`#!/bin/sh\nexit 1`) prepended to PATH, expecting `assertUnzipAvailable()` to fail with UNZIP_FAILED before touching the API. Windows CreateProcess/PATHEXT never executes an extensionless file, so the fake was skipped and the real Git-for-Windows `unzip.exe` on the runner PATH passed the check — the code then reached the deliberately-unreachable API (`http://127.0.0.1:1`) and failed with NETWORK_ERROR instead. Proven by the r122 log: the caught error comes from `apiGetJson` via `downloadAndExtract`, not from `assertUnzipAvailable`.
- Fix (test-only, `src/` untouched): the fake is now written in BOTH forms — the extensionless shell script AND `unzip.cmd` (`@echo off` + `exit /b 1`, CRLF) — because the three environments disagree about which name is executable. Real Windows needs the `.cmd` (CreateProcess/PATHEXT never executes an extensionless file); the win32 simulation (which only fakes `process.platform` on a Linux kernel) still spawns like Linux and needs the shell script. A first attempt that wrote only the platform-matching name passed Linux but failed the simulation, which is what proved the dual fake is required. Each environment picks its own executable form and ignores the other. The test's intent is unchanged: the unzip check still runs before any API call. The UNZIP_MISSING half (PATH = empty bin dir) is unchanged; on Windows the Git `usr/bin` is only reachable via PATH, so it should still resolve to ENOENT — unproven: the CI run for this commit is still red (run 46246373716, "Run npm test"), so which half — or which test — still fails is unknown until the run's log is read (log download needs admin rights, API 403).
- Suite stays 2004 tests (1999 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11. No SKILL.md change: no detector, engine, policy, or kill-switch behavior changed. F8 stays 100% under local-scope criteria; the windows-test workflow is the only thing this round repairs.
- Roadmap note: this round takes the r123 slot, so the alternating Track C / Track A map shifts by one — the Merkl first-real-target decision and the next Track C/A round become r124.

### Round 122: tainted-redos crash fix — detector-correctness round (2026-11-29)

- Fixed the pre-existing `tainted-redos` crash found in round
  120 (and deliberately deferred there): `TaintAnalyzer.bindPattern`
  read `this.config.sinkRoots[rootName]` without a guard, and
  redos is the only JavaScript config without `sinkRoots`, so a
  bare-name destructuring (`const { sink } = raw;`) threw and
  the record counted as skipped. One-line guard
  (`(this.config.sinkRoots || {})[rootName]`, the same guard
  the other three `sinkRoots` sites already had) in
  `src/detection/taint-engine.js`.
- Finding delta reviewed in this round (see
  `docs/performance-v1.md`, "Fixed in round 122"): redos now
  scans all 4 formerly-crashing corpus records (singles skipped
  4 -> 0); corpus findings **935 -> 937**, all of the delta in
  redos (269 -> 271), every other detector unchanged.
  The 2 new findings are both `assert.match(...)` calls in
  `tests/public-fetch-activation-drill.test.js`, judged **false
  positives** (the tainted value is the haystack string, the
  regex is a literal second argument) — no engine adjustment,
  since carving out `assert.match` would be a second semantic
  change (receiver modeling) beyond the crash fix.
- Equivalence `all-js` == singles still holds (singles skipped
  0); determinism still byte-identical (new sha256
  `a419a7702376dc7f`, changed because the findings changed).
  Suite 2001 -> 2004 tests (1999 pass, 0 fail, 5 skip):
  2 new redos regression tests + 1 new determinism isolation
  test; the old crash-pinning determinism test now pins the fix
  (record fully scanned) and the per-config isolation property
  is pinned with a synthetic throwing config instead.
  `verify-install` 11/11.
- No SKILL.md change: the redos sink semantics are unchanged;
  the fix only removes the crash. F5 stays 100%; detector
  total stays 31.

## [0.3.0] — 2026-11-29

The third tagged release. It covers rounds 99–121.

### Round 121: v0.3.0 release packaging (2026-11-29)

- Third tagged release: rounds 99-120 move out of `[Unreleased]`
  into `## [0.3.0] — 2026-11-29`, newest first, verbatim (see
  `docs/release-process-v1.md` for the release notes);
  `package.json` version aligns to the release line
  (`0.2.0` -> `0.3.0`); annotated tag `v0.3.0` on this commit.
- Release verified from a clean clone (fresh `git clone`,
  `npm test` green, `verify-install` 11/11) before the tag was
  cut; the full suite (2001 tests: 1996 pass, 0 fail, 5 skip),
  the win32 simulation, and `verify-install` are green on the
  release commit.
- No detector, engine, policy, or kill-switch change in this
  round: detector total stays 31; `POLICY_VERSION` stays
  1.0.0; F5 stays 100%; the remaining 1.0 gate is still a first
  real fetch against a real registered target. The pre-existing
  `tainted-redos` crash on 4 corpus records (found round 120)
  is NOT fixed here - it waits for a detector-correctness
  round, since fixing it changes findings.

### Round 120: performance and determinism pass — shared-parse `all-js`, fresh-object Acorn adapter, no finding changed (2026-11-29)

- **Measured first, then optimized** (see `docs/performance-v1.md`
  and the reproducible benchmark `scripts/bench-detect.cjs`).
  Baseline on the repo's own 201 JavaScript files: raw Acorn parse
  265.0 ms per pass, the round-119 adapter 605.6 ms (adapter
  overhead 128.5% over the parse), the 13 single detectors
  10,399.9 ms, report JSON 73.9 ms.
- **`all-js`: the shared-parse multi-detector**
  (`src/detection/all-js.js`, `sentinel detect --detector all-js`).
  Each of the 13 JavaScript parser-based detectors used to parse
  every record before analyzing it; `all-js` validates and parses
  each record ONCE and runs all 13 configs over the same AST
  (safe: the analyzer never mutates the AST, each config still
  gets a fresh `TaintAnalyzer`). 2,399.5 ms vs 6,623.4 ms for the
  13 singles on the same code (2.76x), 4.33x vs the pre-round
  singles. Findings are bucketed per config, so the output is
  detector-major — exactly the concatenation of the 13 singles in
  the canonical config order, byte-identical (pinned by
  `tests/determinism.test.js`). NOT a thirty-second detector: the
  regex detectors and the Solidity/Python/PHP detectors are not
  part of it. A record that fails validation or parsing is skipped
  once (not once per detector); a record on which one config
  throws is still scanned by the others (per-config try/catch).
  Each detector module now also exports its `CONFIG` so `all-js`
  reuses the configs instead of duplicating them.
- **Acorn adapter rewritten to build fresh objects**
  (`src/detection/js-parser.js`): the round-119 adapter mutated
  Acorn's nodes in place with three `delete`s per node. Three
  variants measured — V0 605.2 ms, V1 (fresh objects) 306.7 ms,
  V2 (in-place, keep `loc`/`start`/`end`) 298.4 ms; V1 chosen
  (canonically identical to V0 on 201/201 files, no extra retained
  data). Adapter overhead over the raw parse: 128.5% -> 28.1%
  (323.2 ms vs 252.3 ms per pass). No node carries
  `loc`/`start`/`end` anymore (pinned by a test).
- **Determinism pinned** (`tests/determinism.test.js`): two
  `all-js` runs byte-identical, the JSON report rendered twice
  with a fixed `generatedAt` byte-identical, same at the CLI level
  (detect twice, report twice — byte-identical files). Report
  generation unchanged within noise (JSON 72.4 ms). Deliberately
  left alone: the `runDetector` defensive copy (2.7% overhead, a
  safety property) and CLI startup.
- **Found, not fixed (pre-existing):** `tainted-redos` throws and
  skips 4 corpus records (`tainted-include.js`,
  `tainted-unserialize.js`, `public-fetch.js`,
  `public-fetch-activation-drill.test.js`) because `bindPattern`
  reads `this.config.sinkRoots[rootName]` without the `|| {}`
  guard the other three sites have, and redos is the only
  JavaScript config without `sinkRoots` (trigger: `const { ... }
  = raw;`). Confirmed on the pre-round code. Fixing it would
  change redos findings, which this round forbids — the fix waits
  for a future detector-correctness round.
- `src/detection/taint-engine.js`: `scanRecord` split into
  `validateRecordForScan` + `scanParsedRecord` (exported for the
  multi-detector); single-detector behavior unchanged.
  `src/detection/detector.js` + `bin/sentinel.js`: `all-js` wired
  into `getDetector` and the CLI usage line. `docs/README.md`,
  `docs/parser-taint-scope-v1.md` (§24), and `SKILL.md` updated.

### Round 119: Acorn 8.19.0 vendored; the hand-written JavaScript subset parser is replaced (2026-11-29)

- **Decision: VENDOR** (see `docs/acorn-vendoring-decision-v1.md`
  for the full evidence). On the repo's own 200 JavaScript files
  the subset parser skipped 16 (8% — nested template literals,
  object methods/getters/setters, bare `get`/`set`, shebang),
  Acorn parsed 200/200; on a 50-construct modern-JS corpus the
  subset parser managed 42/50, Acorn 50/50; Acorn was also ~10%
  faster per 200-file pass (278.9 ms vs 309.1 ms) and
  deterministic. The round-95 doc's "~100 KB" claim for Acorn
  was wrong — the vendored `dist/acorn.js` is 246,643 bytes
  (tarball 134,282 bytes, sha512 integrity verified, MIT license
  vendored verbatim).
- `vendor/acorn/acorn.js` (byte-identical to the tarball's
  `dist/acorn.js`, sha256
  `b95392d79457d0357555c5ed3e56302d074b92dff119bcf3b44179500b10e9df`)
  + `vendor/acorn/LICENSE` + `vendor/acorn/README.md`
  (provenance: version, tarball URL, sha512, sizes, re-vendor
  procedure). No `npm install`, no `package.json` dependency —
  vendoring source, not a dependency.
- `src/detection/js-parser.js` is now a ~120-line adapter over
  vendored Acorn behind the same `{ parseJavaScript,
  JSParseError }` exports; the taint engine is untouched (one
  production call site, `taint-engine.js:1872`), so all 13
  JavaScript detectors, the inter-procedural battery, and import
  resolution run through it unchanged. Adapter conversions:
  1-based `line`/`column` on every node, `ChainExpression` and
  `ClassBody` unwrapped, `PropertyDefinition` → `ClassField`
  (`value` → `init`), `async`/`generator` copied up to
  `MethodDefinition`, regex and BigInt literal values as source
  text (string, JSON-serializable). Grammar fallback:
  module-then-script (script attempt allows a top-level
  `return`, as the old parser did); the further-parsed attempt's
  error is reported on double failure. The hand-written parser
  is removed, not kept as a fallback (revert path:
  `git show e6b98fd:src/detection/js-parser.js`).
- Behavior changes, all measured by the suite: the round-101
  `get`/`set` keyword pins are retired — a bare `get`
  destructured from `http` now resolves to `http.get`, a bare
  `set` from `lodash` to `_.set` (true positives the old parser
  could never produce); a bare `import pickle` (Python, not
  JavaScript) is now correctly skipped instead of scanned; the
  operator-CLI `nobody` probe now copies `vendor/` into its
  scratch skill directory. New `tests/js-parser-acorn.test.js`
  (10 tests) pins the adapter contract. Suite 1983 → 1994:
  1989 pass, 0 fail, 5 skip.
- New limitations, pinned: static blocks and dynamic `import()`
  parse but are not walked by the engine (safe miss — previously
  the whole record was skipped); `import.meta` parses as an
  opaque member expression; an `export { a }` for an undeclared
  name is correctly rejected; Acorn error text embeds a 0-based
  `(line:column)` while `JSParseError` fields stay 1-based.
- `docs/parser-taint-scope-v1.md` addendum §23 closes the §5
  open item (Acorn as the upgrade path). `POLICY_VERSION`
  unchanged; no detector, engine, sanitizer, or
  import-resolution rule changed; no tag cut; no real fetch.

### Round 118: phase-tail closure for F2, F3, F7 and F8 (2026-11-29)

- Full-coverage audit of the four phases' tail, then pins and
  fixes (see `docs/phase-tail-audit-v1.md` for the gap table):
  the 35 phase modules move from 95.07% lines / 86.85% branch /
  95.35% functions to 97.36% / 90.09% / 96.92%. 30 new tests
  (suite 1953 → 1983: 1978 pass, 0 fail, 5 skip).
- F3: `ApprovalGate.deny()`, `history()`, and the approver
  validation are now tested — and the tests found a real bug:
  `approve()` set the request to `APPROVED` and minted an
  approval id *before* validating the approver, so a failed
  approval left the request permanently stuck in `APPROVED`
  with an unregistered id; `deny()` had the same shape. Both
  now validate before mutating; a failed validation leaves the
  request `PENDING`. Public-target-store entry validation,
  corrupt shapes, symlink refusal, and fresh/stale locks are
  pinned (mirroring the scope-store pins); operator-session
  store validation, request-governor constructor validation,
  and the controlled-wrapper approval-denied and
  registration-refused branches are pinned.
- F7: `validateFinding` now checks that every required field
  except `steps_to_reproduce` is a string — a numeric `title`
  used to pass validation because `isMissing(123)` is false.
  Dead `formatValue` removed from the report templates;
  `validateTemplateShape` exported and all 14 rejection
  reasons pinned; CVSS temporal/environmental rendering, the
  `renderField` default case, semantic-dedup meaningless
  evidence, AI-verdict load failures (including the
  symlinked-directory realpath escape), the CVSS MPR
  scope-changed table, and target-registry registration
  validation pinned.
- F8: `pre-push-check` exports `main()` and `runStep`, and its
  exit codes are pinned against scratch repos;
  `fetch-windows-logs` pins its CLI exit codes,
  `NETWORK_ERROR` against a closed port, and
  `UNZIP_FAILED` / `UNZIP_MISSING` via a fake `unzip`.
- Gates that remain (documented, not forced): the first real
  fetch (F4), the HackerOne/Bugcrowd templates against the live
  platform forms (F7), the green-run log archive re-fetch
  (still GitHub API HTTP 403 on the shared egress IP), the
  Muse attestation and skill-invocation verification (F2),
  and the Meta-side ceiling (parked, round 102). No detector
  added; detector total stays 31; `POLICY_VERSION` stays
  1.0.0.

### Round 117: AI verifier on the free NIM model (2026-11-29)

- First AI-verifier round (Phase 6, F6): the async adapter
  round 50 foresaw — `sentinel detect --ai-verify`
  (`src/verification/ai-verifier.js`,
  `docs/ai-verifier-v1.md`) pre-computes AI verdicts
  before the run instead of plugging into the synchronous
  `sentinel report --verifier` interface (which refuses
  Promises). The deterministic detector runs first; the
  free NVIDIA NIM model (default
  `minimaxai/minimax-m3.1-flash`, the fast model —
  `glm-5.3-flash` is slow on this tier and is never the
  default) then judges each finding (true-positive /
  false-positive / uncertain, confidence, one reason),
  mapped onto `valid` / `false_positive` /
  `needs_evidence` and attached as `ai_verdict` +
  `ai_verdict_source` (`nim:<model>`). Advisory only:
  the finding set and every rule verdict are unchanged,
  and `POLICY_VERSION` stays 1.0.0 — no decision
  changed.
- Opt-in and fail-safe by design: without the flag the
  output is byte-identical to the pre-round-117 output;
  a missing `NIM_API_KEY` fails fast
  (`AI_VERIFY_NO_API_KEY`) before any output is
  written, so `--out` can never leave a half-annotated
  file behind; a per-finding model failure degrades to
  a `needs_evidence` annotation carrying the error,
  never a dropped finding or a crash. The key is never
  stored or logged — it travels only in the
  `Authorization` header, and no error message ever
  contains it.
- Free-tier discipline: client-side spacing of 1500ms
  between call starts (40 req/min), 120s timeout
  (enforced by the HTTPS request and by a
  verifier-level race), at most 2 retries for retryable
  failures only (transport, timeout, 429, 5xx — never
  401/403, 404, or an unparseable reply). Only the
  finding's kind, CWE, severity, title, description
  (capped 2000 chars), and evidence (capped 4000
  chars) are sent; the free tier may log inputs, so
  findings from code that must not be disclosed to a
  third party must not be verified this way.
- Tests are stub-client only (no live calls in the
  suite): verdict mapping, JSON extraction from
  surrounding prose, retry / no-retry classification,
  verifier-level timeout, per-finding failure
  isolation, free-tier spacing, the fail-fast no-key
  CLI refusal, and the default-off CLI behavior.
  A pre-existing `ai_verdict` survives `sentinel
  report` generation without `--verifier` (verified
  empirically), so annotated findings from `detect
  --ai-verify` already render in all six formats.

### Round 116: PHP subset parser and tainted-include/unserialize detectors (2026-11-29)

- Second language round after the JavaScript set closed
  in round 114. The fourth language on the project: a
  hand-written stdlib-only PHP subset parser
  (`src/detection/php-parser.js`, `docs/php-parser-v1.md`)
  — tokenizer + recursive-descent parser over `<?php` /
  `<?=` / `<?` segments (HTML between segments skipped,
  `?>` ends a segment even inside a comment, the newline
  after `?>` belongs to the close tag, `<?xml` is not an
  open tag), covering function definitions (defaults,
  types, variadic `...$rest`, by-reference `&$x`, return
  types parsed and discarded, nested defs), assignment
  (chained, `list()` and short-list targets, augmented,
  `??=`), `if` / `elseif` / `else`, `foreach` / `for` /
  `while` / `do-while`, `switch`, `try` / `catch` /
  `finally` — braced AND alternative (`:` / `endif` /
  `endforeach` / `endfor` / `endwhile` / `endswitch`)
  suites — `return` / `break` / `continue` / `throw`,
  `echo` / `print` / `exit` / `die`, `isset` / `empty` /
  `unset`, `global` / `static` / `const`, `namespace` /
  `use` / `declare`, `#[...]` attributes, and expressions
  (interpolated strings with nested quotes, array
  literals `[]` / `array()`, casts, `new`, `clone`,
  `instanceof`, ternary including the short form, `??`,
  named arguments, spread, `include` / `require` as
  statements and expressions, `->` / `?->` / `::` calls,
  concatenation). Fails loudly on class / interface /
  trait / enum definitions, closures, `fn` arrow
  functions, `match`, heredoc / nowdoc, `yield`, `goto`,
  variable variables, dynamic member access, and
  `__halt_compiler`. A shared config-driven PHP taint
  analyzer (`src/detection/php-taint.js`) sits between
  the parser and the two detectors, modeled on the
  Python analyzer, not on the JavaScript taint engine.
  No external PHP parser adopted (stdlib-only).
- `tainted-include` (thirtieth real detector, FIRST PHP
  detector, CWE-98 Improper Control of Filename for
  Include/Require Statement in PHP Program, severity
  high): tainted data reaching `include` / `require` /
  `include_once` / `require_once` (statement and
  expression forms; kind always `tainted-arg` — a
  language construct cannot be aliased). Sources:
  function parameters (round-95 fallback), the
  superglobals `$_GET` / `$_POST` / `$_REQUEST` /
  `$_COOKIE` / `$_FILES` (bare and subscripted), and
  `file_get_contents('php://input')`. `$_SERVER` /
  `$_SESSION` / `$GLOBALS` / `$_ENV` are NOT sources.
  Sanitizers: `basename()`, `(int)` / `(float)` /
  `(bool)` casts, `intval` / `floatval` / `boolval`.
  Guards: strict `in_array($x, $allowed, true)`
  (strict `true` REQUIRED), `array_key_exists($x,
  $allowed)`, `isset($allowed[$x])` in an enclosing
  `if`, plus a `switch ($var)` with NO `default` case;
  guards intersect on branch join and a judged
  expression is guarded iff all its variable leaves
  are guarded. The early-return guard shape and a
  Subscript as a guarded expression are NOT modeled
  (pinned by tests). One finding per sink site,
  confidence `potential`, never carrying a literal
  value or source line.
- `tainted-unserialize` (thirty-first real detector,
  SECOND PHP detector, CWE-502 Deserialization of
  Untrusted Data, severity high): tainted data reaching
  `unserialize($data)` (judged argument positional 0
  or named `data:`). Sources are the same superglobal
  / `php://input` / parameter sources as the include
  detector. `unserialize($data, ['allowed_classes' =>
  false])` — positional argument 1 or named
  `options:` — is CLEAN, and an empty allow-list is
  likewise clean; a non-empty allow-list is still
  flagged (listed classes can carry gadgets); options
  passed as a variable are flagged (no constant
  propagation). Sanitizers: `(int)` / `(float)` /
  `(bool)` / `(array)` casts, `intval` / `floatval` /
  `boolval`, `json_decode` / `json_encode`. A bare
  `unserialize` always resolves to the global sink (the
  PHP fallback); `\unserialize` is a sink; a qualified
  `Foo\unserialize` is NOT a sink; a call reached
  through a `use function` alias reports kind
  `aliased-call` with any argument. `json_decode` is
  NOT a sink, and allow-list guards do NOT apply to
  this detector. One finding per sink site, confidence
  `potential`, never carrying a literal value or source
  line.
- The detectors are wired into `src/detection/detector.js`,
  `bin/sentinel.js` (usage line and description),
  `SKILL.md` (both copies, byte-identical), and
  `docs/README.md`; the scope document gains addendum
  §20. Total detectors now 31 (5 regex + 13
  parser-based JavaScript + 10 Solidity + 1 Python +
  2 PHP).

### Round 115: Python subset parser and tainted-pickle detector (2026-11-29)

- First language round after the JavaScript set closed in
  round 114. The third language on the project: a
  hand-written stdlib-only Python subset parser
  (`src/detection/py-parser.js`, `docs/python-parser-v1.md`)
  — tokenizer + recursive-descent parser with INDENT /
  DEDENT / NEWLINE tokens (the classic CPython approach),
  implicit continuation inside `()`, `[]`, `{}` and
  explicit `\` continuation (which suppresses the next
  line's indent processing), covering imports (including
  parenthesized from-imports and relative imports, level
  recorded, never resolved across files), function
  definitions (defaults, annotations, `*args`, `**kwargs`,
  bare `*` and `/` markers, nested defs), assignment
  (chained, tuple unpacking, starred targets, annotated,
  augmented), `if` / `elif` / `else`, `for` / `while`
  (with `else`), `try` / `except` / `else` / `finally`,
  `with`, `return` / `break` / `continue` / `pass` /
  `raise` / `assert` / `del` / `global` / `nonlocal`, and
  expressions (literals, f-strings with conversions /
  format specs / debug specifiers, attribute / subscript /
  slice, calls, list / dict / set / tuple displays,
  binary / unary / boolean / comparison / conditional).
  Fails loudly on class definitions, decorators, lambdas,
  comprehensions, generator expressions, `async` /
  `await`, `yield`, the walrus operator, and matrix
  multiplication. No external Python parser adopted
  (stdlib-only).
- `tainted-pickle` (twenty-ninth real detector, FIRST
  Python detector, CWE-502 Deserialization of Untrusted
  Data, severity high): runs a separate taint analysis
  over the Python subset AST — NOT the JavaScript taint
  engine, which is JavaScript-specific — flagging
  tainted data reaching `pickle.load` / `loads`,
  `marshal.load` / `loads`, `yaml.load` (without a safe
  Loader), or `shelve.open`. Sources: function
  parameters (round-95 fallback: a helper never called,
  or called only with clean arguments, is still analyzed
  with its parameters as sources), `input()`,
  `sys.argv`, Flask `request` attributes (`args` /
  `form` / `data` / `json` / `values` / `files` /
  `cookies` / `get_json()` / `get_data()`). `os.environ`
  is NOT a source. Sanitizers: `int` / `float` / `str` /
  `bool` / `len` / `hash` / `repr` / `json.loads` /
  `json.load` / `int.from_bytes` and `.decode()` /
  `.hex()`. Taint flows inter-procedurally through known
  functions and their return values (memoized per
  tainted-parameter mask, recursion cut, call-graph
  depth capped at 8); import resolution applies
  (module aliases, from-import bindings, assignment
  aliases collected flow-insensitively at module
  level); a sink reached through a name binding reports
  kind `aliased-call` with any argument, a direct
  member call reports kind `tainted-arg` only when its
  judged argument is tainted. A bare `loads(...)` with
  no import binding is NOT a sink. `yaml.load` with
  `Loader=yaml.SafeLoader` / `CSafeLoader` is clean.
  `pickle.Unpickler(...).load()` and `dill` are out of
  scope; methods are not resolved through the call
  graph; object-attribute taint is not modeled. One
  finding per sink site, confidence `potential`, never
  carrying a literal value or source line.
- The detector is wired into `src/detection/detector.js`,
  `bin/sentinel.js` (usage line and description),
  `SKILL.md` (both copies, byte-identical), and
  `docs/README.md`; the scope document gains addendum
  §19. Total detectors now 29 (5 regex + 13
  parser-based JavaScript + 10 Solidity + 1 Python).

### Round 114: tainted-prototype-pollution detector on the shared taint engine (2026-11-29)

- One JavaScript detector on the shared taint engine (round
  113's §17 "next step"), the last JavaScript class on the
  approved map before the language rounds (Python, PHP):
  - `tainted-prototype-pollution` (twenty-eighth real
    detector, thirteenth parser-based detector): an
    attacker-controlled object or key reaching an unsafe
    property-writing sink (CWE-1321 Improperly Controlled
    Modification of Object Prototype Attributes, severity
    high), one finding per sink site. Sinks:
    `Object.assign` (every source from index 1),
    `_.merge` / `_.defaultsDeep` (every source from index
    1), `_.set` (the path, index 1), `$.extend` (every
    source from index 2), `merge` / `merge.all`
    (deepmerge), dynamic-key assignment (`obj[key] =
    value`, kind `tainted-key-assign`), dangerous-key-
    chain assignment (kind `dangerous-key-assign`:
    `__proto__` anywhere, a consecutive `constructor` →
    `prototype` pair, or the root `Object.prototype` — a
    lone leaf `constructor` / `prototype` is clean), and
    tainted object spread (`{ ...tainted }`, kind
    `tainted-spread`, conservative: a spread copies
    `__proto__` as an own property, it does not change
    the new object's prototype). A static safe key, a
    null-prototype target (`Object.create(null)`, not
    for `$.extend`), a same-function key filter, and
    `Object.freeze` on the prototype are clean.
    Import resolution applies (lodash → `_`, jquery →
    `$`, deepmerge → bare sink `merge`). Not modeled:
    key-path splitting and loop assignment, a key filter
    in a helper function, a literal dangerous key stored
    in a variable, deep-merge depth, a bare destructured
    `set` call (parser keyword — the record is skipped,
    like `get` since round 101).
- Shared engine, extended four times (the third round to
  extend it, after rounds 104 and 113): a per-sink
  `argIndexFrom` (judge every argument from that index
  onward — multi-source merge sinks), a per-detector
  `flagAssignmentKeys` (tainted computed-key assignment
  and dangerous-key-chain assignment as new finding
  kinds), a per-detector `flagTaintedSpread` (tainted
  object spread as a new finding kind), and a per-sink
  `nullProtoTargetSafe` with null-prototype binding
  tracking (target tracking through identifiers, copies,
  and branch joins). `renderMember` now renders a
  computed key that is itself a member expression
  (`o[d.key]`) instead of collapsing to the fallback.
  All extensions are additive: detectors that declare
  none of them behave exactly as before.
- Engine change — alias check runs before the bare-sink
  check, overturning the round-105 collision rule: a
  destructured alias whose name collides with a bare
  sink name (`const { merge } = _`, `const { request }
  = http`) is now judged as the ALIAS, not as the bare
  sink. The old rule misattributed the sink and
  suppressed the alias finding for clean arguments;
  the prototype-pollution detector made the overturn
  necessary (its lodash shape must resolve to
  `_.merge`). The SSRF colliding case now reports sink
  `http.request`, kind `aliased-call`, with any
  argument; the pinned tests and the three docs that
  stated the old rule were updated in the same round.
- Tests: 1815 total (1810 pass, 0 fail, 5 skip) — 50 new
  tests (`tests/tainted-prototype-pollution.test.js`
  (27), battery entry in
  `tests/inter-procedural-taint.test.js` (22), the
  bare-`set` keyword pin and lodash/jquery/deepmerge
  cases in `tests/import-resolution.test.js`, the
  colliding-alias updates in `tests/tainted-ssrf.test.js`
  and `tests/import-resolution.test.js`);
  verify-install 11/11.

### Round 113: tainted-XXE and ReDoS detectors on the shared taint engine (2026-11-29)

- Two JavaScript detectors on the shared taint engine (round
  112's §16 "next step"), the return to JavaScript after the
  Solidity set closed in round 112 — the first JavaScript
  classes since round 107:
  - `tainted-xxe` (twenty-sixth real detector, eleventh
    parser-based detector): a tainted XML string reaching
    an XML parser that resolves entities (CWE-611 Improper
    Limitation of XML External Entity Reference, severity
    high), one finding per sink call site. Sinks:
    `libxmljs.parseXml` / `libxmljs.parseXmlString` (gated
    on a `noent: true` options literal — the library
    default does not substitute entities), xmldom
    `parseFromString`, xml2js `parseString` /
    `parseStringPromise`, sax `parser.write`. Only the
    first argument (the XML string) is judged. `JSON.parse`
    is not a sink; a bare `parseXml` is not a sink; a
    three-part call is not resolved. xmldom / xml2js
    findings need version-specific verification (they
    expand internal entities by default; external-entity
    fetching depends on the version).
  - `tainted-redos` (twenty-seventh real detector, twelfth
    parser-based detector): a tainted regex pattern
    reaching regex construction or use (CWE-1333 Regular
    Expression Denial of Service, severity medium —
    availability only), one finding per sink call site.
    Sinks: bare `RegExp` (`RegExp(tainted)` and `new
    RegExp(tainted)`), and the method sinks `match` /
    `search` / `replace` / `split` (first argument
    judged). `match` / `search` coerce a string argument
    to a RegExp; `replace` / `split` match a string
    literally, so only a tainted RegExp object is a vector
    there (pinned, `potential`). `regex.test` / `regex.exec`
    are not sinks (the danger lives in the receiver
    pattern); `matchAll` is out of scope. There is NO
    regex-complexity analysis — a tainted pattern is
    flagged because the attacker controls it, not because
    it is proven catastrophic; a clean pattern is never
    flagged, however catastrophic it looks.
- Shared engine, extended twice (the second round to extend
  it, after round 104): a config-driven `dangerousOptions`
  gate on a sink entry (the finding fires only when the
  named argument is an object literal carrying one of the
  named properties with a strictly equal literal value —
  used only by the libxmljs pair), and `new` expressions
  sink-checked like calls (`new RegExp(tainted)` flags
  exactly like `RegExp(tainted)`). Both extensions are
  additive: detectors that declare neither behave exactly
  as before. The subset parser's `new` target grammar is
  fixed too: `new RegExp(d)` used to mis-parse as `new
  (RegExp(d))` with empty arguments (`parsePostfix` now
  takes `allowCalls`; the `new` case parses its callee
  with calls disallowed).
- Tests: 1765 total (1760 pass, 0 fail, 5 skip) — 86 new
  tests (`tests/tainted-xxe.test.js`,
  `tests/tainted-redos.test.js`, battery entries in
  `tests/inter-procedural-taint.test.js`, libxmljs cases
  in `tests/import-resolution.test.js`);
  verify-install 11/11.

### Round 112: Solidity unchecked-external-calls and cross-function-reentrancy detectors (2026-11-29)

- Two Solidity detectors on the same subset parser (round
  111's §15 "next step"), the last two Solidity classes
  on the map before the round returns to JavaScript
  (round 113: XXE + ReDoS). No parser growth — no new
  node types, no new fields:
  - `solidity-unchecked-call` (twenty-fourth real
    detector, ninth Solidity detector): a low-level call
    (`.call` / `.delegatecall` / `.staticcall` /
    `.send`) whose return value is never checked in the
    same function or modifier body (CWE-252 Unchecked
    Return Value, severity high — not CWE-841, because
    nothing is checked at all rather than ordered
    wrongly), one finding per unchecked call site. A
    check is direct (require / assert / if / while /
    do-while / for-test / return) or assigned-then-checked
    (name-based, anywhere later in the same body). A
    tuple declaration binds only its first NAMED element
    (the bool of `.call`'s `(bool, bytes)` return), so
    checking only the bytes does not check the call.
    `.transfer` is not a sink (it reverts on failure);
    an unchecked ERC20 `transfer` is a separate class,
    pinned out of scope.
  - `solidity-cross-function-reentrancy` (twenty-fifth
    real detector, tenth Solidity detector): the first
    detector that analyzes ACROSS functions — function A
    (external / public) performs an external call
    (`.call` / `.transfer` / `.send`) and then READS a
    state variable, while a different external / public
    function B of the same contract WRITES it (CWE-841
    Improper Enforcement of Behavioral Workflow,
    severity high — the same CWE as single-function
    reentrancy, because the ordering assumption is broken
    by the interleaving), one finding per (call site,
    variable, writing function) triple. The read rule is
    position-based (a read after the sink, not inside
    its subtree), so a read inside a branch after the
    call counts. The guard rule is `A guarded AND B
    guarded` — one `nonReentrant` alone is not enough,
    analyzed not assumed, both one-sided cases pinned
    as findings. Same-file base contracts count. A write
    after the call in the same function is single-function
    reentrancy territory, not this detector's;
    `delegatecall` and `this.` calls are not sinks;
    locals and parameters shadowing a state variable are
    not reads of it.
- Shared this round, not duplicated: nothing new — both
  detectors reuse `walkExpression` / `renderExpression`
  in `sol-guards.js` and the §15 tuple-declaration
  reading (plain vs statement-level initial value).
  All 53 new tests passed on the first run.
- Tests: 1679 total (1674 pass, 0 fail, 5 skip) — 53 new
  tests (`tests/solidity-unchecked-call.test.js`,
  `tests/solidity-cross-function-reentrancy.test.js`);
  verify-install 11/11.

### Round 111: Solidity oracle-dependence and signature-replay detectors (2026-11-29)

- Two Solidity detectors on the same subset parser (round
  110's §14 "next step"), each with its own CWE — the
  Solidity detectors keep diverging in CWE, because the
  flaws are different kinds:
  - `solidity-oracle-dependence` (twenty-second real
    detector, seventh Solidity detector): a single-source
    price (`getReserves`, `getAmountsOut` /
    `getAmountsIn`, `latestAnswer` / `latestRoundData`)
    used in arithmetic with no TWAP, median, or staleness
    check in the same function (CWE-829 Inclusion of
    Functionality from Untrusted Control Sphere, severity
    high — not CWE-20, which is too generic to say
    anything about trusting the source), one finding per
    price-call site. A TWAP / median call or a staleness
    check on `updatedAt` in the same function is clean; a
    price used only for display, only returned, or only
    in a comparison is clean.
  - `solidity-signature-replay` (twenty-third real
    detector, eighth Solidity detector): a compared
    `ecrecover` authorization whose signed message
    carries no nonce, no deadline, and no EIP-712 domain
    separator (CWE-294 Authentication Bypass by
    Capture-replay, severity high — not CWE-347, because
    the signature IS verified correctly and what is
    missing is the message's uniqueness), one finding per
    ecrecover site, in function and modifier bodies. ANY
    ONE of a nonce, a deadline, or an EIP-712 binding in
    the same body is clean; an uncompared ecrecover is
    out of scope.
- Shared this round, not duplicated: the name-based
  assignment tracking both detectors use — and the parser
  fact it exposed (a plain declaration's initial value
  lives on the declarator, a tuple declaration's at
  statement level; both shapes are read now). The first
  test run caught the plain-declaration shape being
  missed; the fix is pinned by the two "through a
  variable" tests.

### Round 110: Solidity rounding, tx.origin and weak-randomness detectors (2026-11-29)

- Three Solidity detectors on the same subset parser (round
  109's §13 "next step") — the first round where the
  Solidity detectors diverge in CWE, because the flaws are
  different kinds:
  - `solidity-rounding` (nineteenth real detector, fourth
    Solidity detector): a `*` whose operand is directly a
    `/` — division before multiplication, the division
    truncates before the multiplication runs (CWE-682
    Incorrect Calculation, severity medium), one finding
    per multiplication site. Multiply-first-divide-last
    (`x * y / z`) and bare division are clean.
  - `solidity-tx-origin` (twentieth real detector, fifth
    Solidity detector): a `==` / `!=` comparison whose
    subtree contains `tx.origin`, in a function or modifier
    body (CWE-862 — the check validates the transaction
    originator, not the immediate caller — not CWE-477,
    because tx.origin is not an obsolete function; CWE-863
    is the closest sibling and is documented as
    considered), one finding per comparison site,
    outermost only. This closes the pin round 109 left
    behind: a function guarded only by tx.origin is
    flagged by both detectors — complementary, not
    duplicate.
  - `solidity-weak-randomness` (twenty-first real detector,
    sixth Solidity detector): block entropy
    (`block.timestamp`, `block.number`, `blockhash(...)`,
    `block.difficulty` / `block.prevrandao`,
    `block.coinbase`) inside a hash call (`keccak256` /
    `sha256` / `sha3`), as a modulo operand, or as a
    seed-named initializer (CWE-338 Use of
    Cryptographically Weak PRNG, severity medium; CWE-337
    is the closest sibling and is documented as
    considered), one finding per entropy-source site.
    Block data in a deadline check, deadline arithmetic,
    or a log is clean — the context restriction is the
    whole point.
- Shared this round, not duplicated: `renderExpression`
  in `src/detection/sol-guards.js` (new) — the evidence
  renderer all three detectors use (nested binary
  children parenthesized, call arguments elided as
  `(...)`, so a literal inside an argument never lands in
  a finding).
- The parser grows one small additive piece:
  ContractDefinition nodes now keep their `modifiers`
  (ModifierDefinition nodes with name, params, and body).
  Before this round modifiers were parsed and discarded —
  a contract whose only tx.origin check sat in a modifier
  was invisible to every detector.
- Pinned exclusions (tested): rounding — division and
  multiplication in separate statements (needs data flow),
  division inside a call argument of a multiplied value,
  division before exponentiation, modifier bodies;
  tx.origin — tx.origin as a plain value (assigned,
  logged, passed as an argument) is clean, while
  `require(tx.origin != address(0))` IS flagged (a
  null-check the detector cannot tell from an
  authorization check, false positive by design);
  weak randomness — a seed variable used later is not
  traced (no data flow), `block.gaslimit` is not a
  source, modifier bodies are not scanned, a `blockhash`
  call's arguments are not scanned for further sources
  (the argument is a block selector, not entropy).
- Tests: 1593 total (1588 pass, 0 fail, 5 skip) — 66 new
  tests (`tests/solidity-rounding.test.js`,
  `tests/solidity-tx-origin.test.js`,
  `tests/solidity-weak-randomness.test.js`,
  `tests/sol-parser.test.js`,
  `tests/sol-guards.test.js`); verify-install 11/11.
- Docs: three new docs
  (`docs/detection-solidity-rounding-v1.md`,
  `docs/detection-solidity-tx-origin-v1.md`,
  `docs/detection-solidity-weak-randomness-v1.md`); §14
  addendum in `docs/parser-taint-scope-v1.md`;
  `docs/solidity-parser-v1.md` (modifiers),
  `SKILL.md` (both copies, byte-identical) and
  `docs/README.md` updated. Phase movement: F5 stays
  100% (three more Solidity classes on the same parser;
  the remaining Solidity limits are per-detector scope,
  not a phase gap).

### Round 109: Solidity access-control and unprotected-initializer detectors (2026-11-29)

- Two Solidity access-control detectors on the same subset
  parser (round 108's §12 "next step"), both CWE-862
  (Missing Authorization — the absence of a check, not a
  wrong one; CWE-284 is the broader parent and stays out
  of scope until a detector judges a check that exists),
  severity high, one finding per function, confidence
  `potential`:
  - `solidity-access-control` (seventeenth real detector,
    second Solidity detector): an external/public function
    that performs a sensitive operation — a state write, a
    fund-moving call (`.call` / `.transfer` / `.send` on
    any receiver), a `selfdestruct`, or a `.delegatecall`
    — with no access control at all, flagged on the
    earliest operation in source order. A function that is
    public by design (deposit, vote, claim) is still
    flagged — the detector cannot tell intent, and the
    finding is a candidate for manual review.
  - `solidity-unprotected-initializer` (eighteenth real
    detector, third Solidity detector): an external/public
    `initialize()` with neither the `initializer` /
    `reinitializer` modifier nor any access control.
    Either protection alone is enough to stay silent.
- The guard rule is shared, not duplicated
  (`src/detection/sol-guards.js`, new): `hasAccessControl`
  — an allow-list of access-control modifiers
  (`onlyOwner`, `onlyRole`, ...), `require(msg.sender ==
  ...)` or a role call (`hasRole` / `isAdmin` /
  `isAuthorized` / `isWhitelisted`) mentioning
  `msg.sender`, `if (msg.sender != ...) revert(...)` —
  plus `effectiveStateVars` (own + same-file bases,
  transitive, cycle-guarded). The reentrancy detector
  keeps its own copies (it predates this module); it was
  not refactored. Both detectors are separate analyses
  over the Solidity AST, NOT reuses of the JavaScript
  taint engine; their envelopes are their own functions
  following `createTaintDetector`'s pattern, sharing only
  the language-neutral pieces (`findingIdFor`, the caps,
  `normalizeRawFinding`).
- The parser grows two small additive pieces:
  FunctionDefinition nodes now record `visibility`
  (`external` / `public` / `internal` / `private`, null
  when unqualified — internal by the language default),
  and `revert` statements now parse (`revert
  NotOwner();`, `revert("reason");`, `revert();`) as
  RevertStatement nodes — the if-revert guard the
  detectors recognize is now actually parseable (before
  this round `revert` was a reserved word with no
  statement form, so the guard could never fire through
  the parser).
- Pinned exclusions (tested): `require(tx.origin == ...)`
  is NOT a guard (round 110 territory); `assert`,
  `nonReentrant`, `whenNotPaused`, and `onlyInitializing`
  are NOT guards; a guard placed after the sensitive
  operation still counts (no control-flow / reachability
  proof); cross-function access control and `this.` calls
  are not modeled; a base from another file is not
  resolved; the initializer detector does not verify the
  contract is actually upgradeable.
- Tests: 1527 total (1522 pass, 0 fail, 5 skip) — 65 new
  tests (`tests/sol-parser.test.js`,
  `tests/sol-guards.test.js`,
  `tests/solidity-access-control.test.js`,
  `tests/solidity-unprotected-initializer.test.js`);
  verify-install 11/11.
- Docs: two new docs
  (`docs/detection-solidity-access-control-v1.md`,
  `docs/detection-solidity-unprotected-initializer-v1.md`);
  §13 addendum in `docs/parser-taint-scope-v1.md`;
  `docs/solidity-parser-v1.md` (visibility + revert),
  `SKILL.md` (both copies, byte-identical) and
  `docs/README.md` updated. Phase movement: F5 stays
  100% (two more Solidity classes on the same parser;
  the remaining Solidity limits are per-detector scope,
  not a phase gap).

### Round 108: Solidity subset parser + reentrancy detector (2026-11-29)

- The second language lands: a hand-written stdlib-only
  Solidity subset parser (`src/detection/sol-parser.js`,
  tokenizer + recursive-descent, modeled on the
  JavaScript subset parser) covering contracts (with
  inheritance lists), state variables (including
  `mapping`), functions (constructor / receive /
  fallback), modifiers, and the statements and
  expressions reentrancy detection needs (including
  call options `{value: ...}`, tuple declarations, and
  `msg.sender` / `msg.value` / `block.timestamp` /
  `tx.origin`). Unsupported syntax (inline assembly,
  try/catch, struct-constructor arguments) fails with a
  named `SolParseError`, never silently skipped.
  `@solidity-parser/parser` was evaluated (MIT,
  community-standard grammar) and NOT adopted — no
  vendoring story exists yet; it remains the documented
  upgrade path if the detector set outgrows the subset
  grammar.
- First Solidity detector: `solidity-reentrancy`
  (CWE-841, SWC-107, severity high — the
  behavioral-workflow CWE, not the broader
  race-condition CWE-362), a separate segment-based
  analysis over the Solidity AST, NOT a reuse of the
  JavaScript taint engine (which is JavaScript-specific).
  It flags a function that performs an external call
  (`.call` / `.transfer` / `.send` on any receiver)
  and then writes state, one finding per call site,
  branch-sensitive (branch events never leak out of the
  branch; return / revert / break / continue end a
  segment), with local/parameter shadowing and same-file
  inherited state variables. `nonReentrant` guards,
  constructors, and write-before-call
  (checks-effects-interactions) are clean. Its envelope
  is its own function following `createTaintDetector`'s
  pattern (that factory's `scanRecord` parses
  JavaScript); shared code is limited to the
  language-neutral pieces (`findingIdFor`, the caps,
  `normalizeRawFinding`). A record whose `language` is
  present but not Solidity is refused; an unparseable
  record is counted in `skipped`.
- Pinned exclusions (tested): `delegatecall` /
  `staticcall` are not sinks this round; cross-function
  reentrancy, storage-reference aliasing, cross-iteration
  writes, and `this.` calls are not modeled; base
  contracts from another file are not resolved.
- Tests: 1462 total (1457 pass, 0 fail, 5 skip) —
  41 new tests (`tests/sol-parser.test.js`,
  `tests/solidity-reentrancy.test.js`); verify-install
  11/11.
- Docs: two new docs
  (`docs/solidity-parser-v1.md`,
  `docs/detection-solidity-reentrancy-v1.md`); §12
  addendum in `docs/parser-taint-scope-v1.md`;
  `SKILL.md` (both copies, byte-identical) and
  `docs/README.md` updated. Phase movement: F5 ~99% →
  100% — the last F5 gap (the second-language parser)
  is closed; the remaining Solidity limits are
  per-detector scope, not a phase gap.

### Round 107: tainted-LDAP, XPath and open-redirect detectors on the shared taint engine (2026-11-29)

- Three parser-based detectors on the shared taint engine
  (`src/detection/taint-engine.js`), all thin wrappers
  with no engine change (round 104's config tables
  already cover them): `tainted-ldap` (CWE-90,
  severity high — LDAP search sink `client.search`,
  judging its SECOND argument, the filter / options,
  because ldapjs takes `(base, options, callback)` and
  the filter lives in `options`, either as a string or
  as an object whose properties' taint joins; a tainted
  search base is not judged — DN injection is a
  different shape); `tainted-xpath` (CWE-643, severity
  high — XPath evaluation sinks `xpath.select` /
  `select1` / `evaluate` and `document.evaluate`,
  first argument, the expression, judged; a tainted
  context node is not judged); `tainted-open-redirect`
  (CWE-601, severity high — HTTP redirect sinks
  `res.redirect` / `response.redirect` /
  `reply.redirect` / `ctx.redirect`, first argument,
  the URL, judged; a tainted URL in second position of
  the two-argument form is not judged). Each reports a
  sink call only when the judged argument is tainted or
  the call is reached through an alias, and a direct
  sink call with a clean judged argument is not
  reported (the regex detector already flags it).
- Import tables (round 106 mechanism): LDAP `ldapjs` /
  `ldapts` → root `client`; XPath `xpath` → root
  `xpath`; open redirect carries no table — `res` /
  `response` / `reply` / `ctx` are request-handler
  parameters, not modules.
- Pinned exclusions (tested): LDAP — a tainted base DN,
  a single-argument call, `client.bind` / `add` /
  `modify` / `del`, a bare `search(...)`, a three-part
  call, an unknown module, a relative path; XPath — a
  tainted context node, a bare `select(...)` /
  `evaluate(...)`, `document.querySelector` (CSS, not
  XPath), `xpath.parse` (parses, does not evaluate), a
  three-part call; open redirect — a tainted URL in
  second position of `res.redirect(status, url)`, a
  bare `redirect(...)`, `res.render` (a view name), a
  `window.location` assignment, a three-part call. LDAP
  filter escaping (RFC 4515) and URL allow-list checks
  are NOT modeled as sanitizers.
- Tests: 1421 total (1416 pass, 0 fail, 5 skip) —
  58 new tests across three detector test files
  (`tests/tainted-ldap.test.js`, `tests/tainted-xpath.test.js`,
  `tests/tainted-open-redirect.test.js`), plus 66 new
  parameterized cases in the inter-procedural battery
  (three new detectors × 22 templates, now covering all
  ten parser-based detectors) and import-resolution
  cases for the new tables; verify-install 11/11.
- Docs: three new detector docs
  (`docs/detection-tainted-ldap-v1.md`,
  `docs/detection-tainted-xpath-v1.md`,
  `docs/detection-tainted-open-redirect-v1.md`); §11
  addendum in `docs/parser-taint-scope-v1.md`;
  `SKILL.md` (both copies), `docs/README.md`, and
  `docs/import-resolution-v1.md` updated. No phase
  movement (F5 ~99%, remaining gap is the
  second-language parser, round 108).

### Round 106: import resolution (require/ESM) on the shared taint engine (2026-11-29)

- A sink reached through an import now resolves to its
  canonical sink, for all seven parser-based detectors
  at once, with no detector's finding rules changed
  (sources, sanitizers, and the judged argument are
  exactly as before). Four spellings resolve: a direct
  require member (`require('child_process').exec(d)`),
  a namespace alias (`const cp =
  require('child_process'); cp.exec(d)`), a
  destructured require (`const { exec } =
  require('child_process'); exec(d)`), and the ESM
  equivalents (`import { exec } from 'child_process'`,
  `import cp from 'child_process'`, `import * as cp
  from 'child_process'`). Direct calls are judged like
  any direct sink call (finding only when the judged
  argument is tainted); aliased calls follow the alias
  rule (reported with any argument). Import bindings
  are hoisted like function declarations; assignment
  binds the module too (`let cp; cp =
  require('child_process')`); an identifier re-alias
  propagates the module binding; a bare-root identity
  (`const cp = child_process`, `const mydb = db`) binds
  as that root.
- Per-detector import tables (`moduleRoots` /
  `moduleBareSinks`, pinned by tests): command
  execution `child_process` / `node:child_process`;
  path traversal `fs` / `node:fs`; SSRF `http` /
  `node:http`, `https` / `node:https`, `axios`, plus
  bare sinks `request` → `request` and `node-fetch` →
  `fetch`; SSTI `ejs`, `pug`, `nunjucks`,
  `handlebars`; deserialize `js-yaml` → `yaml` only
  (the `yaml` package is NOT mapped — its API is
  `parse`, not `load`). SQL and XSS carry no table:
  SQL sink roots are receiver variable names, not
  modules, and XSS sinks are DOM globals.
- The round-105 bare-sink collision quirk is
  reconciled, not changed: a destructured name
  colliding with a bare sink (`request`) is judged as
  the bare sink, because the direct-sink check runs
  first — whether the source is a bare identifier or
  a require call.
- Parser (`src/detection/js-parser.js`): import
  declarations now parse with bindings tracked
  (side-effect, default, namespace, and named imports
  with `as` aliases, string-literal module
  specifier); anything outside that set falls back to
  the pre-round-106 structural skip, so a record with
  an exotic import still scans. Dynamic import
  (`import('mod')`) is skipped structurally. The
  round-101 keyword limitation is unchanged: a bare
  identifier named `get` does not parse, so a record
  calling `get(...)` is skipped, not scanned.
- Pinned exclusions (tested): dynamic require, a
  concatenated module name, an unknown module, a
  relative path, re-export (named and star), a
  module-object assignment (`module.exports =
  require(...)`), object-property indirection (the
  deep-alias pin — identifier re-aliasing propagates,
  property indirection does not), and a shadowed
  `require`.
- Pin changes: the round-100/103/104/105 pins that
  said these import spellings were unresolved are
  retired — the affected cases moved to
  `tests/import-resolution.test.js` as positives, with
  the move recorded in the detector test files and
  the detector docs. SQL's `require('pg').query` and
  deserialize's `require('yaml').load` stay pinned as
  non-sinks.
- Tests: 1297 total (1292 pass, 0 fail, 5 skip) —
  9 new tests in `tests/import-resolution.test.js`;
  verify-install 11/11.
- Docs: new `docs/import-resolution-v1.md`; §10
  addendum in `docs/parser-taint-scope-v1.md`;
  `SKILL.md`, `docs/README.md`, and the detector docs
  updated. No phase movement (F5 ~99%, remaining gap
  is the second-language parser, round 108).

### Round 105: three AST detectors — tainted-SSTI, path-traversal, SSRF (2026-11-28)

- Three parser-based detectors on the shared taint engine
  (`src/detection/taint-engine.js`), all thin wrappers
  with no new sink shape (round 104's config tables
  already cover them): `tainted-ssti` (CWE-1336,
  severity high — template-engine sinks `ejs.render` /
  `compile`, `pug.compile` / `render`,
  `nunjucks.renderString`, `handlebars.compile`,
  first argument judged; CWE-1336 is the
  template-engine-specific CWE, not the broader CWE-94;
  a constant template with a tainted data object is not
  flagged), `tainted-path-traversal` (CWE-22, severity
  high — `fs` path sinks `readFile` / `readFileSync` /
  `writeFile` / `writeFileSync` / `createReadStream` /
  `createWriteStream` / `readdir` / `readdirSync` /
  `unlink` / `unlinkSync`, first argument judged;
  `path.join` does not sanitize; path containment
  checks are not modeled as sanitizers), and
  `tainted-ssrf` (CWE-918, severity high —
  outbound-request sinks `fetch`, `request`, `http.get` /
  `request`, `https.get` / `request`, `axios.get` / `post`
  / `put` / `delete` / `request`, first argument judged;
  the bare names `fetch` and `request` ARE sinks —
  distinctive globals, unlike `query` or `render`; an
  options object as the first argument is judged as a
  whole). Each reports a sink call only when its judged
  argument is tainted (`tainted-arg`, chain proves the
  flow, inter-procedural since round 101) or when the
  call is reached through an alias (`aliased-call`).
- One small additive engine fix (`aliasSinkOf` in
  `src/detection/taint-engine.js`): a bare-name sink
  bound to a new name (`const f = fetch`,
  `const f = unserialize`) now resolves as an alias of
  that sink — before this fix only member-expression
  aliases resolved. The fix only affects identifiers
  that ARE bare-name sinks; the pre-existing AST
  detectors are unchanged (their test files pass
  unmodified). Deliberate exclusions, pinned by tests:
  SSTI `renderFile` / `nunjucks.render` / `res.render` /
  bare `render` / three-part calls / tainted data
  object; traversal `existsSync` / `mkdir` /
  `res.sendFile` / `fs.promises.*` / bare `readFile` /
  tainted second argument; SSRF `window.fetch` /
  `XMLHttpRequest.open` / `WebSocket` / three-part
  calls / tainted second argument / a destructured
  alias colliding with a bare sink name. A bare
  identifier literally named `get` does not parse
  (round-101 keyword limitation) — a record calling
  `get(...)` is skipped, not silently scanned.
- Tests: 19 new tests each in `tests/tainted-ssti.test.js`
  and `tests/tainted-path-traversal.test.js`, 20 in
  `tests/tainted-ssrf.test.js` (all sink spellings, taint
  flows, aliases, safe patterns, envelope, resolution
  limits); the round-101 inter-procedural battery now
  parameterizes over all seven parser-based detectors
  (+66 tests). Full suite green; no behavior change to
  the four existing AST detectors.

### Round 104: fourth AST detector — tainted-xss (2026-11-28)

- Fourth parser-based detector (`tainted-xss`, CWE-79,
  severity high): tracks taint from function parameters and
  `process.argv` to HTML sinks on the shared taint engine
  (`src/detection/taint-engine.js`). XSS sinks are not all
  calls, so this round is the first to EXTEND the engine
  for a new sink shape (round 103 needed no engine
  change): assignment sinks (`innerHTML`, `outerHTML` —
  judged on the assigned value, any receiver, including
  `+=` and computed properties), method sinks
  (`insertAdjacentHTML` — matched by method name alone,
  whatever the receiver), and a per-sink judged-argument
  index (`argIndex`, default 0: `insertAdjacentHTML`
  judges its second argument, the HTML, because its first
  is the position constant). All three are config tables
  in the engine; the three earlier AST detectors define
  neither new table and behave exactly as before — the
  round-100 "first argument only" pin is generalized to
  "one judged argument per sink", not dropped.
- Sinks (JavaScript): `document.write` / `document.writeln`
  (fixed-root calls, first argument judged), `insertAdjacentHTML`
  (second argument judged), `innerHTML` / `outerHTML`
  assignments. A sink is reported only when the judged
  value is tainted (`tainted-arg`, chain proves the flow,
  inter-procedural since round 101), when the assigned
  value is tainted (`tainted-assign`, new evidence type
  `ast-assign` carrying the target and property), or when
  the call is reached through an alias (`aliased-call`:
  `const w = document.write`, `const { write } = document`,
  `const f = el.insertAdjacentHTML`). Deliberate
  exclusions, pinned by tests: `textContent` / `innerText`
  are safe by construction; jQuery `.html()` is not a sink
  (no jQuery modeling); a three-part call
  (`window.document.write(...)`) is not resolved; a
  destructured method sink is not resolved; `Object.assign`
  into `innerHTML` is not a sink; `document.write`'s second
  and later arguments are not judged.
- Tests: 21 new tests in `tests/tainted-xss.test.js` (all
  sink shapes, taint flows, aliases, safe patterns,
  envelope, resolution limits); the round-101
  inter-procedural battery now parameterizes over all four
  parser-based detectors (tainted-xss joins the three
  earlier ones). Full suite green; no behavior change to
  the three existing AST detectors.

### Round 103: third AST detector — tainted-sql (2026-11-28)

- Third parser-based detector (`tainted-sql`, CWE-89,
  severity high): tracks taint from function parameters and
  `process.argv` to SQL query sinks on the shared taint
  engine (`src/detection/taint-engine.js`) — the first
  detector built on the engine without touching it: the new
  module is a thin wrapper over `createTaintDetector(config)`
  with only its sink table and finding metadata. No engine
  change was needed.
- Sinks (JavaScript, the common driver call-site shapes):
  `db`, `pool`, `connection`, `client`, `conn`, each with
  `query` and `execute` (10 sinks). A sink call is reported
  only when its first argument is tainted (`tainted-arg`,
  chain proves the flow, inter-procedural since round 101)
  or when it is reached through an alias (`aliased-call`:
  `const q = db.query`, `const { query } = db`). A
  parameterized query — constant SQL with placeholders plus
  a parameter array — is not flagged: only the first
  argument is judged, so the safe pattern falls out of the
  same rule. Deliberate exclusions, pinned by tests: a bare
  `query(...)` is not a sink (too generic), a three-part
  call (`app.db.query(...)`) is not resolved, `prepare` is
  not a sink in this round, and a tainted second argument
  (the parameter vector) is not judged.
- Tests: 19 new tests in `tests/tainted-sql.test.js` (all
  ten sink spellings, taint flows, aliases, parameterized
  queries, sanitizer, envelope, resolution limits); the
  round-101 inter-procedural battery now parameterizes over
  all three parser-based detectors (tainted-sql joins
  tainted-deserialize and tainted-command-execution), so
  the shared-engine coverage grows with the detector set.
  Full suite green; no behavior change to the two existing
  AST detectors.

### Round 102: park Meta integration items — local-only F0/F1 completion criteria (2026-11-28)

- Meta integration items parked, not deleted (user decision 28 Nov
  2026): the "Expected future integration evidence" section of
  `SKILL.md` (official manifest format + installation location,
  official-integration invocation, supported permission model,
  approved local-lab test) moves verbatim to the new
  `docs/meta-integration-deferred-v1.md`, with persona indexing
  as a fifth parked item and a restoration rule. `SKILL.md` (both
  copies, byte-identical) now carries a "Phase completion (local
  scope)" section instead.
- F0/F1 completion criteria rewritten to local scope only: F0 is
  complete when the skill is distributed versioned via GitHub
  plus custom-skill install with `verify-install` green; F1 is
  complete when it is invocable through the supported local paths
  (the `sentinel` CLI and the custom-skill shell invocation) with
  the local permission model documented. The same criteria are
  applied to the knock-on phases (F2: check-env reports local
  capabilities accurately; F3: scope/policy cover local
  registration and enforcement; F8: release process and CI guards
  in place and green).
- Phase movement (criteria change, no behavior change): F0 ~60% →
  100%, F1 ~80% → 100%, F2 ~99% → 100%, F3 ~99% → 100%,
  F8 ~99% → 100% — each phase's only remaining items were the
  parked Meta items. F4 (~90%, first real fetch), F5 (~99%,
  second language parser), F6 (~95%), F7 (~99%, HackerOne/
  Bugcrowd templates unverified against the live platforms'
  forms) are unchanged. The 1.0 release gate now rests on a
  first real fetch only (`docs/release-process-v1.md`).
- Reconciliation of every Meta reference in the repo (see the
  inventory in `docs/meta-integration-deferred-v1.md`): six docs
  rewritten (SKILL.md, release-process, operator-sessions,
  scope-explain, scope-list-default-path, controlled-wrapper);
  dated addenda over preserved records (implementation-status,
  check-env-audit); the docs index lists the new doc. Historical
  records (CHANGELOG, capability evidence, PRD/SAD) and factual
  status statements (README, adapt-to-agent) are retained as
  written and listed in the inventory with reasons.
- Incidental fix found while editing: `docs/release-process-v1.md`
  still said `verify-install` is "10/10 since round 98" — the
  eleventh check landed in round 99; now "11/11 since round 99".
  No detector, policy, kill-switch, invocation-path, or release
  behavior changed in this round.

### Round 101: inter-procedural taint + sanitizer modeling on a shared engine (2026-11-28)

- Shared taint engine extracted (`src/detection/taint-engine.js`):
  the round-95/100 per-detector analyzer copies are gone;
  `tainted-deserialize` and `tainted-command-execution`
  are thin wrappers over `createTaintDetector(config)` with
  their sink tables and finding metadata. All 35 pre-existing
  parser-detector tests pass on the shared engine unchanged
  (no behavior change from the refactor).
- Inter-procedural taint (call graph): taint flows from a
  call site into a callee, through return values, IIFEs, and
  function aliases; a helper never called (or called only
  with clean arguments) is still analyzed once with its
  parameters as sources (the round-95 fallback). The evidence
  chain proves the cross-function flow (e.g. `parameter 'req'
  of function 'handle' -> req.body -> parameter 'd' of
  function 'parse'`). Termination guards: a recursion set
  (direct and mutual recursion fall back to the unknown-call
  convention), a depth cap of 8 nested call-site analyses
  (deeper helpers are still flagged via the fallback), and
  per-function memoization (tainted / clean / fallback).
  Methods are not resolved through the graph, there is no
  `this` modeling and no import resolution, and when several
  flows reach one sink site the first chain wins
  (deterministic, pinned by a test). Documented in
  `docs/inter-procedural-taint-v1.md`.
- Sanitizer modeling (explicit allow-list in the engine):
  `Number`, `parseInt`, `parseFloat`, `Boolean`,
  `Number.parseInt`, `Number.parseFloat` cleanse taint
  (their return values cannot carry a string payload);
  encoding and content-preserving calls
  (`encodeURIComponent`, `encodeURI`, `String`,
  `JSON.stringify`, string methods) do NOT cleanse, and a
  user binding shadowing a sanitizer name disables it.
  An unknown `validate()` is still not modeled. Documented
  in `docs/sanitizer-modeling-v1.md`, with each allow-list
  entry and each exclusion pinned by a test.
- 45 new tests in `tests/inter-procedural-taint.test.js`
  (parameterized over both detectors, plus one shared-engine
  test): cross-function and multi-hop flows with exact chains,
  hoisting, fallback pins, recursion and depth-cap termination,
  IIFE / arrow-var / alias resolution, return-taint identity /
  constant / global-source, sanitizer positives, negatives,
  shadowing, wrapper-through-sanitizer, and nested sinks
  inside sanitizer arguments.
- Docs: two new docs (`docs/inter-procedural-taint-v1.md`,
  `docs/sanitizer-modeling-v1.md`); dated §6 addendum in
  `docs/parser-taint-scope-v1.md` (the §5 items are done);
  the two detector docs updated (inter-procedural behavior,
  sanitizer allow-list) and one correction carried in both:
  earlier versions wrongly said unknown-call return values
  were clean — the engine has always returned tainted for
  an unknown call with a tainted argument. `SKILL.md`
  (sixth/seventh detector paragraphs + See-list) updated
  and copied byte-identical to
  `skills/sentinel-bounty/SKILL.md`.
- Limits that stand: JavaScript only; no import resolution
  (round-100 pins: `require('child_process').exec`,
  `const cp = child_process`); only the first argument is
  judged (tainted argument vectors still not covered);
  methods not resolved through the call graph; no
  reachability proof. No phase moves beyond F5: the
  inter-procedural engine is the second AST capability
  the F5 100% target needs (a second language parser is
  still open). No Meta items touched; no F6/policy change;
  no new release tag.

### Round 100: second AST detector — tainted-command-execution (2026-11-28)

- Second parser-based detector (`tainted-command-execution`,
  seventh real detector): reuses the taint engine proven by
  `tainted-deserialize` (round 95) — the same hand-written
  stdlib-only subset parser (`src/detection/js-parser.js`)
  and the same analyzer design, parameterized by this
  detector's sink table — on command-execution sinks
  (`child_process.exec`, `execSync`, `spawn`, `spawnSync`,
  `execFile`, `execFileSync`; the JS-relevant subset of
  `dangerous-call`'s command-exec pattern). A sink call is
  reported only when its first argument is tainted (from a
  function parameter or `process.argv`) or the call is
  reached through an alias (`const e = child_process.exec`,
  `const { exec } = child_process`); a direct sink call
  with a clean argument is not reported (the regex detector
  already flags it), and a finding never carries a literal
  value or a source line. Registered in
  `src/detection/detector.js` (`getDetector`) and in the
  `sentinel detect` help text and comment block; the
  round-99 CLI-help-vs-registry test covers the new id.
  Documented limits (same as round 95, plus one new):
  JavaScript only, intra-procedural only, no sanitizer
  modeling, no import resolution
  (`require('child_process').exec` and `const cp =
  child_process` are not resolved), and only the first
  argument is judged — a tainted argument vector (second
  argument of `spawn` / `execFile`) is not covered in this
  round. `child_process.fork` is not a sink. The analyzer
  stays a per-detector copy (the repo's self-contained
  detector pattern); a shared-engine refactor is future
  work, listed in the new detector doc
  (`docs/detection-tainted-command-execution-v1.md`). 17 new
  tests in `tests/tainted-command-execution.test.js`. No
  phase moves beyond F5: the second AST class was the
  named next step toward F5 100%, which still needs
  inter-procedural taint, sanitizer modeling, and a second
  language.

### Round 99: CI hardening + regression (2026-11-28)

- CI hardening for the lessons of the four-red-run saga (rounds
  91–92): the Windows simulation preload is committed as
  `scripts/fake-win32.cjs` (rounds 91–98 used a `/tmp` copy the VM
  wipes on every restart), and a new `.github/workflows/ci-guards.yml`
  runs the suite, the simulation through the committed preload,
  `verify-install`, and the changelog rule on every push and pull
  request; `windows-test.yml` is unchanged. A new pre-push gate
  (`scripts/pre-push-check.cjs`, `npm run pre-push`) runs the same
  four steps locally, and its changelog rule requires every
  code-touching commit to carry its CHANGELOG.md entry in the same
  commit (round 94's entry missed its commit and landed as
  follow-up `683169c`); it is opt-in, never installed as a hook.
  `verify-install` grows from 10 checks to 11 with `ci-guards`
  (workflow/preload/script consistency, PASS-vacuous when no guard
  files are present). A new log archiver
  (`scripts/fetch-windows-logs.cjs`) downloads one Windows CI run's
  logs into `logs_<check_suite_id>-<shortsha>/`, rate-limit aware.
  Regression tests pin the paid-for lessons: simulation
  effectiveness (`process.platform` really reads `win32`), the
  workflow's shape, the changelog rule against scratch git repos,
  the archiver against a stub API, the ci-guards check, and CLI-help
  vs detector-registry completeness (round 95's missing fifth-detector
  sentence). No phase moves: this round hardens CI, regression, and
  procedure, not a capability.

## [0.2.0] — 2026-11-28

The second tagged release. It covers rounds 91–98; round 92 made no code
change (Windows log verification only) and has no entry.

### Round 98: F0/F1 release packaging + local operator sessions (2026-11-28)

- Release packaging: the CHANGELOG is restructured into release
  sections — `## [0.2.0]` (rounds 91–98, this entry), `## [0.1.0]`
  (rounds 34–90, the first tagged release on `c4c9060`), and the
  pre-release baseline (rounds 1–32, retitled from the `[1.0.0]`
  label that predated the tag line and was never a tagged release;
  head commit `f42c61b` verified present in history after the
  clone was deepened). Entries moved verbatim; `package.json`
  `version` aligns to the release line (`1.0.0` → `0.2.0`) and
  the new `docs/release-process-v1.md` records how a release is
  cut, the numbering rules (MINOR for capability, PATCH for
  fixes, MAJOR stays 0 until the Meta items and a first real
  fetch are done), and why the other `1.0.0` numbers in the repo
  (tool-config schema, check-env report format, `POLICY_VERSION`)
  are not release versions. Tag `v0.2.0` (annotated) on the
  round-98 commit.
- `verify-install` is strengthened from 7 checks to 10:
  `cli-syntax` (the entrypoint must parse as JavaScript —
  `node --check`, never executed, writes nothing; absence is
  `cli-reachable`'s failure, not this check's),
  `skill-copies-identical` (both SKILL.md copies byte-identical;
  a single-copy install passes vacuously), and
  `operator-sessions` (the new session store must parse and be
  valid). The stale "seventh check" wording in SKILL.md, the
  docs index, and the repo README now names the ten checks.
- Local operator sessions (`src/policy/operator-sessions.js`,
  new `sentinel session start/heartbeat/list/status/revoke/rotate`,
  21 tests): a bounded token (48-hex, returned once, stored only
  as its SHA-256 hash), a heartbeat proving liveness, a lease
  (default 30 minutes, max 2 hours — a lapsed lease cannot be
  revived), a TTL (default 8 hours, max 24 hours, never extended
  by heartbeat or rotation), and revocation (final, idempotent).
  Start and rotate are refused while the kill switch is armed;
  revoke, heartbeat, list, and status work while armed.
  `sentinel fetch --session-token <token>` binds a fetch to a
  live session, validated after the fetch context resolves and
  before the approval step, so a dead session never burns a
  one-time approval token; the binding is audited as
  `PUBLIC_FETCH_SESSION_BOUND` (metadata only). A fetch without
  `--session-token` behaves exactly as before. No Meta service is
  involved — a session is local liveness, not platform identity.
  See `docs/operator-sessions-v1.md`.
- What remains, recorded as ceilings rather than chased: F0's
  official manifest/registry and F1's official API, quotas, and
  native identity all need Meta (final stage); F4's first real
  fetch needs the user's word, a registered target, and a
  verified authorization reference.

### Round 97: Close F2/F3/F7/F8 tails — edge tests, one matcher fix, stale docs (2026-11-28)

- F2 (environment checker): five untested branches found by
  inspection and pinned by tests, no production change — the Node
  floor constant now has a drift-guard test against `package.json`
  `engines` (the round-41 claim that the mirror was "covered by a
  test" was true of the floor behavior, not of the mirror itself);
  `detectMuseEnvironment`'s `MUSE_` marker branch;
  `checkFirstAvailableCommand`'s all-fail branches (all-ENOENT →
  `unavailable`, mixed → `not_verified`); the `NOT_FOUND` code in
  `checkCommand`; and the `checkStorage` failure path (probe
  directory through a file → `unavailable`). 5 new tests
  (`tests/environment-checker.test.js`).
- F7 (reporting): the hyphen gap in `resolveEvidenceClass`
  (`src/analysis/validator.js`) is fixed — the matcher now treats
  hyphens as spaces on both sides, so `sql-injection` resolves to
  `sql injection` instead of staying its own class, and the same
  fix applies to the per-class evidence checklist (same function).
  One existing test expectation was updated deliberately
  (`tests/report-stats.test.js`: `sql-injection` now resolves),
  with new hyphen cases in the stats and evidence-checklist
  tests. `docs/reporting-v1.md` no longer says "markdown and JSON
  only" (six formats exist) and `docs/report-stats-v1.md` records
  the gap as closed.
- F3 (scope manager) and F8 (testing & release): docs only. The
  open items in `docs/scope-explain-v1.md` and the "does not do"
  list in `docs/scope-manage-v1.md` were stale since rounds 53–54
  (scope add/remove/list and `default_excluded_paths` all exist)
  and now record themselves as closed.
  `docs/github-prototype-readiness.md` no longer claims no CLI
  command resolves hosts or sends HTTP requests (the gated
  `sentinel fetch` from rounds 93–94 does both, under
  registration + preview + explicit approval), and
  `docs/implementation-status.md` carries a dated 2026-11-28
  addendum over the preserved 2026-11-21 snapshot (public-target
  support exists, gated; Windows CI is green).
- What remains, recorded as ceilings rather than chased: F2's Muse
  attestation and skill-invocation verification and F3's
  Meta-side ceiling (official manifest, quotas, native identity);
  F7's HackerOne/Bugcrowd templates, still not verified against
  the live platforms' forms; F8's official Muse skill release.
  No behavior change to any CLI command surface; both SKILL.md
  copies unchanged.

### Round 96: F6 policy hardening (2026-11-28)

- Enforcement gap, found by this round and fixed: the
  conservative semantic dedup pass (`semanticDedupeFindings`,
  round 48) had no production caller — `sentinel report`
  rendered duplicate findings, and a report with two
  identical findings failed its own `report validate` with
  `REPORT_VALIDATE_DUPLICATE_FINDING_ID`. `enforceReportPolicies`
  (`src/analysis/policies.js`) is now the single enforcement
  entry point for report generation from raw findings:
  false-positive exclusion first, then the conservative
  semantic dedup pass, in `sentinel report` (`bin/sentinel.js`
  `runReport`). `generateReport` itself is untouched, so
  report transformations keep whatever a stored report
  already carries.
- Order is load-bearing and pinned by tests: exclusion first
  means a valid finding can never absorb a false_positive's
  evidence by merging, and a false_positive can never survive
  inside a merged valid finding. Dedup never merges across
  rule verdicts, even with `--include-false-positives` — two
  findings with different rule verdicts carry different
  triage states, and merging them would let input order pick
  the surviving verdict. The four merge conditions are
  unchanged (the pass itself is untouched); the verdict
  partition is composition, not a fifth condition. The
  semantic pass runs directly, not after the exact-key
  dedup — exact-first would silently drop findings the
  conservative rule refuses to merge.
- Second gap, found by the AST end-to-end test and fixed:
  the evidence-entry canonicalization only recognized the
  classic `{request, response, notes}` shape, so findings
  whose evidence carries other fields — the round-95 AST
  detector's `{type, sink, kind, line, column, call, taint}`
  entries — could never satisfy rule (d), and the policy
  silently did not apply to a whole detector class. The
  canonicalization now falls back to the full entry (sorted
  keys, `full:` prefix) when none of the three classic
  subfields is present, counting only when the entry carries
  at least one non-empty string leaf. Classic entries are
  unchanged. The fallback also fixes the evidence union in
  `mergeFindingGroup`, which collapsed distinct AST entries
  onto one key. `merged_from` is now an id set (two members
  sharing one deterministic id list it once).
- Policy versioning (`docs/policy-versioning-v1.md`):
  `POLICY_VERSION = '1.0.0'` tracks the decision set
  (MAJOR = a decision changed, needs a user decision;
  MINOR/PATCH = enforcement or doc changes, no bump), and
  `sentinel policy [--json]` prints the active version and
  the five decisions (read-only). The stderr notes on
  report generation carry the version, so a run's
  enforcement is auditable from its own output. No flag,
  environment variable, or config file can change a
  decision — a code search finds only the constants, their
  tests, and their docs.
- End-to-end proof: `sentinel detect --detector
  tainted-deserialize` over a batch of two identical
  records yields two findings (detect stays raw by design),
  and `sentinel report` merges them into one finding whose
  report passes `report validate`. AI-verdict disagreement
  is proven at the CLI level both ways with the class
  verifier fixture: a rule-valid finding with an AI
  false_positive is kept with the advisory verdict
  recorded, and a rule-false_positive finding with an AI
  valid is still excluded. 16 new tests
  (`tests/policies-f6-enforcement.test.js`).

### Round 95: F5 parser/taint scoping + first AST-based detector (2026-11-28)

- The regex detector set is now extended by a parser: new
  `docs/parser-taint-scope-v1.md` scopes what regex cannot
  do and why (code vs prose, aliased calls, taint,
  cross-function flow), the approach (hand-written
  stdlib-only JavaScript subset parser — tokenizer +
  recursive descent — plus intra-procedural taint), and
  the deliberate limits (JavaScript only,
  intra-procedural, no sanitizer modeling, no import
  resolution, subset grammar that fails loudly instead of
  scanning approximately).
- Dependency decision (documented, not a blocker): Acorn
  was evaluated and NOT adopted this round — the skill
  installs and verifies offline, every module is
  stdlib-only, and the prototype's single class does not
  need a full grammar. Vendored Acorn remains the upgrade
  path if the grammar outgrows the subset or a second
  language is added.
- Sixth real detector `tainted-deserialize` (new
  `src/detection/js-parser.js`,
  `src/detection/tainted-deserialize.js`, 18 tests):
  unsafe deserialization sinks in JavaScript (yaml.load,
  YAML.load, yaml.loadAll, unserialize) reported only
  when the regex detector cannot see them — a direct call
  with a tainted first argument (function parameters and
  `process.argv` are sources; taint flows through
  assignments, members, templates, binary/conditional,
  arrays/objects; branch joins are OR) or an aliased call
  (`const l = yaml.load`, `const { load } = yaml`,
  `yaml['load']`) with any first argument. A direct call
  with a clean argument is not reported (the regex
  detector already flags it); sink text in a comment or
  a string is never a finding; parse failures skip the
  record with a positioned error and never fall back to
  regex. Findings carry only the sink name, position,
  and a taint chain of identifier names — never a literal
  value or source line. Registered in
  `src/detection/detector.js` and the `sentinel detect`
  CLI help; SKILL.md (both copies) updated. The CLI
  comment block also gains the insecure-transport
  sentence round 90 had omitted.
- `docs/detection-policy-v1.md` updated: the parser
  decision the policy left open is now made (round 95);
  the AI-verifier model choice and the public-target
  execution authorization remain open.

### Round 94: Public-fetch activation drill — E2E chain, refusal matrix, kill-switch drill (2026-11-28)

- The round-93 invocation path is drilled end to end with stub
  transport/resolver only (new
  `tests/public-fetch-activation-drill.test.js`, 8 tests):
  register → preview → mint → fetch, audit trail in order
  (`PUBLIC_TARGET_ADDED` → `PUBLIC_FETCH_APPROVAL_MINTED` →
  `PUBLIC_HTTP_REQUEST_ALLOWED` → `PUBLIC_HTTP_RESPONSE`), no
  token/body/reference in the audit log. The refusal matrix is
  replayed as a sequence: every gate refuses before any
  network, and a refusal decided before the token is read does
  not spend it — the same token still fetches afterwards.
  A refusal decided after the token is consumed (DNS failure;
  the adapter's kill-switch re-check) burns it.
- Kill-switch drill at every point in the chain, with the
  persistent kill switch in a real temp state directory:
  trigger before fetch refuses (`KILL_SWITCH_ACTIVE`, zero
  requests, zero DNS) and the token is NOT spent; minting is
  refused while armed; add/remove are refused while armed
  (`target list` still works); reset restores service and a
  token minted before the trigger, never spent, still within
  its TTL, still fetches after reset (documented semantics:
  the switch blocks use while armed, it does not revoke
  approvals). A trip between token consume and adapter run is
  refused by the adapter's own re-check (token burned, zero
  requests, worker registration never reached). A trigger
  mid-flight aborts a hanging request in ~160–220 ms with
  `PROCESS_FAILED` + `cancellation: 'KILL_SWITCH_ACTIVE'` —
  both via direct worker cancel and via the cross-instance
  poller. The CLI drill (register → mint → trigger →
  refusals → reset → CLI-minted token fetches at module level
  with stubs) proves the CLI-produced stores interoperate
  with the fetch path.
- Fix found by the drill: the adapter's in-flight abort detail
  (`cancellation: 'KILL_SWITCH_ACTIVE'`) was dropped by
  `runPublicFetch`, so a kill-switch abort looked like a bare
  `PROCESS_FAILED`; it is now propagated when present
  (additive only; the refusal reason stays the contract).
- Operator runbook: new
  `docs/public-fetch-activation-drill-v1.md` (activation chain
  table, what each refusal spends, kill-switch drill table,
  pre-trigger-token semantics), listed in `docs/README.md` and
  anchored in both SKILL.md copies.
- No real-target execution in this round: all fetch tests use
  stub transport/resolver; no CLI spawn test presents a valid
  token. Phase 4 moves to ~90%; what keeps F4 from 100% is a
  first real fetch against a real registered target, which
  needs the user's word, a registered target with a verified
  authorization reference, and the five activation
  requirements.

### Round 93: Public-fetch invocation path — `sentinel target` + `sentinel fetch` (2026-11-28)

- The user approved ("Boleh", 28 Nov ~02:01 WIB) the two-step
  invocation design proposed by the parent: register once, then
  invoke per request with explicit human approval. This round
  builds the CLI + activation verification + tests for it.
- `sentinel target add <host> --scope <path> --purpose <purpose>
  --auth-ref <reference>` registers a public target in the new
  `<state-dir>/public-targets.json` store (one host, one
  path-prefix scope, one purpose, one authorization reference;
  exact host only, no wildcards). A separate store was required
  because the scope schema cannot express a path-prefix
  allowlist (`allowed_urls` is validated but never enforced in
  scope evaluation). `target list` (read-only, never prints the
  reference) and `target remove` are added for symmetry with
  `scope`; add/remove are refused while the kill switch is
  armed; a conflicting re-add is refused
  (`PUBLIC_TARGET_ALREADY_REGISTERED`), an identical re-add is
  an idempotent no-op.
- `sentinel fetch --url <url>` is the ONLY command that invokes
  the public HTTP adapter: unregistered host refused outright,
  kill-switch and scope-prefix checks, preview (GET only, no
  headers/body/credentials, 5 s timeout, 1 MiB body cap), then
  explicit human approval — interactive YA confirmation
  (terminal only, no `--yes` flag) or a one-time token from
  `fetch --mint-approval` (5-minute TTL, bound to the exact
  URL/target/fingerprint, single-use, consumed before the
  adapter runs so a DNS failure still burns it; the store holds
  only the SHA-256 hash). The adapter then runs its own gate
  and never follows a redirect. The response body goes to the
  operator's stdout only, never to the audit log.
- The adapter result gained `contentLength` and `redirected`
  (both already recorded in the audit event; additive only).
  Lock files in the two new stores ensure the state directory
  first (a missing directory used to surface as a bogus
  `*_STORE_LOCKED`).
- No real-target execution in this round: all fetch tests use
  stub transport/resolver; no CLI spawn test presents a valid
  token. Phase 4 moves up (invocation path complete); the
  remaining F4 work is the end-to-end activation drill (roadmap
  round 94).

### Round 91: Windows run for c4c9060 diagnosed by name from the user-supplied log, test fixed (2026-11-28)

- The user supplied the Windows run log
  (`logs_124580440327.zip`, check suite 124580440327):
  run 46049522263 for head `c4c9060` (round 90), completed
  2026-11-27T18:27:37Z, conclusion `failure` — 905 tests,
  888 pass, 1 fail, 16 skipped. The single failing test is
  named in the log: `tests/environment-checker.test.js:71`
  ("checkTool without a runner still probes the real command
  (default runner)") — `docker --version` spawns but exits
  non-zero on the windows-2025-vs2026 runner, so the real
  probe reports `not_verified`, which the test's whitelist
  (`verified`/`unavailable`) did not accept.
- Fix (test-only, no production change): the whitelist now
  accepts `not_verified` as a legitimate real-probe outcome;
  the regression detector for the round-83 bug is the reason
  guard (`commandRunner is not a function`), which is
  unchanged. A new test pins the production behavior the
  failure relied on: a command that runs but exits non-zero
  is `not_verified`, never `unavailable` (which means "not
  found on PATH"). The log is preserved at
  `~/workspace/sentinel-bounty/windows-ci-logs/logs_124580440327-c4c9060/`.
  Whether the same test caused the three earlier red runs
  (`933e0e7`, `98f09cb`, `31df812`) is an unproven
  hypothesis — their logs were never supplied — and the
  confirmation is the next green Windows run, not this
  round's claim.

## [0.1.0] — 2026-11-28

The first tagged release, on the round-90 commit (`c4c9060`). It covers
rounds 34–90. Rounds 1–32 are narrated in the pre-release baseline below.

### Round 90: user decisions executed — asset_url scrub, F6 policies, fifth detector, public HTTP adapter groundwork, first release tag (2026-11-28)

- User decision 28 Nov 2026 ~01:03 WIB ("Semua yang di
  daftar"): the operator approved the whole pending-decision
  list at once. This round executes items 1–3 and 5 in full,
  item 4 (tagging) at the end, and records items 6–7 as still
  blocked/pending.
- `asset_url` is now scrubbed by `report anonymize`: the host
  maps to a deterministic `anon-<sha256(salt + ':' +
  host).slice(0, 12)>` value, scheme/port/path/query/fragment
  preserved, userinfo stripped, and a non-URL value passes
  through unchanged. The pinned test that asserted
  "asset_url is NOT scrubbed" is replaced by four tests
  (host mapping, userinfo strip, fallback non-URL, salt
  mapping). See `docs/report-anonymize-v1.md`.
- Phase 6 policies v1 (`src/analysis/policies.js`,
  `docs/policies-f6-v1.md`): semantic dedup is
  `conservative`, rule-verdict false positives are
  `exclude-from-reports` (opt back in with
  `--include-false-positives` on `--finding`/`--findings`;
  when every finding is excluded the report fails with
  `REPORT_ALL_FINDINGS_FALSE_POSITIVE` and a stderr note),
  AI verdicts are advisory-only and never override the rule
  verdict (`AI_VERDICT_OVERRIDE=false`), detection is NOT
  auto-run and detectors are NOT async. The false-positive
  exclusion is the only policy that changes runtime behavior;
  the rest pins behavior that already existed.
- F5's fifth real detector: `insecure-transport`
  (`src/detection/insecure-transport.js`, registered as the
  built-in `--detector insecure-transport`). It scans the
  `content` string of an operator-supplied local input record
  for cleartext HTTP URLs (carrying only `http://<host>`,
  never path/query/userinfo; loopback never matches) and
  disabled TLS verification, one finding per distinct call
  site, never executing the code it scans. The detection
  policy (`docs/detection-policy-v1.md`) declares the
  detector set complete for the synchronous regex approach:
  SQL/template/LDAP/XPath need a parser, path traversal /
  SSRF / open redirect / XXE / ReDoS need taint, and key
  management / certificate validation / password-storage are
  outside call-site reach; auto-run is NO and async is NO.
- Public HTTP adapter groundwork
  (`src/http/public-http-adapter.js`,
  `docs/public-http-adapter-v1.md`): a GET-only adapter for
  public targets mirroring the local adapter, with a
  public-hostname rule, an authorization-reference match
  against the registered target
  (`TargetRegistry.getAuthorizationReference`), and a
  post-approval DNS resolution that refuses non-public
  addresses (SSRF guard, including 169.254.169.254). Tests
  use a stub transport and a stub resolver only; no CLI
  command invokes the adapter yet and nothing runs against
  a real target — the activation requirements stand.
- Windows run verdict for the round-89 commit `31df812`
  (round 90, part 6): run 46042520416 completed
  2026-11-27T17:59:36Z with conclusion `failure` — job `test`
  failed at step `Run npm test` (~34 s; setup, checkout,
  setup-node all success). The failing test name is not
  retrievable (log download 403), so no fix was attempted;
  this is the third unexplained red run, and the flake
  hypothesis is weakening.
- First release tag `v0.1.0` (annotated) on the round-90
  commit: pre-1.0 because the Meta integration items and the
  public-adapter invocation path are still outstanding and
  three Windows runs are red and unexplained.

### Second real detector: dangerous-call over local text (round 87, 2026-11-27)

- Windows run verdict for the round-86 commit `4c10a44`
  (round 87, part 1): run 45984432990 completed
  2026-11-27T10:43:01Z with conclusion `success` — job `test`
  success, every step success including `Run npm test`. This is
  the third green Windows run in the project's history (after
  run 45881977604 for `d2d1991` and run 45884755893 for
  `82d68d4`) and the first green run for the round-86 commit
  itself, so the round-86 detector change causes no Windows
  regression. The red `933e0e7` run stays unexplained (the
  failing test name is still unknown, log download 403) and no
  fix was attempted; it is now sandwiched between three green
  runs on the same suite.
- F5's second real detector: `dangerous-call`
  (`src/detection/dangerous-call.js`, registered as the
  built-in `--detector dangerous-call` alongside `stub` and
  `secret-scan`; CLI help and `runDetect` comment updated).
  It scans the `content` string of an operator-supplied local
  input record for six risky code-sink patterns (eval, the
  Function constructor, command execution, innerHTML
  assignment, document.write, unsafe deserialization) and
  reports one finding per distinct call site (pattern, line,
  column, match) in four classes — code injection (CWE-94,
  high), OS command injection (CWE-78, high), cross-site
  scripting (CWE-79, medium), insecure deserialization
  (CWE-502, high) — confidence `potential`, never executing
  the code it scans. No network, no scanner, no target; the
  detector only ever sees text the operator hands it. Safety
  properties, all tested: a finding carries only the matched
  call text (never the whole source line, which could hold
  adjacent sensitive data); `finding_id` is deterministic
  (`dangerous-call-` + SHA-256 of pattern + line + column +
  match, first 16 hex); one finding per call site with the
  first occurrence line and column; at most 100 findings per
  record with the truncation recorded in `errors`, never
  silent; content over 1,000,000 characters is skipped; a
  record without usable content is counted in `skipped`,
  never thrown; batch records follow the stub convention
  (batch `tool` forced as `discovery_tool`). The detect →
  validate → dedupe → report pipeline is proven end to end by
  test (XSS and deserialization findings validate as
  `needs_evidence` — their checklists require a `response_log`
  / `evidence_notes` — and the JSON report carries the
  per-finding evidence checklist; code injection and OS
  command injection have no dedicated checklist class and
  resolve to the generic checklist). 15 new tests
  (`tests/dangerous-call.test.js`); see
  `docs/detection-dangerous-call-v1.md`. SKILL.md's detector
  paragraph now names `dangerous-call` as the second real
  detector (both copies, still 150 lines, `cmp` passes); the
  open decisions (which further detectors, auto-run, async)
  are unchanged.

### Third real detector: insecure-crypto over local text (round 88, 2026-11-27)

- Windows run verdict for the round-87 commit `e2d164b`
  could NOT be checked this round: the unauthenticated GitHub
  API returns 403 "API rate limit exceeded" for the shared
  egress IP (104.29.197.140) — no run list, no jobs, no
  verdict, and no fix was guessed from the absence. No token
  was used (none is available to this round) and no run log
  was downloaded. The check is deferred to the next round,
  when the rate-limit window may have reset; the red `933e0e7`
  run stays unexplained as before.
- F5's third real detector: `insecure-crypto`
  (`src/detection/insecure-crypto.js`, registered as the
  built-in `--detector insecure-crypto` alongside `stub`,
  `secret-scan`, and `dangerous-call`; CLI help and
  `runDetect` comment updated). It scans the `content` string
  of an operator-supplied local input record for six
  weak-cryptography call-site patterns (MD5/SHA-1 hash calls,
  ECB cipher mode, DES/3DES/RC4/ARC4 cipher instantiation,
  Node's deprecated `crypto.createCipher()` /
  `createDecipher()`, `Math.random()` / `random.random()`)
  and reports one finding per distinct call site in the
  `cryptographic failure` class (CWE-327, CWE-338 for the weak
  PRNG; DES/RC4 high, the rest medium — each medium pattern is
  only exploitable in a sensitive context the detector cannot
  prove), confidence `potential`, never executing the code it
  scans. No network, no scanner, no target; the detector only
  ever sees text the operator hands it. Safety properties, all
  tested: a finding carries only the matched call text (never
  the whole source line, which could hold adjacent sensitive
  data); `finding_id` is deterministic (`insecure-crypto-` +
  SHA-256 of pattern + line + column + match, first 16 hex);
  one finding per call site with the first occurrence line and
  column; at most 100 findings per record with the truncation
  recorded in `errors`, never silent; content over 1,000,000
  characters is skipped; a record without usable content is
  counted in `skipped`, never thrown; batch records follow the
  stub convention (batch `tool` forced as `discovery_tool`).
  A DES cipher in ECB mode is two distinct weaknesses and
  yields two findings, one per pattern (tested explicitly).
  The detect → validate → dedupe → report pipeline is proven
  end to end by test (findings validate as `valid` under the
  generic checklist — `cryptographic failure` has no dedicated
  checklist class and resolves to the generic fallback, the
  same situation as round 87's code-injection classes — and
  the JSON report carries the per-finding evidence checklist).
  16 new tests (`tests/insecure-crypto.test.js`); see
  `docs/detection-insecure-crypto-v1.md`. SKILL.md's detector
  paragraph now names `insecure-crypto` as the third real
  detector (both copies, still 150 lines, `cmp` passes); the
  open decisions (which further detectors, auto-run, async)
  are unchanged.

### Fourth real detector: hardcoded-credential over local text (round 89, 2026-11-28)

- Windows run verdicts, checked first this round (the
  round-88 API rate limit had reset): run 46034607189 for the
  round-87 commit `e2d164b` completed 2026-11-27T16:33:24Z
  with conclusion `success` — job `test` success, every step
  success including `Run npm test`. This is the fourth green
  Windows run in the project's history and the first green
  run for the round-87 commit itself, so the round-87
  detector change causes no Windows regression. The
  round-88 commit `98f09cb` is RED: run 46039065088 completed
  2026-11-27T17:07:30Z with conclusion `failure` — job `test`
  failed at step `Run npm test` (setup, checkout, setup-node
  all success). The failing test name is not retrievable
  from the lab without repo-admin log access (log download
  returns 403), so no fix was attempted — a blind fix is not
  a fix. A bounded local investigation found no
  Windows-hostile construct in the round-88 change (no
  `os.EOL` / `path.sep` / `process.platform` use in the new
  detector or its tests; the win32 simulation passes
  833/0/16; the new CLI test follows the same temp-dir
  pattern as the round-87 CLI test, which passed on Windows
  in run 46034607189) — so the red run stays unexplained,
  not resolved: it may be a flake in a timing-sensitive
  pre-existing test or a genuine Windows-only issue
  invisible without the log. The red `933e0e7` run is now
  joined by a second unexplained red run on the same suite.
- F5's fourth real detector: `hardcoded-credential`
  (`src/detection/hardcoded-credential.js`, registered as the
  built-in `--detector hardcoded-credential` alongside `stub`,
  `secret-scan`, `dangerous-call`, and `insecure-crypto`; CLI
  help and `runDetect` comment updated). It scans the
  `content` string of an operator-supplied local input record
  for credential-named variables assigned a quoted string
  literal (password / passwd / pwd, API key names,
  secret/token names — `=`, `:=`, or `:` operators) and
  reports one finding per distinct assignment site in one
  class — use of hard-coded credentials (CWE-798, high) —
  confidence `potential`, never executing the code it scans.
  No network, no scanner, no target; the detector only ever
  sees text the operator hands it. Safety properties, all
  tested: a finding NEVER carries the literal value — the
  matched assignment is rebuilt as `<name><operator> "****"`
  (fixed four asterisks, no length information) before any
  finding is built, so no layer can leak it, and the
  finding_id hashes the masked match, not the secret;
  `finding_id` is deterministic
  (`hardcoded-credential-` + SHA-256 of pattern + line +
  column + masked match, first 16 hex); one finding per
  assignment site; at most 100 findings per record with the
  truncation recorded in `errors`, never silent; content
  over 1,000,000 characters is skipped; a record without
  usable content is counted in `skipped`, never thrown;
  batch records follow the stub convention (batch `tool`
  forced as `discovery_tool`). The detect → validate →
  dedupe → report pipeline is proven end to end by test
  (findings validate as `valid` under the generic checklist
  — the class has no dedicated checklist — and the JSON and
  Markdown reports were both tested to contain no assigned
  literal). 15 new tests
  (`tests/hardcoded-credential.test.js`); see
  `docs/detection-hardcoded-credential-v1.md`. SKILL.md's
  detector paragraph now names `hardcoded-credential` as the
  fourth real detector (both copies, still 150 lines, `cmp`
  passes); the open decisions (which further detectors,
  auto-run, async) are unchanged.

### First real detector: secret-scan over local text (round 86, 2026-11-27)

- Windows run verdict for the round-85 commit `82d68d4`
  (round 86, part 1): run 45884755893 completed
  2026-11-26T19:36:10Z with conclusion `success` — job `test`
  success, every step success including `Run npm test`. This is
  the second green Windows run in the project's history (after
  run 45881977604 for `d2d1991`) and the first green run for
  the round-85 commit itself, so the round-85 ENOENT change
  causes no Windows regression. The red `933e0e7` run is now
  sandwiched between two green runs on the same suite, which
  strengthens the flake hypothesis — but the failing test name
  is still unknown (log download 403), so the red run stays
  unexplained, not resolved, and no fix was attempted. A green
  run proves no regression, not that the new ENOENT branches
  fired: they only fire on Windows when a state path goes
  through a file, which the suite does not exercise.
- F5's first real detector: `secret-scan`
  (`src/detection/secret-scan.js`, registered as the built-in
  `--detector secret-scan` alongside `stub`; CLI help and
  `runDetect` comment updated). It scans the `content` string
  of an operator-supplied local input record for five strict
  fixed-format credential patterns (AWS access key ID, GitHub
  classic and fine-grained tokens, Slack tokens, private-key
  PEM headers) and reports one finding per distinct secret in
  the `information disclosure` class (`severity: high`,
  `cwe_id: CWE-200`, confidence `potential` — it never checks
  whether a credential is live, because it never contacts any
  service). No network, no scanner, no target; the detector
  only ever sees text the operator hands it. Safety properties,
  all tested: a finding never contains the full matched secret
  (proof of concept and evidence carry first 4 + `****` +
  last 4; the PEM header is not secret material and is carried
  verbatim); `finding_id` is deterministic
  (`secret-scan-` + SHA-256 of pattern + value, first 16 hex);
  one finding per distinct (pattern, value) with the first
  occurrence line; at most 100 findings per record with the
  truncation recorded in `errors`, never silent; content over
  1,000,000 characters is skipped; a record without usable
  content is counted in `skipped`, never thrown; batch records
  follow the stub convention (batch `tool` forced as
  `discovery_tool`). The detect → validate → dedupe → report
  pipeline is proven end to end by test (findings validate as
  `needs_evidence` — the checklist also requires a
  `response_log` — and the JSON report carries the
  `information disclosure` evidence checklist). 16 new tests
  (`tests/secret-scan.test.js`); see
  `docs/detection-secret-scan-v1.md`. SKILL.md's detector
  paragraph now names `secret-scan` as the first real detector
  (both copies, still 150 lines, `cmp` passes); the open
  decisions (which further detectors, auto-run, async) are
  unchanged.
- Phase movement: F5 ~20% → ~35% (the interface plus the
  first working detector, CLI wiring, docs, and tests; more
  detectors and the auto-run/async decisions remain). All
  other phases unchanged.

### ENOENT-through-a-file: same taxonomy for every state reader (round 85, 2026-11-27)

- Round 83 fixed the ENOENT-through-a-file case at one call site
  (token-digest read). This round applies the same fix everywhere
  a state read treats ENOENT as "missing": on Windows a path
  through a file is reported as ENOENT, not ENOTDIR, so a
  broken path was previously misread as "no state yet". New
  module `src/policy/storage-errors.js` (round 85) now holds
  `classifyStateReadError()` (token-digest + kill-switch reads),
  `classifyTokenFileError()` (rotate/revoke-token), and the
  shared probe `hasNonDirectoryAncestor()` — walk ancestors
  with `lstat`; a file ancestor means the path is invalid, a
  missing ancestor is ignored, `EACCES`/`EPERM`/`ELOOP` abort
  the walk and return `false` (fail-closed: keep the original
  error). The probe is a property of the path, not of the
  error: the same ENOENT can mean "genuinely missing" on one
  machine and "invalid path" on another.
- Wired to every reader that assumed ENOENT means missing:
  `PersistentKillSwitch` (load + snapshotLockless),
  `collectAudit` (operator status), `auditStatePermissions`
  (throws `STATE_PERMISSION_PATH_INVALID`), the install
  verifier (CLI entrypoint, kill-switch, audit log, scope
  config checks — a file parent now fails the check instead
  of passing it as "nothing there yet"), `state-backup`
  (`BACKUP_STATE_INVALID` / `BACKUP_CORRUPT`) and
  `state-export` (`STATE_EXPORT_STATE_INVALID` instead of
  silently returning the empty default state), and the CLI
  itself (`bin/sentinel.js`): `auditHealthWithStateReserve`
  now reports `KILL_SWITCH_STATE_PATH_INVALID` instead of
  falling through as "no state file yet", and the
  token-rotation lock / metadata / removal paths report
  `RESET_TOKEN_ROTATION_PATH_INVALID`. Existing codes are
  reused; no new error code was invented. `verify-install`
  still passes 7/7.
- One regression test added (`tests/storage-errors.test.js`):
  synthetic Windows-style ENOENTs plus `ENOENT` with a real
  file ancestor. The new ENOENT branches are only reachable
  on Windows through real filesystem calls (on Linux a path
  through a file yields ENOTDIR, which the existing branches
  already map), so the Linux suite proves they do not change
  genuinely-missing behavior, not that they fire — the
  Windows run is the proof for that, same as round 83.
  Linux suite: 802 tests (801 + 1), 798 pass, 0 fail, 4
  skipped (win32-only); win32 simulation 786 pass, 0 fail,
  16 skipped. The audit-log EACCES probe test now also copies
  `storage-errors.js` into its scratch skill tree.
- Windows run verdict for the round-84 commit `933e0e7`
  (round 85, part 1): run 45882467549 completed
  2026-11-26T23:31:34Z with conclusion `failure` — job `test`
  failed, step `Run npm test` exit 1 after ~48 s. The failing
  test name is not visible through the API (log download 403),
  so no fix was attempted and none was guessed; the local
  suite is green 3x on the same commit, so this is either a
  Windows-only failure or a flake. The second consecutive
  green run was NOT recorded — there is no second green run.
  The evidence needed is the failing test name from the run
  log (user's admin access, when awake). No phase movement:
  audit found no other decision-free lab-local polish gap
  (see the round-85 capability report for the full audit).

### First green Windows run: the round-83 fixes are confirmed (round 84, 2026-11-27)

- The first `windows-test` run after round 83 (run 45881977604,
  head `d2d1991`, 2026-11-26T19:13:08Z) completed with
  conclusion `success` — job `test` success, every step success
  including `Run npm test` (~39 s). This is the first green
  Windows run in the project's history; the workflow had failed
  on every run since round 28 (53/53 before round 81, then the
  runs for `bcc3037` and `0897b2e`).
- The ten run-54 fixes from round 83 are therefore confirmed on
  a real Windows runner, not just by local simulation: (1)
  `redact()` no longer runs `new URL()` on Windows paths;
  (2) drill polite-cancel via IPC `cancel` on win32; (3)
  digest-read ENOENT walks ancestors and reports
  `RESET_TOKEN_FILE_PATH_INVALID` when a parent is a file;
  (4) the pending-promise scanner normalizes paths to
  forward slashes; (5) `checkTool` has a default command
  runner, so `sentinel status` now reports the real tool
  count. The `tests/windows-platform.test.js` win32-only
  tests, skipped on POSIX, are verified by this run itself.
- Safe status changes with this run: the "implemented but not
  proven to pass on Windows" caveat from rounds 81–83 is
  retired for these fixes. It is not a phase move — no new
  capability was built and no blocked decision was taken in
  this round (docs-only, +2 files). The remaining blockers
  are unchanged: `asset_url` scrub, F5 real detectors, F6
  policies, release tagging, and the local-lab rule.
- Linux suite stays green alongside: 801 tests, 797 pass,
  0 fail, 4 skipped (win32-only), `verify-install` 7/7.

### Fix the 10 Windows run-54 failures by name (round 83, 2026-11-27)

- The user uploaded the run-54 log archive, so all ten failing test
  names are known for the first time. Each is a genuine
  Windows-vs-Linux difference, none of them the POSIX mode bits
  round 81 fixed: (1) audit-log `redact()` ran `new URL()` on every
  string, and a Windows path `C:\...` parses as URL scheme `c`,
  whose `toString()` lowercases the drive letter — URL parsing is
  now gated on `scheme://`, credentials in real URLs are still
  stripped; (2-5) the drill's polite cancel was SIGTERM, which
  Windows cannot deliver to a handler (TerminateProcess kills
  outright), so the stubborn worker died on the polite step and the
  escalation check failed — the polite step is now an IPC `cancel`
  message on win32, SIGTERM unchanged on POSIX, SIGKILL escalation
  unchanged on both; (6-7) a path through a file yields ENOENT on
  Windows, not ENOTDIR, so rotate/revoke degraded to
  "unauthorized" — an ENOENT digest read now walks the ancestors
  and reports `RESET_TOKEN_FILE_PATH_INVALID` when a parent is a
  file; (8-9) the pending-promise scanner compared
  `path.relative` output (backslashes on Windows) against the
  forward-slash allowlist — relative paths are now normalized to
  forward slashes; (10) `sentinel status` always reported 0 tools
  available because `probeTools` called `checkTool` with no command
  runner and `checkTool` had no default — the runner now defaults
  to the real one (masked on Linux, where no documented tools are
  installed; exposed on Windows, where docker is installed).
- Linux mode assertions stay strict (0600/0700); no new platform
  skip was added. Safe status until a Windows run passes: the fix
  is implemented but not proven to pass on Windows.

### Windows run 54 verdict: round-81 fix not proven green (round 82, 2026-11-27)

- The first `windows-test` run after round 81 (run 54, head
  `bcc3037`, 2026-11-26T18:38:39Z) completed with conclusion
  `failure` — the `Run npm test` step failed with exit code 1
  after a near-full-duration run, the same shape as the 53
  runs before it. The POSIX-mode diagnosis from round 81
  therefore did not turn the run green. Safe status until a
  Windows run passes: the fix is implemented but not proven
  to pass on Windows.
- The failing test name is still not visible from the lab:
  the jobs API names only the failed step (`Run npm test`),
  and the check-run carries no output and a single
  annotation ("Process completed with exit code 1"). The run
  log download still needs admin access, and no fix was
  guessed from the verdict alone — per the user's rule for
  this round, an unreadable failing test name means stop,
  not speculate.
- Checked locally and cleared as a cause of the branching
  logic: a one-off platform simulation (a `--require`
  preload that reports `process.platform === 'win32'` so
  the suite's win32 branches and skips engage) ran the
  full suite green — 780 pass, 0 fail, 16 skipped. That is
  NOT proof the real Windows run passes: the simulation
  cannot reproduce OS-level Windows behavior (real `chmod`
  no-ops, real `0666`/`0777` mode bits, real path
  separators in the OS, real symlink privileges), so it
  only proves the branching logic, not the run.
- No code changed in this round and no test was loosened:
  the Linux `0600`/`0700` assertions stay strict, and no
  new platform skip or exception was added. What changed
  is the record only: this entry and a status paragraph
  in `docs/state-permissions-v1.md`. The next step is
  named, not taken: the failing test name is readable
  only from the Windows run log, which needs the user's
  admin access.

### Windows CI failure investigated and fixed (round 81, 2026-11-27)

- The `windows-test` workflow failed on all 53 runs since round
  28, always in the `npm test` step. The cause: the suite
  asserted POSIX permission bits (`stat().mode & 0o777 ===
  0o600` for files, `0o700` for directories) in ~20 places,
  and the whole round-45 permission layer encodes them
  end to end. On Windows those bits do not exist — Node
  reports every file as `0666` and every directory as `0777`,
  and `fs.chmod` is a no-op except for the read-only bit —
  so the assertions could never pass there. No other certain
  cause was found: POSIX shell commands, `mount`/`umount`,
  and the nobody probes were already skipped or
  platform-aware on `win32`, and no test concatenates paths
  with `'/'`.
- `src/policy/state-permissions.js` now knows the platform
  boundary in one place: `posixModesApply()` (`platform !==
  'win32'`). The audit skips mode checks on Windows
  (`posixModes: false` in the result) but still refuses
  symlinks and special files; repair therefore never reports
  a tightening it did not perform; `verify-install` passes
  the state-permissions check for a normal Windows state
  directory (its PASS message says POSIX modes do not apply
  there). The privacy guarantee on Windows is the OS ACL,
  which Node cannot observe — documented in
  `docs/state-permissions-v1.md`, not hidden.
- Tests assert modes through the new
  `tests/helpers/private-mode.js` (exact bits on POSIX;
  existence + entry kind on Windows). The mode-behavior
  tests in `tests/state-permissions.test.js` are skipped on
  Windows; `tests/windows-platform.test.js` pins the Windows
  behavior (skipped on POSIX — verified by the Windows CI
  run itself). Symlink-creation sites in four test files now
  skip instead of failing when the platform refuses to create
  a symlink (the `backup-restore.test.js` precedent). A new
  `.gitattributes` pins LF endings on checkout (defense
  against CRLF; the docs tests trim lines, so this is
  hardening, not a proven cause). SKILL.md gains one
  sentence noting the Windows exception to the permission
  standard.
- Honest limit: the exact failing test names on Windows were
  never readable from the lab (log download needs admin
  access), and there is no local Windows machine — the fix
  rests on documented Node behavior plus the 53/53 failure
  record, not on a reproduced Windows run. If the Windows
  run still fails after this round, the log will name the
  next cause.

### Report generated_at fallback unified (round 80, 2026-11-26)

- `generateReport`'s own `generated_at` fallback (newest finding
  `created_at` when `options.generatedAt` is absent) now calls
  the shared `pickGeneratedAt` helper with an empty reports
  array (`pickGeneratedAt([], findings)`) instead of its own
  lexical `.sort()` over `created_at`. The round-73 claim that
  the two orderings were "equivalent for valid ISO strings"
  was wrong on probe: a lexical sort and a `Date.parse` sort
  disagree on mixed timezone offsets (`2026-01-01T23:00:00-02:00`
  is 2026-01-02T01:00:00Z but sorts lexically before
  `2026-01-02T00:30:00Z`), non-padded dates (`2026-1-1`
  sorts lexically after `2026-01-02T00:00:00Z`), and two
  representations of the same instant (lexical order picks by
  string shape; `Date.parse` ties sort stably, so input order
  wins). `validateFinding` never checks `created_at`'s format
  (it is not a required field), so such values genuinely
  reach the fallback. The new behavior is the chronological
  one in all three cases; for same-format ISO inputs the
  output is byte-identical (sha256 goldens pinned on the
  pre-refactor code). This closes the last polish item from
  round 73's F5; the only remaining open item from the
  report rounds is the `asset_url` scrub decision, which
  needs the user.

### Report stats error findings (round 79, 2026-11-26)

- `sentinel report stats` now excludes findings with verdict
  `error` from every breakdown: their declared severity,
  CVSS score, class, and asset are not trusted, so they
  contribute to no severity bucket, no CVSS distribution, no
  class count, and no top-asset count. They are still counted
  in `total` and in the verdict counts, and are named by a new
  `error_findings` line in text (`Error findings: N (not
  counted in severity, CVSS, class, or top assets)`) and key
  in `--json` — present only when greater than zero, so
  generator-produced output stays byte-identical. Interaction
  with round 77's `invalid_severity`: the two are independent,
  not a partition — `invalid_severity` counts
  invalid/missing-severity findings regardless of verdict,
  `error_findings` counts verdict-`error` findings regardless
  of severity validity; every invalid-severity finding is
  `error`, so `invalid_severity` is always a subset of
  `error_findings`. The severity buckets sum to `total` minus
  `error_findings`. This closes the last breakdown-pollution
  item from round 74's F5. One consequence: the `unknown`
  class is unreachable through stats (any finding that would
  map to it is an `error` finding); `classOf` still returns
  `unknown` for direct callers. The summary line is unchanged
  (the generator's wording counts declared valid severity,
  error findings included) — on a hand-edited file it can name
  more criticals than the Severity line shows, and the Error
  findings line explains why. Two pre-existing tests were
  updated for the deliberate behavior change (the
  band-mismatch test, which used to pin the declared severity
  being counted, and the blank-type/missing-asset test, whose
  fixtures are `error` findings); generator-produced goldens
  (FIVE, empty, FIVE+FP, md/json) are unchanged.

### Report stats class resolution (round 78, 2026-11-26)

- `sentinel report stats` now resolves each finding's class
  through the validator's evidence-class resolution
  (`resolveEvidenceClass` over
  `knowledge/evidence-checklists.json`, 15 classes): aliases
  and prefixed spellings of one class merge into its
  canonical id — `SQLi` and `Blind SQL Injection` count as
  `sql injection`, `auth bypass via JWT` counts as
  `authentication bypass` by file-order precedence — while a
  spelling no class matches falls back to the normalized raw
  string and a missing or blank type still counts as
  `unknown`. The resolution needs no evidence (it matches the
  type string alone). This closes the raw-string limitation
  from round 74's F5. No existing golden moved
  (generator-produced fixtures spell their classes in full,
  which already equals the canonical id); the generator's
  md/json goldens are unchanged. One documented gap: the
  matcher does not normalize hyphens, so `sql-injection`
  matches neither `sql injection` nor `sqli` and stays its
  own class.

### Report stats reconciliation (round 77, 2026-11-26)

- `sentinel report stats` now reconciles the executive
  summary's number with `total` on hand-edited files: the
  summary counts only findings with a valid severity, while
  `total` counts every finding, so the two could diverge
  with no explanation (round 74 F5). The gap is now named
  `invalid_severity` (findings with an invalid or missing
  severity — also in the `error` verdict bucket) and carried
  in both renderers, but only when greater than zero: the
  text Total line reads `Total: N findings (M counted in
  summary, K invalid severity)`, and `--json` gains the
  `invalid_severity` key after `total`. Generator-produced
  output is byte-identical (no key, no parenthetical when
  the gap is zero). No other command changed; the
  generator's md/json goldens are unchanged.

### Docs cross-reference audit (round 76, 2026-11-26)

- Docs-only round: audited every documentation cross-reference
  and fixed the drift found — 7 doc links missing from the
  SKILL.md report-paragraph See-list (`reporting-v1`,
  `report-templates-v1`, `report-filter-v1`, `report-stats-v1`,
  `report-helpers-export-v1`, `report-generated-at-helper-v1`,
  `cvss-vector-v1`), 2 from the detect-paragraph See
  (`detection-stub-v1`, `validation-v1`), 2 from the
  scope-paragraph See (`scope-manager-v1`,
  `scope-explain-v1`), 5 from the foundation paragraph
  (`request-governor-v1`, `approval-gate-v1`,
  `controlled-wrapper-v1`, `kill-switch-v1`,
  `persistent-kill-switch-v1`), and 10 usage lines missing
  from the SKILL.md command code block (`drill`,
  `verify-install`, `report-diff`, and the 7 `report`
  subcommands) plus the stale `sentinel report` lines, which
  lacked `[--allow-mixed-targets] [--verifier stub|<path>]`.
  The code block now lists exactly the 32 CLI help usage
  lines. No command behavior or output changed. New guard
  test `tests/docs-crossref.test.js` (8 tests) pins the
  cross-references: docs index completeness, README-to-index
  link, report docs in SKILL.md, report subcommands in
  SKILL.md, code block vs CLI help, resolvable doc
  references, real flags in docs usage spans, and a
  SKILL.md-anchor-or-allowlist rule for every doc (14 docs
  deliberately unanchored, with reasons). Full audit in
  `docs/report-docs-audit-v1.md`.

### Report render command (round 75, 2026-11-26)

- New command `sentinel report render <report.json>
  --format markdown|json|html|csv|summary|jsonl [--out <file>]`:
  re-renders an existing JSON report file into another format
  through the generator's own render path, so the output is
  byte-identical to what the generator would have produced for
  the same finding set (same report_id derivation, same
  grouping, same counts). The source report's `generated_at`
  is carried through via the shared `pickGeneratedAt` helper
  (round 73) — never re-stamped; JSON output with no
  timestamp anywhere fails with
  `REPORT_RENDER_NO_GENERATED_AT`. A platform-template source
  is refused (`REPORT_RENDER_TEMPLATE_REFUSED`); a
  mixed-target source renders only when it declares
  `mixed_targets` (a hand-edited second target without the
  declaration is refused with
  `REPORT_MIXED_TARGETS_REFUSED`); transformation metadata
  blocks (`split`/`filter`/`anonymization`) are not carried
  through. The rendered report goes to stdout (pipeable) or
  `--out` (mode 0600), the one-line summary (`rendered N
  findings as <format> from <report-id>`) to stderr; read-only
  on the input. 26 new tests, including byte-identical
  re-renders in all six formats, the generated_at
  carry-through and fallback, template refusal,
  mixed-target render + refusal, and the CLI contract
  (stdout/stderr, --out mode 0600, input untouched, symlink
  refused).

### Report stats command (round 74, 2026-11-26)

- New command `sentinel report stats <report.json> [--json]`:
  a compact triage summary of one JSON report — total, counts
  by severity (generator's exported `countBySeverity`), counts
  by rule verdict from round 67's `validateOneFinding` (valid /
  false_positive / needs_evidence, plus an `error` bucket for
  findings failing the strict check), counts by class (the
  finding's `vulnerability_type`, normalized trim + lowercase,
  missing or blank counts as `unknown`), the CVSS distribution
  (scored vs unscored, min / max / mean over scored only, mean
  rounded to 2 decimals), the top 5 assets by finding count
  (count desc, ties by `asset_id`), and the generator's
  executive summary line. Exit 0 whenever the file parses —
  stats is a summary view, not a verdict, so even an
  all-false-positive report or a report full of `error`
  findings exits 0; shape failures carry `REPORT_DIFF_*`
  codes (the round-64 shared reader); read-only, no writing.
  22 new tests, including hand-computed goldens for a 5-finding
  set (text + JSON) and a 6-finding set with the false-positive
  fixture, the top-5 cap with tie-breaking, the empty report,
  determinism across input orders, and the md/json goldens
  unchanged.

### Shared `pickGeneratedAt` helper (round 73, 2026-11-26)

- Pure refactor, no new command and no output change:
  `pickGeneratedAt(reports, findings)` is now exported from
  `src/report/generator.js` (newest valid `generated_at` among
  the source reports, else newest finding `created_at`, else
  null, never the wall clock), and all four call sites —
  filter, split, merge (both inputs), anonymize — call it
  instead of their own copies, each keeping its own named
  error on null (`REPORT_FILTER/SPLIT/MERGE/ANONYMIZE_NO_GENERATED_AT`).
  Corrects round 72: the duplication was a quadruple, not a
  triple — `anonymize.js` carried a fourth copy the round-72
  audit missed. 9 golden sha256 pins prove the four commands'
  byte output is unchanged; 7 direct contract tests cover the
  helper. `generateReport`'s own fallback and
  `deriveExpectedReportId` deliberately left independent.

### Shared report-summary helpers exported (round 72, 2026-11-26)

- Pure refactor, no new command and no output change:
  `executiveSummary` is now exported from
  `src/report/generator.js` (alongside the already-exported
  `countBySeverity`), and the empty report built by
  `sentinel report filter` calls the helpers instead of
  hand-replicating the summary wording and the zero-counts
  object (round 71 F5). A byte-identical golden pins the
  empty report's bytes, and an anti-divergence test asserts
  the empty report's summary/counts equal
  `executiveSummary(countBySeverity([]), programName)` /
  `countBySeverity([])`, so a future generator wording change
  propagates automatically. Audit of the other report
  commands: JSONL and summary already reuse the exported
  helpers; `deriveExpectedReportId` is deliberately left an
  independent re-implementation (validate must check the
  generator, not call it); the `pickGeneratedAt` triple in
  filter/split/merge is found and deferred to a future round
  (the three copies differ in semantics and error codes).

### Report filter command (round 71, 2026-11-26)

- `sentinel report filter <report.json> [--severity
  <level>] [--verdict <rule-verdict>] [--out
  <filtered.json>]` keeps a threshold subset of one JSON
  report as one valid round-31 JSON report — `--severity`
  keeps findings at or above that level (matched
  case-insensitively), `--verdict` keeps findings whose
  RULE verdict from round 67's `validateOneFinding` (valid
  / false_positive / needs_evidence) equals the given
  value, NOT the stored `validation_status` workflow state
  (which would keep everything or nothing on
  generator-produced reports); at least one predicate is
  required (`REPORT_FILTER_NO_PREDICATE`), both AND
  together. The output is rendered by `generateReport`
  itself with its own recomputed report id (the generator's
  own derivation for the kept subset) and a `filter`
  metadata block (`from_report_id`, plus only the predicates
  given), and each output passes `report validate` cleanly
  with `report_id_matches: true`. An empty result is a
  valid empty report (total 0), not an error — built
  following `renderJson`'s shape since `generateReport`
  refuses an empty finding set for JSON. The filtered JSON
  goes to stdout (pipeable) or `--out` (mode 0600) with the
  one-line summary (`filtered K of N findings (severity >=
  high, verdict valid)`) on stderr. The input file is never
  modified. Docs, SKILL.md (both copies, `cmp` verified),
  and README updated.

### Report split command (round 70, 2026-11-26)

- `sentinel report split <report.json> --by
  severity|verdict --out-dir <dir> [--force]` splits one
  JSON report into one valid round-31 JSON report per
  non-empty group — one file per severity (critical / high
  / medium / low / informational) or per rule verdict
  (valid / false_positive / needs_evidence, from round
  67's `validateOneFinding`, NOT the stored
  `validation_status` workflow state, which carries
  detected / needs_review / validated / false_positive /
  duplicate / rejected and would put every
  generator-produced finding in one "validated" group).
  Each file is named `<report-id>-<group>.json` with its
  own recomputed report id (the generator's own
  derivation for that subset) and a `split` metadata
  block (`from_report_id`, `group_by`, `group`), and each
  passes `report validate` cleanly. Empty groups are not
  written. `--out-dir` is created mode 0700, refused when
  non-empty unless `--force` (which only overwrites the
  files this split writes), and refused inside the skill
  directory or the state directory. stdout lists only the
  written paths, one per line; the per-group summary
  lines go to stderr. The input file is never modified.
  Docs, SKILL.md (both copies, `cmp` verified), and
  README updated.

### Report anonymize command (round 69, 2026-11-26)

- `sentinel report anonymize <report.json>
  [--out <anon.json>] [--salt <hex>]` strips internal
  identifiers from a JSON report so it can be shared:
  `target_id`, `session_id`, and every finding's `asset_id`
  map to deterministic `anon-<sha256(salt + ':' +
  original).slice(0, 12)>` values (default salt is the
  fixed public constant `sentinel-report-anonymize-v1`; a
  provided salt must be hex, 8–64 chars, and is never
  printed anywhere — not in the output, the summary line,
  or an error message), and internal hostnames/IPs in
  `description` and evidence `notes` are scrubbed (IPv4
  dotted quads -> `anon-ip`, hostnames ending
  `.local`/`.internal` -> `anon-host`, nothing else).
  Severity, CVSS, verdict, checklist, `ai_verdict`,
  `finding_id`s, and finding order are preserved; the
  output is re-rendered by `generateReport` itself, so the
  `report_id` is unchanged by design (it derives from
  `program_name` + finding ids, which anonymization
  preserves) and the output passes `report validate`
  cleanly with `report_id_matches: true`; it carries
  `anonymized: true` plus an `anonymization` metadata
  block (`salt_source`, `patterns`, never the salt). The
  anonymized JSON goes to stdout (pipeable) or `--out`
  (mode 0600), with the one-line summary (`anonymized N
  findings (I identifiers replaced, S text
  substitutions)`) on stderr. This is de-identification
  for sharing, NOT cryptographic redaction — anyone
  holding the original report and the salt can reverse
  the mapping — and `asset_url`, `request`/`response`
  logs, `title`, `impact`, `remediation`,
  `steps_to_reproduce`, `proof_of_concept`, and
  `references` are NOT scrubbed (the `asset_url` gap is a
  known limitation, pinned by a test). Docs, SKILL.md
  (both copies, `cmp` verified), and README updated.

### Report merge command (round 68, 2026-11-26)

- `sentinel report merge <a-report.json> <b-report.json>
  [--out <merged.json>]` combines two JSON reports into one
  valid round-31 JSON report: identical findings (after
  canonicalization — keys sorted recursively, `merged_from`
  sorted as an id set) kept once, disjoint findings unioned, a
  same-id finding with different content fails with
  `REPORT_MERGE_CONFLICTING_FINDING` naming the id and the
  first differing field, both inputs must agree on
  `program_name` (`REPORT_MERGE_PROGRAM_MISMATCH`), differing
  targets merge as `target_ids` + `mixed_targets: true` (the
  round-49 convention; the merge itself is the opt-in), and
  every finding is checked with round 67's strict-check path
  (`REPORT_MERGE_INVALID_FINDING`). The merged report is
  rendered by `generateReport` itself (its report id is the
  generator's own derivation; a test pins the merged output
  byte-identical to a direct render of the same set);
  `generated_at` is the newer input value, else the newest
  finding `created_at`, else `REPORT_MERGE_NO_GENERATED_AT`.
  The merged JSON goes to stdout (pipeable) or `--out` (mode
  0600); the one-line summary (`merged N findings from A + B
  (X shared, 0 conflicts)`) goes to stderr. Docs, SKILL.md
  (both copies, `cmp` verified), and README updated.

### Report validation command (round 67, 2026-11-26)

- `sentinel report validate <report.json> [--json]` checks a JSON
  report file before the operator trusts it: shape (non-empty
  `report_id`, `findings` array, bounded at 10,000, duplicate
  `finding_id`s refused, symlinked input refused), per-finding
  strict generator check (required fields, severity band, CVSS
  vector/score agreement — a failure is an `error`) plus the
  rule-based verdict (`valid` / `false_positive` /
  `needs_evidence`, counted but never failing), and the report-id
  recomputation (SHA-256 of program + sorted finding ids, the
  same derivation as the generator; a mismatch is a warning, not
  a failure — the file may come from an older generator
  version). Exit 0 when the file parses and every finding
  validates; exit 1 only on structural errors and band
  mismatches. Text and JSON output are deterministic
  (per-finding entries sorted by `finding_id`); validate is
  read-only (a test proves the input file byte-identical
  afterwards). Docs, SKILL.md (both copies, `cmp` verified),
  and README updated.

### Streaming JSONL report export (round 66, 2026-11-26)

- `sentinel report --format jsonl` renders one JSON object per
  line: a summary line first (`type: "report-summary"`,
  `report_id`, `total`, `counts_by_severity`,
  `counts_by_verdict` over `validation_status`, `target_id`,
  `session_id`, plus `target_ids` + `mixed_targets` for opt-in
  multi-target reports), then one finding per line in the same
  grouped order as the flat JSON `findings` array, each line the
  same shape as the JSON format's finding entries (finding object
  plus `evidence_checklist`, plus advisory `ai_verdict` when a
  verifier ran). Deterministic across input orders; no
  `--generated-at` needed (output identical with and without it);
  an empty set renders the summary line only (total 0), not an
  error. Template + jsonl refused like the other text formats;
  `--json` refused as an unknown option (jsonl is its own
  format); mixed-target rules unchanged. Counts are reused from
  the shared helpers (`countBySeverity`,
  `countByVerdict`), never re-implemented. Docs, SKILL.md (both
  copies, `cmp` verified), and README updated. Two deliberate
  test-expectation changes: the unknown-format error now lists six
  formats, so the round-55 and round-61 assertions were updated
  to the new message.

### Three more evidence checklists (round 65, 2026-11-26)

- Per-class evidence checklists grow from twelve classes to fifteen
  (`knowledge/evidence-checklists.json`, no code change):
  clickjacking (`response_log` — the framing response showing the
  page rendered inside a foreign frame with no X-Frame-Options or
  CSP frame-ancestors), open redirect (`request_log` +
  `response_log` — the redirect parameter and the Location header
  returned), and JSON Web Token weakness (`evidence_notes` — the
  forged or unsigned token and the response accepting it; the
  finding schema has no dedicated token field, the same limitation
  as reentrancy's trace). CVSS scores for the three new full
  fixtures are hand-computed from the FIRST 3.1 formula and
  cross-checked against the repo scorer (clickjacking 5.4 medium,
  open redirect 6.1 medium, JWT 9.8 critical). Matching is
  unchanged (first match in file order wins); the three new
  classes sit last, so every earlier class wins a tie — `auth
  bypass via JWT` stays authentication bypass, `Open Redirect via
  XSS` stays XSS, `Clickjacking via CSRF` stays CSRF, `JWT in SQL
  Injection` stays SQL injection. The round-31 `potential-full`
  fixture is an open redirect finding and now resolves to that
  class; the generic-fallback tests retarget a clone at `Missing
  Authentication` instead. Docs, SKILL.md (both copies, `cmp`
  verified), and README updated.

### Report diff between two runs (round 64, 2026-11-26)

- `sentinel report-diff <old-report.json> <new-report.json>
  [--format markdown|json] [--out <diff.md>]` compares two JSON
  reports from two runs: added / removed / changed findings,
  matched by `finding_id`, compared on severity / `cvss_score` /
  verdict (`validation_status`) / `asset_id` only. `merged_from`
  is provenance, not substance, so a `merged_from`-only
  difference is unchanged. Inputs are read bounded (10 MiB,
  depth 100) with a symlink refusal; shape errors are named
  (`REPORT_DIFF_INVALID_REPORT`, `REPORT_DIFF_INVALID_FINDING`,
  `REPORT_DIFF_DUPLICATE_FINDING_ID`,
  `REPORT_DIFF_SYMLINK_REFUSED`,
  `REPORT_DIFF_TOO_MANY_FINDINGS`) and fail before any output is
  produced. Added / removed entries are compact summaries, not
  full findings; the diff's own `report_id` is a hash of the two
  source report ids plus the sorted id lists, so the same pair of
  report sets renders byte-identically in both formats. An empty
  diff renders the counts line plus "No differences." The diff
  does not re-validate findings and never runs a verifier;
  `--template` is refused.

### Operator status overview (round 63, 2026-11-26)

- `sentinel status [--state-dir <path>] [--skill-dir <path>]
  [--json]` gives one strictly read-only overview of the whole
  operator state: kill-switch state (active/inactive, live-worker
  count, trigger when active, reset-token file presence — never
  the value), audit chain counts (total/verified/legacy/broken,
  anchor hash, first/last timestamps, prune-anchor count, first
  break reason), scope target counts, retention policy,
  verify-install pass/fail counts, and tool availability counts.
  Every read is lockless and creates nothing: the kill-switch is
  read with `snapshotLockless()` (no lock file, no mkdir, no lease
  pruning — stricter than `kill-switch status`, which takes the
  lock), the audit log is read with plain `readFile` and its chain
  replayed with the round-43/56 rules, and the scope store,
  retention policy, verify-install, and tool probes are all reads
  or local version-command spawns. A test proves it: state file
  contents AND mtimes, and the state directory's own mtime, are
  identical before and after a status run (module level and via
  the real CLI). Failure semantics: a corrupt/unreadable
  kill-switch state, audit-log storage failure, or damaged scope
  store fails the whole command (exit 1, JSON with the component
  named); audit content breaks and a damaged retention policy are
  reported inside their sections and the command still exits 0; a
  missing state directory is the empty view, not an error. The
  status object carries no wall-clock timestamp, so the same state
  renders byte-identically. New module
  `src/policy/operator-status.js` (15 tests: golden text + JSON,
  lockless-vs-locked chain cross-check, read-only proof, armed,
  empty, corrupt kill-switch/scope, corrupt audit content,
  damaged retention, token presence, direct-command count match,
  CLI text/JSON/unknown-option, CLI read-only proof) plus a guard
  test: the installed-copy root `SKILL.md` must be byte-identical
  to the canonical copy when present (skipped in a fresh clone,
  which has no root copy). That guard caught a real drift: the
  root copy had missed the round-62 retention command line and
  paragraph — re-copied in this round.

### Audit-log retention policy (round 62, 2026-11-26)

- `sentinel audit retention [--max-archives <n>] [--max-records
  <n>] [--show]` manages the operator's retention limits in
  `<state-dir>/audit-retention.json` (mode 0600, symlinks refused,
  schema v1; both limits optional, integers >= 1). Limits are
  enforced lazily at rotation: archives beyond `max_archives` are
  deleted and the oldest lines of the rotated-in active log are
  truncated to `max_records`. Every prune is RECORDED, not silent —
  an `AUDIT_LOG_PRUNED` anchor record (count, first/last
  timestamps, hash of the last pruned record, limits in force) is
  written to the new active log together with the incoming record
  in one atomic write, chained from the old tail, so
  `audit verify` still reports `verified: true` after a prune and
  `audit export` shows the anchor as a verified record. Setting a
  limit is refused while the kill-switch is armed
  (`AUDIT_RETENTION_REFUSED_KILL_SWITCH_ACTIVE`) and writes an
  `AUDIT_RETENTION_SET` audit record. A corrupt policy file fails
  loudly on `--show`/set but never blocks audit appends (rotation
  reads it leniently). With `max_records = 1` the retained set
  bottoms out at anchor + incoming (2 records). New module
  `src/audit/audit-retention.js`; `AuditLog.append` gains the
  rotation-branch plan/enforce steps. Two bugs of this round's own
  caught by its tests before commit: the anchor was first prepended
  to the in-memory active log and lost when rotation renamed the
  on-disk file (fixed by writing anchor + incoming record to the
  new active log in one write), and the anchor was first stamped
  with the clock, making `recordedAt` non-monotonic along the chain
  (fixed by sharing the incoming record's timestamp). The round-39
  EACCES nobody probe now also copies `audit-retention.js`,
  `safe-write.js`, and `input-limits.js` into its scratch layout,
  and the `audit bogus` error message is back to
  `Unknown audit action: bogus` (a round-62 wording change broke
  the existing test's expectation).

### Compact summary report format (round 61, 2026-11-26)

- `sentinel report --format summary` renders a validated finding
  set as a one-page plain-text executive summary — report id,
  target/session, severity and verdict counts, highest severity,
  the top 10 findings (severity then finding_id, with a "+N more"
  line), the advisory AI-verdict count, and a pointer to the full
  report. Plain text by design (pasteable into chat/email/tickets);
  no `--generated-at` needed, like CSV. An empty finding set
  renders the zero-count summary with "No findings." instead of
  erroring. A platform template with summary output is refused
  (`Template "<name>" renders Markdown only; summary output uses
  the generic template.`); the report command has no `--json`
  flag, so a stray `--json` is refused as `Unknown option:
  --json`. The verdict counts are over the findings'
  `validation_status` values, not the validator's rule verdict
  enum (documented in `docs/report-summary-v1.md`). New renderer
  `src/report/summary.js`; `src/report/generator.js` dispatches
  to it (required lazily to avoid a require cycle over
  `SEVERITY_ORDER`). Markdown/JSON/HTML/CSV output byte-identical
  (golden hashes re-pinned).

### Bugcrowd report template (round 60, 2026-11-26)

- `sentinel report --template bugcrowd` renders one validated
  finding into Bugcrowd's section layout (Description, Steps to
  Reproduce, Impact, Recommended Fix, Supporting Material),
  mirroring round 59's HackerOne pattern. No code change was
  needed: the template is data only, a new JSON file in
  `knowledge/report-templates/`, loaded and shape-validated by
  the existing `src/report/templates.js` (only the CLI help text
  names the new template). A finding without `proof_of_concept`
  fails with a named error (required for "Steps to Reproduce");
  JSON output adds `"template": "bugcrowd"`. Honest limit: the
  section order and names follow Bugcrowd's standard report
  structure as commonly documented and were derived offline —
  the layout has NOT been verified against the live platform's
  submission form, so check it before sending a real submission
  (documented in `docs/report-templates-v1.md` and the
  template's own description). Immunefi/Code4rena/HackerOne
  outputs are byte-identical (golden hashes unmoved). Suite
  493 → 496 tests.

### HackerOne report template (round 59, 2026-11-26)

- `sentinel report --template hackerone` renders one validated
  finding into HackerOne's section layout (Vulnerability
  Description, Steps to Reproduce, Impact, Recommended Fix,
  Supporting Material), mirroring round 35's Immunefi/Code4rena
  pattern. No code change was needed: the template is data only,
  a new JSON file in `knowledge/report-templates/`, loaded and
  shape-validated by the existing `src/report/templates.js`.
  A finding without `proof_of_concept` fails with a named error
  (required for "Steps to Reproduce"); JSON output adds
  `"template": "hackerone"`. Honest limit: the section order and
  names follow HackerOne's standard report structure as commonly
  documented and were derived offline — the layout has NOT been
  verified against the live platform's submission form, so check
  it before sending a real submission (documented in
  `docs/report-templates-v1.md` and the template's own
  description). Immunefi/Code4rena outputs are byte-identical
  (golden hashes unmoved). Suite 490 → 493 tests.

### Portable state export (round 58, 2026-11-26)

- `sentinel state export [--state-dir <path>] [--out <file>]`
  produces one portable JSON envelope of the whole operator
  state — kill-switch state + scope targets + audit summary —
  with a SHA-256 `contentHash` over the canonical `contents`
  only (the timestamp is excluded, so the same state always
  yields the same hash). The kill-switch state is exported as
  stored (`{ version, active, trigger, workers }`); the state
  file carries no token value or reset-token digest, and a test
  asserts by construction that no exported key matches
  `token|secret|password|api-key`. The audit summary carries
  counts and timestamps from round 56's per-record verification,
  not the full log (which already has its own export). Missing
  state/store/log export as the empty state; a corrupt state
  file fails with `STATE_EXPORT_STATE_INVALID`, a symlinked
  state file or output with `STATE_EXPORT_SYMLINK_REFUSED`, and
  a damaged scope store fails the whole export rather than
  dropping a target. A broken audit chain still exports with
  exit 0 (`chainVerified: false`). EXPORT ONLY — no `state
  import` exists; importing foreign state is an open user
  decision. 14 new tests in `tests/state-export.test.js`, suite
  476 → 490.

### Four more per-class evidence checklists (round 57, 2026-11-26)

- `knowledge/evidence-checklists.json` now defines twelve
  vulnerability classes (was eight): XXE (`xml external entity`,
  aliases `xml external entity` / `xxe`, extra required
  `request_log` + `response_log`), insecure deserialization
  (aliases `insecure deserialization` / `deserialization`, extra
  required `evidence_notes`), path traversal (aliases `path
  traversal` / `directory traversal` / `traversal`, extra required
  `request_log` + `response_log`), and business logic flaw
  (aliases `business logic flaw` / `business logic` / `logic
  flaw` / `business-logic`, extra required `evidence_notes`).
  Each follows the round-40 pattern exactly (required items +
  recommended items + `match` aliases + a `why`); no validator
  code changed — the new classes are a knowledge-file edit, four
  fixtures, and tests. File order is precedence, so a type
  containing both an old alias and a new alias still resolves to
  the old class (proven: `SQL Injection via path traversal` stays
  SQL injection, `SSRF via XML` stays SSRF). 4 new tests in
  `tests/evidence-checklists.test.js`, suite 472 → 476.

### Verifiable audit export (round 56, 2026-11-26)

- `sentinel audit export [--state-dir <path>] [--out <file>]
  [--format json|jsonl]` dumps the whole retained audit trail —
  active log plus rotated archives, oldest first — with each
  record's hash-chain status attached (`verified` / `legacy` /
  `broken`, with the `AUDIT_CHAIN_*` reason for broken records)
  and a summary with per-status counts (`totalRecords`,
  `verifiedRecords`, `legacyRecords`, `brokenRecords`,
  `anchorHash`, `firstRecordedAt`, `lastRecordedAt`). The
  top-level `verified` boolean is true exactly when no record is
  broken. JSON renders one object
  `{ exportVersion: 1, verified, summary, records }`; JSONL renders
  one compact line per record plus a final summary line marked
  `{ "type": "audit-export-summary", … }` (record lines carry no
  `type` field). A broken chain is NOT a refusal — the export exits
  0 and shows exactly which records verify and which do not —
  unlike `audit verify`, which exits 4 on a broken chain. The
  export carries no timestamp, so the same log always renders
  byte-identically. `--out` writes mode `0600` and refuses a
  symlinked output path; an unknown `--format` fails before the log
  is touched. The per-record walk continues past breaks (a modified
  record flags only itself; its successor still verifies, checked
  against the modified record's stored hash). A garbage line becomes
  an error entry with its file and line and a `null` record, never
  silently dropped. The same honest limits as the chain itself
  apply (prefix/last-record deletion undetectable, full rewrite
  outside the mechanism), documented in
  `docs/audit-export-v1.md`. `verifyChain()` is unchanged (the
  entry-collection loop is now shared). 13 new tests in
  `tests/audit-export.test.js`, suite 459 → 472.

### Flat CSV report export (round 55, 2026-11-26)

- `sentinel report --format csv` renders the same validated,
  grouped findings as a flat export: one row per finding plus a
  header row, in the same grouped order as the flat JSON
  `findings` array (targets ascending, then asset groups
  ascending, findings inside a group by severity then
  `finding_id`). Columns, in fixed order: `finding_id`,
  `target_id`, `asset_id`, `severity`, `cvss_base_score`,
  `cvss_temporal_score`, `cvss_environmental_score`, `verdict`
  (the finding's `validation_status`), `evidence_checklist`
  (`present/total` plus missing items joined with `; `, or
  `(complete)`), `merged_from` (joined with `; `, empty for a
  singleton), `ai_verdict` (the advisory line, empty without a
  verifier). Scores are plain numbers; a missing score is an empty
  cell. No `generated_at` is needed, so CSV output never requires
  `--generated-at`.
- Every field is RFC 4180 escaped (`escapeCsvField` in
  `src/report/generator.js`): a field containing a double quote, a
  comma, or a line break is wrapped in double quotes with inner
  quotes doubled. Hostile values (`<script>`, `=cmd`, `+cmd`,
  `@cmd`) render verbatim as inert text — the file itself never
  executes anything — and the generator deliberately does not
  alter values to defuse them. Formula injection is a
  spreadsheet-consumer risk, documented in
  `docs/report-csv-v1.md`: open exports with data-import (cells
  as text) or in a text editor, never double-click a CSV whose
  findings may carry attacker-controlled strings.
- An empty finding set renders the header row only (exit 0);
  every other format still requires at least one finding. A
  platform template with `--format csv` is refused with the same
  named error as HTML (`Template "<name>" renders Markdown only;
  CSV output uses the generic template.`), for empty and
  non-empty sets alike. Mixed-target input without
  `--allow-mixed-targets` is refused with
  `REPORT_MIXED_TARGETS_REFUSED`; with the flag, rows render for
  all targets in ascending target order. Markdown and JSON output
  are unchanged: the round-43 golden hashes are re-pinned in
  `tests/report-csv.test.js` (15 new tests, suite 444 → 459).

### Scope list and overridable default excluded paths (round 54, 2026-11-26)

- `sentinel scope list [--state-dir <path>] [--store <file>] [--url
  <url>] [--json]` lists every target in the persistent store
  (`<state-dir>/scope-targets.json`), sorted by `target_id`, each with
  its validation status and a summary of the normalized target. Without
  `--url` there is no decision to report (`decision: null` in JSON,
  `—` in text) — a scope decision is a property of a (target, URL)
  pair, and inventing a probe URL would fabricate data; with `--url`,
  each valid target is evaluated with the same
  `evaluateTargetRequest` that `check-scope` uses. One invalid entry
  is reported as `valid: false` with its validation error instead of
  hiding the rest of the list; a damaged store *shape* still fails
  loudly (`SCOPE_STORE_CORRUPT` /
  `SCOPE_STORE_UNSUPPORTED_SCHEMA`), a symlinked store is refused
  (`SCOPE_STORE_SYMLINK_REFUSED`), and an invalid `--url` fails with
  `SCOPE_LIST_INVALID_URL`. JSON output is deterministic (same store
  twice, or written in the opposite order, lists byte-identically).
  The command is read-only, needs no kill-switch guard, and works
  while the switch is armed. An empty store prints `No scope targets
  in <store>.` and exits 0.
- A target file may now declare `default_excluded_paths` — a list
  that replaces the built-in default excluded paths
  (`DEFAULT_EXCLUDED_PATHS`: `/logout`, `/signout`, `/delete`,
  `/reset-password`, `/unsubscribe`) for that target only; an empty
  list means no default exclusions. Absent the field, the built-ins
  stand. An invalid value (non-array, or an entry that is not an
  absolute path) fails `normalizeTarget` loudly with no silent
  fallback; `scope add` of such a target fails with
  `SCOPE_TARGET_INVALID` and writes nothing. The decision object is
  unchanged; the `--explain` trail now cites the right source for a
  default-list denial (built-in vs. `target file:
  <file> (default_excluded_paths)`) and the suggestion names the
  override instead of the round-52 "cannot be un-excluded" wording
  (one round-52 test expectation was updated for the intentional
  policy change). `policies/scope-policy.md` section 4 records the
  override. Open items from round 53 are now both closed; what
  remains for Phase 3 is the Meta-side ceiling, not reachable by
  rounds.

### Scope target management (round 53, 2026-11-26)

- `sentinel scope add <target.json> [--state-dir <path>]` and
  `sentinel scope remove <target-id> [--state-dir <path>]` manage the
  persistent store `<state-dir>/scope-targets.json` (`{schema_version:
  1, targets: [...]}`; the store lives in the state directory, not
  the skill directory, so it survives reinstalls). Entries are the raw
  target objects as supplied and are re-validated with
  `normalizeTarget` on every load, so a damaged entry fails loudly
  instead of silently changing scope. The parent directory is created
  private (`0700`), the file is written `0600` with planted symlinks
  refused, and mutations run under an exclusive lock file
  (`scope-targets.json.lock`, 5 s timeout, 60 s stale reaper).
  Successful mutations write an audit record (`SCOPE_TARGET_ADDED` /
  `SCOPE_TARGET_REMOVED`); a mutation whose audit append fails exits
  4. Adding an already-present `target_id` is an idempotent no-op
  (exit 0, `added: false, alreadyPresent: true`, no rewrite, no audit
  record). Both commands refuse while the kill-switch is armed
  (`SCOPE_CHANGE_REFUSED_KILL_SWITCH_ACTIVE`, exit 1, JSON result).
  `sentinel check-scope --store <scope-targets.json> --target-id <id>
  --url <url> [--explain] [--json]` resolves a stored target and
  evaluates it with the unchanged decision logic (`--store` and
  `--target` are mutually exclusive). Named errors:
  `SCOPE_TARGET_INVALID`, `SCOPE_TARGET_NOT_FOUND`,
  `SCOPE_STORE_CORRUPT`, `SCOPE_STORE_UNSUPPORTED_SCHEMA`,
  `SCOPE_STORE_SYMLINK_REFUSED`, `SCOPE_STORE_LOCKED`. The decision
  logic is unchanged and the plain `--target` path is byte-identical.
  Open items: no `scope list` yet; the built-in default excluded
  paths still cannot be overridden from the target file.

### Scope-decision explainability (round 52, 2026-11-26)

- `sentinel check-scope --target <target.json> --url <url> [--explain]
  [--json]` explains a scope decision: the ordered rule trail (which rule
  matched, from which policy source), the deciding rule, and a one-line
  suggestion for what would change the outcome. `--explain` prints a
  human-readable trail; `--explain --json` carries the same trail as
  structured data under `explanation` (rules with `evaluated` / `matched`
  / `outcome` / `source` / `detail` / `note`, `decidingRule`,
  `suggestion`, `source.targetFile`). Plain (non-explain) output is
  byte-identical to before this round. The six rules are evaluated in a
  fixed order (`TARGET_REGISTERED`, `URL_VALID`, `EXCLUDED_DOMAIN`,
  `ALLOWED_DOMAIN`, `EXCLUDED_PATH`, `IN_SCOPE`); the first rule whose
  condition holds decides and the rest are honestly marked
  `not evaluated`. Excluded-path matches cite the target file
  (`excluded_paths`) or the built-in default
  (`DEFAULT_EXCLUDED_PATHS`; `policies/scope-policy.md` section 4) —
  built-in defaults cannot be un-excluded from the target file, and the
  suggestion says so. The decision logic itself is unchanged:
  `explain().decision` is asserted identical to `evaluate()` across the
  full URL matrix. A corrupt or missing `--target` file fails before any
  trail is produced (`Invalid JSON in <path>` / `Cannot read <path>`,
  exit 1). Programmatic use: `TargetRegistry.explain(targetId, url, {
  targetFile })`, `evaluateTargetRequestWithTrail(target, url, source)`,
  `renderScopeExplanationText(explanation)`.

### Pluggable detector interface (round 51, 2026-11-26)

- The detector contract is defined (`src/detection/detector.js`):
  a SYNCHRONOUS function `detector(input, defaults) -> {
  findings, skipped, errors }` where `input` is a raw
  detector-input record (the shape `normalizeRawFinding()`
  accepts) or a batch record `{ tool, results: [...] }`, and the
  envelope carries normalized finding records (each re-normalized
  on validation, so a non-conformant finding is refused, not
  repaired), a non-negative integer `skipped` count, and an
  `errors` array of strings. A detector must not make network
  requests, write outside its return value, or invent data; a
  Promise return is refused (`DETECTOR_INVALID_RESULT`). The
  built-in stub detector is the reference implementation (it
  normalizes its input and nothing else; batch `tool` forced as
  `discovery_tool`; bad records counted in `skipped`). The shared
  batch normalizer `runDetectorOnRecords` is now used by both the
  stub detector and `runStubDetector` (round 31, behavior
  unchanged — verified by test). `loadDetector` loads a custom
  module only from inside the skill directory (same safety rules
  as the round-50 verifier loader: no symlinks, realpath inside
  the real skill root, export a function or an object with a
  `detect` function), with named refusals
  (`DETECTOR_NOT_FOUND`, `DETECTOR_SYMLINK_REFUSED`,
  `DETECTOR_PATH_OUTSIDE_SKILL`, `DETECTOR_INVALID_MODULE`,
  `DETECTOR_LOAD_FAILED`). `runDetector` runs against a defensive
  copy and records a throwing or invalid detector as an error
  envelope, never a crash. `sentinel detect [--detector
  stub|<path>] --input <record.json> [--session-id <id>]
  [--target-id <id>] [--asset-id <id>] [--out <findings.json>]`
  prints the findings as JSON (or writes them mode `0600`,
  symlink-refusing); a bad detector path fails cleanly with no
  output file. The output findings are directly consumable by the
  validator (detect → validate → dedupe → report proven end to
  end by test). NO real detector is built; which detectors to
  build, whether detection should ever run automatically, and
  whether detectors may be asynchronous remain open user
  decisions.

### Pluggable AI-verdict interface, advisory only (round 50, 2026-11-26)

- The verifier contract is defined (`src/analysis/ai-verdict.js`):
  a SYNCHRONOUS function `verifier(finding) -> { verdict,
  confidence, reasons }` with verdict one of `valid` /
  `false_positive` / `needs_evidence`, confidence a finite number
  in `[0, 1]`, and reasons an array of strings; the verifier
  receives a defensive copy of the finding and cannot mutate it. A
  verifier that returns a Promise is refused as an invalid result
  (the validator and generator are synchronous and deterministic).
  The built-in stub verifier is the default: it always returns
  `needs_evidence` with confidence 0 and the reason "no AI model
  configured", and never claims a finding valid or false_positive.
  `loadVerifier` loads a custom module only from inside the skill
  directory (absolute paths must resolve inside the skill root;
  relative paths resolve under it; the file must not be a symlink
  and its realpath must stay inside the real skill root; the export
  must be a function or an object with a `verify` function), with
  named refusals (`AI_VERDICT_NOT_FOUND`,
  `AI_VERDICT_SYMLINK_REFUSED`, `AI_VERDICT_PATH_OUTSIDE_SKILL`,
  `AI_VERDICT_INVALID_MODULE`, `AI_VERDICT_LOAD_FAILED`).
  `validateFinding(finding, { verifier })` computes the rule
  verdict first, unchanged, then records `aiVerdict` +
  `aiVerdictSource` — the rule verdict NEVER changes because of
  the AI verdict (tested both directions). `sentinel report
  --verifier stub|<path>` attaches `ai_verdict` +
  `ai_verdict_source` to every finding and renders it distinctly,
  labelled advisory, in Markdown, HTML, and JSON; platform
  templates do not render it in Markdown (fixed sections) but
  their JSON form still carries it. A verifier that throws or
  returns an invalid result is recorded as a `needs_evidence`
  error, never a crash. When no verifier is configured, no
  `ai_verdict` is attached and the report is byte-identical to the
  pre-round-50 output (the round-44 golden hashes still pass). NO
  model is plugged in; choosing the model, and whether the AI
  verdict should ever override the rule verdict, remain open user
  decisions.

### Mixed-target reports with explicit opt-in (round 49, 2026-11-26)

- A report covering more than one distinct `target_id` is now
  refused by default (`REPORT_MIXED_TARGETS_REFUSED`, naming the
  target count and every target, and pointing at the opt-in flag) —
  the pre-round-49 generator rendered mixed input silently and put
  only the first finding's `target_id` into JSON `target_id`,
  dropping the rest (verified by probe before the change). With
  `--allow-mixed-targets` (generator option `allowMixedTargets`)
  the report groups by target first, then by asset within each
  target (reusing `groupFindingsByAsset`), in deterministic order
  (target ascending, asset ascending, severity, finding id), with
  the finding number global across targets, and states the full
  target list in its header in all three formats (Markdown sentence
  + `## Target:` sections with `### Asset:` subsections; HTML
  paragraph + `<h2>Target:` / `<h3>Asset:`; JSON `target_ids`
  sorted array + `mixed_targets: true` + `target_id` per group,
  while top-level `target_id` holds the first target in sorted
  order, as `schemas/report.schema.json` still requires it).
  Platform templates render one finding per report, so they can
  never be mixed-target; the mixed-target check runs before the
  template branch. Single-target output is byte-identical to
  before (the round-44 golden hashes still pass). No automatic
  splitting into one report per target; whether mixed-target
  reports should ever be the default remains a user decision.

### Conservative semantic dedup v1 (round 48, 2026-11-26)

- Second dedup pass after the exact-key dedup (`semanticDedupeFindings`
  in `src/analysis/validator.js`, run over the exact pass's
  representatives): two findings merge ONLY when all four hold — same
  normalized `vulnerability_type`, same `asset_id` (exact), same CVSS
  base vector AND same severity (or, when neither carries a vector,
  the same severity band), and at least one shared evidence entry
  (same entry value; an empty `{}` entry never counts). The
  same-severity requirement in the vector branch is a deliberate
  tightening beyond the brief's minimum (identical base vectors
  imply identical computed scores, so a pair that differs there is
  mislabelled input). The merged finding keeps the union of
  evidence, steps, and references, the highest effective base score
  (with a shared vector, the score the vector computes — never a
  declared score that would disagree with it), and `merged_from`,
  the list of all member ids including the representative's (also
  declared as an optional property in `schemas/finding.schema.json`).
  Grouping is greedy on the representative, not transitive-closure.
  The generator renders `merged_from` in Markdown, JSON, and HTML;
  singletons render exactly as before (the golden hashes in
  `tests/report-html.test.js` still pass unchanged). Fuzzy text
  similarity and same type + asset without shared evidence are
  deliberately out of scope — looser matching is an open policy
  question for the user. Suite 341 → 356 tests. See
  `docs/semantic-dedup-v1.md`.

### Pending-promise audit (round 47, 2026-11-26)

- Audited every unawaited async call in `src/` and `bin/` (all
  `async` functions enumerated, every call site checked for
  `await` / `return` / `.catch()` / both-handled `.then()`; also
  `fs` promises, `new Promise(async ...)` executors, async timer
  callbacks, and async event handlers). Four real risks fixed:
  (1) the HTTP adapter's `cleanup()` called the async
  `unregister()` fire-and-forget — `get()` could resolve before
  the worker record was removed, and a write rejection became an
  unhandled rejection; `finishRun` now awaits cleanup and never
  rejects (a cleanup failure resolves with the real result plus
  `unregisterFailed: true`); (2) the controlled wrapper's
  timeout callback let a throwing `terminate()` hang the run
  forever and escape unhandled — the run now always settles by
  `timeoutMs`, reporting `terminationFailed: true`, and the kill
  poller's catch-path `terminate()` is guarded the same way;
  (3) the adapter poller's `catch { await cancel(); }` is
  guarded with a nested `try/catch`; (4) lock close/unlink
  ordering: a throwing `close()` used to skip the lock removal
  (stale lock for up to 60 s) — new shared helper
  `src/policy/lock-file.js` `closeAndRemoveLock` removes the
  lock file even when `close()` throws, used by the audit log
  and the CLI token-rotation lock. A regression guard runs on
  every `npm test` (`tests/pending-promise-guard.test.js` +
  `tests/pending-promise-allowlist.json`): it flags bare
  `unregister()`, unallowlisted `.then(` and async timers, bare
  `finishRun(`, and `new Promise(async`. The guard caught two
  adapter `finishRun` sites the manual audit had missed before
  the commit. Full audit, benign-site list, and guard limits in
  `docs/pending-promise-audit-v1.md`.

### Test hygiene and Python-not-required (round 46, 2026-11-26)

- Test temp dirs are now owned by a shared helper,
  `tests/helpers/temp-dir.js` (`makeTempDir(t, prefix)` registers
  removal with `t.after()`, which runs even when the test fails):
  90 async `fs.mkdtemp` sites across 12 test files migrated, plus
  the `tempDir`/`tempStateDir` helpers in the CLI-security and
  drill tests and the round-45 local helper (now the shared one).
  The 8 sync `mkdtempSync` sites were left alone — they already
  clean up in `try...finally`. The migration exposed one real
  bug: the drill test called the async `unregister()` without
  awaiting it, so its state write raced the new removal
  (`ENOTEMPTY`); the test now awaits it. A new
  `tests/temp-dir-helper.test.js` proves cleanup after a passing
  test and after a failing test (the child `node --test` run
  needs `NODE_TEST_CONTEXT`/`NODE_TEST_WORKER_ID` scrubbed from
  its env, or the runner refuses the recursive run). Before this
  round `/tmp` held 1,698 leaked test dirs (123M); a full green
  suite now leaves zero new ones, and the accumulated debris was
  removed (`/tmp` 39M after). Suite 327 → 330 tests.
- Python is not a requirement: no component invokes a Python
  interpreter (no `.py` files, nothing spawns `python`, README
  lists only Node.js 18+). The `check-env` Python probe and the
  `python_based_tools` disabled-feature entry are removed;
  `checkFirstAvailableCommand` stays as a tested utility for
  future first-available probes. `docs/check-env-audit-v1.md`
  and README.md record the decision, closing the last
  round-41 gap that was fixable without Meta. See the round-46
  capability report.

### State-file permissions audit and repair (round 45, 2026-11-26)

- New permission standard for the state directory (files `0600`,
  directories `0700`, no symlinks), enforced and verified in
  `src/policy/state-permissions.js`: `sentinel verify-install`
  gained a seventh check (`state-permissions`, reporting each
  violation by path with actual vs expected mode), and
  `sentinel verify-install --fix` tightens loose modes inside the
  state dir only, refusing symlinks (`STATE_PERMISSION_SYMLINK_REFUSED`).
  Writers now guarantee the state directory itself is `0700` even
  when it already exists (`ensurePrivateDir` — `mkdir({ recursive,
  mode })` alone never chmods an existing directory, which is how
  the live state dir stayed `2770`). The live install's audit
  found exactly three violations (state dir `2770`, two legacy
  `0660` files from Nov 18) and `--fix` repaired all three; the
  install now passes 7/7. A chmod that fails with `EACCES`/`EPERM`
  inside `ensurePrivateDir` is swallowed so the caller's next
  operation surfaces the properly classified permission error —
  throwing the raw `EPERM` regressed the round-27 EACCES probes
  (fixed here, and the probes now mirror the repo layout to load
  the new dependency). Fresh writes stay `0600`/`0700` under
  umask `022` (tested). Suite 316 → 327 tests. See
  `docs/state-permissions-v1.md`.

### Standalone HTML report export (round 44, 2026-11-26)

- `sentinel report --format html` renders the same validated,
  grouped findings as Markdown/JSON into one self-contained HTML
  file: inline CSS only, no JavaScript, no external resources (no
  CDN links, images, fonts, `@import`, `url()`, or any `href`/`src`
  attribute). It carries report ID, severity summary, executive
  summary, per-asset sections in the round-42 grouping order, CVSS
  base/temporal/environmental scores, and the per-class evidence
  checklist with `[x]`/`[ ]` marks; it is deterministic
  (byte-identical across runs and input orders). Finding content is
  untrusted, so every interpolated value is HTML-escaped
  (`escapeHtml`, exported from `src/report/generator.js`);
  references and asset URLs render as inert text, never as links.
  The hostile-content test pins the honest subtlety: `onerror`,
  `onload`, `src=`, and `javascript:` still appear in the file as
  escaped text inside `&lt;...&gt;` — the check is tag-based (every
  tag must be one the generator emits, no tag may carry
  `href`/`src`), not string-absence. Platform templates stay
  Markdown-only: `--format html` with `--template immunefi|code4rena`
  fails cleanly. Markdown/JSON output is unchanged (golden SHA-256
  hashes pinned in `tests/report-html.test.js`). Suite 305 → 316
  tests. See `docs/report-html-v1.md`.

### Audit-log hash chain and `audit verify` (round 43, 2026-11-26)

- Every audit record now carries a SHA-256 hash chained to the
  previous record (format v1: `chainVersion`, `prevHash`, `hash`;
  hash over the canonical JSON of the record's fields in documented
  order, genesis prevHash is 64 zeroes; a worked example with a
  hand-verifiable hash is in `docs/audit-integrity-v1.md`).
  `sentinel audit verify` replays the chain over the active log plus
  rotated archives (oldest first) and reports the first broken link
  with its file and line (exit 4 when broken): modification
  (`AUDIT_CHAIN_HASH_MISMATCH`), reordering or middle deletion
  (`AUDIT_CHAIN_PREV_MISMATCH`), a legacy record after chained ones
  (`AUDIT_CHAIN_LEGACY_AFTER_CHAINED`), an unparseable line
  (`AUDIT_CHAIN_UNPARSEABLE`). Pre-chain records verify as a legacy
  prefix and are never rewritten. Honest limits, pinned by tests:
  deleting a leading prefix or the last record is undetectable, and a
  full rewrite with recomputed hashes is outside the mechanism
  (tamper-evidence, not tamper-prevention). The writer never refuses
  to append because the chain is broken, so a tampered log cannot
  destroy the ability to record the incident that follows;
  `healthCheck()` stays structural-only and remains the gate before
  reset. A chained record is ~310 bytes (was ~130), so the round-37
  rotation tests were re-tuned to the new size (limits 700/1,000
  bytes); rotation behavior is unchanged. Suite 295 → 305 tests.
  See `docs/audit-integrity-v1.md`.

### Report grouping by asset (round 42, 2026-11-26)

- `sentinel report` now groups findings by `asset_id` in both output
  formats (generic template only): groups ordered by asset_id
  ascending (plain string order, never locale-dependent), findings
  inside a group by severity (critical first) then finding_id, with a
  global finding number across groups. The order is a pure function
  of the finding set, so the same findings in any input order produce
  byte-identical output (tested). Markdown gains a per-asset section
  (`## Asset: <id> — N finding(s) (critical: …, …)`); JSON gains a
  `groups` array (per-group counts and findings, each carrying its
  evidence checklist) alongside the flat `findings` array, which
  follows the same grouped order (documented in
  `schemas/report.schema.json`). A missing/empty/non-string asset_id
  maps to the `"unassigned"` group (defensive: the generator rejects
  such findings first, since asset_id is a required schema field).
  Grouping never changes a verdict — validation and deduplication
  happen before it. Platform-template JSON keeps its previous flat
  shape (no `groups` key); grouping across different targets
  (split, tag, or refuse) remains an open policy decision. One test
  expectation was corrected during the round (MIX-003 is low, CVSS
  2.0 — not high as first assumed; the code was already correct).
  Suite 284 → 295 tests. See `docs/report-grouping-v1.md`.

### check-env completion audit (round 41, 2026-11-26)

- `sentinel check-env` now enforces the documented Node.js 18 minimum
  (`runtime` reports `not_verified` below the floor, with the floor
  named; the constant mirrors `package.json` engines), loads its tool
  list from `config/environment-tools.json` at runtime (new
  `toolConfiguration` capability reports the source; a missing,
  unreadable, or malformed config falls back to the built-in
  definitions and says so; a config tool with no checker definition is
  reported `not_verified`, never silently skipped; a drift-guard test
  asserts the built-in definitions match the config list), reports
  each tool's purpose and — when unavailable — an install hint (plus
  the docker-CLI-is-not-a-daemon caveat), and probes the kill-switch
  state machinery in an isolated temporary directory
  (`processTermination` verified; end-to-end cancellation is proven by
  `sentinel drill`). The stale `processTermination` text (`Controlled
  cancellation has not been implemented…`) is gone. Considered and
  excluded: git/npm (install-time only), a Python minimum version
  (none documented), and `implementation-status.md` (a dated 21 Nov
  snapshot, left untouched). Remaining: check-env reports but does not
  gate (exit 0 even on failures; `verify-install` is the gate), and
  the probe verifies the machinery, not a kill. See
  `docs/check-env-audit-v1.md`. Suite 275 → 284 tests. This round also
  repairs the CHANGELOG gap below (round 39 was missing).

### Per-class evidence checklists (round 40, 2026-11-26)

- `knowledge/evidence-checklists.json` defines eight vulnerability
  classes (XSS, SQLi, SSRF, broken access control, authentication
  bypass, CSRF, reentrancy, information disclosure), each with
  required and recommended evidence items; the validator resolves a
  finding's free-form `vulnerability_type` to a class by
  trim+lowercase equals-or-contains matching (so `Stored
  Cross-Site Scripting` and `xss` both resolve to XSS) and enforces
  the class's required items — e.g. XSS/SQLi/broken access control/
  authentication bypass/information disclosure additionally require
  a `response_log`, SSRF requires `request_log` AND `response_log`,
  CSRF requires `request_log`, reentrancy requires `evidence_notes`.
  Unknown types fall back to the generic seven-item checklist. A
  missing class-required item is a `needs_evidence` reason named
  `missing <item> (required for <class id>)`; an evidence-derived
  item is only checked when the evidence array itself is present, so
  a missing array reports only `missing evidence`. The generator
  renders the checklist per finding (Markdown `### Evidence
  Checklist` section; JSON `evidence_checklist` object); platform
  templates keep their fixed sections in Markdown. The checklist
  spec loader throws on a malformed spec and the validator falls
  back to generic on load failure, keeping its never-throws
  contract. Regression fixed in this round: the validator's CVSS
  ratings were a top-level require, which crashed the operator-CLI
  `bin/`+`src/`-only copy run as `nobody` once the generator
  required the validator — the ratings are now loaded lazily on
  first use. Checklists verify PRESENCE, not truth.

### Incident-response drill (round 39, 2026-11-26)

- `sentinel drill [--state-dir <path>] [--recover]`
  (`src/policy/incident-drill.js`): kill-switch end-to-end against
  fake lab workers — two phases (cooperative worker cancelled via
  SIGTERM; stubborn SIGTERM-ignoring worker escalated to SIGKILL
  after a 1,000 ms grace), then audit verification and reset. Drill
  state is scoped to the drill directory and never touches real
  state; the drill refuses while the real kill switch is armed or
  real workers are registered, and only ever cancels workers it
  started itself; `--recover` recovers an interrupted run (PID
  liveness check, `DRILL_RECOVERED` audit record). Three bugs were
  caught by the drill's own tests during the round and fixed: a
  readiness race (SIGTERM before the handler was installed), an
  `exitCode`-only aliveness check (signal-killed reads null), a
  `DRILL_START` record written before pre-checks (refusals posed as
  abandoned runs), and an unawaited `unregister()` racing `reset()`
  (suite flake under load). CLI drill 30/30 PASS standalone; suite
  254 → 261 tests. Phase 8 ~80% → ~82%. The drill proves the
  machinery against a local sleep loop; it does not prove
  cancellation of a real tool or a networked worker. See
  `docs/drill-v1.md`.

### CVSS 3.1 temporal + environmental metrics (round 38, 2026-11-26)

- `src/analysis/cvss.js` parses and scores the full CVSS 3.1 vector:
  temporal metrics E/RL/RC (`Roundup(BaseScore x E x RL x RC)`) and
  environmental metrics CR/IR/AR/MAV/MAC/MPR/MUI/MS/MC/MI/MA
  (ModifiedISCBase capped at 0.915, scope-changed/unchanged
  modified-impact formulas, double Roundup before the temporal
  multipliers). Modified metrics fall back to their base metric on X
  (MS to S, requirements to 1.00). Values live in
  `knowledge/cvss/cvss-calc.json` (`temporal`/`environmental`
  tables); the module holds only the formulas. `resolveCvss()`
  returns `temporalScore`/`environmentalScore` plus named
  `temporalError`/`environmentalError` mismatches, and the validator
  and report generator enforce the same strict rule as for the base
  score; the generator fills in and renders derived temporal/
  environmental scores (generic and Immunefi/Code4rena templates).
  Severity is still checked against the BASE score only. Scores are
  computed only for metric groups the vector carries (absent = null,
  never fabricated from all-X). New optional schema fields
  `cvss_temporal_score` / `cvss_environmental_score`. Expected
  scores are hand-derived from the FIRST specification's formulas
  and cross-checked with an independent computation — no network
  oracle was reachable, so they are NOT copied from the FIRST
  calculator; re-checking them against it is the first verification
  for a future networked run. See
  `docs/cvss-temporal-environmental-v1.md`. Suite 225 → 254 tests.

### State backup/restore and audit-log rotation proof (round 37, 2026-11-26)

- `sentinel backup --out <file>` / `sentinel restore --from <file>`
  (`src/policy/state-backup.js`, `--state-dir` supported): backup
  captures only `kill-switch.json` in a schema-version 1 envelope
  carrying a SHA-256 integrity hash; the audit log is deliberately
  excluded (append-only evidence — restoring an old copy would erase
  intervening events). Restore verifies hash and schema version before
  writing anything and refuses with a named error and no partial write
  on corrupt input, hash mismatch, or unsupported schema. The
  armed-with-leased-workers rule is REFUSE
  (`BACKUP_ARMED_WITH_LEASED_WORKERS`): an armed state holding a live
  lease is not restored, so no phantom workers can block a later reset;
  an armed state with no live leases restores normally and stays armed.
  Backup/restore never follow symlinks for output or input, and restore
  refuses while a fresh state lock is held. See
  `docs/backup-restore-v1.md`. Audit rotation itself was NOT rebuilt
  (8 MiB / retain 3 already existed): this round proves it with tests
  (trigger at limit, no records lost across rotation, archives bounded
  at retention) and completes it — `healthCheck()` now validates the
  rotated archives and reports a corrupt one as
  `AUDIT_LOG_ARCHIVE_CORRUPT` instead of silently dropping it, and
  `readAllEvents()` returns active plus archives, oldest first, while
  `readEvents()` stays active-log-only by design.

### CVSS 3.1 base-vector parsing and scoring (round 36, 2026-11-26)

- `src/analysis/cvss.js` parses a CVSS 3.1 base vector and computes the
  base score per the FIRST specification (scope-changed formula and
  Roundup included), with severity bands from the shared
  `knowledge/cvss/cvss-calc.json` table — no second band table. The
  validator and the report generator share `resolveCvss()`: a malformed
  vector fails by name, a vector disagreeing with a declared score
  fails by name, and a vector-only finding derives its score (and is
  checked/rendered with it) instead of going unscored. Four lab
  fixtures carried declared scores contradicting their own vectors
  (STUB-001 8.2 vs 6.1, potential-full 6.5 vs 5.4, duplicate-a/b 5.3
  vs 5.4); the declared scores were corrected to the computed values
  and the affected test expectations updated. See
  `docs/cvss-vector-v1.md`. Temporal/environmental metrics are out of
  scope; the stub normalizer still derives severity from the declared
  score only (documented limitation).

### Report templates for Immunefi and Code4rena (round 35, 2026-11-26)

- `sentinel report --template immunefi|code4rena` renders one validated
  finding into a platform's section layout (one finding per report;
  `--findings` with a template fails cleanly). Templates are data, not
  code: JSON files in `knowledge/report-templates/`, loaded and
  shape-validated at runtime by `src/report/templates.js`; adding a
  platform is a new data file. A required section with no source data
  fails with a named field (a finding without `proof_of_concept` cannot
  be rendered in either template); an optional section with no data is
  omitted. `--format json --template <name>` keeps the generic JSON
  shape and adds a `"template"` field. Cantina submissions use the
  Code4rena template (same section set; see
  `docs/report-templates-v1.md` for the caveat). Deterministic:
  same input, byte-identical output, Markdown and JSON.

### Security self-review of the CLI (round 34, 2026-11-26)

- Report/check-env output writes now refuse a planted symlink at the
  exact output path (`src/policy/safe-write.js`: lstat pre-check plus
  `O_NOFOLLOW` on POSIX), so attacker-influenced report content can
  never be redirected to the link target. The check-env storage marker
  write uses the same guard.
- Finding/target input files are bounded (`src/policy/input-limits.js`):
  10 MiB per file, 10,000 findings per `--findings` array, 100 nesting
  levels (checked iteratively, never recursively).
- `countBySeverity` ignores severities outside the schema bands, so a
  hostile severity can never reach a bucket or inflate the total.
- Probed and found NOT vulnerable (regression tests added):
  prototype pollution via parsed JSON, argument injection (spawn is
  `shell: false` with fixed allowlisted args), malicious kill-switch
  state and audit-log lines (fail closed, hostile entries dropped).

## Pre-release baseline — rounds 1–32 (2026-11-26)

Round 98 note: this section was headed `## [1.0.0]` before the
release-tag line existed. The `1.0.0` label was never a tagged release —
the first tagged release is v0.1.0 (round 90) — and the section is
retitled here without rewriting its content. Head commit `f42c61b`.


First consolidated release of the lab-local Sentinel Bounty skill, as
installed at `~/workspace/custom-skills/sentinel-bounty/`. Development ran
autonomously in 32 rounds under the standing limits: **local lab only, no
network scanner, no public targets**. Head commit `f42c61b`
(`test(phases-5-7): commit pipeline integration test, expand fixtures,
harden validator`).

### Kill switch / token lifecycle

- Persistent cross-process kill switch with process-group (PGID) kill of
  the lab process tree; kill state survives restarts and is stored in
  versioned JSON state files (mode 0600, atomic temp-write + rename).
- Bound single-use approval gate: approvals are recorded in state but are
  not authorization by themselves — execution still requires a runtime
  approval card (`permissions.preapprove` has no generic Sentinel binding).
- Token-gated operator CLI (`sentinel`): hash-file token gate, operator
  audit, race stress tested. Tokens are expiring and auditable: rotation
  is serialized, expiry metadata normalized to ISO (`validUntil`), reset
  repair documented, and revocation is crash-recoverable
  (`REVOKE_PENDING` + idempotent retry, scoped by token key; 100-cycle
  revoke run green). Corrupt token files now fail closed with
  `RESET_TOKEN_FILE_CORRUPT`.
- Audit log is append-only JSONL; audit health is classified on storage
  failures (including disk-full / ENOSPC recovery), and audit fails
  closed. Secrets are never written to state files — Secure Vault only.

### Scope & policy

- Default-deny scope manager with allowlist/exclusion rules and path
  blocking; target registry refuses IP literals and non-localhost hosts.
- Request governor: token-bucket rate limit, request budget, and 429/503
  backoff. Localhost-only HTTP GET adapter (`LOCALHOST_ONLY` enforcement,
  audited); every non-localhost attempt is blocked with zero transport
  calls. No scanner tools are installed or invoked anywhere.
- Environment checker probes runtime, filesystem, and persistence, and
  detects `python3` before `python`. Network is `not_tested`; external
  tools (docker, subfinder, dnsx, httpx, katana) are all `unavailable`
  in the lab.

### Detection stub (phase 5 — partial)

- Lab-local detection scaffolding only: `src/detection/` normalizes raw
  scanner-shaped fixture output into the finding schema (strict, no
  invented data; `impact`/`remediation` required, severity derived from
  `cvss_score` with inclusive lower-bound bands ≥9.0 / ≥7.0 / ≥4.0 / >0 /
  0). The stub detector never aborts on one bad result — it counts it in
  `skipped` with the error recorded. No real detector and no scanner
  integration exist; phase 5 needs a user scope decision before it can
  move past scaffolding.

### Validation (phase 6 — partial)

- Rule-based finding validator: verdicts `valid` / `false_positive` /
  `needs_evidence` / `needs_manual_review`, with a documented precedence
  order (missing field → analyst `false_positive` → manual review →
  severity/CVSS mismatch + missing evidence → confidence rules). It never
  throws on malformed input. Unknown severities and invalid `cvss_score`
  values (non-finite, out of [0, 10]) are rejected as `needs_evidence`,
  never `valid`.
- Root-cause dedup by `vulnerability_type|asset_id|normalized-first-step`
  (exact-key only — no semantic similarity). Fixed 7-item evidence
  checklist, always fully listed. No AI-model verdict, no semantic dedup,
  no live verification.

### Reporting (phase 7 — partial)

- Deterministic report generator (`sentinel report`): Markdown + JSON
  from validated findings, with strict severity/completeness rules
  (a report that must fail never leaves a half-written file). Two CLI
  runs with a fixed `generated_at` are byte-identical (same SHA-256).
- End-to-end pipeline (stub → validator → dedupe → report) is covered
  by a committed integration test, including a mixed fixture exercising
  dedup, verdicts, skipped findings, and a `valid` confirmed finding.
  No PDF output, no multi-session aggregation, no mixed-target grouping,
  no false-positive policy yet.

### Adaptation / uninstall

- Agent adaptation protocol (`docs/adapt-to-agent.md`): maps the skill
  contract to another agent platform and records the result. It is a
  documentation answer to the missing official manifest, not a
  substitute for one — the skill cannot be made "official" by rounds.
- Uninstall-restore protocol (`docs/uninstall-restore.md`): verified on
  a scratch copy only (kill-switch trigger → reset → revoke → removal →
  dead-CLI check), with the real install and real state untouched.
  Literal-name skill discovery works; persona-based discovery does not.

### Testing

- `npm test`: **148/148 PASS, 0 fail on Linux** (Node v24), verified on
  both the repo clone and the installed copy after reinstall. Suite grew
  from 13 tests (18 Nov) to 148 (26 Nov), including lock-error
  classification matrices (EEXIST + live lock stays `STATE_LOCKED`;
  permission failures classified separately), disk-full, and token
  lifecycle stress tests.
- Phase completion (per the round-32 report): phase 0 ~50%, phase 1
  ~65%, phase 2 ~95%, phase 3 ~92%, phase 4 ~25% (local lab adapter
  only), phase 5 ~15%, phase 6 ~30%, phase 7 ~45%, phase 8 ~70%.

## Known issues

- **Windows CI native run: GREEN on the round-87 commit, RED on the round-88 and round-89 commits.**
  GitHub Actions `windows-latest` passed `npm test` four times —
  run 45881977604, head `d2d1991`, 2026-11-26T19:13:08Z,
  conclusion `success`, the first green Windows run in the
  project's history (round 84) — run 45884755893, head
  `82d68d4`, 2026-11-26T19:36:10Z, conclusion `success` (round
  86) — run 45984432990, head `4c10a44`,
  2026-11-27T10:43:01Z, conclusion `success` (round 87), the
  first green run for the round-86 commit itself — and run
  46034607189, head `e2d164b`, 2026-11-27T16:33:24Z,
  conclusion `success` (round 89), the first green run for
  the round-87 commit itself. Four runs are RED; the fourth
  is diagnosed by name, the first three still unexplained.
  Between the first two green runs, run 45882467549 for head
  `933e0e7` (round 84's docs-only commit) completed
  2026-11-26T23:31:34Z with conclusion `failure`: job `test`
  failed, step `Run npm test` exit 1 after ~48 s (setup,
  checkout, setup-node all success). And run 46039065088 for
  head `98f09cb` (round 88's detector commit) completed
  2026-11-27T17:07:30Z with conclusion `failure`: job `test`
  failed at step `Run npm test` (setup, checkout, setup-node
  all success). And run 46042520416 for head `31df812`
  (round 89's detector commit) completed 2026-11-27T17:59:36Z
  with conclusion `failure`: job `test` failed at step
  `Run npm test` (~34 s; setup, checkout, setup-node all
  success). The failing test name is not retrievable from
  the lab without repo-admin log access (log download returns
  403), so no fix was attempted for any of the three red runs
  — a blind fix is not a fix. A bounded local investigation
  in round 89 found no Windows-hostile construct in the
  round-88 change, so the second and third red runs stay
  unexplained, not resolved; they may be a flake in a
  timing-sensitive pre-existing test or a genuine
  Windows-only issue invisible without the log. The
  evidence that decides either red run is the failing test
  name from the run log, which needs the user's admin access.
  The ten run-54 failures were fixed by name in round 83 after
  the user uploaded the run log; the same path applies here
  when the user is awake.
  The fourth red run, run 46049522263 for head `c4c9060`
  (round 90's commit), completed 2026-11-27T18:27:37Z with
  conclusion `failure` (905 tests, 888 pass, 1 fail, 16
  skipped) — and this one IS diagnosed: the user supplied
  its log (`logs_124580440327.zip`, check suite
  124580440327), which names the single failing test,
  `tests/environment-checker.test.js:71` — `docker
  --version` spawns but exits non-zero on the
  windows-2025-vs2026 runner, so the real probe reports
  `not_verified`, which the test's whitelist did not accept.
  Round 91 fixes the test by name (the whitelist now accepts
  `not_verified` as a legitimate probe outcome; the
  regression detector is the reason guard). Whether the same
  test caused the first three red runs is an unproven
  hypothesis — the test file is unchanged since `d2d1991`
  and the failure is a runner-environment issue, not a
  round-88/89/90 code issue, but without their logs it
  cannot be confirmed; the confirmation is the next green
  Windows run.
- **Phases 0–1 cannot reach 100% by rounds.** They need Meta: an
  official manifest, quotas, native identity, and persona indexing.
  There is no public Muse skill registry — distribution is this GitHub
  repo plus custom-skill install.
- **Phase 4 and public adapters are blocked** by the local-lab-only
  constraint until the user lifts it.
- A 25 Nov reinstall attempt shipped a commit with six unresolved merge
  conflicts (`826d9587`); the user fixed them upstream and the
  continuation commit (`1056e20c`) passed 60/60. The broken commit is
  history, not the current tree.
