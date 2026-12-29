# Adaptasi metodologi JS ke Sentinel (r478, 29 Dec 2026)

Atas kata user "Adaptasi metodologi JS ini ke Sentinel" lalu
"Tetap lanjutkan adaptasi JS terparkir" (ronde sempat terparkir
execution-risk). Sumber prinsip: postingan @bugmithresearch
29 Des 2026 dan tiga metodologi yang ditautkannya (hidden chunks
/ source-map, leaked secrets, workflow JS analysis). Prinsip
diadaptasi, teks/kode/toolchain pihak ketiga tidak disalin.

## Sudah ada (r356/r361)

Miner artefak offline terpin (js-bundle/html/json/openapi/
graphql/source-map), route/parameter/role/flag/GraphQL/WS/
api-base, secret-like hash-only, hipotesis bukan finding,
akuisisi aktif ditolak, source-map hanya peringatan umum.

## Baru di r478 (subset adoptable, offline saja)

Di `src/analysis/bundle-artifact-miner.js`:

- Kategori `chunk`: referensi file static/chunks, registry
  id→hash webpack/Next (hanya di artefak chunk-aware), template
  runtime, kandidat orphan `.map` sebagai nama inventaris saja
  (tidak pernah di-fetch), klasifikasi fitur admin/billing/
  auth/account dari nama chunk. Chunk admin/billing = hipotesis
  `hidden-or-privileged-chunk` high, fitur lain normal.
- `diffChunkSnapshots(before, after)`: diff murni dua snapshot
  terpin (added/removed/changed hash), tanpa fetch.
- Kategori `source-map` dalam: inventaris `sources`, penanda
  server-only-path/process-env (nama env saja)/todo-fixme/
  internal-hostname dari `sourcesContent`, hash isi saja —
  sourcesContent tidak pernah digemakan. Referensi
  `sourceMappingURL` dicatat nama saja.
- Kategori `crypto-sink` sink-backward: literal (langsung atau
  via binding const) yang mencapai createHmac/createSign/
  createCipheriv/pbkdf2/scrypt/importKey/jwt.sign, header
  Authorization literal, dan endpoint penerbit token yang
  responsnya disimpan ke web storage. Nilai hash-only.
- Kategori `dom-sink`: innerHTML/outerHTML/insertAdjacentHTML/
  document.write/eval dinamis, dangerouslySetInnerHTML, v-html,
  handler postMessage tanpa cek `.origin` di jendela handler.
  Bentuk bersih (literal statis, origin dicek) tetap inventaris.

Semua hipotesis `finding: false, severity: null,
touchAllowed: false` dengan nextCheck + falsifier, seperti r356.

## Ditolak

Crawling katana/httpx/wget, probing `.map` live, pemalsuan
header RSC, swagger-jacker unauthenticated, verifikasi secret
live, toolchain TruffleHog/js-recon, prompt LLM utuh, HAR/
browser automation, toggle flag/akses admin langsung — scanner
aktif/live di luar lab lokal atau butuh target + kata hunting
terpisah.

## Ukuran

Fixture r478: 4 tes baru (chunk+diff, source-map hash-only,
sink-backward hash-only, dom/postMessage + bentuk bersih FP 0).
Recall korpus/FP clean-code tidak berubah kelasnya (miner bukan
detektor korpus); suite dan crossref di laporan ronde.
