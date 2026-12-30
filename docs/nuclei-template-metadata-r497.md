# Metadata nuclei-templates — r497 (31 Des 2026)

Atas kata user 02:06 WIB "Adaptasi metadata
nuclei-templates", dari penilaian 8 repo CVE intel
(postingan @dyp2006dp 30 Des). projectdiscovery/
nuclei-templates (MIT) diadaptasi metadata saja; subset
offline pola r478, tanpa toolchain pihak ketiga.

## Diadaptasi

- **Parser metadata template** (`src/analysis/
  nuclei-template-metadata.js:parseNucleiTemplate`): YAML
  lokal dibaca parser indentasi kecil tanpa dependensi —
  id, name, severity (di luar daftar = `unknown`, tidak
  ditebak), tags, CWE, CVE id, CVSS score, vendor/product,
  jumlah referensi. Dump metadata JSON juga diterima
  (`parseNucleiMetadataDump`).
- **Analisis statis matcher**: hanya bentuk yang bertahan —
  tipe + jumlah matcher/extractor, matcher negatif,
  condition and/or, seksi protokol (http/dns/tcp/dll).
  Path request, payload, kata/regex matcher, dan badan
  extractor adalah konten deteksi: dihitung lalu dibuang,
  tidak pernah disimpan/dikembalikan (ditegaskan tes).
- **Korpus field-recall** (`buildNucleiCorpus`): agregat
  jujur-denominator atas set yang disuplai saja (total,
  skipped, withCve/withCwe/withMatchers, per severity/
  CWE/tag/tipe matcher/protokol) — bukan ukuran repo
  upstream. `queryNucleiCorpus` memberi sinyal
  `known-template-exists` / `no-template-in-corpus` untuk
  gerbang r237: template ada berarti kelas isu dikenal
  publik, bukan bukti target rentan; tidak ada template
  bukan bukti isu tidak dikenal.
- **Sambungan r495/r496**: `buildCveIndex({nuclei})`
  menganotasi entri per CVE id (`nuclei.templateExists`,
  templateIds, severities, tags, cwes) dan berkomposisi
  dengan enrichment EPSS/KEV tanpa mengubah bobot skor.
  Anotasi tidak menciptakan entri dari template saja.
  CLI freeze-gated `--nuclei-dir` membaca `.yaml` lokal
  rekursif. Output `finding: false`, `severity: null`.

## Ditolak

Menjalankan nuclei/template ke target, scanner live,
menyimpan payload/path/badan matcher, toolchain/MCP pihak
ketiga, scraping live. Sisa 8 repo (vulnx, cve-mcp-server,
Horizon, trickest) tetap ide/checklist saja.

## Verifikasi

Tes baru `tests/nuclei-template-metadata.test.js` 7/7
(metadata+bentuk matcher, payload tidak tersimpan, twin
berbahaya tanpa id, agregat korpus, sinyal query, dump
JSON, anotasi indeks + komposisi EPSS/KEV). Suite dan
crossref dicatat di laporan ronde r497.
