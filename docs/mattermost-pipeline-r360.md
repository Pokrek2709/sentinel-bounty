# r360 — Uji pipeline r351–r359 di Mattermost (20 Dec 2026)

Atas kata user 20 Dec 2026 17:02 WIB "Uji modul
r351-r359 di target nyata berikutnya", dikoreksi
17:03 WIB "Uji di bounty yang telah di audit
sebelumnya saja" — Abusix dibatalkan, target uji
Mattermost (audit lama r336–r337, honestly empty
permukaan terjangkau, pin a94436a3). Tanpa hunting
live, tanpa akun, tanpa submit/email/X. Clone segar
sparse server+webapp/channels/src pin 681411d0
(2.707 file Go, sama dengan pin lama; webapp 4.518
file TS/TSX), kode target hanya dibaca teks di lab
lokal, tidak dijalankan.

## Hasil per modul

- r351 mode router: mode `source-audit`, denominator
  5 grup, 1 reachable (core-repo), 4 unreachable
  (api/web/mobile terblokir AI unstated + tanpa kata
  hunting + tanpa akun; private-duplicates).
  Router benar memisahkan baca source lokal dari
  hunting/submit yang tetap terblokir.
- r282 skor bau formal: 18/68, confidence 0,50,
  verdict `skip` — lebih keras dari estimasi manual
  r336 ~30 watchlist. Sinyal tidak lengkap (recent
  change/config/tvl/team unknown) menekan skor;
  celah kalibrasi terbukti di lapangan.
- r352 asset graph: 8 node, 5 reachable-local,
  2 unreachable in-scope (desktop/mobile, cloud
  instance), denominator jujur 8. Menemukan yang
  r336 hanya sebut angka: webapp, plugin-ai,
  12 plugin lain sebagai aset eksplisit.
- r353 sibling matrix: 5 fitur, 7 sel, 0 tested,
  2 observed (outgoing webhook, file download),
  5 untested (incoming webhook, slash command,
  OAuth app, web/mobile sibling). Hipotesis sibling
  integrasi yang r336–r337 lewatkan terdaftar
  eksplisit; tidak ada diff guard terbukti.
- r354 hypothesis notebook: 3 hipotesis tersimpan
  (IDOR runtime parked, plugin-ai ServeHTTP open,
  webapp client open) + target memory permukaan
  belum disentuh. Dua percobaan input ditolak
  fail-closed (teamPatterns wajib objek ber-id +
  watchFor) — validator ketat, friksi nyata.
- r355 historical mining: 2 sinyal unpatched-sibling
  (integrasi sibling webhook ter-patch, redaction
  config hanya sampel), 4 jenis artefak hilang
  terhitung unreachable, scope sinyal unknown.
  Berguna, tapi bergantung artefak terpin yang
  operator pegang; changelog/release-diff asli
  belum dimasukkan.
- r356 artefact miner: sampel webapp operator
  mengekstrak 4 item (route/flag/websocket),
  denominator 10, 6 belum terbukti. Macet sebagian:
  miner bekerja pada artefak yang disuplai, bukan
  menginventaris 4.518 file webapp sendiri; route
  api4 hasil grep teks hanya 17 pola literal.
- r357 heat-map: verdict `needs-evidence`
  (capitalRequired unknown di input heat, terpisah
  dari router), 1 permukaan eligible (plugin-ai),
  2 ineligible. Jalur tunggal belum terpilih
  fail-closed — benar, tapi menunjukkan input
  antar-modul belum berbagi fakta program.
- r358 evidence pack: tidak terpakai. Tidak ada
  kandidat web2/mobile/extension dan tidak ada
  bukti request/response; pack menolak input
  non-pack. Redundan untuk source-audit murni.
- r359 curriculum: `gaps-open-unmeasured`, kelas
  go/mobile/api/npm unmeasured, pola disclosed
  sibling-guard Go tercatat sebagai hipotesis.
  Sweep r337 bukan kemampuan detektor Go terukur.

## Verdict

Honestly-empty r336–r337 bertahan untuk permukaan
yang benar-benar teruji (SSRF, outgoing webhook,
config sampel, file ABAC teks, auth teks), dengan
denominator baru yang lebih jujur: mayoritas sel
sibling untested, desktop/mobile + 12 plugin +
runtime IDOR unreachable, private-duplicates
unreachable. Pipeline menemukan permukaan dan
hipotesis yang terlewat (webapp, sibling integrasi,
plugin-ai), tapi tidak menemukan kandidat yang
lolos gerbang pre-draft; tidak ada draft/submit.
Celah lapangan terbukti: skor bau terlalu keras
saat sinyal parsial, fakta program tidak dibagi
antar-modul (router vs heat-map), artefact miner
bergantung suplai operator, evidence pack
tidak relevan source-only, friksi skema notebook.
Langkah user berikutnya bila lanjut: akun Bugcrowd
+ kata hunting untuk instance sendiri (IDOR/file
ABAC runtime), atau fixture Go pertama (r359).
Mattermost tetap ✓ dari r337; list tidak berubah.
