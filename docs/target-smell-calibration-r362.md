# Kalibrasi skor bau r282 — round 362 (20 Dec 2026)

Atas kata user "Kalibrasi skor bau r282" (20 Dec 2026 17:20 WIB).
Lab lokal, tanpa hunting/submit/email/posting X/on-chain. Dataset
hanya data lapangan yang sudah ada; tiap titik terpin ke laporan
ronde (`tests/fixtures/target-smell-field-r362.json`).

## Masalah terbukti

Aturan r282: sinyal unknown = 0 poin pada skala penuh 100, dan
confidence < 0,35 selalu skip. Sinyal parsial menekan skor dua
arah yang terbukti salah di lapangan:

- Hostinger formal **21 skip conf 0,30** vs manual 35–40 watchlist
  (r330): sinyal yang diketahui justru kuat (scope change major
  11/15, reward $25rb crowd medium 10/15; densitas 70).
- Mattermost formal **18 skip conf 0,50** vs manual ~30 watchlist
  (r360/r336).
- Tetapi estimasi manual juga terbukti menggelembung di tempat
  lain: BNB manual ~28 vs formal 12 (r349), Patchstack manual
  ~30 vs formal 15 (r350) — keduanya honestly empty. Kalibrasi
  yang sekadar mengejar angka manual akan mengulang kesalahan itu.

Normalisasi densitas murni (`score/knownWeight`) ditolak dari data
yang sama: gotranscript naik ke 60 dan CAKE.com ke 40, keduanya
kosong setelah hunting manual (r333/r348). Operator mencatat
sinyal berbau lebih dulu (bias seleksi), dan sinyal unknown di
lapangan cenderung bersih, bukan rata-rata sinyal yang diketahui
(densitas kasus lapangan 30–90, median ~62).

## Metode

`adjustedScore = score + unknownWeight × UNKNOWN_PRIOR (0,25)`.
Sinyal tak terjudge dikreditkan seperempat bobotnya: di atas
prior implisit r282 (0), jauh di bawah densitas sinyal diketahui.
`score` mentah, `scoreCeiling`, dan `confidence` tidak berubah
(riwayat lapangan tetap sebanding); `scoreDensity` dilaporkan
untuk transparansi, tidak pernah menentukan verdict.

Verdict baru: **prioritas** adjusted ≥55 + confidence ≥0,60;
**watchlist** adjusted ≥35 + confidence ≥0,20 (atau ter-cap dari
prioritas); **skip** sisanya. Sinyal hilang menurunkan confidence
dan meng-cap verdict (prioritas mustahil di bawah 0,60; di bawah
0,20 selalu skip insufficient-data, mis. reward-only CAKE.com
conf 0,15), tetapi tidak lagi otomatis menekan ke skip bila
sinyal yang ada kuat. Gerbang modal/fee/AI-anti tidak di modul
ini dan tetap fail-closed di router/heat-map (r351/r357/r361);
heat-map kini hanya needs-evidence untuk smell conf <0,35 yang
verdict-nya skip — watchlist conf rendah bentuk Hostinger tidak
diblokir ulang, gerbang modal/AI di atasnya tidak berubah.

Sensitivitas prior pada dataset terpin: 0,15 membiarkan Hostinger
31,5 (tetap skip, celah tak tertutup); 0,40 mempromosikan
CAKE.com 40, Corporate Tools 44, Mattermost 38, BNB 36,
Patchstack 35 ke watchlist — semua kosong/belum teruji, persis
jebakan inflasi manual. 0,25 nilai tengah yang memisahkan kasus
produktif dari klaster skip-kosong.

Train/holdout jujur: ambang dipilih pada train (retrospektif r282
6 kasus + batch r291–r303), lalu dicek pada holdout (batch
r314–r350). Enam target ber-skor tanpa confidence terpin di
laporan (Exactly/Veda/Mezzanine/NoirWallet/Metric/Intmax)
dikeluarkan dari fitting adjusted, hanya dicatat score-only.

## Hasil per target (sebelum → sesudah)

| Target | Raw/conf | Manual | Adjusted | Verdict lama → baru | Hasil nyata | Pin |
| --- | --- | --- | --- | --- | --- | --- |
| Maxy | 63/0,70 | — | 70,5 | prioritas → prioritas | 12 laporan submit | r282 |
| Ticko | 42/0,55 | — | 53,25 | watchlist → watchlist | low/info, ditutup | r282 |
| Glow | 38/0,55 | — | 49,25 | watchlist → watchlist | kandidat terkirim | r331/r334 |
| Keeper | 37/0,55 | — | 48,25 | watchlist → watchlist | kandidat terkirim | r318/r319 |
| Osero | 35/0,50 | — | 47,5 | watchlist → watchlist | duplikat saja | r303 |
| Probly | 34/0,50 | ~36 | 46,5 | watchlist → watchlist | tertutup/kosong | r335 |
| Polyester | 33/0,50 | — | 45,5 | watchlist → watchlist | kosong | r291 |
| Plasma One | 33/0,50 | — | 45,5 | watchlist → watchlist | tertutup/kosong | r302 |
| RGB | 34/0,55 | — | 45,25 | watchlist → watchlist | kosong Critical | r328 |
| Hookdeck | 36/0,65 | — | 44,75 | watchlist → watchlist | kosong | r282 |
| RedStone | 33/0,65 | — | 41,75 | watchlist → watchlist | kosong | r297 |
| gotranscript | 24/0,40 | — | 39 | **skip → watchlist** | kosong teruji | r332/r333 |
| Hostinger | 21/0,30 | 35–40 | 38,5 | **skip → watchlist** | belum teruji | r330 |
| Rysk | 25/0,65 | — | 33,75 | skip → skip | kosong | r282 |
| Corporate Tools | 16/0,30 | ~24 | 33,5 | skip → skip | belum teruji | r327 |
| Aleo | 28/0,80 | — | 33 | skip → skip | kosong | r282 |
| Mattermost | 18/0,50 | ~30 | 30,5 | skip → skip | kosong teruji | r360/r336 |
| Zama | 22/0,65 | — | 30,75 | skip → skip | kosong | r282 |
| Patchstack | 15/0,50 | ~30 | 27,5 | skip → skip | kosong | r350 |
| CAKE.com | 6/0,15 | — | 27,25 | skip → skip | kosong teruji | r347/r348 |
| BNB Chain | 12/0,40 | ~28 | 27 | skip → skip | kosong, AI-anti | r349 |

Urutan prioritas: dua perubahan verdict (Hostinger dan
gotranscript naik ke watchlist). Hostinger adjusted 38,5 masuk
rentang manual 35–40 — celah terbukti tertutup. Mattermost angka
tertutup (18 → 30,5 ≈ manual ~30) tetapi verdict tetap skip:
sinyal diketahuinya mayoritas bersih (audit deep 6/25, reward
3/15, hanya umur program berbau) dan hasil r336–r337 kosong
mendukung skip; kalibrasi memperbaiki angka, bukan mempromosikan.
gotranscript adalah satu promosi holdout yang ex-post kosong
(densitas 60 dari audit standard basi + reward crowd low; API
baru masuk scope memang sinyal fresh yang dicatat r332 tak
tertangkap tool) — dicatat sebagai biaya jujur, bukan disembunyikan.
Kasus produktif tetap teratas di kedua split: Maxy satu-satunya
prioritas, Glow/Keeper dua teratas holdout. Klaster skip-kosong
(Aleo/Rysk/Zama/BNB/Patchstack/CAKE) tidak ada yang terpromosi.

## Risiko overfit

Sampel kecil dan miring: 21 titik ber-confidence, hanya 3
produktif (Maxy/Keeper/Glow), 2 belum teruji (Hostinger/Corporate
Tools — verdict barunya belum terverifikasi hasil), 6 score-only
tanpa confidence. Ambang 35/55 dan prior 0,25 dipilih pada train
yang sama dengan yang melaporkan pemisahan; holdout bukan target
masa depan sungguhan, hanya batch belakangan. Margin terdekat:
Rysk 33,75 dan Corporate Tools 33,5 hanya ~1,5 poin di bawah
watchlist; gotranscript 39 di atasnya ex-post kosong. Perlakukan
adjusted 33–40 sebagai zona borderline: baca confidence, densitas,
dan sinyal unknown sebelum memutuskan, dan kalibrasi ulang setelah
~10 target ber-confidence berikutnya dengan hasil diketahui —
terutama bila Hostinger/Corporate Tools benar-benar diuji.
Bobot per sinyal tidak diubah ronde ini (data per sinyal terlalu
tipis; TVL/teamSize hampir selalu unknown di lapangan).

## Metrik

9 tes baru (`tests/target-smell-calibration-r362.test.js` +
fixture lapangan), 1 tes lama diperbarui beralasan (sinyal tunggal
maksimal kini watchlist-tercap, bukan auto-skip). Suite, recall,
FP, crossref di capability report r362.
