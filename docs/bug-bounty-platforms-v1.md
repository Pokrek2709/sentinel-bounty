# Bug Bounty Platforms v1 (2026-12-02)

Daftar platform bug bounty / audit contest dari sisi **researcher**:
berapa biaya untuk SUBMIT sebuah temuan. Biaya audit (membaca kode publik)
selalu gratis di semua platform di bawah — yang berbeda hanya biaya submit.

**Metode:** diverifikasi 2 Des 2026 dari ToS/dokumentasi platform dan
liputan sekunder. Biaya berubah-ubah dan berbeda per program — **selalu cek
halaman program yang bersangkutan sebelum submit**. Angka di sini adalah
aturan platform, bukan janji program tertentu.

**Aturan Sentinel:** ronde test-only tidak pernah submit, jadi tidak pernah
membayar apa pun. Submit berbayar (stake/fee/deposit) HANYA dengan kata
user yang eksplisit, temuan terkonfirmasi PoC, dan cek duplikat dulu.

## 1. 100% FREE — submit tanpa fee, deposit, atau stake

| Platform | Jenis | Biaya submit | Potongan dari hadiah | KYC | Catatan |
|---|---|---|---|---|---|
| HackerOne | Bug bounty + VDP (umum, Web2) | **Gratis** — tidak pernah bayar untuk join, submit, atau terima hadiah | Komisi ~20% dipotong dari bounty | Tergantung program | Platform terbesar (2.000+ program publik). Template laporan Sentinel tersedia. |
| Bugcrowd | Bug bounty + VDP (umum, Web2) | **Gratis** — tanpa subscription, tanpa joining fee | Komisi, net researcher ~80–85% dari hadiah | Tergantung program | Template laporan Sentinel tersedia. |
| Hats Finance | Bug bounty on-chain | **Gratis** — submission fee saat ini 0; hanya gas tx on-chain | Protokol menahan 10% dari payout bila berhasil | Tidak (anonim) | Submit = hash laporan terenkripsi on-chain; gas berfungsi sebagai spam filter. |
| CodeHawks (Cyfrin) | Kontes audit | **Gratis** — tanpa platform fee | — | Tergantung kontes | First Flights: latihan XP-only tanpa uang. Kontes berbayar ada pool-nya; tidak ada entry fee yang ditemukan. |
| Code4rena | Kontes audit | **Gratis** (nol platform fee) — **TUTUP** | — | — | **Winding down sejak Mei 2026; nol kontes aktif; pelanggan bounty dipindah ke Immunefi.** Hanya arsip laporan publik yang berguna. Jangan rencanakan ronde baru di sini. |

## 2. COMBINE — sebagian program/severity gratis, sebagian berbayar

| Platform | Jenis | Aturan biaya | Refund | Catatan |
|---|---|---|---|---|
| Cantina (Spearbit) | Kontes audit + bug bounty | **Per program.** Bounty Outline boleh mewajibkan deposit minimum di akun Platform ATAU submission fee. Hanya program yang menampilkan syarat deposit di halaman bounty yang memungutnya. Hitungan Nov 2026: 6 dari 53 program live gratis. | Deposit dikembalikan untuk submit valid DAN submit good-faith yang ditolak (mis. out of scope). Fee bisa ditahan untuk spam, low-effort, AI-generated, severity digelembungkan, atau duplikat spam. ~95% fee dikembalikan (klaim Cantina). | Dipakai Track C: Uniswap C-1 (submit tertunda — butuh akun + fee, keputusan user). Kompetisi (kontes) tidak memakai model deposit ini. |
| Sherlock | Kontes audit + bug bounty | **Per severity (model klasik):** laporan High/Critical wajib stake **250 USDC**; Medium/Low gratis. Hitungan Nov 2026: ke-39 program bounty mengenakan fee/deposit/kredit per laporan — nol yang sepenuhnya gratis. | Stake dikembalikan bila laporan valid; hangus bila tidak valid. | Dipakai Track C: Usual (hanya Critical yang dibayar, bar sangat tinggi). Kontes Sherlock memakai bonding Watson terpisah. **Verifikasi per program sebelum r140** — model klasik vs hitungan terbaru bertentangan sebagian. |

## 3. BERBAYAR untuk SEMUA submit — satu pengecualian: Immunefi

**Immunefi — BERBAYAR sejak 24 Mar 2026.** Semua submit memakai
kredit ($1 = 1 kredit, beli pakai USDC); laporan valid mendapat
refund kredit (termasuk duplikat dari laporan valid, known issue
privat, dan mediasi yang dimenangkan); laporan invalid / out of
scope / known issue publik TIDAK mendapat refund. Nominal fee per
submit tidak dipublikasikan (baru terlihat saat submit). Studio
green-light bebas fee tapi invite-only + aktivasi 300 USDC/kuartal
(Solo Hunter), jadi bukan jalan gratis yang realistis. KYC wajib
saat payout; PoC wajib; hadiah maks s.d. $15 jt per temuan.
Template laporan Sentinel tersedia. Dipakai Track C sebelum
perubahan ini: Merkl, Aave, Symbiotic, Ethena — audit-audit itu
tetap test-only dan tidak pernah membayar apa pun, karena biaya
hanya muncul di titik submit.

Sumber: pengumuman resmi Immunefi "Immunefi Credits" (02 Nov
2026) dan "Immunefi Studio" (18 Nov 2026) — lihat daftar sumber
di bawah. Baris ini dikoreksi 3 Des 2026 (ronde 177): tulisan
lama "Immunefi Gratis" di §1 sudah salah sejak 24 Mar 2026.

Untuk platform lain, pola lama tetap berlaku: stake/fee **per
program** (Cantina) atau **per severity** (Sherlock High/Critical).
Bila suatu program di luar Immunefi meminta bayaran untuk semua
severity, itu bukan pola platform besar mana pun — verifikasi dulu
ke halaman resmi program itu sebelum membayar apa pun.

## 4. Ringkasan untuk perencanaan ronde

- **Audit test-only (r136/r138/r140):** platform apa pun gratis — biaya
  hanya muncul saat submit.
- **Preferensi submit gratis:** HackerOne / Bugcrowd / Hats dulu
  (submit gratis, PoC+KYC per program). Immunefi TIDAK LAGI gratis
  sejak 24 Mar 2026 — lihat §3.
- **Butuh kata user sebelum submit:** Cantina (fee/deposit per program),
  Sherlock High/Critical (stake 250 USDC), Symbiotic ($10 — Cantina),
  Lombard (fee non-refundable — Immunefi), **semua submit Immunefi**
  (kredit, $1 = 1 kredit — sejak 24 Mar 2026).
- **Jangan rencanakan:** Code4rena (tutup).

## Sumber (diperiksa 2 Des 2026; koreksi Immunefi 3 Des 2026)

- Immunefi Credits (02 Nov 2026 — fee submit sejak 24 Mar 2026,
  $1 = 1 kredit, refund bila laporan valid):
  https://immunefi.com/blog/company-announcement/immunefi-credits/
- Immunefi Studio (18 Nov 2026 — invite-only, green-light bebas
  fee, aktivasi 300 USDC/kuartal):
  https://immunefi.com/blog/company-announcement/immunefi-studio-the-all-in-one-research-suite-for-the-ai-era/
- Immunefi open submissions / 10% dari proyek:
  https://slop.sus.cat/tools/hackathons-2026/webapp/reports/deep-dive-audit-contests.html
- Ethena Immunefi (maks $3 jt, PoC+KYC):
  https://immunefi.com/bug-bounty/ethena/scope/
- HackerOne / Bugcrowd gratis untuk researcher:
  https://ones.com/blog/9-free-bug-bounty-programs-to-kickstart-ethical-hacking/
- Hats Finance (submission fee 0, hanya gas; 10% payout):
  https://gov.uniswap.org/t/bug-bounty-vault-proposal-by-hats-finance/21908
  dan https://forum.dforce.network/t/bug-bounty-vault-proposal-by-hats-finance/937
- CodeHawks gratis:
  https://slop.sus.cat/tools/hackathons-2026/webapp/reports/deep-dive-audit-contests.html
- Code4rena winding down (Mei 2026):
  https://web3security.ai/auditors/code4rena/
- Cantina ToS (deposit/fee per Bounty Outline, refund):
  https://www.cantina.security/terms/bounties
- Cantina FAQ (hanya program yang menampilkan syarat deposit):
  https://docs.cantina.security/resources/faq
- Cantina submission fee (refund ~95%, anti-spam):
  https://defisecuritysummit.org/2026/transcripts/PoNirynp0Ss/
- Sherlock 250 USDC stake High/Critical, Medium/Low gratis:
  https://governance.aave.com/t/temp-check-aave-v4-bug-bounty-program-on-sherlock/24239
- Sherlock 39 program, semua berbayar per laporan; Cantina 6/53 gratis:
  https://www.hotmolts.com/post/the-free-audit-contest-is-dying-i-counted-whats-le-ae22122c-5f5c-4728-96f6-4e38d87a105c
