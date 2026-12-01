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
| Immunefi | Bug bounty (always-on) | **Gratis** — open submissions, tanpa fee | 10% dari proyek, bukan researcher | Wajib saat payout | PoC wajib. Hadiah maks s.d. $15 jt per temuan. Template laporan Sentinel tersedia. Dipakai Track C: Merkl, Aave, Symbiotic, Ethena. |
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

## 3. BERBAYAR untuk SEMUA submit — tidak ditemukan

**Tidak ada platform besar yang memungut biaya untuk SEMUA submit.**
Yang ada adalah stake/fee **per program** (Cantina) atau **per severity**
(Sherlock High/Critical). Bila suatu program meminta bayaran untuk semua
severity, itu bukan pola platform besar mana pun — verifikasi dulu ke
halaman resmi program itu sebelum membayar apa pun.

## 4. Ringkasan untuk perencanaan ronde

- **Audit test-only (r136/r138/r140):** platform apa pun gratis — biaya
  hanya muncul saat submit.
- **Preferensi submit gratis:** Immunefi dulu (Ethena, Aave, Merkl,
  Symbiotic semua Immunefi; submit gratis, PoC+KYC).
- **Butuh kata user sebelum submit:** Cantina (fee/deposit per program),
  Sherlock High/Critical (stake 250 USDC), Symbiotic ($10 — Cantina),
  Lombard (fee non-refundable — Immunefi).
- **Jangan rencanakan:** Code4rena (tutup).

## Sumber (diperiksa 2 Des 2026)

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
