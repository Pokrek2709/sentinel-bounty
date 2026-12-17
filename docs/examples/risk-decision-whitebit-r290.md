# Dokumen keputusan risiko — WhiteBIT

- Kelas target: production exchange (real funds flows, no test accounts)
- Reward tercatat: RCE/balance manipulation up to $10,000; balance-impacting XSS/CSRF/clickjacking up to $2,000; extreme up to $1,000,000 at team discretion; HackenProof since 2020, 431 submissions, $38,401 paid (pin: bugbounty-defi/watchlist.md)
- Data tercatat per: 2026-12-15 (2 hari sebelum dokumen ini dibuat)
- Provenance: dokumen ini disusun dari data tercatat di bawah, bukan bacaan live halaman program hari ini. Kutipan verbatim + bacaan segar (≤24 jam) wajib sebelum kata "buka" dieksekusi.
  - sumber: bugbounty-defi/watchlist.md (verified whitebit.com/bug-bounty + policy 15 Des 2026 ~19:40 WIB) (2026-12-15) — summary recorded that day; verbatim quotes not held
  - sumber: memory/topics/sentinel-bugbounty-history.md (WhiteBIT watchlist 15 Dec) (2026-12-15)
- Metode yang direncanakan: manual + AI-assisted, akun sendiri, dana minimal, tanpa scanner/DoS

## Yang aturan tertulis izinkan (verbatim)

- Tidak ada kutipan verbatim yang dipegang saat ini. Yang ada hanya ringkasan tercatat di bawah — itu bukan kutipan, dan tidak dihitung sebagai izin tertulis.

### Tercatat eksplisit (ringkasan tercatat, bukan kutipan verbatim)

- **Scope** (explicit-recorded-compliant, tercatat 2026-12-15): whitebit.com, internal.whitebit.com, Android App, iOS App; no smart-contract scope — pin: bugbounty-defi/watchlist.md
- **Akun sendiri** (explicit-recorded-compliant, tercatat 2026-12-15): no test accounts provided by the policy; hunting means a real account on a funds platform — pin: bugbounty-defi/watchlist.md
- **Safe harbor** (explicit-recorded-compliant, tercatat 2026-12-15): explicit conditional safe harbor: do not damage, do not access/modify others' data, stop + report on encountering others' personal data, no public disclosure before fix — pin: bugbounty-defi/watchlist.md

## Yang abu-abu / tidak tertulis

- rules.scope: tercatat eksplisit per 2026-12-15 tetapi kutipan verbatim belum dipegang — wajib baca ulang sebelum buka
- rules.own-accounts: tercatat eksplisit per 2026-12-15 tetapi kutipan verbatim belum dipegang — wajib baca ulang sebelum buka
- rules.rate-limit: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-15)
- rules.scanner-dos: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-15)
- rules.safe-harbor: tercatat eksplisit per 2026-12-15 tetapi kutipan verbatim belum dipegang — wajib baca ulang sebelum buka
- rules.automated-ai: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-15)
- consequences.kyc: unknown — belum terkonfirmasi
  - catatan rate-limit: no stated rate limit recorded
  - catatan scanner-dos: DoS/DDoS listed as not paid; scanner rule itself not stated
  - catatan automated-ai: automated/AI/scanner not stated

## Konsekuensi

- **Ban / penutupan akun** (possible): real exchange account; activity judged abuse can cost the account and funds access — pin: bugbounty-defi/watchlist.md (production exchange, no test accounts)
- **Reward hangus** (stated): public disclosure before the fix forfeits the reward; long ineligible list (DoS, social engineering, spam, self-XSS not paid) — pin: bugbounty-defi/watchlist.md
- **Hukum / safe harbor** (possible): safe harbor is conditional; breaching a condition (others' data, damage, early disclosure) removes its protection — pin: bugbounty-defi/watchlist.md
- **KYC / identitas pembayaran** (unknown): KYC not mentioned in the policy; unconfirmed at payout time — pin: bugbounty-defi/watchlist.md

## Syarat membuka tercatat

- [unmet] Web2 Sentinel terbukti di lapangan dulu — pin: bugbounty-defi/watchlist.md (syarat membuka)
- [unmet] keputusan risiko eksplisit pengguna untuk exchange produksi — pin: bugbounty-defi/watchlist.md (syarat membuka)

## Verdict pre-flight r288 saat ini

- **no-go** (huntingAllowed: false)
  - gerbang gagal: verbatim-rules
    - rules.scope: unknown — the program does not state this rule explicitly; silence is not permission, rejected
    - rules.own-accounts: unknown — the program does not state this rule explicitly; silence is not permission, rejected
    - rules.rate-limit: unknown — the program does not state this rule explicitly; silence is not permission, rejected
    - rules.scanner-dos: unknown — the program does not state this rule explicitly; silence is not permission, rejected
    - rules.safe-harbor: unknown — the program does not state this rule explicitly; silence is not permission, rejected
    - rules.automated-ai: unknown — the program does not state this rule explicitly; silence is not permission, rejected
    - plannedMethod is automated/AI-assisted but rules.automated-ai is not explicit-compliant — the method needs explicit permission, not absence of a ban
  - gerbang gagal: scope
    - scope verification is stale (>24h) or in the future: re-read live
  - gerbang gagal: enroll-own-accounts
    - at least two own accounts must be enrolled and confirmed (enrolled + ownAccount + confirmedAt each)
  - gerbang gagal: session-readiness
    - session (r239): scopeVerifiedAt is stale (>24h): re-read the program page live
    - session (r239): safe-harbor wording not recorded
    - session (r239): automated-tools rule not recorded
    - session (r239): at least two own accounts must be enrolled (per-account enroll where required)
    - session (r239): blackoutCheckedAt is stale (>24h): re-read the program page live
    - session (r239): user's word for this hunting round missing
- Catatan: gerbang r288 hanya menerima kutipan verbatim segar (≤24 jam); ringkasan tercatat lama di atas membaca unknown/stale di gerbang, dan itu disengaja.

## Opsi

1. **Buka** — mulai persiapan hunting live: baca ulang aturan verbatim hari itu, enroll akun sendiri, jalankan pre-flight r288 sampai go, baru sesi pertama. Melawan rekomendasi dokumen ini dan melawan verdict no-go r288: hanya sah sebagai keputusan risiko eksplisit pengguna yang tercatat terhadap blocker di bawah.
2. **Tetap watchlist** — tidak ada hunting/login; target dipantau, dokumen ini diperbarui bila aturan tertulis berubah atau syarat membuka terpenuhi.
3. **Skip** — target ditutup; tidak dipantau dan tidak dibuka lagi kecuali pengguna membuka ulang secara eksplisit.

## Rekomendasi

**Tetap watchlist** — data lengkap tetapi blocker berikut belum terangkat:
- blocker: rules.scope: tercatat eksplisit per 2026-12-15 tetapi kutipan verbatim belum dipegang — wajib baca ulang sebelum buka
- blocker: rules.own-accounts: tercatat eksplisit per 2026-12-15 tetapi kutipan verbatim belum dipegang — wajib baca ulang sebelum buka
- blocker: rules.rate-limit: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-15)
- blocker: rules.scanner-dos: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-15)
- blocker: rules.safe-harbor: tercatat eksplisit per 2026-12-15 tetapi kutipan verbatim belum dipegang — wajib baca ulang sebelum buka
- blocker: rules.automated-ai: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-15)
- blocker: consequences.kyc: unknown — belum terkonfirmasi
- blocker: pre-flight r288 saat ini: no-go
- blocker: syarat membuka belum terpenuhi (unmet): Web2 Sentinel terbukti di lapangan dulu
- blocker: syarat membuka belum terpenuhi (unmet): keputusan risiko eksplisit pengguna untuk exchange produksi

Membuka dari posisi ini adalah keputusan risiko eksplisit pengguna melawan blocker di atas, dan harus tercatat sebagai itu — diam-diam menganggap abu-abu sebagai izin tidak pernah menjadi opsi.

## Kata pengguna (pilih satu, persis)

- "Buka WhiteBIT"
- "Tetap watchlist WhiteBIT"
- "Skip WhiteBIT"

Dokumen ini tidak mengotorisasi hunting, login, atau submit apa pun. Kata "buka" pun tetap melewati bacaan verbatim segar + pre-flight r288 go + enroll akun sendiri sebelum request live pertama.
