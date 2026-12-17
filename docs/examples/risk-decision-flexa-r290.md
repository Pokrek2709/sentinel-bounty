# Dokumen keputusan risiko — Flexa

- Kelas target: production payment (web apps / backend / Capacity dApp)
- Reward tercatat: $500-$150,000, no severity table, full Flexa discretion (pin: memory 2026-12-16)
- Data tercatat per: 2026-12-16 (1 hari sebelum dokumen ini dibuat)
- Provenance: dokumen ini disusun dari data tercatat di bawah, bukan bacaan live halaman program hari ini. Kutipan verbatim + bacaan segar (≤24 jam) wajib sebelum kata "buka" dieksekusi.
  - sumber: memory 2026-12-16 (verified flexa.co/security/bug-bounty-program 16 Des 2026 ~13:57 WIB) (2026-12-16) — summary recorded that day; verbatim quotes not held
  - sumber: bugbounty-list.md (watchlist, ditemukan 16 Des 2026) (2026-12-16)
- Metode yang direncanakan: manual + AI-assisted, akun sendiri, tanpa scanner/DoS

## Yang aturan tertulis izinkan (verbatim)

- Tidak ada kutipan verbatim yang dipegang saat ini. Yang ada hanya ringkasan tercatat di bawah — itu bukan kutipan, dan tidak dihitung sebagai izin tertulis.

### Tercatat eksplisit (ringkasan tercatat, bukan kutipan verbatim)

- **Scope** (explicit-recorded-compliant, tercatat 2026-12-16): primary flexa.co (+app/pay), flexa.app, flexa.link + subdomains; secondary backend + Capacity dApp app.flexa.network; old Ethereum contracts, third-party contracts, admin key, testnet/staging out — pin: memory 2026-12-16
- **Safe harbor** (explicit-recorded-compliant, tercatat 2026-12-16): safe harbor explicit (wording and conditions not held verbatim) — pin: memory 2026-12-16

## Yang abu-abu / tidak tertulis

- rules.scope: tercatat eksplisit per 2026-12-16 tetapi kutipan verbatim belum dipegang — wajib baca ulang sebelum buka
- rules.own-accounts: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-16)
- rules.rate-limit: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-16)
- rules.scanner-dos: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-16)
- rules.safe-harbor: tercatat eksplisit per 2026-12-16 tetapi kutipan verbatim belum dipegang — wajib baca ulang sebelum buka
- rules.automated-ai: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-16)
- consequences.kyc: unknown — belum terkonfirmasi
  - catatan own-accounts: test accounts / own-account rule not stated
  - catatan rate-limit: no stated rate limit recorded
  - catatan scanner-dos: scanner/DoS rule not stated
  - catatan automated-ai: automated/AI not stated; fee/deposit/enroll/KYC also not stated

## Konsekuensi

- **Ban / penutupan akun** (possible): production payment platform; activity judged abuse can cost the account — pin: memory 2026-12-16 (production payment class)
- **Reward hangus** (possible): no severity table and full program discretion over $500-$150,000 — reward size/existence is discretionary even for a valid finding — pin: memory 2026-12-16
- **Hukum / safe harbor** (possible): safe harbor recorded explicit but wording not held verbatim; eligibility conditions recorded (OFAC, legal age) — pin: memory 2026-12-16
- **KYC / identitas pembayaran** (unknown): KYC not stated; unconfirmed at payout time — pin: memory 2026-12-16

## Syarat membuka tercatat

- [unmet] Web2 Sentinel terbukti di lapangan dulu — pin: memory/topics/sentinel-bugbounty-history.md (watchlist Bullpen/WhiteBIT/Flexa)
- [unmet] keputusan risiko eksplisit pengguna untuk kelas payment produksi — pin: bugbounty-list.md (syarat membuka sama dengan Bullpen/WhiteBIT)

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
  - gerbang gagal: enroll-own-accounts
    - at least two own accounts must be enrolled and confirmed (enrolled + ownAccount + confirmedAt each)
  - gerbang gagal: session-readiness
    - session (r239): safe-harbor wording not recorded
    - session (r239): automated-tools rule not recorded
    - session (r239): at least two own accounts must be enrolled (per-account enroll where required)
    - session (r239): user's word for this hunting round missing
- Catatan: gerbang r288 hanya menerima kutipan verbatim segar (≤24 jam); ringkasan tercatat lama di atas membaca unknown/stale di gerbang, dan itu disengaja.

## Opsi

1. **Buka** — mulai persiapan hunting live: baca ulang aturan verbatim hari itu, enroll akun sendiri, jalankan pre-flight r288 sampai go, baru sesi pertama. Melawan rekomendasi dokumen ini dan melawan verdict no-go r288: hanya sah sebagai keputusan risiko eksplisit pengguna yang tercatat terhadap blocker di bawah.
2. **Tetap watchlist** — tidak ada hunting/login; target dipantau, dokumen ini diperbarui bila aturan tertulis berubah atau syarat membuka terpenuhi.
3. **Skip** — target ditutup; tidak dipantau dan tidak dibuka lagi kecuali pengguna membuka ulang secara eksplisit.

## Rekomendasi

**Tetap watchlist** — data lengkap tetapi blocker berikut belum terangkat:
- blocker: rules.scope: tercatat eksplisit per 2026-12-16 tetapi kutipan verbatim belum dipegang — wajib baca ulang sebelum buka
- blocker: rules.own-accounts: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-16)
- blocker: rules.rate-limit: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-16)
- blocker: rules.scanner-dos: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-16)
- blocker: rules.safe-harbor: tercatat eksplisit per 2026-12-16 tetapi kutipan verbatim belum dipegang — wajib baca ulang sebelum buka
- blocker: rules.automated-ai: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-16)
- blocker: consequences.kyc: unknown — belum terkonfirmasi
- blocker: pre-flight r288 saat ini: no-go
- blocker: syarat membuka belum terpenuhi (unmet): Web2 Sentinel terbukti di lapangan dulu
- blocker: syarat membuka belum terpenuhi (unmet): keputusan risiko eksplisit pengguna untuk kelas payment produksi

Membuka dari posisi ini adalah keputusan risiko eksplisit pengguna melawan blocker di atas, dan harus tercatat sebagai itu — diam-diam menganggap abu-abu sebagai izin tidak pernah menjadi opsi.

## Kata pengguna (pilih satu, persis)

- "Buka Flexa"
- "Tetap watchlist Flexa"
- "Skip Flexa"

Dokumen ini tidak mengotorisasi hunting, login, atau submit apa pun. Kata "buka" pun tetap melewati bacaan verbatim segar + pre-flight r288 go + enroll akun sendiri sebelum request live pertama.
