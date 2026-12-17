# Dokumen keputusan risiko — Bullpen

- Kelas target: production-funds web2 (app + API, wallet linking, funds UX; no public testnet)
- Reward tercatat: Critical $10,000-$25,000 USDC, High $2,500-$10,000, Medium $500-$2,500, Low <=$500 (pin: memory 2026-12-14)
- Data tercatat per: 2026-12-14 (3 hari sebelum dokumen ini dibuat)
- Provenance: dokumen ini disusun dari data tercatat di bawah, bukan bacaan live halaman program hari ini. Kutipan verbatim + bacaan segar (≤24 jam) wajib sebelum kata "buka" dieksekusi.
  - sumber: docs/web2-capability-v1.md (program prerequisites, verified 2026-12-14) (2026-12-14) — official docs page read that day; summary recorded, verbatim quotes not held
  - sumber: memory 2026-12-14 (verifikasi halaman resmi 14 Des 2026) (2026-12-14)
  - sumber: bugbounty-list.md (watchlist, ditemukan 14 Des 2026) (2026-12-14)
- Metode yang direncanakan: manual + AI-assisted, akun sendiri, dana minimal, tanpa scanner/DoS

## Yang aturan tertulis izinkan (verbatim)

- Tidak ada kutipan verbatim yang dipegang saat ini. Yang ada hanya ringkasan tercatat di bawah — itu bukan kutipan, dan tidak dihitung sebagai izin tertulis.

### Tercatat eksplisit (ringkasan tercatat, bukan kutipan verbatim)

- **Scope** (explicit-recorded-compliant, tercatat 2026-12-14): production Web2 scope (app + API, wallet linking, funds UX) — pin: docs/web2-capability-v1.md
- **Safe harbor** (explicit-recorded-compliant, tercatat 2026-12-14): safe harbor ada (wording and conditions not held verbatim) — pin: memory 2026-12-14

## Yang abu-abu / tidak tertulis

- rules.scope: tercatat eksplisit per 2026-12-14 tetapi kutipan verbatim belum dipegang — wajib baca ulang sebelum buka
- rules.own-accounts: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-14)
- rules.rate-limit: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-14)
- rules.scanner-dos: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-14)
- rules.safe-harbor: tercatat eksplisit per 2026-12-14 tetapi kutipan verbatim belum dipegang — wajib baca ulang sebelum buka
- rules.automated-ai: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-14)
  - catatan own-accounts: own-account/test-account rule not recorded; no public testnet, so testing means a real production account
  - catatan rate-limit: no stated rate limit recorded
  - catatan scanner-dos: scanner/DoS rule not recorded
  - catatan automated-ai: automated tools not mentioned

## Konsekuensi

- **Ban / penutupan akun** (possible): production funds account with no testnet; activity judged abuse can cost the account (and any linked wallet standing) — pin: docs/web2-capability-v1.md (production funds, no public testnet)
- **Reward hangus** (possible): submit channel inconsistent in the docs (Freshdesk, also support@bullpen.fi / Discord) — a report sent to the wrong channel or disclosed early risks the reward — pin: memory 2026-12-14; docs/web2-capability-v1.md
- **Hukum / safe harbor** (possible): safe harbor recorded as present but its wording/conditions are not held verbatim, so its protection boundary is unverified — pin: memory 2026-12-14
- **KYC / identitas pembayaran** (possible): KYC possibly required at high tiers; the 'no KYC' claim is not complete — pin: docs/web2-capability-v1.md; memory 2026-12-14

## Syarat membuka tercatat

- [unmet] Web2 Sentinel terbukti di lapangan dulu — pin: memory/topics/sentinel-bugbounty-history.md (watchlist Bullpen/WhiteBIT/Flexa)
- [unmet] keputusan risiko eksplisit pengguna untuk kelas dana produksi — pin: bugbounty-list.md (syarat membuka sama dengan WhiteBIT)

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
- blocker: rules.scope: tercatat eksplisit per 2026-12-14 tetapi kutipan verbatim belum dipegang — wajib baca ulang sebelum buka
- blocker: rules.own-accounts: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-14)
- blocker: rules.rate-limit: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-14)
- blocker: rules.scanner-dos: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-14)
- blocker: rules.safe-harbor: tercatat eksplisit per 2026-12-14 tetapi kutipan verbatim belum dipegang — wajib baca ulang sebelum buka
- blocker: rules.automated-ai: tidak dinyatakan tertulis (terkonfirmasi abu-abu per 2026-12-14)
- blocker: pre-flight r288 saat ini: no-go
- blocker: syarat membuka belum terpenuhi (unmet): Web2 Sentinel terbukti di lapangan dulu
- blocker: syarat membuka belum terpenuhi (unmet): keputusan risiko eksplisit pengguna untuk kelas dana produksi

Membuka dari posisi ini adalah keputusan risiko eksplisit pengguna melawan blocker di atas, dan harus tercatat sebagai itu — diam-diam menganggap abu-abu sebagai izin tidak pernah menjadi opsi.

## Kata pengguna (pilih satu, persis)

- "Buka Bullpen"
- "Tetap watchlist Bullpen"
- "Skip Bullpen"

Dokumen ini tidak mengotorisasi hunting, login, atau submit apa pun. Kata "buka" pun tetap melewati bacaan verbatim segar + pre-flight r288 go + enroll akun sendiri sebelum request live pertama.
