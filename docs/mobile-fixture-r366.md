# r366 — Fixture mobile pertama + detektor `mobile-unsafe-patterns`

20 Dec 2026, kata user "Fixture mobile pertama". Celah
terukur r359: mobile satu-satunya kelas unmeasured yang bisa
di-fixture (Go ditutup r364–r365). Lab lokal saja: tanpa
hunting live/device/submit/email/akun/X, kode target hanya
dibaca sebagai teks.

## Korpus fixture berlabel

`corpus/mobile/` — 20 positif + 20 negatif sintetis
(Kotlin/Java Android + Swift iOS + manifest/plist, bentuk
kanonik, ditulis untuk ronde ini, bukan salinan kode target;
semua secret adalah string fixture), 2 per pola, manifest
`corpus/mobile/manifest.json`:

| Pola | Positif | Negatif aman |
|---|---|---|
| Hardcoded secret | keystore password Kotlin; API secret Swift | injected/env; Keychain read |
| Plaintext storage | token SharedPreferences; token UserDefaults | EncryptedSharedPreferences; Keychain |
| Exported component | activity exported; provider exported | exported + signature permission; exported=false |
| WebView bridge | JS + addJavascriptInterface; JS + file access | JS off; JS on allowlist tanpa bridge/file |
| Cleartext | usesCleartextTraffic=true; NSAllowsArbitraryLoads | cleartext=false + NSC; ATS false |
| TLS trust-all | checkServerTrusted kosong; URLSession challenge accept | certificate pinning; SecTrustEvaluate |
| Weak crypto | AES/ECB; MD5 password | AES-GCM; PBKDF2 salted |
| Biometric tanpa CryptoObject | authenticate(info) Kotlin; Java | authenticate(info, CryptoObject) ×2 |
| Deep link tak tervalidasi | intent.data → loadUrl; onOpenURL → open | allowlist host+scheme ×2 |
| Log sensitif | Log.d token; NSLog token | log tanpa kredensial; os_log privacy private |

Positif masuk `corpus/labels.json` (77→97 label, family
`mobile` baru di `scripts/measure-recall.cjs`).

## Celah detektor lama terbukti

Diukur sebelum detektor dibangun, di korpus yang sama, lima
detektor generik r337: secret-scan **0/20**, dangerous-call
**0/20**, hardcoded-credential **2/20** (pasangan hardcoded),
insecure-crypto **2/20** (pasangan weak-crypto),
insecure-transport **3/20 dengan 3/20 negatif ikut ter-flag**
(match URI namespace XML `http://` — noise, bukan sinyal
exported/cleartext). Delapan dari sepuluh keluarga pola tanpa
cakupan generik sama sekali. Detektor mobile khusus perlu,
dan dua keluarga yang sudah tercakup generik tetap masuk
detektor mobile agar satu gate bahasa + satu pola bukti.

## Detektor

`mobile-unsafe-patterns` (ke-66, nyata ke-65, mobile
pertama): regex satu file, komentar di-blank (termasuk
`<!-- -->`), language gate .kt/.kts/.java/.swift/.xml/.plist
(`mobile-language-gate.js`), terdaftar registry/CLI/kedua
SKILL.md. Recall fixture **20/20** (2/2 per pola, tepat 1
finding per file), FP **0/20** negatif. Evidence tidak pernah
mencetak nilai secret (literal di-blank, teruji).

Guard supresi level-file dinyatakan jujur:
EncryptedSharedPreferences di file yang sama menekan aturan
SharedPreferences, SecTrustEvaluate menekan aturan TLS
Swift, token validasi scheme/host menekan aturan deep link —
tukar recall demi presisi. Match membuktikan bentuk ada di
teks; reachability/runtime tidak terbukti, confidence
`potential`.

Tetap unmeasured (manifest): config/guard lintas file
(network security config, manifest merger, build variant),
JNI/NDK + Objective-C, konfirmasi device/runtime (hook
resistance, root/jailbreak), field recall.

## Sweep Keeper (clone lokal r338)

Clone Keeper yang sudah ada lokal (`r338-work/web`, pin
a9f6ac6) dipakai ulang, tanpa clone baru. Permukaan mobile
native di clone itu: 15 file iOS (11 Swift + 4 plist di
`apps/mobile/ios/`; Android native tidak ada di clone —
Capacitor, `apps/mobile` tanpa folder android). Sweep teks
saja: 15 invokasi, 0 error.

Naif 4 lead → **1 lead** setelah perbaikan batas kata:
3 lead `mobile-sensitive-log` di BluetoothPlugin.swift
adalah FP kata ("pin" di dalam "Stopping"/"skipping");
regex diperketat `(?![a-z])`, fixture tetap 20/20 + 0/20,
regression test ditambah. Lead tersisa:
`apps/mobile/ios/App/App/Info.plist:52`
`NSAllowsArbitraryLoads=true` tanpa exception domain —
bentuk config asli, ditriase **di bawah gerbang**: aplikasi
Capacitor dengan dapp browser memang lazim butuh arbitrary
loads, tidak ada bukti endpoint sensitif cleartext, config
publik/duplikat-bawaan, bukan kandidat confirmed (gerbang
r237 + receipt + falsifier tidak dijalankan, tidak ada
submit/email). Honestly-empty Keeper untuk temuan siap
submit **bertahan**; lead dicatat apa adanya.

## Curriculum + metrik akhir

Mobile measured fixture-proven (20+20 fixture, recall 20/20,
FP 0/20, skor formula 92, celah cross-file/JNI/device/
field-recall dinamai); unmeasured tersisa api + npm,
prioritas api→npm. Recall korpus **70/70→90/90** (label
77→97), FP clean-code **12 tetap** (118 file/66 detektor/
7.788 invokasi, detektor mobile skip file Solidity via
gate), suite **4.104** (4.099 pass/0 fail/5 skipped, +9
tes), crossref 8/8.
