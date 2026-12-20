# r375 — Fixture 5 subbentuk mobile (field-unmeasured r371)

21 Dec 2026, kata user "Fixture 5 subbentuk mobile". r371
menamai lima subbentuk tanpa kasus field quotable:
exported implisit (intent-filter tanpa `android:exported`),
WebView `onReceivedSslError` `handler.proceed()`, secret
hardcoded di `strings.xml`/meta-data manifest, biometric
event-bound iOS `LAContext.evaluatePolicy` tanpa
CryptoObject/secure-enclave binding, dan
`NSAllowsArbitraryLoadsInWebContent`. Lab lokal saja: tanpa
hunting live/device/submit/email/akun/X/clone baru, kode
target hanya dibaca sebagai teks.

## Korpus fixture berlabel

`corpus/mobile-subshapes-r375/` — 10 positif + 10 negatif
sintetis (Kotlin/Java Android + Swift iOS + manifest/
strings/plist, bentuk kanonik, ditulis untuk ronde ini,
bukan salinan kode target; semua secret adalah string
fixture), 2+2 per subbentuk, manifest
`corpus/mobile-subshapes-r375/manifest.json`:

| Subbentuk | Pola | Positif | Negatif aman |
|---|---|---|---|
| Exported implisit | mobile-exported-component | receiver intent-filter tanpa exported; activity deep-link VIEW/BROWSABLE tanpa exported | exported=false + intent-filter; permission signature + intent-filter tanpa attr exported |
| onReceivedSslError proceed | mobile-tls-trust-all | Kotlin `handler.proceed()`; Java `handler.proceed()` | Kotlin `handler.cancel()`; Java cancel + peringatan |
| Secret strings.xml/meta-data | mobile-hardcoded-secret | `<string name="api_secret">` literal; `<meta-data fixture.client_secret>` literal | strings non-secret + placeholder `YOUR_API_KEY_HERE` (+ `password_hint`/`token_expiry_message` prosa); meta-data placeholder `${FIXTURE_API_KEY}` + nilai non-secret |
| LAContext event-bound | mobile-biometric-no-crypto | `evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics)`; `evaluatePolicy(.deviceOwnerAuthentication)` | `evaluateAccessControl` + `SecAccessControlCreateWithFlags(.biometryCurrentSet)`; evaluatePolicy + access control secure-enclave di file yang sama |
| ATS web content | mobile-cleartext-traffic | `NSAllowsArbitraryLoadsInWebContent=true`; arbitrary=false tapi web-content=true | exception domain spesifik (`NSExceptionDomains` satu domain); web-content=false |

Positif masuk `corpus/labels.json` (151→161 label, family
`mobile` 20→30).

## Baseline dan perluasan detektor

Diukur sebelum detektor diperluas, detektor r371 di korpus
baru: recall **0/10**, FP **0/10** — kelima subbentuk memang
belum tercakup, bukan sekadar belum terukur. Perluasan
`mobile-unsafe-patterns` (tetap 10 keluarga pola, subbentuk
masuk keluarga yang sama):

1. **Exported implisit**: komponen dengan anak
   `<intent-filter>`, tanpa attr `android:exported` sama
   sekali, tanpa `android:permission`. `exported=false`,
   permission, tanpa intent-filter, dan entry point
   MAIN/LAUNCHER (intended-exported) diam — dua terakhir
   dipin tes inline.
2. **onReceivedSslError proceed**: `.proceed(` di dalam
   body metode `onReceivedSslError` (balanced-brace);
   `cancel()` dan `proceed()` di callback lain diam
   (dipin tes inline).
3. **Secret XML**: nama resource/meta-data dengan kata
   sensitif sebagai segmen terdelimitasi (`api_secret`,
   `fixture.client_secret`; `shipping_label` tidak match
   lewat "pin"), nilai literal ≥8 karakter tanpa spasi.
   Placeholder (`YOUR_...`, `${...}`), referensi
   `@string/...`, dan suffix salinan UI
   (`password_hint`, `token_expiry_message`) diam.
   Evidence hanya nama, nilai secret tidak pernah dicetak
   (teruji).
4. **LAContext**: `.evaluatePolicy(` tanpa
   `SecAccessControl`/`evaluateAccessControl` di file yang
   sama — analog iOS aturan CryptoObject, aproksimasi
   level-file yang sama jujurnya dengan guard lain.
   `canEvaluatePolicy` tidak match.
5. **ATS web content**:
   `NSAllowsArbitraryLoadsInWebContent=true`; exception
   domain spesifik tidak match regex mana pun.

Hasil: fixture baru recall **10/10** (2/2 per subbentuk,
tepat 1 finding per file), FP **0/10** negatif. Regresi:
fixture r366 **20/20 + 0/20**, field r371 **20/21** dengan
FP patched **0/18** — semua bertahan.

## Sweep Keeper (clone lokal r338)

Clone Keeper yang sudah ada lokal (`r338-work/web`, pin
a9f6ac6) dipakai ulang, tanpa clone baru. Permukaan mobile
native di clone itu: 16 file (11 Swift + 5 plist; Android
native tidak ada di clone — Capacitor). Sweep teks saja:
16 invokasi, 0 error, **2 lead**:

1. `apps/mobile/ios/App/App/Info.plist:52`
   `NSAllowsArbitraryLoads=true` — lead lama r366, ditriase
   **di bawah gerbang** seperti sebelumnya (dapp browser
   Capacitor lazim butuh arbitrary loads, tanpa bukti
   endpoint sensitif cleartext, config publik), tidak
   diangkat kandidat.
2. **Baru r375**: `apps/mobile/ios/App/App/BiometricPlugin.swift:43`
   `authContext.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, ...)`
   — bentuk asli subbentuk LAContext: sukses hanya
   me-resolve promise Capacitor ke JS, tanpa
   SecAccessControl/evaluateAccessControl di file;
   `SecureStoragePlugin.swift` menyimpan ke Keychain
   `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` tanpa
   `kSecAttrAccessControl` biometry. Ditriase **di bawah
   gerbang**: event-bound biometric adalah desain plugin
   Capacitor yang umum, bypass butuh jailbreak/hook di
   device sendiri atau kompromi lapisan JS, sandbox +
   Keychain WhenUnlockedThisDeviceOnly tetap melindungi
   dari app lain/device terkunci, kelasnya publik/dikenal,
   dan gerbang r237 + receipt + falsifier tidak dijalankan.
   Bukan kandidat confirmed, tidak ada submit/email.
   Honestly-empty Keeper untuk temuan siap submit
   **bertahan**; lead dicatat apa adanya. Empat subbentuk
   lain 0 lead di clone ini (tidak ada manifest/strings/
   WebView Android native).

## Curriculum + metrik akhir

Mobile tetap measured fixture-proven; kelima subbentuk kini
fixture-proven (10+10) di samping fixture r366 (20+20) dan
field r371 (20/21), tetapi **field recall kelima subbentuk
tetap unmeasured** — fixture sintetis bukan kasus advisory
nyata, dan sweep Keeper adalah bukti presisi/lead, bukan
recall lapangan. Recall korpus **144/144→154/154**
(`scripts/measure-recall.cjs`, mobile 30/30), FP clean-code
**12 tetap** (118 file/68 detektor/8.024 invokasi;
`scripts/measure-fp.cjs --fetched-root ~/workspace/sentinel-bounty`),
suite **4.151 (4.146 pass/0 fail/5 skipped, +7 tes)**, crossref **8/8** (drift crossref
sejak r374 — doc Porkbun belum masuk index/allowlist —
diperbaiki ronde ini).

Batas jujur: detektor tekstual satu file — manifest merger/
build variant, guard/config lintas file (meta-data
`@string/...` yang secret-nya di file lain tidak terlihat
dari manifest saja), reachability komponen exported di
build terpasang (Android 12+ menolak install tanpa attr
exported untuk intent-filter, jadi bentuk di source adalah
maksud export tak terjaga, bukan bukti terpasang),
kualitas guard LAContext lintas file, JNI/ObjC, dan
konfirmasi device/runtime tetap tidak terbukti.
