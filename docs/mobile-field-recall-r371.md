# Mobile field recall — round 371 (21 Dec 2026)

Non-synthetic field recall for `mobile-unsafe-patterns`
(r366), following the r369 npm / r370 Go methodology.
Dataset `corpus/mobile-field/cases.json`: 21 cases from
published advisories/write-ups read 2026-12-21, each pinned
by advisory id, affected/fixed versions, source URL, and
SHA-256 of the excerpt. Per-case `note` states whether the
excerpt is quoted or shape-condensed from the advisory
description / fix recommendation; secret values are
redacted, never printed. 18 cases carry a patched excerpt
as a field negative, 3 have `patched: null` (no patched
excerpt taken: GV-Access, ReelShort, NewsBreak). Excerpts
are scanned as text only — never executed, no clone, no
install, no device, no hunting/submit/email.

Coverage: 2 cases per pattern for all 10 r366 patterns,
plus a third weak-crypto case (bare `Cipher.getInstance
("AES")`, ECB by default, Google Play remediation shape).
No pattern is field-unmeasured. Subshapes with no quotable
published case found this round, named and not claimed:
implicit exported component (intent-filter without
`android:exported`), WebView `onReceivedSslError`
`handler.proceed()`, hardcoded secret in `strings.xml` /
manifest meta-data, iOS `LAContext.evaluatePolicy`
event-bound biometric, `NSAllowsArbitraryLoadsInWebContent`.

Cases: GV-Access CVE-2026-124601, Govee Home
CVE-2026-127225, AWS SDK Android CVE-2018-19981, OpenClaw
iOS CVE-2026-100581, Datadog CVE-2026-44965, Samsung
Assistant CVE-2026-21032, OpenClaw Canvas CVE-2026-35643,
ReelShort CVE-2026-106716, Joyland AI CVE-2026-102670,
ZelCore Cure53 IFL-01-005, Grandstream Wave CVE-2016-1519,
Xiaomi Galaxy FDS CVE-2026-26214, Elink eSmartCam
CVE-2024-25731, Google Play unsafe-encryption-mode
remediation (no CVE), Meatmeet Pro CVE-2025-65831, Capgo
capacitor-native-biometric GHSA-vx5f-vmr6-32wf /
CVE-2026-56294, Phone Cleaner CVE-2024-31682, TikTok
CVE-2022-28799, NewsBreak CVE-2026-106715, Seesaw
CVE-2019-17394, Facebook Android SDK Parse disclosure 2012
(no CVE).

## Baseline (detector as of r370) and after in-pattern fixes

Baseline field recall **14/21**, patched FP **2/18**
(OpenClaw patched bridge still flagged; Capgo patched
`authenticate(promptInfo, cryptoObject)` flagged because
the binding variable is lowercase `cryptoObject`).
After fixes **20/21**, patched FP **0/18**, fixture corpus
unchanged (20/20 recall, 0/20 FP).

| pattern | cases | baseline | after |
|---|---:|---:|---:|
| mobile-hardcoded-secret | 2 | 1/2 | 2/2 |
| mobile-plaintext-storage | 2 | 2/2 | 2/2 |
| mobile-exported-component | 2 | 2/2 | 2/2 |
| mobile-webview-bridge | 2 | 2/2 | 2/2 |
| mobile-cleartext-traffic | 2 | 2/2 | 2/2 |
| mobile-tls-trust-all | 2 | 0/2 | 2/2 |
| mobile-weak-crypto | 3 | 2/3 | 3/3 |
| mobile-biometric-no-crypto | 2 | 2/2 | 2/2 |
| mobile-deeplink-unvalidated | 2 | 0/2 | 1/2 |
| mobile-sensitive-log | 2 | 1/2 | 2/2 |

## In-pattern fixes (miss shape = pattern shape, detector too narrow)

1. **Sensitive word at identifier start** — `API_KEY = "..."`
   (GV-Access) and `password` as the whole logged identifier
   (Seesaw) were missed because the regex required a prefix
   character before the sensitive word. Hardcoded-secret and
   sensitive-log now allow the sensitive word at the start;
   the Keeper `pin`-inside-Stopping/skipping guard stands.
2. **Deep-link source `intent.getData()`** (TikTok) beside
   `intent.data`; `getHost()`/`getScheme()` count as
   validation tokens (precision, same file-level
   approximation as the existing `.host` token).
3. **Biometric binding variable** — `cryptoObject`
   (lowercase, Capgo patched form) counts as a CryptoObject
   binding; patched FP removed.
4. **TLS hostname-verifier field shapes** — class
   `implements HostnameVerifier` with unconditional
   `verify() { return true; }` (Grandstream CVE-2016-1519;
   a conditional verify stays silent),
   `ALLOW_ALL_HOSTNAME_VERIFIER` / `AllowAllHostnameVerifier`
   constant (Xiaomi Galaxy FDS CVE-2026-26214), and the
   OkHttp `.hostnameVerifier { _, _ -> true }` lambda.
5. **Bare `Cipher.getInstance("AES")`** is ECB by default
   (Google Play remediation shape); `AES/GCM/NoPadding`
   stays silent.
6. **WebView trusted-origin suppression** — a JS bridge
   guarded by a trusted-origin check
   (`isTrustedCanvasActionUrl`, OpenClaw fix shape) is the
   patched form and is not flagged; patched FP removed.

## Remaining miss (out of shape, named, not forced)

- `newsbreak-deeplink-data-url` (CVE-2026-106715): a
  scheme/host check is present but treats `data:text/html`
  as trusted. Judging guard *quality* (which schemes/hosts
  the check admits) is outside the r366 pattern definition
  (validation token present = suppressed, the documented
  recall-for-precision trade); broadening would flag every
  allowlist-guarded deep link. Deep-link field recall stays
  1/2 — the named gap.

## Honest limits

21 short excerpts are not a random sample of mobile apps;
this is recall over retrieved advisory shapes, not a
population estimate or field precision. Most excerpts are
shape-condensed from advisory prose (flagged per case), so
a hit proves the detector covers that shape, not that it
would fire on the full upstream file with its guards and
helpers. Reachability, cross-file config/guards
(network security config, manifest merger, build
variants), JNI/ObjC, runtime/device behaviour, and
installed-version truth are not proven by excerpt-level
scans. The five subshapes named above remain
field-unmeasured.
