// Mobile unsafe-pattern detector (round 366):
// mobile-unsafe-patterns.
//
// Why it exists, measured: r359 declared mobile unmeasured
// (no detector, no fixture); r364/r365 closed Go, leaving
// mobile the last fixture-able unmeasured class. On the r366
// labeled mobile corpus (corpus/mobile/, 20 positive + 20
// negative synthetic Kotlin/Java Android + Swift iOS +
// manifest/plist fixtures, 2 per pattern) the five generic
// r337 text detectors catch: secret-scan 0/20,
// hardcoded-credential 2/20 (the hardcoded-secret pair),
// insecure-crypto 2/20 (the weak-crypto pair),
// insecure-transport 3/20 with 3/20 negatives also flagged
// (it matches the XML namespace http:// URI, so exported/
// cleartext XML hits are noise, not signal), dangerous-call
// 0/20. Eight of ten pattern families have no generic
// coverage at all. This detector is the minimal mobile layer
// the fixtures prove necessary — no more.
//
// Patterns (regex over one file's text, comments blanked, no
// Android/iOS toolchain or parser):
//   mobile-hardcoded-secret    secret/password/api-key named
//                              binding assigned a string
//                              literal; r375: secret-named
//                              strings.xml entry or manifest
//                              meta-data value (CWE-798)
//   mobile-plaintext-storage   token/password/seed stored via
//                              SharedPreferences.putString or
//                              UserDefaults.set, with no
//                              EncryptedSharedPreferences in
//                              file (CWE-922)
//   mobile-exported-component  manifest activity/receiver/
//                              provider/service exported=true,
//                              or (r375) an intent-filter with
//                              no android:exported at all
//                              (implicitly exported), with no
//                              android:permission on the
//                              component; MAIN/LAUNCHER entry
//                              points are intended-exported
//                              and stay silent (CWE-926)
//   mobile-webview-bridge      JavaScript enabled together
//                              with addJavascriptInterface or
//                              file-access flags (CWE-749)
//   mobile-cleartext-traffic   usesCleartextTraffic=true,
//                              cleartextTrafficPermitted=true,
//                              NSAllowsArbitraryLoads, or
//                              (r375) NSAllowsArbitraryLoads
//                              InWebContent; a specific ATS
//                              exception domain stays silent
//                              (CWE-319)
//   mobile-tls-trust-all       empty checkServerTrusted,
//                              HostnameVerifier returning true,
//                              URLSession challenge accepted
//                              via URLCredential(trust:) with
//                              no SecTrustEvaluate in file, or
//                              (r375) WebView onReceivedSslError
//                              calling handler.proceed()
//                              (cancel() stays silent)
//                              (CWE-295)
//   mobile-weak-crypto        Cipher ECB/DES, MD5 digest
//                              (CWE-327)
//   mobile-biometric-no-crypto BiometricPrompt.authenticate
//                              without a CryptoObject, or
//                              (r375) iOS LAContext
//                              .evaluatePolicy event-bound
//                              gate with no SecAccessControl /
//                              evaluateAccessControl binding in
//                              file, so the gate is not bound
//                              to a key operation (CWE-287)
//   mobile-deeplink-unvalidated intent.data / onOpenURL URL
//                              reaching loadUrl/startActivity/
//                              UIApplication.open with no
//                              scheme/host validation token in
//                              file (CWE-939)
//   mobile-sensitive-log       Log.*/NSLog/print carrying a
//                              token/password/secret-named
//                              value (CWE-532)
//
// Field recall (round 371, corpus/mobile-field/): 21 real
// advisory excerpts, baseline 14/21 with patched FP 2/18,
// after in-pattern fixes 20/21 with patched FP 0/18. Fixes:
// sensitive word at identifier start (API_KEY, password),
// intent.getData() deep-link source, cryptoObject variable
// (lowercase) biometric binding, HostnameVerifier
// implements-class unconditional verify + ALLOW_ALL hostname
// verifier + hostnameVerifier lambda, bare Cipher "AES"
// (ECB by default), WebView bridge suppression when a
// trusted-origin check guards the load. Remaining field
// miss: NewsBreak data: URL treated as trusted despite a
// host/scheme check being present (guard quality, out of
// shape). Subshapes with no quotable field case that round:
// implicit exported (intent-filter, no exported attr),
// onReceivedSslError handler.proceed(), strings.xml /
// manifest meta-data hardcoded secrets, LAContext iOS
// biometric, NSAllowsArbitraryLoadsInWebContent.
//
// Subshape fixtures (round 375, corpus/mobile-subshapes-
// r375/): those five r371 field-unmeasured subshapes now
// have labeled fixtures, 2 positive + 2 negative each
// (10+10); baseline detector r371 measured 0/10 recall,
// 0/10 FP on them before this round's extension, after:
// 10/10 recall, 0/10 FP, with r366 fixture 20/20 + 0/20
// and r371 field 20/21 + patched FP 0/18 unchanged.
// Fixture-proven only: field recall for the five subshapes
// stays unmeasured (still no quotable field case).
//
// Declared unmeasured (no fixture, not claimed): guards or
// config in another file (network security config XML,
// manifest merger, build variants/flavors, Info.plist
// exception domains); runtime/device behaviour (hook
// resistance, root/jailbreak detection, actual exported-
// component reachability); JNI/NDK and Objective-C surfaces.
//
// Guards are file-level approximations, honestly: any
// EncryptedSharedPreferences in the file suppresses the
// SharedPreferences rule, any SecTrustEvaluate suppresses
// the Swift TLS rule, any scheme/host validation token
// suppresses the deep-link rule, any SecAccessControl /
// evaluateAccessControl in the file suppresses the
// LAContext rule, even if the guard covers something else. That trades recall for precision. A match
// proves the shape is present in operator-supplied local
// text; reachability stays unproven, so confidence is
// `potential`. Test files are scanned like any other text.
//
// Safety properties (tested): evidence carries only the
// matched shape with string literals blanked, truncated — a
// hardcoded secret value is never printed; finding_id
// deterministic; at most MAX_FINDINGS_PER_RECORD (100) with
// drops recorded in `errors`; content over MAX_CONTENT_CHARS
// (1,000,000) skipped; language gate via
// mobile-language-gate.js. Node stdlib only, no I/O.
'use strict';

const crypto = require('node:crypto');
const { normalizeRawFinding } = require('./normalized-record');
const { checkMobileLanguageGate } = require('./mobile-language-gate');

const MAX_CONTENT_CHARS = 1_000_000;
const MAX_FINDINGS_PER_RECORD = 100;
const DETECTOR_NAME = 'mobile-unsafe-patterns';

const PATTERN_META = {
  'mobile-hardcoded-secret': {
    label: 'hardcoded secret/password literal in mobile source, strings.xml, or manifest meta-data',
    vulnerability_type: 'use of hard-coded credentials', severity: 'high', cwe_id: 'CWE-798',
    impact: 'Anyone who extracts the app package recovers the embedded secret (keystore password, API secret) and can reuse it outside the app.',
    remediation: 'Load secrets at runtime from the Keychain/Keystore or a server-issued short-lived credential; never bake them into the binary.',
  },
  'mobile-plaintext-storage': {
    label: 'sensitive value stored in plaintext SharedPreferences/UserDefaults',
    vulnerability_type: 'insecure storage of sensitive information', severity: 'high', cwe_id: 'CWE-922',
    impact: 'Plaintext preference files are readable via backup extraction, a rooted/jailbroken device, or another app with storage access, exposing session tokens.',
    remediation: 'Use EncryptedSharedPreferences (Android) or the Keychain (iOS) for tokens and secrets.',
  },
  'mobile-exported-component': {
    label: 'exported (explicit or implicit via intent-filter) Android component without a permission guard',
    vulnerability_type: 'improper export of Android application components', severity: 'medium', cwe_id: 'CWE-926',
    impact: 'Any installed app can invoke the exported activity/receiver/provider, reaching functionality or data meant to stay inside the app.',
    remediation: 'Set android:exported="false", or guard the component with a signature-level android:permission.',
  },
  'mobile-webview-bridge': {
    label: 'WebView JavaScript enabled with a JS bridge or file access',
    vulnerability_type: 'exposed dangerous method or function', severity: 'high', cwe_id: 'CWE-749',
    impact: 'A page loaded in the WebView (or injected script) can call native bridge methods or read local files through file:// access.',
    remediation: 'Disable JavaScript or file access, expose the smallest possible bridge, and pin navigation to first-party hosts.',
  },
  'mobile-cleartext-traffic': {
    label: 'cleartext traffic allowed app-wide or in web content (usesCleartextTraffic / NSAllowsArbitraryLoads / NSAllowsArbitraryLoadsInWebContent)',
    vulnerability_type: 'cleartext transmission of sensitive information', severity: 'medium', cwe_id: 'CWE-319',
    impact: 'Network traffic can be read or modified by a man-in-the-middle on any network the device joins.',
    remediation: 'Keep cleartext disabled / ATS enforced; scope any exception to a single domain in the network security config or ATS exception domains.',
  },
  'mobile-tls-trust-all': {
    label: 'TLS certificate validation disabled (trust-all manager / hostname verifier / challenge accept / onReceivedSslError proceed)',
    vulnerability_type: 'improper certificate validation', severity: 'high', cwe_id: 'CWE-295',
    impact: 'Any certificate is accepted, so a man-in-the-middle can impersonate the server and read or alter supposedly-encrypted traffic.',
    remediation: 'Use platform default validation, optionally with certificate pinning; never accept a trust challenge unconditionally.',
  },
  'mobile-weak-crypto': {
    label: 'weak cryptography (ECB/DES cipher or MD5 digest)',
    vulnerability_type: 'use of a broken or risky cryptographic algorithm', severity: 'medium', cwe_id: 'CWE-327',
    impact: 'ECB leaks plaintext structure, DES is brute-forceable, and unsalted MD5 password hashes fall to rainbow/GPU attacks.',
    remediation: 'Use AES-GCM for encryption and a salted slow KDF (PBKDF2/bcrypt/scrypt) for passwords.',
  },
  'mobile-biometric-no-crypto': {
    label: 'biometric prompt not bound to a CryptoObject / access-control key operation',
    vulnerability_type: 'improper authentication (biometric gate not bound to key)', severity: 'medium', cwe_id: 'CWE-287',
    impact: 'The unlock decision is a plain callback: hooking or patching the success path bypasses biometrics without possessing the key.',
    remediation: 'Pass a BiometricPrompt.CryptoObject wrapping a Keystore cipher (Android) or evaluateAccessControl against a SecAccessControl with biometryCurrentSet (iOS) so success is cryptographically bound to the key operation.',
  },
  'mobile-deeplink-unvalidated': {
    label: 'deep-link URL used without scheme/host validation',
    vulnerability_type: 'improper neutralization of special elements in a deep link', severity: 'medium', cwe_id: 'CWE-939',
    impact: 'Another app or web page can drive the app to load or open an attacker-chosen URL inside its trusted context.',
    remediation: 'Validate scheme and host against an allowlist before loading or opening any externally supplied URL.',
  },
  'mobile-sensitive-log': {
    label: 'sensitive value written to the device log',
    vulnerability_type: 'insertion of sensitive information into log file', severity: 'medium', cwe_id: 'CWE-532',
    impact: 'Logs are readable via adb/console, bug reports, and other apps on older OS versions, leaking live tokens.',
    remediation: 'Never log credential material; log event names only, or redact with the platform privacy annotation.',
  },
};

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim() !== '';
}

// Blank //, /* */ and <!-- --> comments, preserving length and
// newlines so line/column evidence stays exact. String
// literals are kept (patterns need them); evidence blanks them.
function blankComments(content) {
  const blank = (m) => m.replace(/[^\n]/g, ' ');
  return content
    .replace(/<!--[\s\S]*?-->/g, blank)
    .replace(/\/\*[\s\S]*?\*\//g, blank)
    .replace(/(^|[^:"'])\/\/[^\n]*/g, (m, p1) => p1 + blank(m.slice(p1.length)));
}

function lineColumn(text, index) {
  const before = text.slice(0, index);
  return { line: before.split('\n').length, column: index - before.lastIndexOf('\n') };
}

function evidenceText(snippet) {
  const blanked = snippet
    .replace(/"(?:\\.|[^"\\])*"/g, '"..."')
    .replace(/'(?:\\.|[^'\\])*'/g, "'...'")
    .replace(/\s+/g, ' ')
    .trim();
  return blanked.length > 90 ? `${blanked.slice(0, 87)}...` : blanked;
}

function findingIdFor(patternId, line, column, match) {
  const digest = crypto.createHash('sha256')
    .update(`${DETECTOR_NAME}:${patternId}:${line}:${column}:${match}`, 'utf8')
    .digest('hex');
  return `${DETECTOR_NAME}-${digest.slice(0, 16)}`;
}

// Nearest preceding named function declaration (evidence only).
function enclosingFunction(text, index) {
  const before = text.slice(0, index);
  const re = /\b(?:fun|func)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/g;
  let name = null;
  let match;
  while ((match = re.exec(before)) !== null) name = match[1];
  return name;
}

const SENSITIVE = '(?:token|password|passwd|secret|pin|seed|mnemonic|private[_-]?key|api[_-]?key|credential)';

// r375: secret-named XML resource / meta-data name. The
// sensitive word must be a delimited segment (api_secret,
// fixture.client_secret), so "shipping_label" never matches
// via "pin"; UI-copy suffixes (password_hint, token_message)
// are prose, not secrets.
const SENSITIVE_XML_NAME = /(?:^|[._-])(?:token|password|passwd|secret|pin|seed|mnemonic|private[_-]?key|api[_-]?key|credential)(?:[._-]|$)/i;
const XML_COPY_SUFFIX = /(?:hint|message|label|title|text|description|expiry|expired|prompt)$/i;

function isPlaceholderValue(value) {
  return /^(?:example|changeme|placeholder|your[-_]|\$\{|<|@)/i.test(value);
}

// Balanced-brace body starting at the first '{' at/after
// fromIndex (method-body approximation; braces inside string
// literals can unbalance it, same honesty class as the rest
// of this textual detector). Returns '' when no body found.
function balancedBody(text, fromIndex) {
  const open = text.indexOf('{', fromIndex);
  if (open === -1) return '';
  let depth = 0;
  for (let i = open; i < text.length; i += 1) {
    if (text[i] === '{') depth += 1;
    else if (text[i] === '}') {
      depth -= 1;
      if (depth === 0) return text.slice(open, i + 1);
    }
  }
  return text.slice(open);
}

function scanRecord(record, tool) {
  if (!isNonEmptyString(record.content)) {
    throw new Error(`${DETECTOR_NAME}: record has no non-empty string "content" to scan.`);
  }
  if (record.content.length > MAX_CONTENT_CHARS) {
    throw new Error(`${DETECTOR_NAME}: content exceeds the ${MAX_CONTENT_CHARS} character limit.`);
  }
  if (record.source !== undefined && record.source !== null && !isNonEmptyString(record.source)) {
    throw new Error(`${DETECTOR_NAME}: "source" must be a non-empty string when present.`);
  }
  checkMobileLanguageGate(record, DETECTOR_NAME);
  const source = isNonEmptyString(record.source) ? record.source : null;
  const text = blankComments(record.content);
  const hits = [];
  const addHit = (pattern, index, snippet) => hits.push({ pattern, index, snippet });

  // mobile-hardcoded-secret: secret-named binding = "literal".
  const hardcodedRe = new RegExp(
    `\\b((?:[A-Za-z_][A-Za-z0-9_]*?)?(?:${SENSITIVE}|keystore)[A-Za-z0-9_]*)\\s*(?::\\s*[A-Za-z_][A-Za-z0-9_<>?\\[\\]]*\\s*)?=(?!=)\\s*"([^"\\n]{8,})"`,
    'gi');
  for (const m of text.matchAll(hardcodedRe)) {
    if (/^(?:example|changeme|placeholder|your[-_]|\\$\\{|<)/i.test(m[2])) continue;
    addHit('mobile-hardcoded-secret', m.index, `${m[1]} = "..."`);
  }

  // r375 mobile-hardcoded-secret, XML forms: secret-named
  // strings.xml entry or manifest meta-data literal value.
  // Placeholders (${...} manifest placeholders, YOUR_...),
  // @string/ references (the secret, if any, lives in the
  // referenced file), and prose values with spaces stay
  // silent. Evidence carries the name only, never the value.
  for (const m of text.matchAll(/<string\s+[^>]*\bname\s*=\s*"([^"]+)"[^>]*>([^<]{8,})<\/string>/g)) {
    const value = m[2].trim();
    if (SENSITIVE_XML_NAME.test(m[1]) && !XML_COPY_SUFFIX.test(m[1])
        && !/\s/.test(value) && !isPlaceholderValue(value)) {
      addHit('mobile-hardcoded-secret', m.index, `<string name="${m[1]}">...</string>`);
    }
  }
  for (const m of text.matchAll(/<meta-data\b[^>]*>/g)) {
    const name = /android:name\s*=\s*"([^"]+)"/.exec(m[0]);
    const value = /android:value\s*=\s*"([^"]+)"/.exec(m[0]);
    if (name && value && SENSITIVE_XML_NAME.test(name[1])
        && value[1].length >= 8 && !isPlaceholderValue(value[1])) {
      addHit('mobile-hardcoded-secret', m.index,
        `<meta-data android:name="${name[1]}" android:value="..." />`);
    }
  }

  // mobile-plaintext-storage.
  if (!/EncryptedSharedPreferences/.test(text)) {
    const putRe = new RegExp(
      `\\.putString\\s*\\(\\s*"[^"\\n]*${SENSITIVE}[^"\\n]*"\\s*,\\s*([A-Za-z_][A-Za-z0-9_.]*)`, 'gi');
    for (const m of text.matchAll(putRe)) {
      if (/getSharedPreferences|SharedPreferences/.test(text)) {
        addHit('mobile-plaintext-storage', m.index, text.slice(m.index, m.index + m[0].length));
      }
    }
  }
  const defaultsRe = new RegExp(
    `UserDefaults[^\\n;]*\\.set\\s*\\(\\s*([A-Za-z_][A-Za-z0-9_.]*)\\s*,\\s*forKey:\\s*"[^"\\n]*${SENSITIVE}[^"\\n]*"`, 'gi');
  for (const m of text.matchAll(defaultsRe)) {
    addHit('mobile-plaintext-storage', m.index, text.slice(m.index, m.index + m[0].length));
  }

  // mobile-exported-component: manifest component tags.
  // Explicit exported=true, or (r375) implicit: an
  // intent-filter child with no android:exported attribute
  // at all (pre-Android-12 default exported=true; Android 12+
  // refuses install without the attribute, so the shape in
  // source is still the unguarded-export intent). Explicit
  // exported=false, a permission guard, no intent-filter,
  // and MAIN/LAUNCHER entry points (intended-exported) stay
  // silent.
  const componentRe = /<(activity|activity-alias|receiver|provider|service)\b[^>]*>/g;
  for (const m of text.matchAll(componentRe)) {
    if (/android:permission\s*=/.test(m[0])) continue;
    if (/android:exported\s*=\s*"true"/.test(m[0])) {
      addHit('mobile-exported-component', m.index, m[0]);
    } else if (!/android:exported\s*=/.test(m[0]) && !/\/>\s*$/.test(m[0])) {
      const close = text.indexOf(`</${m[1]}>`, m.index + m[0].length);
      const block = close === -1 ? '' : text.slice(m.index + m[0].length, close);
      const isLauncher = /android\.intent\.action\.MAIN/.test(block)
        && /android\.intent\.category\.LAUNCHER/.test(block);
      if (/<intent-filter\b/.test(block) && !isLauncher) {
        addHit('mobile-exported-component', m.index,
          `${m[0]} (implicit exported via intent-filter)`);
      }
    }
  }

  // mobile-webview-bridge: JS on + (bridge | file access).
  const jsOn = /(?:javaScriptEnabled\s*=\s*true|setJavaScriptEnabled\s*\(\s*true\s*\))/.exec(text);
  // r371: a bridge guarded by a trusted-origin check (OpenClaw
  // fix shape) is the patched form, not the finding.
  const trustedOrigin = /isTrusted[A-Za-z0-9_]*(?:Url|URL|Origin)|trustedOrigin|allowedOrigins|originAllowlist/.test(text);
  if (jsOn && !trustedOrigin) {
    const bridge = /addJavascriptInterface\s*\(/.exec(text);
    const fileAccess = /(?:allowFileAccess\s*=\s*true|setAllowFileAccess\s*\(\s*true\s*\)|allowUniversalAccessFromFileURLs\s*=\s*true|setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\))/.exec(text);
    const sink = bridge || fileAccess;
    if (sink) {
      addHit('mobile-webview-bridge', sink.index,
        text.slice(sink.index, sink.index + sink[0].length + 30));
    }
  }

  // mobile-cleartext-traffic.
  for (const m of text.matchAll(/android:usesCleartextTraffic\s*=\s*"true"|cleartextTrafficPermitted\s*=\s*"true"/g)) {
    addHit('mobile-cleartext-traffic', m.index, m[0]);
  }
  for (const m of text.matchAll(/<key>NSAllowsArbitraryLoads<\/key>\s*<true\s*\/>/g)) {
    addHit('mobile-cleartext-traffic', m.index, m[0]);
  }
  // r375: ATS bypass scoped to web content still lets any
  // page in a WebView load cleartext; a specific
  // NSExceptionDomains entry does not match either regex.
  for (const m of text.matchAll(/<key>NSAllowsArbitraryLoadsInWebContent<\/key>\s*<true\s*\/>/g)) {
    addHit('mobile-cleartext-traffic', m.index, m[0]);
  }

  // mobile-tls-trust-all.
  for (const m of text.matchAll(/checkServerTrusted\s*\([^)]*\)\s*(?::\s*[A-Za-z_][A-Za-z0-9_<>?,\s\[\]]*)?\{\s*\}/g)) {
    addHit('mobile-tls-trust-all', m.index, 'checkServerTrusted(...) {}');
  }
  for (const m of text.matchAll(/HostnameVerifier\s*(?:\{[^}]*->\s*true|\([^)]*\)\s*\{[^}]*return\s+true)/g)) {
    addHit('mobile-tls-trust-all', m.index, m[0]);
  }
  // r371 field shapes: implements HostnameVerifier with an
  // unconditional verify() { return true; } (Grandstream
  // CVE-2016-1519; conditional verify stays silent), the
  // ALLOW_ALL hostname verifier constant (Xiaomi Galaxy
  // FDS CVE-2026-26214), OkHttp hostnameVerifier lambda.
  for (const m of text.matchAll(/implements\s+HostnameVerifier\b[\s\S]{0,400}?\bverify\s*\([^)]*\)\s*\{\s*return\s+true\s*;/g)) {
    addHit('mobile-tls-trust-all', m.index, 'HostnameVerifier verify(...) { return true; }');
  }
  for (const m of text.matchAll(/\b(?:ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier)\b/g)) {
    addHit('mobile-tls-trust-all', m.index, m[0]);
  }
  for (const m of text.matchAll(/\.hostnameVerifier\s*\{[^}]*->\s*true\s*\}/g)) {
    addHit('mobile-tls-trust-all', m.index, 'hostnameVerifier { -> true }');
  }
  if (!/SecTrustEvaluate/.test(text)) {
    const challenge = /URLCredential\s*\(\s*trust\s*:/.exec(text);
    if (challenge && /didReceive\s+challenge|URLAuthenticationChallenge/.test(text)) {
      addHit('mobile-tls-trust-all', challenge.index,
        text.slice(challenge.index, challenge.index + challenge[0].length + 30));
    }
  }

  // r375: WebView onReceivedSslError proceeding past the
  // error (handler.proceed() inside that method's body);
  // handler.cancel() and proceed() in other callbacks stay
  // silent.
  for (const m of text.matchAll(/\bonReceivedSslError\s*\(/g)) {
    if (/\.proceed\s*\(/.test(balancedBody(text, m.index))) {
      addHit('mobile-tls-trust-all', m.index, 'onReceivedSslError(...) { handler.proceed() }');
    }
  }

  // mobile-weak-crypto.
  for (const m of text.matchAll(/Cipher\.getInstance\s*\(\s*"([^"\n]*)"/g)) {
    // Bare "AES" is ECB by default (Google Play unsafe-mode
    // remediation, r371 field case); AES/GCM etc. stay silent.
    if (/(?:ECB|DES)/.test(m[1]) || m[1] === 'AES') {
      addHit('mobile-weak-crypto', m.index, `Cipher.getInstance("${m[1]}")`);
    }
  }
  for (const m of text.matchAll(/MessageDigest\.getInstance\s*\(\s*"MD5"\s*\)|CC_MD5\s*\(|kCCAlgorithmDES\b/g)) {
    addHit('mobile-weak-crypto', m.index, m[0]);
  }

  // mobile-biometric-no-crypto: authenticate(...) arg list
  // (balanced parens) with no CryptoObject inside.
  for (const m of text.matchAll(/\.authenticate\s*\(/g)) {
    let depth = 1;
    let i = m.index + m[0].length;
    const start = i;
    while (i < text.length && depth > 0) {
      if (text[i] === '(') depth += 1;
      else if (text[i] === ')') depth -= 1;
      i += 1;
    }
    const args = text.slice(start, i - 1);
    if (!/cryptoobject/i.test(args)
        && /BiometricPrompt|FingerprintManager|prompt|biometric/i.test(text)) {
      addHit('mobile-biometric-no-crypto', m.index,
        `authenticate(${args.trim().slice(0, 40)})`);
    }
  }

  // r375: iOS LAContext.evaluatePolicy event-bound gate.
  // Suppressed when the file carries a secure binding
  // (SecAccessControl / evaluateAccessControl), the iOS
  // analogue of the CryptoObject rule above; file-level
  // approximation, same trade as the other guards.
  if (!/SecAccessControl|evaluateAccessControl/.test(text)) {
    for (const m of text.matchAll(/\.evaluatePolicy\s*\(/g)) {
      addHit('mobile-biometric-no-crypto', m.index,
        'LAContext.evaluatePolicy(...) without access-control binding');
    }
  }

  // mobile-deeplink-unvalidated: external URL source + sink,
  // no scheme/host validation token anywhere in the file.
  const linkSource = /(?:intent\s*\?\.\s*data|intent\.data|intent\.getData\s*\(|getIntent\(\)\.(?:getData\s*\(|data)|onOpenURL|userActivity\.webpageURL)/.exec(text);
  if (linkSource) {
    const sink = /(?:\.loadUrl\s*\(|startActivity\s*\(|UIApplication\.shared\.open\s*\()/.exec(text);
    const validated = /allowedHosts|allowlist|allowList|\.host\b|\.getHost\s*\(\)|\.getScheme\s*\(\)|scheme\s*(?:==|!=)|host\s*(?:==|!=|\bin\b)|contains\s*\(\s*host/.test(text);
    if (sink && !validated) {
      addHit('mobile-deeplink-unvalidated', sink.index,
        text.slice(sink.index, sink.index + sink[0].length + 30));
    }
  }

  // mobile-sensitive-log.
  // The (?![a-z]) guard keeps "pin" inside words like
  // "Stopping"/"skipping" from matching (Keeper r366 sweep FP).
  const logRe = new RegExp(
    `\\b(?:Log\\.[dievw]|NSLog|print)\\s*\\([^)\\n]*\\b(?:[A-Za-z_][A-Za-z0-9_]*?)?${SENSITIVE}(?![a-z])[A-Za-z0-9_]*\\b`, 'gi');
  for (const m of text.matchAll(logRe)) {
    addHit('mobile-sensitive-log', m.index, text.slice(m.index, m.index + m[0].length));
  }

  hits.sort((a, b) => a.index - b.index);
  const seen = new Set();
  const rawFindings = [];
  let truncated = 0;
  for (const hit of hits) {
    const { line, column } = lineColumn(text, hit.index);
    const value = evidenceText(hit.snippet);
    const key = `${hit.pattern}:${line}:${column}:${value}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (rawFindings.length >= MAX_FINDINGS_PER_RECORD) { truncated += 1; continue; }
    const meta = PATTERN_META[hit.pattern];
    const enclosing = enclosingFunction(text, hit.index);
    const where = source
      ? `source "${source}", line ${line}, column ${column}`
      : `line ${line}, column ${column}`;
    rawFindings.push({
      finding_id: findingIdFor(hit.pattern, line, column, value),
      title: `Mobile ${meta.label} in supplied text`,
      vulnerability_type: meta.vulnerability_type,
      description: `A ${meta.label} (${hit.pattern}) was found in operator-supplied mobile text at ${where}${enclosing ? ` in function ${enclosing}` : ''}. The detector scans only the text it is handed and never executes it; reachability and runtime behaviour are unproven — verify on a device/build variant before reporting.`,
      impact: meta.impact,
      remediation: meta.remediation,
      severity: meta.severity,
      cwe_id: meta.cwe_id,
      steps_to_reproduce: [
        `Run \`sentinel detect --detector ${DETECTOR_NAME} --input <record.json>\` over the record carrying the text.`,
        `Observe the finding for ${hit.pattern} at ${where}.`,
        'Verify out of band whether the shape is reachable in the shipped build before reporting.',
      ],
      proof_of_concept: `Matched ${hit.pattern} at ${where}: ${value}`,
      evidence: [{
        type: 'pattern-match', pattern: hit.pattern, line, column, match: value,
        ...(enclosing ? { enclosing_function: enclosing } : {}),
        ...(source ? { source } : {}),
      }],
      discovery_tool: tool || DETECTOR_NAME,
      ...(isNonEmptyString(record.session_id) ? { session_id: record.session_id } : {}),
      ...(isNonEmptyString(record.target_id) ? { target_id: record.target_id } : {}),
      ...(isNonEmptyString(record.asset_id) ? { asset_id: record.asset_id } : {}),
    });
  }
  return { rawFindings, truncated };
}

function mobileUnsafePatternsDetector(input, defaults) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('DETECTOR_INVALID_INPUT: detector input must be an object (a content record or a { tool, results } batch).');
  }
  let records;
  let tool;
  if (Array.isArray(input.results)) {
    if (input.tool !== undefined && input.tool !== null && !isNonEmptyString(input.tool)) {
      throw new Error('DETECTOR_INVALID_INPUT: batch tool must be a non-empty string when present.');
    }
    records = input.results;
    tool = isNonEmptyString(input.tool) ? input.tool : undefined;
  } else {
    records = [input];
    tool = undefined;
  }
  const findings = [];
  const errors = [];
  let skipped = 0;
  for (const record of records) {
    try {
      if (!record || typeof record !== 'object' || Array.isArray(record)) {
        throw new Error(`${DETECTOR_NAME}: each record must be an object with a "content" string.`);
      }
      const { rawFindings, truncated } = scanRecord(record, tool);
      for (const raw of rawFindings) findings.push(normalizeRawFinding(raw, defaults));
      if (truncated > 0) {
        errors.push(`${DETECTOR_NAME}: ${truncated} additional match${truncated === 1 ? '' : 'es'} truncated in this record (first ${MAX_FINDINGS_PER_RECORD} reported).`);
      }
    } catch (error) {
      skipped += 1;
      errors.push(error instanceof Error ? error.message : String(error));
    }
  }
  return { findings, skipped, errors };
}

module.exports = mobileUnsafePatternsDetector;
module.exports.mobileUnsafePatternsDetector = mobileUnsafePatternsDetector;
module.exports.PATTERN_META = PATTERN_META;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = findingIdFor;
