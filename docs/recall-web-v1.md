# Web2 recall v1 (round 151, Track A)

## Purpose

Measure the 25 web2 detectors (13 JS tainted, 6 Python, 6 PHP)
against labeled web2 ground truth from `corpus/labels.json`
(the round-149 corpus). This round measures only: no detector
behavior changed, no label changed, no harness semantics changed.
The per-bug analysis below is the input for the gap plan in
round R154.

Status (2026-12-02, round 151): baseline reproduces r149 and
r150 exactly; official web2 recall is **not measurable** — no
label in the corpus expects a JS, Python, or PHP detector. The
override coverage signal is 0/24 for all 25 detectors (plus 0/24
for 5 bonus non-tainted JS detectors). The sharpest result: the
0 splits three ways — 19 parser-based detectors fail to parse
every corpus file, 6 PHP detectors return empty programs on
non-PHP content, and 5 regex detectors scan clean and stay
silent — and the harness records all three mechanisms under the
same `no-finding` label.

## Ground truth measured

The corpus holds 24 labels. Web2 ground truth in it is one file:

| Source | Labels | Web2-measured (baseline) | No-detector |
| --- | --- | --- | --- |
| relay | 4 | 0 | 2 (n1, b-01) |
| damn-vulnerable-defi | 8 | 0 | 8 |
| ethernaut | 8 | 0 | 4 |
| uniswap-c1 | 1 | 0 | 0 |
| rustsec | 3 | 0 | 0 |
| **Total** | **24** | **0** | **14** |

The only web2 file is `corpus/relay/n1/solana-vm-index.ts`
(TypeScript, label relay-n1, `detector-expected: null` — the
label note states no detector exists for TypeScript attestor
logic). The other three Relay labels are Solidity files; they
are measured against web2 detectors only under the `--detector`
override, which scores every label against one detector. The
corpus holds zero `.py` files and zero `.php` files, so the
Python and PHP detectors have no ground truth in their own
language at all. That is a coverage gap, not a miss.

## Baseline reproduction

Command (coordinator, 2026-12-02):

```text
node scripts/measure-recall.cjs --out /tmp/recall-r151-baseline.json
```

| Metric | r149 | r150 | r151 | Difference |
| --- | --- | --- | --- | --- |
| Labels | 24 | 24 | 24 | 0 |
| Measured | 10 | 10 | 10 | 0 |
| No-detector | 14 | 14 | 14 | 0 |
| Caught | 3 | 3 | 3 | 0 |
| Missed | 7 | 7 | 7 | 0 |
| Recall (measured) | 30.0% | 30.0% | 30.0% | 0 |
| Recall Solidity | 42.9% (3/7) | 42.9% (3/7) | 42.9% (3/7) | 0 |
| Recall Rust | 0.0% (0/3) | 0.0% (0/3) | 0.0% (0/3) | 0 |
| Unknown findings (baseline) | 3 (all Rust files) | 3 (all Rust files) | 3 (all Rust files) | 0 |
| Warnings (oversize) | 0 | 0 | 0 | 0 |

The baseline reproduces r149 and r150 on every number. No
unknown web2 finding appears in the baseline run.

## Recall per detector (override)

From the override runs only, over all 24 labels. Override
recall is not official recall — it scores every label against
one detector — so the numbers below are a coverage signal, not
recall:

| Detector | Caught / 24 | Unknown |
| --- | --- | --- |
| tainted-deserialize | 0 / 24 | 0 |
| tainted-command-execution | 0 / 24 | 0 |
| tainted-sql | 0 / 24 | 0 |
| tainted-xss | 0 / 24 | 0 |
| tainted-ssti | 0 / 24 | 0 |
| tainted-path-traversal | 0 / 24 | 0 |
| tainted-ssrf | 0 / 24 | 0 |
| tainted-ldap | 0 / 24 | 0 |
| tainted-xpath | 0 / 24 | 0 |
| tainted-open-redirect | 0 / 24 | 0 |
| tainted-xxe | 0 / 24 | 0 |
| tainted-redos | 0 / 24 | 0 |
| tainted-prototype-pollution | 0 / 24 | 0 |
| tainted-pickle | 0 / 24 | 0 |
| tainted-py-command-execution | 0 / 24 | 0 |
| tainted-py-eval-exec | 0 / 24 | 0 |
| tainted-py-ssrf | 0 / 24 | 0 |
| tainted-py-xpath | 0 / 24 | 0 |
| tainted-py-ldap | 0 / 24 | 0 |
| tainted-php-command-execution | 0 / 24 | 0 |
| tainted-php-file-upload | 0 / 24 | 0 |
| tainted-php-sql-injection | 0 / 24 | 0 |
| tainted-php-path-traversal | 0 / 24 | 0 |
| tainted-include | 0 / 24 | 0 |
| tainted-unserialize | 0 / 24 | 0 |
| **Bonus (non-tainted JS)** | | |
| secret-scan | 0 / 24 | 0 |
| dangerous-call | 0 / 24 | 0 |
| insecure-crypto | 0 / 24 | 0 |
| hardcoded-credential | 0 / 24 | 0 |
| insecure-transport | 0 / 24 | 0 |

Every override run: `by_source` is damn-vulnerable-defi 0/8,
ethernaut 0/8, uniswap-c1 0/1, relay 0/4, rustsec 0/3. No
source row has a single catch in any override run. All 720
per-bug rows (30 detectors × 24 labels) are `missed /
no-finding / findings 0` — no `wrong-function`, no `oversize`,
no `detector-error` anywhere, warnings `[]` everywhere.

A detector with no expecting label is "not measured", never
0%. The 0/24 above is an override coverage number; the
official web2 recall from this corpus is not measurable.

## Per-bug table (4 Relay labels under web2 overrides)

Uniform result: every cell is `missed / no-finding / 0
findings`. No web2 detector produced a single finding on any
of the four Relay files, in any of the 30 override runs, and no
detector names `getSolverPaidAmount` on relay-n1.

| id | Detector expected | Function | Status (web2) | Reason | Findings |
| --- | --- | --- | --- | --- | --- |
| relay-n1 | (none) | getSolverPaidAmount | no-detector | — | 0 |
| relay-r-e1 | solidity-access-control | execute | missed | no-finding | 0 |
| relay-d-01 | solidity-access-control | execute | missed | no-finding | 0 |
| relay-b-01 | (none) | buildPayload | no-detector | — | 0 |

## What the web2 detectors look for

Source: `src/detection/taint-engine.js`, `src/detection/py-taint.js`,
`src/detection/php-taint.js`, and the per-detector sink tables.

The 13 JS tainted detectors share one engine. Sources are
function parameters and `process.argv`
(`taint-engine.js:1319-1322`); each detector defines sinks as
calls that hand tainted data to a dangerous consumer —
`tainted-xss` sinks are `document.write` and `innerHTML`
assignment (`src/detection/tainted-xss.js:39-65`),
`tainted-ssrf` sinks are `fetch` / `http.get` / `axios.*`
(`src/detection/tainted-ssrf.js:89-100`), and the other 11 carry
the same shape with their own sink tables. Before any pattern
runs, the content must parse as plain JavaScript: `parseJavaScript`
(`src/detection/js-parser.js:112-134`) tries Acorn as a module,
then as a script, and throws when both fail.

The 6 Python detectors share a Python parser and sink tables
(`tainted-py-ssrf.js`, `tainted-py-ldap.js`, and kin). The 6 PHP
detectors share `php-parser.js`: the tokenizer treats text
outside a `<?` open tag as skipped HTML (`php-parser.js:170-171`,
`inPhp` starts false), and `parsePhp` returns the program it
built — which is empty when the content holds no PHP tag
(`:2107-2122`). The 5 bonus JS detectors are regex scans over
raw text with no parse step.

Language refusal exists only when the record carries a
`language` field: the JS gate accepts `javascript` / `js` /
`node` (`taint-engine.js:186`, `:1869-1872`), Python accepts
`python` / `py` (`tainted-py-ssrf.js:196`, `:281-283`), PHP
accepts `php` (`tainted-php-sql-injection.js:335`, `:408-410`).
The harness leaves `language` unset, so no detector ever refuses
on language grounds — each parser just fails, or silently
empties, instead.

## The `no-finding` label hides parse failures

`classifyResult` (`scripts/measure-recall.cjs:223-243`) treats a
run as `detector-error` only when `result.error` is a non-empty
string (`:237-238`). Parse failures never set `result.error`:
the JS path throws inside `scanRecord`
(`src/detection/taint-engine.js:1919-1929`, `failed to parse
content as JavaScript`) and `createTaintDetector` catches it
into `skipped += 1` plus `errors.push(message)` (`:1973-1976`).
The Python path does the same
(`src/detection/tainted-py-ssrf.js:288-292` parse catch, `:351`
envelope catch into skipped/errors), as does the PHP path
(`src/detection/tainted-php-sql-injection.js:415-418` parse
catch, `:478` envelope catch). The classifier joins `errors[]`
only for the oversize regex (`:229-236`, `/exceeds the (\d+)
character limit/`), so a parse failure with zero findings falls
through to `no-finding` (`:240-241`).

The measurement numbers stand — the detector produced zero
findings on those files — but the reason label misstates the
mechanism for 19 of the 25 detectors on every file. Direct
envelope probes (coordinator verification, 2026-12-02) split the
30 override detectors into three mechanisms on the same file:

| Detector group | relay-n1 envelope | relay-d-01 envelope |
| --- | --- | --- |
| JS tainted (13) | skipped 1, parse error (35:12) | skipped 1, parse error (2:7) |
| Python (6) | skipped 1, parse error (70:11) | skipped 1, parse error (13:23) |
| PHP (6) | skipped 0, errors `[]` | skipped 0, errors `[]` |
| Bonus JS regex (5) | skipped 0, errors `[]` | skipped 0, errors `[]` |

The PHP variant hides deeper than the r150 Solidity case. The
PHP detectors return `skipped: 0, errors: []` on non-PHP
content, because the tokenizer skips text outside `<?` tags as
HTML and `parsePhp` succeeds with an empty body (verified
directly: 0 statements on the relay-n1 file). No error string
exists anywhere for the classifier to read — not even in
`errors[]`. A classifier fix that only inspects `errors[]` for
"failed to parse" would still record the PHP runs as
`no-finding`, and would also miss the generic JS regex detectors,
which scan raw text with no parse step and return 0 findings
silently. The PHP case needs a detector-side signal, such as a
parsed-statement count or a refusal for content with no PHP open
tag.

## Miss analysis

### relay-n1 — `getSolverPaidAmount`

Status: no-detector. `detector-expected` is null in
`corpus/labels.json`; the label note states no detector exists
for TypeScript attestor logic. The flaw, per the label: Solana
`getSolverPaidAmount` only logs a warning when a fill
transaction references several orderIds, then returns the
recipient's whole balance delta — so one payment of 100 units
can be claimed for two orders (credited 200 total). The function
sits at `corpus/relay/n1/solana-vm-index.ts:550-673`.

The flaw shape, pinned to source lines: the memo scan collects
every order-id-shaped token into `referencedOrderIds`
(`solana-vm-index.ts:596-610`, regex `ORDER_ID_SCAN_REGEX` at
`:54`, `/0x[0-9a-fA-F]{64}/g`); the multi-order case only warns
(`:618-630`, `if (referencedOrderIds.size > 1) {
logger.warn(...)}`); the SOL branch then returns the full
balance delta (`:641`, `return BigInt(postBalance) -
BigInt(preBalance)`) and the SPL branch returns `postAmount -
preAmount` (`:671`). Nothing in the function splits the delta,
binds the amount to one order, or rejects the transaction. The
bug is a missing check on a count the code already computed,
followed by an unconditional return of a ledger value.

No taint pattern fits this shape. `getSolverPaidAmount` calls
no sink at all: its outbound calls are `rpc.getTransaction`,
`httpRpc`, `logger.warn`, and `externalError` throws. Its data
comes from a Solana RPC response
(`transaction.meta?.preBalances` / `postBalances`), which no
detector lists as a source, and its return value is plain bigint
arithmetic, not a call into a sink. The regex scan (`:608`,
`ixData.matchAll(ORDER_ID_SCAN_REGEX)`) uses a constant literal
pattern, so `tainted-redos` has no tainted pattern to flag
either. The five generic JS detectors are regex scans over raw
text and match nothing here: no secret, credential, weak-crypto,
or cleartext-transport pattern occurs in the file. A grep of the
file for `req.`, `fetch(`, `eval(`, `document.write`, `query`,
`params`, `body`, `deserialize`, `exec(`, `spawn(` returns zero
matches — the file holds no taint-flow surface at all.

A second, independent layer blocks the JS detectors before any
pattern runs: the file is TypeScript, and the JS parser is Acorn
for plain JavaScript (`src/detection/js-parser.js:112-134`,
module attempt then script attempt). The first TS-only construct
is line 35, `import type { TxHints } from "../..";` — the first
34 lines parse clean, adding line 35 fails with `Unexpected
token (35:12) (line 35, column 13)`, verified by parsing
prefixes. Type annotations run through the whole file
(`:550-561` parameter types, `:597` `new Set<string>()`), so
fixing line 35 alone would not unblock the file; a
type-stripping step would be needed. The Python parser fails at
`:70` (`_hints?: TxHints,` — `?` is not valid Python) and the
PHP parser returns an empty program. Even with parsing fixed,
the flaw would stay invisible: no detector asks "does this
function warn on a multi-order transaction but still return the
full delta". That question needs a new detector for attestor
balance-delta logic, not a taint-sink table entry.

### relay-r-e1 — `RelayExecutor.execute` (web2 angle)

Status: missed, reason `no-finding`, 0 findings — under the
expected detector `solidity-access-control` (r150 analysis) and
under every one of the 25 web2 detectors in the override runs.
The web2 silence has three mechanisms, none of which is the
flaw itself. The 13 JS tainted detectors fail to parse the
Solidity file at line 2, column 8 (`pragma solidity ^0.8.28;`),
each returning skipped 1 with `failed to parse content as
JavaScript: Unexpected token (2:7)`. The 6 Python detectors
fail on a backtick at line 132, column 61, each returning
skipped 1 with `failed to parse content as Python: unexpected
character "\`"`. The 6 PHP detectors return skipped 0, errors
`[]`: the PHP tokenizer treats text outside a `<?` open tag as
skipped HTML (`src/detection/php-parser.js:170-171`, `inPhp`
starts false), and the file holds zero `<?` occurrences, so
`parsePhp` returns a program with an empty body and the analyzer
finds nothing to scan. The 5 generic JS regex detectors scan the
raw text and match no pattern.

No web2 detector is designed for this flaw even in principle.
The confirmed bug is digest scope:
`_executeAndWithdrawRequestDigest`
(`corpus/relay/r-e1/RelayExecutor.sol:364`) binds chain ids,
currencies, amounts, depository, order address, receiver, data,
fees, nonce, and deadline, but not the resolver address or its
payload, so a front-runner can substitute its own resolver and
reuse the signed request. That is an EIP-712 struct-field
coverage question. No JS, Python, or PHP detector models
Solidity signatures, struct hashing, or resolver binding; their
sink tables cover `fetch`, SQL query calls, shell commands,
`innerHTML`, LDAP search, and kin — none of which appears in a
Solidity executor. The closest web2 shape, `tainted-ssrf` on an
outbound call with caller-controlled input, still needs a JS
`fetch` / `http.get` sink call, and the file has none. The
`execute` function itself (`RelayExecutor.sol:144-150`) holds
only internal calls, and r150 already showed the Solidity
access-control detector stays silent because the fund movement
sits in internal functions. From the web2 side the verdict is
the same with a different cause: wrong language, wrong
abstraction level. A web2 detector would need a Solidity parser
and a digest-scope rule to say anything here, which is a new
detector, not a tuning of an existing sink table.

### relay-d-01 — `BasicCallResolver.execute` (web2 angle)

Status: missed, reason `no-finding`, 0 findings — under the
expected detector `solidity-access-control` (r150 analysis) and
under every one of the 25 web2 detectors in the override runs.
The envelope split matches r-e1 exactly: JS tainted detectors
fail to parse at line 2, column 8 (`pragma solidity ^0.8.28;`,
skipped 1); Python detectors fail on a backtick at line 13,
column 23 (skipped 1); PHP detectors return skipped 0, errors
`[]` on an empty program (no `<?` in the file); generic JS
regex detectors match nothing. Unknown findings: 0 in all 25
override runs.

This label is the sharpest contrast case in the round. R150
proved the Solidity access-control detector would catch this
file at once if the shared Solidity parser accepted the
tuple-decode syntax at
`corpus/relay/d-01/BasicCallResolver.sol:80-83` — `execute`
(`:75-79`) is `external` with only `nonReentrant`, and its body
holds `call_.to.call(call_.data)` (`:89`, arbitrary call to a
caller-chosen target) and `HUB.transfer(sweep.recipient,
sweep.tokenId, balance)` (`:100`, sweeping the Hub balance to a
caller-chosen recipient). The web2 detectors cannot reproduce
that catch from any angle: `.call` on a Solidity address and
`HUB.transfer` are not entries in any JS, Python, or PHP sink
table, and no web2 parser reads Solidity at all. The
`tainted-command-execution` detector, the nearest cousin
(caller input reaching a dangerous call), needs a JS
shell-execution sink such as `child_process.exec` with tainted
arguments; a Solidity low-level call is a different construct
in a different language. The miss here is pure language refusal
plus scope: the flaw class (missing access control on a Solidity
entry point that moves funds) belongs to the Solidity detector
family, and the web2 family has no claim on it. The only
web2-relevant lesson from this file is the shared one with r-e1
and relay-n1: the harness records all three refusal mechanisms
under the same `no-finding` label, so a reader of the override
table cannot tell a parse failure from a silent empty parse
from a clean scan with no match.

### relay-b-01 — `LighterVmPayloadBuilder.buildPayload` (web2 angle)

Status: no-detector. `detector-expected` is null in
`corpus/labels.json`; the label note states no detector models
unbounded-fee / missing fee-cap checks. The flaw: `buildPayload`
copies `input.usdcFee` verbatim into the signed Lighter transfer
message with no upper bound, no fee-cap check, and no
fee-less-than-amount check, while the fee is paid from the
shared Lighter depository balance, so any spender can drain the
shared pool (`corpus/relay/b-01/LighterVmPayloadBuilder.sol`,
372 lines).

All 25 web2 detectors return 0 findings on this file with the
same three-way envelope split as r-e1 and d-01: JS tainted
detectors fail to parse at line 2, column 8 (skipped 1);
Python detectors fail on a backtick at line 30, column 60
(skipped 1); PHP detectors return skipped 0, errors `[]` on an
empty program (no `<?` in the file); generic JS regex detectors
match nothing. Unknown findings: 0 in all 25 override runs.

Scope settles this label without reaching the parser question.
The flaw is a missing numeric bound on a fee field copied into
a signed payload — a business-rule check about amounts, not a
taint flow from a source to a sink. No web2 sink table has a
"fee copied without cap" entry, and no web2 source model treats
a struct field as untrusted input to a signing call. The nearest
patterns miss on both ends: the Python and PHP taint detectors
would need a PHP/Python fee-building function with a SQL/shell/
file sink, and the JS detectors would need a JS signing call in
their sink tables. Even a Solidity-aware web2 detector would
need a new rule class (value-bound checks on payload fields),
not a taint rule. This label stays a coverage gap for a future
detector family, and the web2 round records it as no-detector
rather than a miss, matching the harness treatment.

## Contrast: the detectors are alive on matching input

Positive controls (same input shape, own-test fixtures) prove
the 0/24 is not dead detectors:

| Detector | Control input | Result |
| --- | --- | --- |
| tainted-xss | `function h(d) { document.write(d); }` | 1 finding |
| tainted-xss | `document.body.innerHTML = req.query.name` | 1 finding |
| tainted-sql | `function h(d) { return db.query(d); }` | 1 finding |
| tainted-ssrf | `function h(u) { return fetch(u); }` | 1 finding |
| tainted-command-execution | `function h(cmd) { return child_process.exec(cmd); }` | 1 finding |
| tainted-pickle | `import pickle\nobj = pickle.loads(input())\n` (language python) | 1 finding |
| tainted-py-ssrf | `requests.get(url)` with a tainted parameter | 1 finding |
| tainted-php-sql-injection | `<?php $r = $db->query($_GET["q"]); ?>` (language php) | 1 finding |
| tainted-include | `<?php include $_GET["a"]; ?>` (language php) | 1 finding |
| secret-scan | `const k = "AKIAIOSFODNN7EXAMPLE";` | 1 finding |
| dangerous-call | `eval(x);` | 1 finding |
| insecure-crypto | `const h = crypto.createHash("md5");` | 1 finding |

The detectors fire when the language matches. The corpus gives
them nothing in their own language to fire on.

## Override runs: mechanism split

Each of the 30 detectors was run over the whole corpus with
`--detector <name>` (30 runs, exit 0; raw JSON at
`/tmp/recall-r151-det-<name>.json`). Recall under an override
is not the official recall — it scores every label against one
detector — so the numbers below are a coverage signal, not
recall. The mechanism split is the signal that matters:

| Detector group | Parse-failed (skipped 1) | Clean-silent (skipped 0) | Fired |
| --- | --- | --- | --- |
| JS tainted (13) | 24 / 24 | 0 | 0 |
| Python (6) | 24 / 24 | 0 | 0 |
| PHP (6) | 0 | 24 / 24 | 0 |
| Bonus non-tainted JS (5) | 0 | 24 / 24 | 0 |

A sixth bonus detector, `all-js`, was run over the 4 Relay
files (Builder B): it parse-fails on all four, the same JS
mechanism. Unknown is 0 in all 30 override runs, but that does
not prove no overreach: under override, any finding on a
`function: null` label would be absorbed as "caught". Here
there were zero findings at all, so the 0 is trivially true,
not informative about overreach. Precision is measured in
round R153, on audited-clean code.

## Gap-plan inputs for R154

Measured gaps, each with its evidence pin:

1. **Classifier: parse-failure reason** — `classifyResult`
   (`scripts/measure-recall.cjs:223-243`) must surface parse
   failures as their own reason instead of `no-finding`.
   Evidence: 19 parse failures per corpus file (13 JS at
   `taint-engine.js:1919-1929`, 6 Python at
   `tainted-py-ssrf.js:288-292`) all recorded as `no-finding`.
2. **Classifier: silent-empty-parse signal** — PHP detectors
   return skipped 0, errors `[]` on content with no `<?` tag
   (`src/detection/php-parser.js:170-171`, `:2107-2122`;
   verified: 0 statements on the relay-n1 file). An
   `errors[]`-only fix leaves this hidden. Needs a
   detector-side signal, such as a parsed-statement count or a
   refusal for content with no PHP open tag.
3. **JS parser: TypeScript input** — the JS taint family cannot
   read the only TS file in the corpus: first failure at
   `corpus/relay/n1/solana-vm-index.ts:35` (`import type`), with
   type annotations through the file (`:550-561`, `:597`). A
   type-stripping step (or a TS-aware parse path) is needed
   before any JS detector can score TS ground truth.
4. **New detector: attestor balance-delta logic** — relay-n1
   needs a rule that flags a warn-on-multi-order followed by an
   unconditional full-delta return
   (`solana-vm-index.ts:618-630` warn, `:641` and `:671`
   returns). No taint sink table covers it; the label stays
   no-detector until such a detector exists.
5. **New detector family or rule: fee-cap / payload-bound
   checks** — relay-b-01 (no-detector) needs a rule class for
   numeric bounds on fee fields copied into signed payloads. No
   web2 detector models it.
6. **Corpus: no Python or PHP ground-truth files** — the corpus
   holds zero `.py` and zero `.php` files, so the 5 Python and
   4 PHP detectors (plus `tainted-pickle`, `tainted-include`,
   `tainted-unserialize`) have no measured recall at all — their
   only corpus evidence is language refusal on `.ts` / `.sol`
   files. Positive controls in this round (1 finding each on
   matching-language snippets) show the detectors work; labeled
   `.py` / `.php` files are needed before their recall can be
   stated.
7. **Corpus: one TS file, and it is unparseable by the JS
   family** — relay-n1 is the only `.ts` label. Until gap 3
   lands, JS recall on TS ground truth is 0 by construction, and
   the number says nothing about detector quality.

## Not checked

- Rust labels (3) — round R152.
- Solidity detectors on Relay files — round R150 (already done).
- Precision on audited-clean code — round R153. No finding was
  judged a false positive in this round: total web2 findings on
  Relay files were 0 across all 31 detectors run (25 web2 + 6
  bonus JS), and unknown is 0 in all 30 override runs.
- No detector behavior changed in this round; the gaps above
  are inputs to the R154 gap plan, not fixes.
- Raw harness output lives in `/tmp/recall-r151-baseline.json`
  and the 30 `/tmp/recall-r151-det-<name>.json` files, plus
  Builder B's 25 `/tmp/r151-b-<name>.json` files and direct
  envelopes in `/tmp/r151-web2-runs.json` (ephemeral; regenerate
  with the commands in this doc).
