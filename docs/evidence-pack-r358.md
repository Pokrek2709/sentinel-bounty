# Evidence pack Web2/mobile/extension — round 358 (20 Dec 2026)

Eighth round of the r351–r359 hunter-methodology adoption the
user authorized 20 Dec 2026 (zseano/Jhaddix/NahamSec principles,
reimplemented — no third-party text, code, or toolchain copied).
Local lab only: no target contacted, no scanner, no account, no
submit. Builds on r351 (how a target may be worked), r352 (what
the program consists of), r353 (how a feature flows per sibling),
r354 (where unproven candidates are kept), r355 (what history
says may still be alive), r356 (what the artifacts name), and
r357 (which one path gets the next hour): r358 defines the pack
that path must produce before anyone may call it a finding.

## What was built

- `src/analysis/evidence-pack.js` — pure
  `buildEvidencePack(input)`, zero I/O, zero network. It judges
  a supplied pack for one surface kind (`web2`, `mobile`, or
  `extension`) and either returns it normalized with a verdict
  and checklist, or throws fail-closed.
- `scripts/evidence-pack.cjs` — offline CLI
  (`--input pack.json [--case <name>]`, freeze-gated like the
  other scripts). Exit 0 pack ready, 1 built but
  needs-evidence/falsified, 2 usage/IO/validation error.
- `tests/evidence-pack.test.js` (17 tests) +
  `tests/fixtures/evidence-pack-r358.json` (3 positive cases —
  web2 confirmed, mobile needs-evidence, extension
  source-proven-runtime-unconfirmed — and 10 negative
  fail-closed cases).

A pack is evidence packaging, not a finding: `finding: false`,
`severity: null`, `findings` always `[]`. Caller-supplied
`finding`/`severity`/`submitReady`/`confirmed`/`verdict` fields
throw — a pack never promotes itself.

## Pack format

- **Program + environment.** Surface kind plus the capture
  context that kind requires: browser for web2, platform
  (ios/android) + app version for mobile, browser + extension
  version for extension. Environment kind must match program.
- **Dummy account/workspace map.** Accounts and workspaces are
  `dummy-*` aliases only, ownership `own-dummy` only; real
  identifiers are refused. Owners must be members, membership
  derives each account's workspace list, and the claim's
  account model is checked against the map: `two-account`
  needs two accounts, `cross-workspace` needs two workspaces
  and an account that is a non-member of some workspace —
  otherwise nothing crosses.
- **Redacted request/response.** Method, URL (no userinfo,
  sensitive query values and token-like path segments redacted),
  headers, body, and response status. Sensitive header/body
  keys (authorization, cookie, api-key, password, token, …)
  must hold exactly `[redacted]` (optionally with a sha256
  prefix). The item pin's sha256 is recomputed over the
  canonical JSON of the redacted pair, so the pin binds the
  exact content in the pack; tampering after pinning throws.
- **Screenshot/video metadata + hash.** Format, dimensions,
  duration/fps for video, filename, and a pinned sha256 of
  media held outside the pack. Media bytes/base64 in the pack
  are refused. The pack binds the hash into the chain but
  reports `contentVerified: false` — it cannot recompute bytes
  it must not carry, and never silently upgrades that.
- **Reproduction steps.** At least two, ordered, each naming a
  dummy actor (and workspace) that resolves, the action, the
  expected result, and the evidence it produced; the final
  step must point at evidence, and orphan evidence referenced
  by no step and not by the falsifier is refused.
- **Falsifier.** Statement, control condition, expected result
  if the claim is false, outcome
  (`not-run`/`supports`/`refutes`/`inconclusive`), and evidence
  pointers — a supports/refutes outcome without evidence
  throws. A refuting falsifier returns verdict `falsified`.
- **Timestamps.** Pack `createdAt`, per-item `capturedAt`,
  optional step/falsifier times: ISO-8601, never after
  `createdAt`, never running backwards against chain/step
  order.
- **Evidence chain.** Items in capture order are hash-chained
  (`prevChainHash` → `chainHash` over seq/id/kind/pin/time,
  genesis bound to claim + program). A supplied
  `expectedChainHead` must recompute exactly; an altered chain
  is refused.

## Redaction and secret/PII discipline (fail-closed)

Every evidence item carries its own redaction record:
`applied`, `piiChecked`, and `secretsChecked` all true, plus
the list of redacted field paths — and that list must cover
every sensitive field actually present. Missing redaction, or
a tidy redaction block that does not cover the item, throws.
On top of that, every string in the pack is shape-scanned:
email addresses outside `example.invalid`/`example.com`,
JWT-shaped tokens, bearer tokens, known API-key prefixes,
private-key blocks, secret assignments, and card-number shapes
are refused. Errors name the field path only — secret/PII
values are never echoed in errors or output.

## Claim status and the gate

Gate state (`preDraftGate` r237, `evidenceReceipt` r299,
`blindFalsifier` r300; each passed/pending/failed/not-run) is
recorded in the pack, never assumed. `claim.status:
confirmed` throws unless all three legs passed, the falsifier
outcome is `supports`, and the pack holds at least one
redacted request/response pair and one screenshot/video item.
`source-proven-runtime-unconfirmed` (the r322 class) needs
pre-draft + receipt passed and a `runtimeNote` naming the
untested runtime condition; it reports
`runtimeConfirmed: false` and verdict `pack-ready-for-gate`,
never confirmed. A missing evidence class or an unrun/
inconclusive falsifier caps the verdict at `needs-evidence`.
Verdicts: `confirmed-pack-ready`, `pack-ready-for-gate`,
`needs-evidence`, `falsified`.

## Denominator

Honest total = evidence items + missing evidence classes +
private-duplicates (always unreachable from a local pack).
Settled = pinned evidence items in the chain; missing classes
and private duplicates are unproven-or-unreachable, never
silently settled. The checklist reports each required class
(redacted request/response, media metadata+hash, dummy map,
steps, falsifier-with-control, timestamps, chain, gate)
individually.

## Verification

Fixture 3 positive + 10 negative cases, 17 new tests pass.
Full suite, recall, FP, and crossref are re-measured in the
round report (`capability-report-r358.md`); detectors
untouched.
