# Async Response-Slot Race Detector v1 (Round 320)

The sixty-second real detector and the SECOND TypeScript
detector: `ts-async-response-slot-race` is a regex scan
flagging a single-slot promise bridge that rejects the
previous request and overwrites the slot before the new
request is displayed, then resolves whatever promise
currently sits in the slot when the user approves the
displayed request — delivering the displayed request's
signed response to the second requester and telling the
first it was cancelled. One finding per slot, severity
medium, CWE-362 (Concurrent Execution using Shared
Resource with Improper Synchronization).

## Why this detector now

Round 319 pinned the shape in Keeper's mobile TON Connect
routing (`docs/keeper-tonconnect-routing-r319.md`): the
injected-request handler rejects the previous promise and
overwrites `injectedBridgeResponseRef.current`
synchronously before calling `onTransaction`
(`TonConnectSubscription.tsx:38-56`); `onTransaction`
throws "Request already in progress" when a prompt is
displayed and the call is unawaited, so the first prompt
stays displayed (`:91-102`); approval resolves whatever
promise is in the slot now, with a response whose id is
the displayed request's id (`:150-161`); the bridge
resolves by queryId only, with no response-id check
(`native-bridge.ts:21-30`). No detector modeled the class:
it is not a taint flow, not a missing access check, and
not visible in any single function — the flaw is the
ordering across handler, guard, and approval path. The
user ordered the Sentinel capability gaps closed in
rounds r320–r326 (18 Dec 2026); this is the first.

## The shape

All four parts must hold in ONE file, tied to the SAME
slot (a React-ref-style `<name>.current` or a class field
`this.<name>`; since round 345 the parts may use
equivalent renamed bases — see "Alias canonicalization"
below); function bounds come from the
string/comment/regex-aware brace matcher of
`src/detection/ts-enclosing-function.js`:

| Part | Rule |
| --- | --- |
| (a) Slot overwrite | `<slot> = { ... resolve ... reject ... }` — the object literal carries both a `resolve` and a `reject` entry |
| (b) Previous rejection | Before the overwrite, in the same enclosing function, the previous occupant of the same slot is rejected: `<slot>?.reject(` / `<slot>.reject(`, or through a local alias (`const prev = <slot>; prev?.reject(`) |
| (c) Dispatch evidence | An unawaited handler call after the overwrite in the same function (a bare `onTransaction(...);` / `void onTransaction(...);` statement — no `await`, no `return`, no chained `.catch(`; callee verbs `on*`, `set*Request/Prompt/Modal/Transaction/Approval`, `handle*`, `dispatch*`, `show*`, `present*`, `open*Prompt/Modal/Request`, `process*`, `start*`), OR an "already in progress" throw anywhere in the file |
| (d) Current-slot resolve | From a DIFFERENT function, `<slot>?.resolve(...)` (or via alias) with a response-shaped argument (mentions `.id`, `response`, `result`, `boc`, `signature`, or `signed`) and no request-id equality check and no keyed `.get(...id...)` lookup in that function before the resolve |

The evidence pins all four lines: `rejectLine`,
`overwriteLine`, `dispatchLine` + `dispatchCallee` (or
`guardLine`), and `resolveLine`, plus the slot and both
function names (`enclosing_function`,
`resolve_function`). Match fragments are constructed
(`<slot>?.reject(`, `<slot> = { resolve, reject }`, the
dispatch callee, `<slot>?.resolve(response)`), never
whole source lines. The finding id is deterministic:
`ts-async-response-slot-race-` + the first 16 hex chars
of SHA-256 over
`ts-async-response-slot-race:<slot>:<rejectLine>:<overwriteLine>:<resolveLine>`.
The evidence `notes` record the legitimate flow against
the abused flow (the business-logic checklist requires
it — see `knowledge/evidence-checklists.json`,
"business logic flaw").

## Alias canonicalization (round 345)

Round 338 swept the real Keeper source and this detector
gave 0 findings, including on the file the pattern came
from, while the corpus control stayed green: the hook
writes `ref.current` (reject, overwrite, `setRequest`
dispatch), returns the ref, and the caller renames it —
the approval path resolves
`injectedBridgeResponseRef.current`. Same slot, two
names, split across the hook return boundary; binding
all four parts to one literal name missed it.

`equivalentSlots` now joins base names (the part before
`.current`) into one group, to a fixpoint, via direct
rename (`const x = ref;`, chains either direction) and
the hook-return rename in both directions: forward, a
function whose span contains the overwrite returns a
group member and a caller binds the call
(`const injectedBridgeResponseRef = useHook(...);`);
reverse, the caller binds a group member and the hook
returns a name whose `.current` is used inside the
hook. The span constraint on the forward edge keeps two
hooks that each return their own local `ref` from being
merged — only the hook containing this overwrite
contributes (pinned by a negative test). Every part
(reject, busy guard, resolve, value aliases) may use
any equivalent expression; evidence gains
`slot_aliases` and `resolve_slot` when the group has
more than one name, and the finding id is unchanged
(it still keys on the overwrite slot and the three
lines). The dispatch verb list also gained the bare
`setRequest` / `setPrompt` form the real source uses
(round 338 pin :53); before, only the "already in
progress" guard carried that file.

Still not modeled: an object return destructured by the
caller (`return { responseRef: ref }` +
`const { responseRef: x } = useHook()`), a rename
through a function argument, and a base name shadowed
by an unrelated local of the same name (the regex
layer's standing blind spot, narrowed by the span
constraints). The synthetic fixture
`tests/fixtures/ts-async-response-slot-race/hook-return-alias.ts`
reproduces the r338 shape (reject 37, overwrite 38,
dispatch 39 `setRequest`, resolve 62 via the renamed
ref); it is not a copy of the upstream file, and the
upstream file itself was not re-swept this round — the
clone from r338 was not retained, so "catches the real
Keeper file" remains to be re-verified on a fresh clone
in a future reaudit round.

## No JS parse path

Like `ts-attestor-balance-delta`, this detector is
regex-first over raw text, with no dependency on the JS
parse path (G-16): the labeled shape is TypeScript
(`.tsx` in the pinned source), and the JavaScript parser
is Acorn for plain JavaScript. The detector scans the
`content` string of a local input record and never
executes the code it scans. Every finding is confidence
`potential`: the detector cannot prove two requesters
can be live at once, that a second request can land
while a prompt is displayed, or that the receiving side
skips its own id check. Exploitability must be verified
out of band before reporting. The detector is NOT part
of `all-js`: that pseudo-detector runs the 13 JavaScript
parser-based detectors over one shared parse, and a
regex-first TypeScript detector has no parse to share.

## Language gate

The record is refused (skipped, reason
`language-mismatch` — the shared G-03 vocabulary) when
its `language` is set and not TypeScript / JavaScript
(`typescript` / `javascript` / `ts` / `js`,
case-insensitive), or its `filename` is set and does not
end in `.ts` / `.tsx` / `.js` / `.mjs` / `.cjs` / `.jsx`
— see `src/detection/ts-language-gate.js`. A record
carrying neither signal scans as written. `source` is
deliberately NOT read as a filename.

## What is NOT modeled (pinned by tests)

- **Queue / serialization.** An awaited mutex/lock, a
  queue shift/acquire/runExclusive, or an await of the
  previous/pending request before the overwrite
  suppresses the finding
  (`tests/fixtures/ts-async-response-slot-race/queue-serialization.ts`,
  which keeps the rest of the shape and differs only by
  the serialization).
- **Resolve by request id.** An `.id` equality
  comparison or a keyed `.get(...id...)` lookup in the
  resolving function before the resolve suppresses the
  finding
  (`tests/fixtures/ts-async-response-slot-race/resolve-by-request-id.ts`).
  A `Map` keyed by request id never matches part (a) at
  all: there is no single slot to overwrite.
- **Reject the new request while busy.** An
  `if (<slot>) { ... return/throw }` guard before the
  overwrite suppresses the finding, and the plain form
  (rejecting the new request's own `reject` parameter
  without touching the slot) never matches part (b)
  (`tests/fixtures/ts-async-response-slot-race/reject-new-when-busy.ts`).
- **A single normal request.** Slot assignment plus a
  current-slot resolve with no previous-occupant
  rejection is ordinary promise bridging and stays
  silent
  (`tests/fixtures/ts-async-response-slot-race/single-request-normal.ts`).
- **Known misses, by construction.** A plain-variable
  slot (`pending = { resolve, reject }` with no
  `.current` / `this.`), a destructured resolve
  (`const { resolve } = <slot> ?? {}; resolve(...)`), an
  object-return rename destructured by the caller, a
  rename through a function argument, a
  resolve argument with no response-shaped name, an
  awaited dispatch with no rollback and no
  "already in progress" guard text, a dispatch callee
  outside the verb list with no guard text, and a
  handler split across files (the four parts must share
  one record). Each stays silent; none is claimed
  covered.
- **Whether two requesters can be live at once, or the
  receiver checks the id.** Both need review out of
  band; the finding is confidence `potential`.

## Known false-positive classes

- **A bridge whose second requester cannot actually
  fire while a prompt is displayed** (single tab, native
  serialization that also blocks the handler, background
  suspension). Structurally identical to the flaw; the
  reviewer must confirm the concurrent sequence is
  reachable on the target platform — exactly the open
  device falsifier of round 319.
- **A slot whose occupants are the same principal** (one
  dApp double-firing against itself): the misroute still
  falsely cancels the first request, but the
  cross-origin impact does not apply. Severity is the
  reviewer's call; the detector reports medium.
- **A guard the detector does not recognize** between
  overwrite and resolve (a generation counter compared
  without `.id`, a token check in another file). The
  reviewer must confirm no such check binds the
  response to its requester.

## Evidence

- Corpus: `corpus/synthetic/ts-async-response-slot-race-01.ts`
  (label `syn-ts-async-response-slot-race-01`, synthetic
  extraction of the round-319 pattern, not a copy of the
  upstream file) fires exactly once — reject line 42,
  overwrite line 43, dispatch line 44
  (`onTransaction`), resolve line 55, handler
  `useInjectedBridgeRequestsSubscription`, resolver
  `handleClose`, finding id
  `ts-async-response-slot-race-9a6da3108f47d32d`.
- `tests/ts-async-response-slot-race.test.js`: the
  corpus positive with pinned lines, the four negative
  fixtures above, plus alias reject/resolve, a
  `this.<name>` slot, guard-text dispatch evidence with
  an awaited call, a keyed-`Map` bridge, a
  `.catch(`-chained dispatch with no guard text, a
  same-function resolve, a shape present only in
  strings/comments, two slots yielding two findings, the
  language gate, `getDetector` resolution, determinism,
  batch records, bad-record handling, and a CLI detect
  run.
- Recall / FP / suite numbers are in the round report
  (`docs/ts-async-response-slot-race-r320.md` in-repo;
  capability report outside the repo).

## Next step

TypeScript now has 2 detectors. The remaining r321–r326
gap rounds are the user's ordered sequence; this
detector's honest remainder is the known-miss list
above, in particular cross-file handler splits, which
would need the record-bundle pattern
(`record.files`, round 190) rather than a wider regex.
