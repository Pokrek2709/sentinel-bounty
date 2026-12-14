# Variant search — sibling/variant pass automation (round 226)

Automates the sibling/variant pass adopted in round 224
(`docs/web2-hunting-checklist-v1.md` §5): after one confirmed
finding, check the same root cause in sibling endpoints/objects and
the same class in neighbouring features before reporting. The
helper turns that manual pass into a candidate list; it does not
turn candidates into findings.

## What it is

- `src/analysis/variant-search.js` — pure functions over in-memory
  source text. No network, no file system, no target interaction.
- `scripts/variant-search.cjs` — CLI over local files the operator
  names (files or directories, searched recursively for
  `.sol/.js/.mjs/.cjs/.ts/.tsx/.php`, skipping `node_modules`/`.git`,
  2 MB per file). Non-local paths (URLs) are refused.

## How to use

From a confirmed finding's seed pin (structural shape derived from
the seed line):

```text
node scripts/variant-search.cjs --seed lab/web2-lab-app.js:182 --guard ownership lab/
```

From a named pattern shape, or a custom regex:

```text
node scripts/variant-search.cjs --shape solidity-erc20-transfer corpus/
node scripts/variant-search.cjs --regex 'tx\.origin' corpus/
node scripts/variant-search.cjs --list-shapes
```

Options: `--json`, `--include-seed`, `--exact` (seed line literal
instead of structural), `--context <n>`, `--guard <profile>`.

Structural derivation keeps keywords, member names (after `.`/`->`/
`::`; in PHP `.` is concatenation, not member access), callee
names, kept globals (`tx`, `msg`, superglobals), and operators
literal; other identifiers, numbers, and string literals become
shape placeholders. Example:
`const invoice = invoices.get(invoiceMatch[1]);` derives
`const <id> = <id> . get ( <id> [ <num> ] ) ;`, which also matches
the lab's notes and profile lookups.

Named shapes (starting points keyed to classes we already confirm):
`solidity-tx-origin`, `solidity-low-level-call`,
`solidity-erc20-transfer` (2+/3+ args; native 1-arg ETH transfer
and declarations excluded), `solidity-unprotected-initializer`,
`web2-object-lookup` (lookup keyed by request-derived id),
`web2-unencoded-interpolation` (HTML-bearing line / innerHTML sink
without an encoder at the sink), `web2-server-fetch`,
`php-sql-interpolation`, `php-command-exec`, `php-server-fetch`.

## Output and the guard annotation

Each candidate is pinned `file:line` with context lines, a guard
annotation, and `verdict: candidate-not-a-finding` — always.
Candidates sort review-first (guard absent or not applicable)
before guard-present.

Guard profiles: `ownership`, `encoding`, `return-checked`,
`allowlist`, `prepared-statement`, `shell-escaping`, `initializer`.
A guard signal is textual evidence a guard of the relevant kind
sits near the candidate (window per profile; encoding must be on
the sink line itself; the window does not cross an indent block
boundary into the next handler). It is not proof the guard works:
read the guard's implementation (hostile-repo reading, checklist
§5). Authentication alone never counts as an ownership guard — the
lab IDOR handler authenticates and still leaks. A guard-absent
candidate may be intended-public (the lab profile lookup is).

Promotion is unchanged: manual review, then the finding gate
(Web2) or the Track C pre-submit checklist (smart contracts).
Variants are separate verdicts, not combined bugs.

## Limits

- Textual/structural matching only: no data-flow, no taint, no
  reachability, no proof of exploitability. Multi-line patterns
  match only when the shape fits one line (the seed line for
  structural mode).
- Comments are stripped before matching (string contents are
  kept, so SQL text and template interpolation still match); the
  lexer is approximate and does not model template-literal nesting.
- Transcript fixtures are not source: the Web2 corpus fixtures
  yield zero candidates, correctly — variant search runs over
  source we hold, not over request/response transcripts.
- The lab SSRF endpoint resolves against an in-memory registry, so
  `web2-server-fetch` finds nothing there; the shape needs a real
  fetch call site (covered by a synthetic unit test).

## Validation (round 226, `tests/variant-search.test.js`, 19 tests)

Measured against material already held; candidate precision is
pattern-occurrence precision against hand labels, never
vulnerability precision.

| Case | Candidates | Result |
| --- | --- | --- |
| Lab IDOR structural seed (invoice :182) | 2 | notes sibling :191 guard-present (ownership comparison :193), profile :245 noise guard-absent; occurrence precision 1/2; no second vulnerable IDOR exists in the lab |
| Lab `web2-object-lookup` shape | 3 | notes guard-present; profile :245 and file :307 guard-absent |
| Lab `web2-unencoded-interpolation` | 1 | display-name sink :250 only; encoded bio/reflection excluded; precision 1/1 |
| Synthetic sibling set (unit) | 3 | true sibling found guard-absent, safe sibling guard-present, public-profile noise review-first; true-sibling recall 1/1, occurrence precision 2/3 |
| Corpus `solidity-tx-origin` (35 .sol) | 2 | both occurrences in the synthetic label file; comment mentions excluded |
| Corpus `solidity-low-level-call` | 11 | 1 guard-absent = the labelled unchecked call; 10 checked sites guard-present |
| Corpus `solidity-erc20-transfer` | 26 | 11 checked guard-present, 15 guard-absent (labelled synthetic, DVD/Dex unchecked occurrences, 4 Uniswap library/ERC721 sites for review) |
| Corpus `solidity-unprotected-initializer` | 2 | synthetic guard-absent, ClimberVault `initializer` guard-present |
| PHP corpus shapes | 1 + 1 | SQL interpolation and command-exec each find only their labelled sample |
| Web2 transcript fixtures (12) | 0 | scope limit above, not a miss |

First-pass failures found and fixed with tests: object-lookup
matched any `body.*` lookup (7 lab candidates; narrowed to
id-keyed lookups, 3); unencoded-interpolation matched bare
template interpolation such as session ids (5; HTML-bearing-line
filter, 1); the encoding guard window let the encoded bio line
cover the unencoded sink above it (same-line only); the
return-checked guard marked every call checked (signals rewritten:
assignment/condition/nested-argument/return/success-check, after
which the corpus separation above holds); the guard window crossed
into the next handler (indent block boundary); PHP `.`
concatenation was read as member access (language-aware
derivation).

Smart-contract metrics unchanged: recall 40/40, FP 11. This helper
is not a detector and is not wired into the detector sweep.
